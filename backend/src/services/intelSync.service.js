import { Indicator, IntelligenceEvent, Threat, ThreatActor } from '../models/index.js';
import AppError from '../utils/AppError.js';
import * as cisaKev from './connectors/cisaKev.connector.js';
import * as nvd from './connectors/nvd.connector.js';
import * as mitreAttack from './connectors/mitreAttack.connector.js';
import * as urlhaus from './connectors/urlhaus.connector.js';
import * as feodoTracker from './connectors/feodoTracker.connector.js';
import * as malwareBazaar from './connectors/malwareBazaar.connector.js';
import * as certAdvisory from './connectors/certAdvisory.connector.js';

const CONNECTORS = [
  cisaKev,
  nvd,
  mitreAttack,
  urlhaus,
  feodoTracker,
  malwareBazaar,
  certAdvisory,
];
const CONNECTOR_MAP = new Map(CONNECTORS.map((c) => [c.connectorMeta.id, c]));

const upsertThreats = async (threats) => {
  let inserted = 0;
  let updated = 0;
  const threatIdByExternalKey = new Map();

  for (const item of threats) {
    const query = item.externalId
      ? { source: item.source, externalId: item.externalId }
      : { source: item.source, title: item.title };

    const existing = await Threat.findOne(query);
    if (existing) {
      existing.title = item.title;
      existing.description = item.description;
      existing.severity = item.severity;
      existing.category = item.category;
      existing.tags = [...new Set([...(existing.tags || []), ...(item.tags || [])])];
      existing.lastSeen = item.lastSeen || new Date();
      if (item.rawMetadata) existing.rawMetadata = item.rawMetadata;
      await existing.save();
      updated += 1;
      if (item.externalId) threatIdByExternalKey.set(item.externalId, existing._id);
    } else {
      const created = await Threat.create(item);
      inserted += 1;
      if (item.externalId) threatIdByExternalKey.set(item.externalId, created._id);
    }
  }

  return { inserted, updated, threatIdByExternalKey };
};

const upsertIndicators = async (indicators, threatIdByExternalKey) => {
  let inserted = 0;
  let updated = 0;
  const indicatorIds = [];

  for (const item of indicators) {
    const normalizedValue = item.normalizedValue || String(item.value).trim().toLowerCase();
    const linkedThreatId = item.relatedExternalId
      ? threatIdByExternalKey.get(item.relatedExternalId)
      : threatIdByExternalKey.get(item.value);

    const existing = await Indicator.findOne({ normalizedValue, type: item.type });
    if (existing) {
      existing.sources = [...new Set([...(existing.sources || []), ...(item.sources || [])])];
      existing.tags = [...new Set([...(existing.tags || []), ...(item.tags || [])])];
      existing.confidence = Math.max(existing.confidence || 0, item.confidence || 50);
      existing.isMalicious = existing.isMalicious || Boolean(item.isMalicious);
      existing.lastSeen = item.lastSeen || new Date();
      if (linkedThreatId && !existing.relatedThreats.some((id) => id.equals(linkedThreatId))) {
        existing.relatedThreats.push(linkedThreatId);
      }
      await existing.save();
      updated += 1;
      indicatorIds.push(existing._id);
    } else {
      const created = await Indicator.create({
        ...item,
        normalizedValue,
        relatedThreats: linkedThreatId ? [linkedThreatId] : [],
      });
      inserted += 1;
      indicatorIds.push(created._id);
    }
  }

  return { inserted, updated, indicatorIds };
};

const upsertThreatActors = async (actors) => {
  let inserted = 0;
  let updated = 0;

  for (const actor of actors) {
    const existing = await ThreatActor.findOne({ name: actor.name });
    if (existing) {
      existing.aliases = [...new Set([...(existing.aliases || []), ...(actor.aliases || [])])];
      existing.techniques = [...new Set([...(existing.techniques || []), ...(actor.techniques || [])])];
      if (actor.mitreId) existing.mitreId = actor.mitreId;
      if (actor.description) existing.description = actor.description;
      await existing.save();
      updated += 1;
    } else {
      await ThreatActor.create(actor);
      inserted += 1;
    }
  }

  return { inserted, updated };
};

/**
 * Lists all registered public threat intelligence connectors and their last sync state.
 */
export const listIntelSources = async () => {
  const latestEvents = await IntelligenceEvent.aggregate([
    { $match: { mode: 'FEED' } },
    { $sort: { eventTimestamp: -1 } },
    {
      $group: {
        _id: '$target',
        lastStatus: { $first: '$status' },
        lastSummary: { $first: '$rawSummary' },
        lastSyncedAt: { $first: '$eventTimestamp' },
      },
    },
  ]);

  const eventMap = new Map(latestEvents.map((e) => [e._id, e]));

  return CONNECTORS.map(({ connectorMeta }) => {
    const last = eventMap.get(connectorMeta.id);
    return {
      id: connectorMeta.id,
      name: connectorMeta.name,
      description: connectorMeta.description,
      accessMode: connectorMeta.accessMode,
      envVar: connectorMeta.envVar,
      isConfigured: connectorMeta.isConfigured(),
      lastStatus: last?.lastStatus || null,
      lastSummary: last?.lastSummary || null,
      lastSyncedAt: last?.lastSyncedAt || null,
    };
  });
};

/**
 * Runs a single public threat intelligence connector, deduplicates results, and logs the sync event.
 */
export const syncIntelSource = async (sourceId, { limit = 25, userId = null } = {}) => {
  const connector = CONNECTOR_MAP.get(sourceId);
  if (!connector) {
    throw new AppError(404, `Unknown threat intelligence source: ${sourceId}`);
  }

  const { connectorMeta, fetchAndNormalize } = connector;
  if (connectorMeta.accessMode === 'key-required' && !connectorMeta.isConfigured()) {
    throw new AppError(
      400,
      `${connectorMeta.name} requires ${connectorMeta.envVar} to be configured in backend/.env.`
    );
  }

  const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 25, 1), 100);

  try {
    const normalized = await fetchAndNormalize({ limit: safeLimit });

    const threatResult = await upsertThreats(normalized.threats || []);
    const indicatorResult = await upsertIndicators(
      normalized.indicators || [],
      threatResult.threatIdByExternalKey
    );
    const actorResult = await upsertThreatActors(normalized.threatActors || []);

    await IntelligenceEvent.create({
      mode: 'FEED',
      target: connectorMeta.id,
      source: connectorMeta.name,
      status: 'completed',
      rawSummary: normalized.summary,
      extractedIndicators: indicatorResult.indicatorIds,
      metadata: {
        limit: safeLimit,
        threats: { inserted: threatResult.inserted, updated: threatResult.updated },
        indicators: { inserted: indicatorResult.inserted, updated: indicatorResult.updated },
        threatActors: actorResult,
      },
      createdBy: userId,
      eventTimestamp: new Date(),
    });

    return {
      source: connectorMeta.id,
      name: connectorMeta.name,
      summary: normalized.summary,
      threats: { inserted: threatResult.inserted, updated: threatResult.updated },
      indicators: { inserted: indicatorResult.inserted, updated: indicatorResult.updated },
      threatActors: actorResult,
    };
  } catch (error) {
    await IntelligenceEvent.create({
      mode: 'FEED',
      target: connectorMeta.id,
      source: connectorMeta.name,
      status: 'failed',
      rawSummary: error.message,
      createdBy: userId,
      eventTimestamp: new Date(),
    }).catch(() => {});

    throw error;
  }
};
