import { Campaign, IntelligenceEvent, Threat, ThreatActor } from '../models/index.js';
import AppError from '../utils/AppError.js';
import { callAiService } from './aiClient.service.js';
import { persistExtractedIocs } from './iocExtractor.service.js';

const upsertExtractedActors = async (actors = [], source = 'nlp-advisory') => {
  let inserted = 0;
  let updated = 0;
  const actorIds = [];

  for (const actor of actors) {
    const existing = await ThreatActor.findOne({ name: new RegExp(`^${actor.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i') });
    if (existing) {
      updated += 1;
      actorIds.push(existing._id);
    } else {
      const created = await ThreatActor.create({
        name: actor.name,
        description: actor.evidence_snippet || '',
        source: actor.source || source,
        stixType: 'threat-actor',
      });
      inserted += 1;
      actorIds.push(created._id);
    }
  }

  return { inserted, updated, actorIds };
};

const upsertExtractedMalware = async (malwareList = [], source = 'nlp-advisory') => {
  let inserted = 0;
  let updated = 0;
  const threatIds = [];

  for (const item of malwareList) {
    const externalId = `nlp-malware:${item.name.toLowerCase()}`;
    const existing = await Threat.findOne({ externalId, source: item.source || source });
    if (existing) {
      existing.lastSeen = new Date();
      await existing.save();
      updated += 1;
      threatIds.push(existing._id);
    } else {
      const created = await Threat.create({
        title: `[NLP Malware] ${item.name}`,
        description: item.evidence_snippet || `Malware entity extracted from ${item.source || source}.`,
        category: 'malware',
        severity: 'high',
        source: item.source || source,
        externalId,
        stixType: 'malware',
        tags: ['nlp-extracted', item.name],
        rawMetadata: { sourceUrl: item.source_url || null },
      });
      inserted += 1;
      threatIds.push(created._id);
    }
  }

  return { inserted, updated, threatIds };
};

const upsertExtractedCampaigns = async (
  campaigns = [],
  { actorIds = [], indicatorIds = [], threatIds = [], source = 'nlp-advisory' } = {}
) => {
  let inserted = 0;
  let updated = 0;

  for (const camp of campaigns) {
    const existing = await Campaign.findOne({ name: new RegExp(`^${camp.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i') });
    if (existing) {
      for (const id of indicatorIds) {
        if (!existing.indicators.some((i) => i.equals(id))) existing.indicators.push(id);
      }
      for (const id of threatIds) {
        if (!existing.threats.some((t) => t.equals(id))) existing.threats.push(id);
      }
      if (!existing.threatActor && actorIds[0]) existing.threatActor = actorIds[0];
      await existing.save();
      updated += 1;
    } else {
      await Campaign.create({
        name: camp.name,
        description: camp.evidence_snippet || '',
        threatActor: actorIds[0] || null,
        indicators: indicatorIds,
        threats: threatIds,
        source: camp.source || source,
        status: 'active',
        startDate: new Date(),
      });
      inserted += 1;
    }
  }

  return { inserted, updated };
};

/**
 * Processes cybersecurity report or advisory text via the Python FastAPI NLP service.
 */
export const processAdvisoryWithNlp = async ({
  text,
  source = 'manual-advisory',
  sourceUrl = null,
  target = null,
  save = true,
  userId = null,
}) => {
  if (!text || typeof text !== 'string' || text.trim().length < 5) {
    throw new AppError(400, 'Advisory text must be at least 5 characters.');
  }

  const dbActors = await ThreatActor.find().select('name aliases').limit(100).lean();
  const knownActors = [];
  for (const a of dbActors) {
    if (a.name) knownActors.push(a.name);
    if (Array.isArray(a.aliases)) knownActors.push(...a.aliases);
  }

  const nlpResult = await callAiService('/ai/nlp/extract', {
    text,
    source,
    source_url: sourceUrl,
    known_actors: [...new Set(knownActors)].slice(0, 150),
  });

  if (!save) {
    return {
      saved: false,
      nlp: nlpResult,
      persistence: null,
    };
  }

  const iocDocs = (nlpResult.iocs || []).map((ioc) => ({
    value: ioc.value,
    normalizedValue: ioc.normalized_value,
    type: ioc.type,
    confidence: ioc.confidence,
    severity: ioc.type === 'cve' ? 'high' : 'medium',
    sources: [ioc.source || source],
    tags: ['nlp-extracted'],
    isMalicious: true,
  }));

  const iocPersist = await persistExtractedIocs(iocDocs);
  const actorPersist = await upsertExtractedActors(nlpResult.threat_actors, source);
  const malwarePersist = await upsertExtractedMalware(nlpResult.malware, source);
  const campaignPersist = await upsertExtractedCampaigns(nlpResult.campaigns, {
    actorIds: actorPersist.actorIds,
    indicatorIds: iocPersist.indicatorIds,
    threatIds: malwarePersist.threatIds,
    source,
  });

  const event = await IntelligenceEvent.create({
    mode: 'A',
    target: (target || source).trim(),
    source,
    status: 'completed',
    rawSummary: nlpResult.summary,
    extractedIndicators: iocPersist.indicatorIds,
    metadata: {
      engine: nlpResult.engine,
      spacyModel: nlpResult.spacy_model,
      sourceUrl,
      entities: {
        malware: malwarePersist,
        threatActors: { inserted: actorPersist.inserted, updated: actorPersist.updated },
        campaigns: campaignPersist,
        organizationsCount: (nlpResult.organizations || []).length,
      },
    },
    createdBy: userId,
    eventTimestamp: new Date(),
  });

  return {
    saved: true,
    eventId: event._id,
    nlp: nlpResult,
    persistence: {
      indicators: { inserted: iocPersist.inserted, updated: iocPersist.updated },
      malware: { inserted: malwarePersist.inserted, updated: malwarePersist.updated },
      threatActors: { inserted: actorPersist.inserted, updated: actorPersist.updated },
      campaigns: campaignPersist,
    },
  };
};

/**
 * Runs Python FastAPI NLP extraction across stored public Threat advisories in MongoDB.
 */
export const processStoredAdvisoriesWithNlp = async ({ limit = 5, userId = null } = {}) => {
  const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 5, 1), 15);
  const advisories = await Threat.find()
    .sort({ createdAt: -1 })
    .limit(safeLimit)
    .lean();

  const results = [];
  for (const item of advisories) {
    const text = `${item.title || ''}\n${item.description || ''}`.trim();
    if (text.length < 10) continue;

    const processed = await processAdvisoryWithNlp({
      text,
      source: item.source || 'stored-threat',
      sourceUrl: item.rawMetadata?.link || null,
      target: item.externalId || item.title,
      save: true,
      userId,
    });

    results.push({
      threatId: item._id,
      title: item.title,
      summary: processed.nlp.summary,
    });
  }

  return {
    advisoriesProcessed: results.length,
    results,
  };
};
