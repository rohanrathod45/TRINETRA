import crypto from 'node:crypto';
import Alert from '../models/Alert.model.js';
import AuditRecord from '../models/AuditRecord.model.js';
import Campaign from '../models/Campaign.model.js';
import Prediction from '../models/Prediction.model.js';

export const sha256Hex = (input) =>
  crypto.createHash('sha256').update(String(input)).digest('hex');

export const canonicalizeObject = (value) => {
  if (Array.isArray(value)) return value.map(canonicalizeObject);
  if (value && typeof value === 'object' && !(value instanceof Date)) {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalizeObject(value[key]);
    }
    return sorted;
  }
  if (value instanceof Date) return value.toISOString();
  return value;
};

export const computeDecisionSnapshot = (entityType, doc) => {
  const idStr = String(doc._id || doc.id || '');
  if (entityType === 'Prediction') {
    return {
      entityType: 'Prediction',
      decisionId: idStr,
      target: String(doc.target || ''),
      riskScore: Number(doc.riskScore ?? 0),
      riskLevel: String(doc.riskLevel || 'LOW'),
      confidence: Number(doc.confidence ?? 0),
      mlCategory: String(doc.mlCategory || 'Benign'),
      modelVersion: String(doc.modelVersion || 'trinetra-fusion-v1.0'),
    };
  }
  if (entityType === 'Alert') {
    // Capture origin immutable triage decision fields so analyst status transitions don't break audit integrity
    return {
      entityType: 'Alert',
      decisionId: idStr,
      title: String(doc.title || ''),
      target: String(doc.target || ''),
      severity: String(doc.severity || 'medium'),
      riskScore: Number(doc.riskScore ?? 0),
    };
  }
  if (entityType === 'Campaign') {
    return {
      entityType: 'Campaign',
      decisionId: idStr,
      name: String(doc.name || ''),
      correlationScore: Number(doc.correlationScore ?? 0),
    };
  }
  return {
    entityType: String(entityType),
    decisionId: idStr,
  };
};

export const computePayloadHash = (snapshot) =>
  sha256Hex(JSON.stringify(canonicalizeObject(snapshot)));

export const computeBlockHash = ({
  eventId,
  entityType,
  decisionId,
  payloadHash,
  previousHash,
  modelVersion,
  ledgerType = 'hash-chain-prototype',
}) =>
  sha256Hex(
    JSON.stringify(
      canonicalizeObject({
        eventId,
        entityType,
        decisionId,
        payloadHash,
        previousHash,
        modelVersion,
        ledgerType,
      })
    )
  );

const formatSummary = (entityType, doc) => {
  if (entityType === 'Prediction') {
    return `${doc.target} · risk ${doc.riskScore}/100 (${doc.riskLevel})`;
  }
  if (entityType === 'Alert') {
    return `${doc.title} (${doc.severity})`;
  }
  if (entityType === 'Campaign') {
    return `${doc.name} (${doc.correlationScore ?? 0}/100)`;
  }
  return `${entityType}:${doc._id}`;
};

export const appendAuditRecord = async ({
  entityType = 'Prediction',
  decisionDoc,
  modelVersion = 'trinetra-fusion-v1.0',
}) => {
  if (!decisionDoc?._id) return null;

  const decisionId = String(decisionDoc._id);
  const existing = await AuditRecord.findOne({ entityType, decisionId }).lean();
  if (existing) return existing;

  const latest = await AuditRecord.findOne().sort({ recordedAt: -1, _id: -1 }).lean();
  const previousHash = latest?.evidenceHash || 'GENESIS';

  const snapshot = computeDecisionSnapshot(entityType, decisionDoc);
  const payloadHash = computePayloadHash(snapshot);
  const eventId = `audit-${entityType.toLowerCase()}-${decisionId}`;
  const ledgerType = 'hash-chain-prototype';

  const evidenceHash = computeBlockHash({
    eventId,
    entityType,
    decisionId,
    payloadHash,
    previousHash,
    modelVersion,
    ledgerType,
  });

  const created = await AuditRecord.create({
    eventId,
    entityType,
    decisionId,
    evidenceHash,
    payloadHash,
    previousHash,
    metadataSummary: formatSummary(entityType, decisionDoc),
    modelVersion,
    ledgerType,
    recordedAt: new Date(),
  });

  return created.toObject();
};

export const anchorUnanchoredDecisions = async ({ limit = 25 } = {}) => {
  const maxPerType = Math.max(1, Math.min(50, Number(limit) || 25));
  const existing = await AuditRecord.find().select('entityType decisionId').lean();
  const anchoredSet = new Set(existing.map((r) => `${r.entityType}:${r.decisionId}`));

  const [predictions, alerts, campaigns] = await Promise.all([
    Prediction.find().sort({ createdAt: 1 }).limit(maxPerType).lean(),
    Alert.find().sort({ createdAt: 1 }).limit(maxPerType).lean(),
    Campaign.find().sort({ createdAt: 1 }).limit(maxPerType).lean(),
  ]);

  const created = [];
  for (const pred of predictions) {
    if (!anchoredSet.has(`Prediction:${pred._id}`)) {
      const rec = await appendAuditRecord({
        entityType: 'Prediction',
        decisionDoc: pred,
        modelVersion: pred.modelVersion || 'trinetra-fusion-v1.0',
      });
      if (rec) created.push(rec);
    }
  }
  for (const al of alerts) {
    if (!anchoredSet.has(`Alert:${al._id}`)) {
      const rec = await appendAuditRecord({
        entityType: 'Alert',
        decisionDoc: al,
        modelVersion: 'trinetra-alerts-v1.0',
      });
      if (rec) created.push(rec);
    }
  }
  for (const camp of campaigns) {
    if (!anchoredSet.has(`Campaign:${camp._id}`)) {
      const rec = await appendAuditRecord({
        entityType: 'Campaign',
        decisionDoc: camp,
        modelVersion: 'trinetra-correlation-v1.0',
      });
      if (rec) created.push(rec);
    }
  }

  return {
    anchoredCount: created.length,
    records: created,
  };
};

export const verifyAuditChain = async ({ checkSourceRecords = true } = {}) => {
  const records = await AuditRecord.find().sort({ recordedAt: 1, _id: 1 }).lean();

  if (records.length === 0) {
    return {
      intact: true,
      totalRecords: 0,
      verifiedCount: 0,
      brokenLinks: [],
      hashMismatches: [],
      tamperedSources: [],
      genesisHash: null,
      latestHash: null,
      verifiedAt: new Date().toISOString(),
    };
  }

  const brokenLinks = [];
  const hashMismatches = [];
  const tamperedSources = [];

  let sourceLookups = new Map();
  if (checkSourceRecords) {
    const predIds = records.filter((r) => r.entityType === 'Prediction').map((r) => r.decisionId);
    const alertIds = records.filter((r) => r.entityType === 'Alert').map((r) => r.decisionId);
    const campIds = records.filter((r) => r.entityType === 'Campaign').map((r) => r.decisionId);

    const [preds, alerts, camps] = await Promise.all([
      predIds.length ? Prediction.find({ _id: { $in: predIds } }).lean() : [],
      alertIds.length ? Alert.find({ _id: { $in: alertIds } }).lean() : [],
      campIds.length ? Campaign.find({ _id: { $in: campIds } }).lean() : [],
    ]);
    preds.forEach((d) => sourceLookups.set(`Prediction:${d._id}`, d));
    alerts.forEach((d) => sourceLookups.set(`Alert:${d._id}`, d));
    camps.forEach((d) => sourceLookups.set(`Campaign:${d._id}`, d));
  }

  let expectedPrev = 'GENESIS';
  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    if (rec.previousHash !== expectedPrev) {
      brokenLinks.push({
        index: i,
        eventId: rec.eventId,
        expectedPreviousHash: expectedPrev,
        actualPreviousHash: rec.previousHash,
      });
    }

    const expectedBlockHash = computeBlockHash({
      eventId: rec.eventId,
      entityType: rec.entityType,
      decisionId: rec.decisionId,
      payloadHash: rec.payloadHash || '',
      previousHash: rec.previousHash,
      modelVersion: rec.modelVersion,
      ledgerType: rec.ledgerType,
    });

    if (expectedBlockHash !== rec.evidenceHash) {
      hashMismatches.push({
        index: i,
        eventId: rec.eventId,
        expectedHash: expectedBlockHash,
        actualHash: rec.evidenceHash,
      });
    }

    if (checkSourceRecords && rec.payloadHash && rec.decisionId) {
      const liveDoc = sourceLookups.get(`${rec.entityType}:${rec.decisionId}`);
      if (liveDoc) {
        const currentPayloadHash = computePayloadHash(
          computeDecisionSnapshot(rec.entityType, liveDoc)
        );
        if (currentPayloadHash !== rec.payloadHash) {
          tamperedSources.push({
            eventId: rec.eventId,
            entityType: rec.entityType,
            decisionId: rec.decisionId,
            reason: 'Live source record modified after audit hash sealing',
          });
        }
      }
    }

    expectedPrev = rec.evidenceHash;
  }

  const intact =
    brokenLinks.length === 0 && hashMismatches.length === 0 && tamperedSources.length === 0;

  return {
    intact,
    totalRecords: records.length,
    verifiedCount: records.length - hashMismatches.length - brokenLinks.length,
    brokenLinks,
    hashMismatches,
    tamperedSources,
    genesisHash: records[0].evidenceHash,
    latestHash: records[records.length - 1].evidenceHash,
    verifiedAt: new Date().toISOString(),
  };
};

export const listAuditRecords = async ({ entityType, skip = 0, limit = 15 }) => {
  const filter = {};
  if (entityType && typeof entityType === 'string' && entityType.trim()) {
    filter.entityType = entityType.trim();
  }

  const [items, total, latest] = await Promise.all([
    AuditRecord.find(filter).sort({ recordedAt: -1, _id: -1 }).skip(skip).limit(limit).lean(),
    AuditRecord.countDocuments(filter),
    AuditRecord.findOne().sort({ recordedAt: -1, _id: -1 }).select('evidenceHash recordedAt').lean(),
  ]);

  return {
    items,
    total,
    latestHead: latest || null,
  };
};
