import Alert from '../models/Alert.model.js';
import Campaign from '../models/Campaign.model.js';
import Indicator from '../models/Indicator.model.js';
import IntelligenceEvent from '../models/IntelligenceEvent.model.js';
import NetworkEvent from '../models/NetworkEvent.model.js';
import Prediction from '../models/Prediction.model.js';
import Threat from '../models/Threat.model.js';
import { escapeRegex } from '../middleware/validate.middleware.js';
import AppError from '../utils/AppError.js';
import { createAlert } from './alert.service.js';
import { appendAuditRecord } from './audit.service.js';

export const FUSION_MODEL_VERSION = 'trinetra-fusion-v1.0';

const SEVERITY_SCORE_MAP = {
  low: 25,
  medium: 50,
  high: 78,
  critical: 95,
};

const ML_CATEGORY_SCORE_MAP = {
  Benign: 10,
  Scanning: 65,
  CredentialAttack: 82,
  Flooding: 80,
  DataExfiltration: 95,
  OtherAttack: 75,
  Anomalous: 75,
};

export const getRiskLevel = (riskScore) => {
  if (riskScore >= 81) return 'CRITICAL';
  if (riskScore >= 61) return 'HIGH';
  if (riskScore >= 31) return 'MEDIUM';
  return 'LOW';
};

const toAlertSeverity = (riskLevel) => String(riskLevel || 'MEDIUM').toLowerCase();

const collectTargetEvidence = async (rawTarget) => {
  const normalizedTarget = rawTarget.trim().toLowerCase();
  const targetPattern = new RegExp(escapeRegex(normalizedTarget), 'i');

  const [indicators, networkEvents, intelEvents] = await Promise.all([
    Indicator.find({
      $or: [{ normalizedValue: normalizedTarget }, { normalizedValue: targetPattern }],
    })
      .sort({ lastSeen: -1 })
      .limit(20)
      .lean(),
    NetworkEvent.find({
      $or: [{ srcIp: targetPattern }, { dstIp: targetPattern }],
    })
      .sort({ capturedAt: -1, createdAt: -1 })
      .limit(30)
      .lean(),
    IntelligenceEvent.find({ target: targetPattern })
      .sort({ eventTimestamp: -1, createdAt: -1 })
      .limit(20)
      .lean(),
  ]);

  const indicatorIds = indicators.map((i) => i._id);
  const linkedThreatIds = indicators.flatMap((i) => i.relatedThreats || []);
  const netEventIds = networkEvents.map((n) => n._id);
  const intelEventIds = intelEvents.map((e) => e._id);

  const threats = await Threat.find({
    $or: [
      ...(linkedThreatIds.length ? [{ _id: { $in: linkedThreatIds } }] : []),
      { externalId: targetPattern },
      { title: targetPattern },
      { tags: targetPattern },
    ],
  })
    .sort({ lastSeen: -1, createdAt: -1 })
    .limit(25)
    .lean();

  const threatIds = threats.map((t) => t._id);

  const campaigns = await Campaign.find({
    $or: [
      { name: targetPattern },
      { correlationKey: targetPattern },
      ...(indicatorIds.length ? [{ indicators: { $in: indicatorIds } }] : []),
      ...(threatIds.length ? [{ threats: { $in: threatIds } }] : []),
      ...(netEventIds.length ? [{ networkEvents: { $in: netEventIds } }] : []),
      ...(intelEventIds.length ? [{ intelligenceEvents: { $in: intelEventIds } }] : []),
    ],
  })
    .sort({ correlationScore: -1, updatedAt: -1 })
    .limit(15)
    .lean();

  return {
    normalizedTarget,
    indicators,
    threats,
    networkEvents,
    intelEvents,
    campaigns,
  };
};

export const computeFiveFactors = ({ indicators, threats, networkEvents, intelEvents, campaigns }) => {
  // 1. IOC Reputation (weight 0.25)
  let iocRaw = 0;
  let iocReason = 'No stored Indicator matches observed for this target.';
  if (indicators.length > 0) {
    let maxSeverityScore = 0;
    let maxSources = 1;
    let hasMalicious = false;
    let maxIocConf = 0;
    for (const ind of indicators) {
      const s = SEVERITY_SCORE_MAP[ind.severity] ?? 40;
      if (s > maxSeverityScore) maxSeverityScore = s;
      if (ind.isMalicious) hasMalicious = true;
      if (Array.isArray(ind.sources) && ind.sources.length > maxSources) {
        maxSources = ind.sources.length;
      }
      if (typeof ind.confidence === 'number' && ind.confidence > maxIocConf) {
        maxIocConf = ind.confidence;
      }
    }
    const base = Math.max(maxSeverityScore, Math.round(maxIocConf * 0.85));
    iocRaw = Math.min(100, base + (hasMalicious ? 8 : 0) + (maxSources - 1) * 7);
    iocReason = `${indicators.length} IOC match(es) (signal ${iocRaw}/100; max source count: ${maxSources}${hasMalicious ? ', flagged malicious' : ''}).`;
  }

  // 2. Vulnerability & Threat Advisory Impact (weight 0.20)
  let threatRaw = 0;
  let threatReason = 'No linked CVE or public threat advisories matched this target.';
  if (threats.length > 0) {
    let maxSev = 0;
    let hasKev = false;
    for (const t of threats) {
      const s = SEVERITY_SCORE_MAP[t.severity] ?? 40;
      if (s > maxSev) maxSev = s;
      if (t.source === 'cisa-kev') hasKev = true;
    }
    threatRaw = Math.min(100, maxSev + (hasKev ? 10 : 0) + Math.min(10, (threats.length - 1) * 3));
    threatReason = `${threats.length} threat advisory/CVE record(s) (signal ${threatRaw}/100${hasKev ? ', includes CISA KEV' : ''}).`;
  }

  // 3. ML Network Anomaly Score (weight 0.25)
  let anomalyRaw = 0;
  let maxAnomalyScore = 0;
  let anomalyReason = 'No Module 10 network flow telemetry recorded for this target.';
  if (networkEvents.length > 0) {
    let anomalousCount = 0;
    for (const ev of networkEvents) {
      const score = Number(ev.anomalyScore ?? 0);
      if (score > maxAnomalyScore) maxAnomalyScore = score;
      if (ev.isAnomaly) anomalousCount += 1;
    }
    const base = Math.round(maxAnomalyScore * 100);
    anomalyRaw = Math.min(100, base + Math.min(10, Math.max(0, anomalousCount - 1) * 4));
    anomalyReason = `${networkEvents.length} flow event(s) (${anomalousCount} anomalous; peak Isolation Forest score ${base}%).`;
  }

  // 4. Supervised Threat Classification (weight 0.15)
  let mlClassRaw = 0;
  let mlCategory = 'Benign';
  let mlReason = 'No attack category prediction assigned yet.';
  if (networkEvents.length > 0) {
    let bestScore = -1;
    let bestLabel = 'Benign';
    let bestConf = 0;
    for (const ev of networkEvents) {
      const lbl = ev.predictedLabel || (ev.isAnomaly ? 'Anomalous' : 'Benign');
      const catBase = ML_CATEGORY_SCORE_MAP[lbl] ?? 50;
      const conf = typeof ev.classificationConfidence === 'number' ? ev.classificationConfidence : 0.75;
      const weighted = Math.round(catBase * (0.65 + 0.35 * conf));
      if (weighted > bestScore) {
        bestScore = weighted;
        bestLabel = lbl;
        bestConf = conf;
      }
    }
    mlClassRaw = Math.max(0, Math.min(100, bestScore));
    mlCategory = bestLabel;
    mlReason = `Peak predicted class '${bestLabel}' (${Math.round(bestConf * 100)}% classifier confidence; signal ${mlClassRaw}/100).`;
  } else if (threats.length > 0) {
    // Graceful fallback category from Threat record when no packet-flow telemetry exists (Mode A)
    mlCategory = threats[0].category || 'vulnerability';
    mlReason = `No flow telemetry; primary advisory category is '${mlCategory}'.`;
  }

  // 5. Cross-Source Correlation Strength (weight 0.15)
  let corrRaw = 0;
  let corrReason = 'No Module 12 correlated campaigns linked to this target yet.';
  if (campaigns.length > 0) {
    const peakCorr = Math.max(...campaigns.map((c) => Number(c.correlationScore || 0)));
    const allTypes = new Set(campaigns.flatMap((c) => c.correlationTypes || []));
    corrRaw = Math.min(100, peakCorr + Math.max(0, allTypes.size - 1) * 4);
    corrReason = `Linked to ${campaigns.length} correlated campaign(s) across ${allTypes.size} strategy type(s) (${[...allTypes].join(', ')}).`;
  } else if (intelEvents.length > 0) {
    corrRaw = 15;
    corrReason = `Recorded ${intelEvents.length} Mode A/B intelligence scan event(s) without campaign clustering.`;
  }

  const factors = [
    {
      name: 'IOC Reputation',
      weight: 0.25,
      rawScore: iocRaw,
      contribution: Number((iocRaw * 0.25).toFixed(2)),
      reason: iocReason,
    },
    {
      name: 'Threat & CVE Advisory Impact',
      weight: 0.2,
      rawScore: threatRaw,
      contribution: Number((threatRaw * 0.2).toFixed(2)),
      reason: threatReason,
    },
    {
      name: 'ML Network Anomaly Score',
      weight: 0.25,
      rawScore: anomalyRaw,
      contribution: Number((anomalyRaw * 0.25).toFixed(2)),
      reason: anomalyReason,
    },
    {
      name: 'Supervised Threat Classification',
      weight: 0.15,
      rawScore: mlClassRaw,
      contribution: Number((mlClassRaw * 0.15).toFixed(2)),
      reason: mlReason,
    },
    {
      name: 'Cross-Source Correlation Strength',
      weight: 0.15,
      rawScore: corrRaw,
      contribution: Number((corrRaw * 0.15).toFixed(2)),
      reason: corrReason,
    },
  ];

  const activeSignals = factors.filter((f) => f.rawScore > 0);
  const weightedSum = factors.reduce((acc, f) => acc + f.contribution, 0);
  const maxSignal = Math.max(0, ...factors.map((f) => f.rawScore));

  // Blend weighted sum with dominant-signal escalation so multi-modal critical CVEs/attacks scale accurately
  let composite = weightedSum;
  if (activeSignals.length >= 2) {
    composite = 0.7 * weightedSum + 0.3 * maxSignal;
  } else if (activeSignals.length === 1) {
    composite = 0.85 * weightedSum + 0.15 * maxSignal;
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(composite)));
  const riskLevel = getRiskLevel(riskScore);

  const multiFeedBonus =
    indicators.some((i) => Array.isArray(i.sources) && i.sources.length >= 2) ||
    campaigns.length > 0
      ? 6
      : 0;
  const confidence =
    activeSignals.length === 0
      ? 20
      : Math.max(25, Math.min(96, 22 + activeSignals.length * 14 + multiFeedBonus));

  return {
    riskScore,
    riskLevel,
    confidence,
    mlCategory,
    anomalyScore: Number(maxAnomalyScore.toFixed(4)),
    factors: factors.map(({ name, weight, contribution, reason }) => ({
      name,
      weight,
      contribution,
      reason,
    })),
  };
};

const maybeTriggerAutoAlert = async ({ prediction, indicators, riskLevel, riskScore }) => {
  if (riskLevel !== 'HIGH' && riskLevel !== 'CRITICAL') {
    return null;
  }

  const target = prediction.target;
  const existingOpen = await Alert.findOne({
    target,
    status: { $in: ['open', 'investigating'] },
  });

  const evidenceBullets = prediction.factors
    .filter((f) => f.contribution > 0)
    .map((f) => `${f.name}: +${f.contribution} (${f.reason})`);

  if (existingOpen) {
    if (riskScore > existingOpen.riskScore) {
      existingOpen.riskScore = riskScore;
      existingOpen.severity = toAlertSeverity(riskLevel);
      existingOpen.confidence = prediction.confidence;
      existingOpen.prediction = prediction._id;
      existingOpen.evidence = evidenceBullets;
      await existingOpen.save();
    }
    return existingOpen;
  }

  const created = await createAlert({
    title: `${riskLevel} Fusion Risk Alert · ${target}`,
    description: `AI Fusion (${prediction.modelVersion}) scored '${target}' at ${riskScore}/100 (${riskLevel}) under Mode ${prediction.mode}.`,
    severity: toAlertSeverity(riskLevel),
    confidence: prediction.confidence,
    riskScore,
    target,
    indicators: indicators.map((i) => i._id).slice(0, 20),
    prediction: prediction._id,
    evidence: evidenceBullets,
  });

  return created;
};

/**
 * Computes and persists an explainable AI Fusion prediction for a target (Mode A or B).
 */
export const fuseTargetRisk = async ({
  target,
  mode = 'A',
  autoAlert = true,
  userId = null,
}) => {
  if (!target || typeof target !== 'string' || target.trim().length < 2) {
    throw new AppError(400, 'Target identifier must be at least 2 characters.');
  }

  const cleanMode = mode === 'B' ? 'B' : 'A';
  const evidence = await collectTargetEvidence(target);
  const scored = computeFiveFactors(evidence);

  const prediction = await Prediction.create({
    target: evidence.normalizedTarget,
    mode: cleanMode,
    riskScore: scored.riskScore,
    riskLevel: scored.riskLevel,
    confidence: scored.confidence,
    mlCategory: scored.mlCategory,
    anomalyScore: scored.anomalyScore,
    factors: scored.factors,
    correlatedEvents: evidence.intelEvents.map((e) => e._id).slice(0, 20),
    correlatedCampaigns: evidence.campaigns.map((c) => c._id).slice(0, 15),
    relatedIndicators: evidence.indicators.map((i) => i._id).slice(0, 20),
    networkEvents: evidence.networkEvents.map((n) => n._id).slice(0, 30),
    modelVersion: FUSION_MODEL_VERSION,
    createdBy: userId || null,
  });

  let triggeredAlert = null;
  if (autoAlert !== false) {
    triggeredAlert = await maybeTriggerAutoAlert({
      prediction,
      indicators: evidence.indicators,
      riskLevel: scored.riskLevel,
      riskScore: scored.riskScore,
    });
    if (triggeredAlert) {
      prediction.alertTriggered = triggeredAlert._id;
      await prediction.save();
    }
  }

  let auditRecord = null;
  try {
    auditRecord = await appendAuditRecord({
      entityType: 'Prediction',
      decisionDoc: prediction.toObject(),
      modelVersion: FUSION_MODEL_VERSION,
    });
    if (triggeredAlert) {
      await appendAuditRecord({
        entityType: 'Alert',
        decisionDoc: triggeredAlert.toObject?.() || triggeredAlert,
        modelVersion: 'trinetra-alerts-v1.0',
      });
    }
  } catch {
    // Non-fatal audit seal fallback
  }

  return {
    prediction: prediction.toObject(),
    triggeredAlert: triggeredAlert ? triggeredAlert.toObject?.() || triggeredAlert : null,
    auditRecord,
    matchedCounts: {
      indicators: evidence.indicators.length,
      threats: evidence.threats.length,
      networkEvents: evidence.networkEvents.length,
      campaigns: evidence.campaigns.length,
      intelEvents: evidence.intelEvents.length,
    },
  };
};

/**
 * Discovers top active targets across anomalous NetworkEvents and high-severity Indicators and fuses them.
 */
export const fuseTopActiveTargets = async ({ limit = 8, autoAlert = true, userId = null } = {}) => {
  const maxTargets = Math.max(1, Math.min(12, Number(limit) || 8));

  const [anomalousFlows, topIndicators] = await Promise.all([
    NetworkEvent.find({ isAnomaly: true }).sort({ anomalyScore: -1, capturedAt: -1 }).limit(15).lean(),
    Indicator.find({ severity: { $in: ['critical', 'high'] } }).sort({ confidence: -1, lastSeen: -1 }).limit(15).lean(),
  ]);

  const targetCandidates = [];
  const seen = new Set();

  for (const ev of anomalousFlows) {
    const ip = ev.srcIp?.trim();
    if (ip && !seen.has(ip.toLowerCase())) {
      seen.add(ip.toLowerCase());
      targetCandidates.push({ target: ip, mode: ev.isSimulated ? 'B' : 'A' });
    }
  }

  for (const ind of topIndicators) {
    const val = ind.normalizedValue?.trim();
    if (val && !seen.has(val.toLowerCase())) {
      seen.add(val.toLowerCase());
      targetCandidates.push({ target: val, mode: 'A' });
    }
  }

  const batch = targetCandidates.slice(0, maxTargets);
  const results = [];
  let alertsTriggered = 0;

  for (const item of batch) {
    const res = await fuseTargetRisk({
      target: item.target,
      mode: item.mode,
      autoAlert,
      userId,
    });
    if (res.triggeredAlert) alertsTriggered += 1;
    results.push(res.prediction);
  }

  return {
    processedCount: results.length,
    alertsTriggered,
    predictions: results,
  };
};

export const getPredictionSummary = async () => {
  const [totalPredictions, byBandRows, avgRows, autoAlertCount, sampleIps, sampleIocs] = await Promise.all([
    Prediction.countDocuments(),
    Prediction.aggregate([{ $group: { _id: '$riskLevel', count: { $sum: 1 } } }]),
    Prediction.aggregate([
      {
        $group: {
          _id: null,
          avgRiskScore: { $avg: '$riskScore' },
          avgConfidence: { $avg: '$confidence' },
        },
      },
    ]),
    Alert.countDocuments({ prediction: { $ne: null } }),
    NetworkEvent.find({ isAnomaly: true }).sort({ capturedAt: -1 }).limit(5).select('srcIp').lean(),
    Indicator.find({ severity: { $in: ['critical', 'high'] } })
      .sort({ confidence: -1, lastSeen: -1 })
      .limit(5)
      .select('normalizedValue')
      .lean(),
  ]);

  const riskDistribution = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const row of byBandRows) {
    if (row._id && row._id in riskDistribution) {
      riskDistribution[row._id] = row.count;
    }
  }

  const suggestedTargets = [
    ...new Set([
      ...sampleIps.map((x) => x.srcIp).filter(Boolean),
      ...sampleIocs.map((x) => x.normalizedValue).filter(Boolean),
    ]),
  ].slice(0, 6);

  return {
    totalPredictions,
    riskDistribution,
    highOrCriticalCount: (riskDistribution.HIGH || 0) + (riskDistribution.CRITICAL || 0),
    avgRiskScore: avgRows[0]?.avgRiskScore ? Number(avgRows[0].avgRiskScore.toFixed(1)) : 0,
    avgConfidence: avgRows[0]?.avgConfidence ? Number(avgRows[0].avgConfidence.toFixed(1)) : 0,
    autoGeneratedAlerts: autoAlertCount,
    modelVersion: FUSION_MODEL_VERSION,
    suggestedTargets,
  };
};

export const listPredictions = async ({ riskLevel, mode, search, skip = 0, limit = 15 }) => {
  const filter = {};
  if (riskLevel && ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(riskLevel)) {
    filter.riskLevel = riskLevel;
  }
  if (mode && ['A', 'B'].includes(mode)) {
    filter.mode = mode;
  }
  if (search && typeof search === 'string' && search.trim()) {
    filter.target = new RegExp(escapeRegex(search.trim()), 'i');
  }

  const [items, total] = await Promise.all([
    Prediction.find(filter)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .populate('alertTriggered', 'title severity status')
      .lean(),
    Prediction.countDocuments(filter),
  ]);

  return { items, total };
};

export const getPredictionById = async (id) => {
  const prediction = await Prediction.findById(id)
    .populate('correlatedEvents', 'mode target source eventTimestamp')
    .populate('correlatedCampaigns', 'name correlationScore correlationTypes mitreTechniques')
    .populate('relatedIndicators', 'value type severity confidence sources')
    .populate('networkEvents', 'srcIp dstIp dstPort protocol anomalyScore predictedLabel capturedAt')
    .populate('alertTriggered', 'title severity status riskScore createdAt')
    .lean();

  if (!prediction) {
    throw new AppError(404, 'Prediction record not found.');
  }
  return prediction;
};
