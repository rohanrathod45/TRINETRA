import Campaign from '../models/Campaign.model.js';
import Indicator from '../models/Indicator.model.js';
import IntelligenceEvent from '../models/IntelligenceEvent.model.js';
import NetworkEvent from '../models/NetworkEvent.model.js';
import Threat from '../models/Threat.model.js';
import ThreatActor from '../models/ThreatActor.model.js';
import AppError from '../utils/AppError.js';

const CVE_REGEX = /\bCVE-\d{4}-\d{4,7}\b/gi;
const MITRE_TECHNIQUE_REGEX = /\bT\d{4}(?:\.\d{3})?\b/gi;

const BEHAVIORAL_MITRE_MAP = {
  Scanning: {
    tactic: 'TA0043 · Reconnaissance / Discovery',
    techniques: ['T1046', 'T1595'],
    threatCategories: ['reconnaissance'],
    description: 'High-rate port/destination probing mapped to network scanning & service discovery.',
  },
  CredentialAttack: {
    tactic: 'TA0006 · Credential Access',
    techniques: ['T1110', 'T1078'],
    threatCategories: ['phishing', 'malware'],
    description: 'Repeated failed authentication bursts mapped to brute-force credential access.',
  },
  Flooding: {
    tactic: 'TA0040 · Impact',
    techniques: ['T1498', 'T1499'],
    threatCategories: ['botnet'],
    description: 'High-volume packet/request saturation mapped to network denial-of-service.',
  },
  DataExfiltration: {
    tactic: 'TA0010 · Exfiltration & TA0011 · C2',
    techniques: ['T1041', 'T1071', 'T1048'],
    threatCategories: ['c2', 'malware', 'ransomware'],
    description: 'Sustained outbound byte asymmetry mapped to C2 / exfiltration channels.',
  },
};

const addUniqueId = (set, docId) => {
  if (docId) set.add(String(docId));
};

const createClusterStore = () => {
  const map = new Map();

  const ensure = (correlationKey, defaults = {}) => {
    if (!map.has(correlationKey)) {
      map.set(correlationKey, {
        correlationKey,
        name: defaults.name || correlationKey,
        description: defaults.description || '',
        status: defaults.status || 'active',
        threatActor: defaults.threatActor || null,
        indicators: new Set(),
        threats: new Set(),
        networkEvents: new Set(),
        intelligenceEvents: new Set(),
        correlationTypes: new Set(),
        mitreTechniques: new Set(),
        evidence: [],
        evidenceKeys: new Set(),
        dates: [],
      });
    }
    return map.get(correlationKey);
  };

  const addEvidence = (cluster, { correlationType, summary, weight = 20, details = {} }) => {
    cluster.correlationTypes.add(correlationType);
    const dedupKey = `${correlationType}:${summary}`;
    if (!cluster.evidenceKeys.has(dedupKey)) {
      cluster.evidenceKeys.add(dedupKey);
      cluster.evidence.push({ correlationType, summary, weight, details });
    }
  };

  const trackDate = (cluster, rawDate) => {
    if (!rawDate) return;
    const d = new Date(rawDate);
    if (!Number.isNaN(d.getTime())) cluster.dates.push(d);
  };

  return { map, ensure, addEvidence, trackDate };
};

const buildMitreThreatIndex = (threats) => {
  const techToThreats = new Map();
  for (const threat of threats) {
    const corpus = [
      threat.externalId || '',
      threat.title || '',
      ...(Array.isArray(threat.tags) ? threat.tags : []),
    ].join(' ');
    const matches = corpus.match(MITRE_TECHNIQUE_REGEX) || [];
    for (const rawTech of matches) {
      const tech = rawTech.toUpperCase();
      if (!techToThreats.has(tech)) techToThreats.set(tech, []);
      if (techToThreats.get(tech).length < 5) {
        techToThreats.get(tech).push(threat);
      }
    }
  }
  return techToThreats;
};

const findActorForTechniques = (actors, techniquesSet) => {
  if (!actors.length || techniquesSet.size === 0) return null;
  for (const actor of actors) {
    const actorTechs = Array.isArray(actor.techniques) ? actor.techniques : [];
    const hit = actorTechs.some((t) => techniquesSet.has(String(t).toUpperCase()));
    if (hit) return actor._id;
  }
  return null;
};

const computeCorrelationScore = (cluster) => {
  const typeCount = cluster.correlationTypes.size;
  const crossCollectionSpan =
    (cluster.indicators.size > 0 ? 1 : 0) +
    (cluster.threats.size > 0 ? 1 : 0) +
    (cluster.networkEvents.size > 0 ? 1 : 0) +
    (cluster.intelligenceEvents.size > 0 ? 1 : 0);

  const evidenceWeightSum = cluster.evidence.reduce((acc, item) => acc + (item.weight || 15), 0);
  const raw =
    typeCount * 16 +
    crossCollectionSpan * 10 +
    Math.min(34, Math.round(evidenceWeightSum * 0.45));

  return Math.max(15, Math.min(96, raw));
};

/**
 * Pass 1 & 2: Entity & Multi-Source correlation across NetworkEvents, Indicators, and Threats.
 */
const runEntityAndMultiSourcePasses = async ({
  store,
  threats,
  indicators,
  networkEvents,
}) => {
  const ipIndicatorMap = new Map();
  const cveClusterThreatMap = new Map();
  const networkRelatedUpdates = [];

  for (const ind of indicators) {
    if (ind.type === 'ipv4' && ind.normalizedValue) {
      ipIndicatorMap.set(ind.normalizedValue.toLowerCase(), ind);
    }

    // Multi-source corroboration (>= 2 intelligence sources)
    const distinctSources = Array.isArray(ind.sources) ? [...new Set(ind.sources)] : [];
    if (distinctSources.length >= 2 || (Array.isArray(ind.relatedThreats) && ind.relatedThreats.length >= 2)) {
      const key = `ioc:${String(ind._id)}`;
      const cluster = store.ensure(key, {
        name: `Multi-Feed IOC Incident · ${ind.value}`,
        description: `Indicator ${ind.value} (${ind.type}) corroborated across ${distinctSources.length || 1} feed source(s) and ${(ind.relatedThreats || []).length} threat advisory record(s).`,
        status: ind.isMalicious || ind.severity === 'critical' ? 'active' : 'unknown',
      });

      addUniqueId(cluster.indicators, ind._id);
      for (const tid of ind.relatedThreats || []) addUniqueId(cluster.threats, tid);
      store.trackDate(cluster, ind.firstSeen);
      store.trackDate(cluster, ind.lastSeen);

      if (distinctSources.length >= 2) {
        store.addEvidence(cluster, {
          correlationType: 'multi-source',
          summary: `IOC '${ind.value}' observed across ${distinctSources.length} distinct feeds (${distinctSources.join(', ')})`,
          weight: 28,
          details: { indicator: ind.value, type: ind.type, sources: distinctSources },
        });
      }

      if ((ind.relatedThreats || []).length >= 2) {
        store.addEvidence(cluster, {
          correlationType: 'entity',
          summary: `IOC '${ind.value}' shared across ${ind.relatedThreats.length} separate Threat records`,
          weight: 24,
          details: { indicator: ind.value, threatCount: ind.relatedThreats.length },
        });
      }
    }
  }

  // Match NetworkEvent srcIp / dstIp against stored ipv4 Indicators
  for (const netEv of networkEvents) {
    const matchedInds = [];
    for (const candidateIp of [netEv.srcIp, netEv.dstIp]) {
      const norm = candidateIp ? String(candidateIp).trim().toLowerCase() : '';
      if (norm && ipIndicatorMap.has(norm)) {
        matchedInds.push(ipIndicatorMap.get(norm));
      }
    }

    if (matchedInds.length > 0) {
      const matchedIds = matchedInds.map((m) => m._id);
      networkRelatedUpdates.push({
        updateOne: {
          filter: { _id: netEv._id },
          update: { $addToSet: { relatedIndicators: { $each: matchedIds } } },
        },
      });

      for (const ind of matchedInds) {
        const key = `ioc:${String(ind._id)}`;
        const cluster = store.ensure(key, {
          name: `Correlated Host & Threat Incident · ${ind.value}`,
          description: `Network flow telemetry matched known intelligence IOC ${ind.value} (${ind.type}).`,
          status: 'active',
        });

        addUniqueId(cluster.indicators, ind._id);
        addUniqueId(cluster.networkEvents, netEv._id);
        for (const tid of ind.relatedThreats || []) addUniqueId(cluster.threats, tid);
        store.trackDate(cluster, netEv.capturedAt);
        store.trackDate(cluster, ind.lastSeen);

        store.addEvidence(cluster, {
          correlationType: 'entity',
          summary: `NetworkEvent (${netEv.srcIp || '?'} → ${netEv.dstIp || '?'} · ${netEv.predictedLabel}) matched stored IOC '${ind.value}'`,
          weight: 32,
          details: {
            matchedIp: ind.value,
            protocol: netEv.protocol,
            dstPort: netEv.dstPort,
            predictedLabel: netEv.predictedLabel,
          },
        });
      }
    }
  }

  // Group Threats sharing identical CVE IDs across multiple feeds
  for (const threat of threats) {
    const text = `${threat.title || ''} ${threat.externalId || ''} ${threat.description || ''}`;
    const cves = [...new Set((text.match(CVE_REGEX) || []).map((c) => c.toUpperCase()))];
    for (const cve of cves) {
      if (!cveClusterThreatMap.has(cve)) cveClusterThreatMap.set(cve, []);
      cveClusterThreatMap.get(cve).push(threat);
    }
  }

  for (const [cve, related] of cveClusterThreatMap.entries()) {
    const distinctSources = [...new Set(related.map((t) => t.source))];
    if (related.length >= 2) {
      const cluster = store.ensure(`entity:cve:${cve}`, {
        name: `Cross-Source Vulnerability Cluster · ${cve}`,
        description: `${cve} tracked across ${related.length} threat records from ${distinctSources.join(', ')}.`,
        status: related.some((t) => t.severity === 'critical') ? 'active' : 'unknown',
      });

      cluster.mitreTechniques.add('T1190');
      for (const t of related.slice(0, 25)) {
        addUniqueId(cluster.threats, t._id);
        store.trackDate(cluster, t.lastSeen || t.firstSeen);
      }

      const matchingInd = indicators.find(
        (i) => i.type === 'cve' && i.normalizedValue === cve.toLowerCase()
      );
      if (matchingInd) addUniqueId(cluster.indicators, matchingInd._id);

      store.addEvidence(cluster, {
        correlationType: 'entity',
        summary: `${related.length} Threat records reference shared vulnerability ${cve}`,
        weight: 26,
        details: { cve, threatCount: related.length },
      });

      if (distinctSources.length >= 2) {
        store.addEvidence(cluster, {
          correlationType: 'multi-source',
          summary: `${cve} reported independently by ${distinctSources.length} sources (${distinctSources.join(', ')})`,
          weight: 25,
          details: { cve, sources: distinctSources },
        });
      }
    }
  }

  if (networkRelatedUpdates.length > 0) {
    await NetworkEvent.bulkWrite(networkRelatedUpdates);
  }
};

/**
 * Pass 3: Temporal burst & multi-stage activity correlation within windowHours.
 */
const runTemporalPass = ({ store, networkEvents, intelEvents, windowHours }) => {
  const cutoff = new Date(Date.now() - windowHours * 3600 * 1000);
  const recentAnomalies = networkEvents.filter(
    (ev) => ev.isAnomaly && new Date(ev.capturedAt || ev.createdAt) >= cutoff
  );

  // Cluster repeated anomalous flows per source IP inside the window
  const bySrcIp = new Map();
  for (const ev of recentAnomalies) {
    const key = ev.srcIp || `port:${ev.dstPort}`;
    if (!bySrcIp.has(key)) bySrcIp.set(key, []);
    bySrcIp.get(key).push(ev);
  }

  for (const [srcKey, group] of bySrcIp.entries()) {
    if (group.length >= 2) {
      const classes = [...new Set(group.map((g) => g.predictedLabel).filter(Boolean))];
      const cluster = store.ensure(`temporal:host:${srcKey}`, {
        name: `Temporal Anomaly Burst · ${srcKey}`,
        description: `${group.length} anomalous network flows observed from ${srcKey} within the last ${windowHours}h (${classes.join(', ')}).`,
        status: 'active',
      });

      for (const ev of group.slice(0, 30)) {
        addUniqueId(cluster.networkEvents, ev._id);
        for (const indId of ev.relatedIndicators || []) addUniqueId(cluster.indicators, indId);
        store.trackDate(cluster, ev.capturedAt);
      }

      store.addEvidence(cluster, {
        correlationType: 'temporal',
        summary: `${group.length} anomalous events from '${srcKey}' occurred within ${windowHours}h window`,
        weight: 26,
        details: { source: srcKey, eventCount: group.length, classes, windowHours },
      });
    }
  }

  // Multi-stage attack sequence detection inside temporal window
  const distinctAttackStages = [
    ...new Set(recentAnomalies.map((e) => e.predictedLabel).filter((lbl) => lbl && lbl !== 'Benign')),
  ];
  if (distinctAttackStages.length >= 2) {
    const cluster = store.ensure(`temporal:multistage:${windowHours}h`, {
      name: `Coordinated Multi-Stage Network Activity (${windowHours}h Window)`,
      description: `Correlated ${recentAnomalies.length} anomalous flows across ${distinctAttackStages.length} distinct attack behaviors (${distinctAttackStages.join(' → ')}) within ${windowHours}h.`,
      status: 'active',
    });

    for (const ev of recentAnomalies.slice(0, 40)) {
      addUniqueId(cluster.networkEvents, ev._id);
      store.trackDate(cluster, ev.capturedAt);
      const mapped = BEHAVIORAL_MITRE_MAP[ev.predictedLabel];
      if (mapped) {
        mapped.techniques.forEach((t) => cluster.mitreTechniques.add(t));
      }
    }

    store.addEvidence(cluster, {
      correlationType: 'temporal',
      summary: `Co-occurring attack stages observed within ${windowHours}h: ${distinctAttackStages.join(', ')}`,
      weight: 30,
      details: { stages: distinctAttackStages, flowCount: recentAnomalies.length, windowHours },
    });
    store.addEvidence(cluster, {
      correlationType: 'behavioral',
      summary: `Combined network attack chain maps to ${[...cluster.mitreTechniques].join(', ')}`,
      weight: 22,
      details: { techniques: [...cluster.mitreTechniques] },
    });
  }

  // Temporal IntelligenceEvent + Indicator scan grouping
  const recentIntelWithIocs = intelEvents.filter(
    (ie) =>
      new Date(ie.eventTimestamp || ie.createdAt) >= cutoff &&
      Array.isArray(ie.extractedIndicators) &&
      ie.extractedIndicators.length >= 2
  );
  for (const ie of recentIntelWithIocs.slice(0, 10)) {
    const cluster = store.ensure(`temporal:target:${ie.target.toLowerCase()}`, {
      name: `Correlated Target Intelligence · ${ie.target}`,
      description: `Intelligence scan events against '${ie.target}' linked ${ie.extractedIndicators.length} indicator(s) within ${windowHours}h.`,
      status: 'unknown',
    });
    addUniqueId(cluster.intelligenceEvents, ie._id);
    for (const indId of ie.extractedIndicators) addUniqueId(cluster.indicators, indId);
    store.trackDate(cluster, ie.eventTimestamp);
    store.addEvidence(cluster, {
      correlationType: 'temporal',
      summary: `${ie.source} (${ie.mode} mode) extracted ${ie.extractedIndicators.length} IOCs for '${ie.target}'`,
      weight: 20,
      details: { target: ie.target, mode: ie.mode, source: ie.source },
    });
  }
};

/**
 * Pass 4: Behavioral correlation mapping network classes & threat categories to MITRE ATT&CK.
 */
const runBehavioralPass = ({ store, threats, networkEvents, actors, mitreIndex }) => {
  const byBehavior = new Map();

  for (const ev of networkEvents) {
    const label = ev.predictedLabel;
    if (!label || !BEHAVIORAL_MITRE_MAP[label]) continue;
    if (!byBehavior.has(label)) byBehavior.set(label, []);
    byBehavior.get(label).push(ev);
  }

  for (const [label, events] of byBehavior.entries()) {
    const mapping = BEHAVIORAL_MITRE_MAP[label];
    const matchedMitreThreats = [];
    for (const techId of mapping.techniques) {
      for (const mt of mitreIndex.get(techId) || []) {
        matchedMitreThreats.push(mt);
      }
    }

    const categoryThreats = threats
      .filter((t) => mapping.threatCategories.includes(t.category))
      .slice(0, 6);

    const cluster = store.ensure(`behavioral:class:${label}`, {
      name: `Behavioral Threat Profile · ${label}`,
      description: `${mapping.description} Linked ${events.length} network flow event(s) with MITRE ATT&CK ${mapping.tactic}.`,
      status: 'active',
    });

    mapping.techniques.forEach((t) => cluster.mitreTechniques.add(t));
    for (const ev of events.slice(0, 30)) {
      addUniqueId(cluster.networkEvents, ev._id);
      for (const indId of ev.relatedIndicators || []) addUniqueId(cluster.indicators, indId);
      store.trackDate(cluster, ev.capturedAt);
    }
    for (const t of [...matchedMitreThreats, ...categoryThreats].slice(0, 15)) {
      addUniqueId(cluster.threats, t._id);
      store.trackDate(cluster, t.lastSeen || t.firstSeen);
    }

    const matchedActor = findActorForTechniques(actors, cluster.mitreTechniques);
    if (matchedActor) cluster.threatActor = matchedActor;

    store.addEvidence(cluster, {
      correlationType: 'behavioral',
      summary: `Traffic pattern '${label}' (${events.length} flow(s)) maps to ${mapping.tactic} (${mapping.techniques.join(', ')})`,
      weight: 28,
      details: {
        predictedLabel: label,
        tactic: mapping.tactic,
        techniques: mapping.techniques,
        flowCount: events.length,
        matchedThreatCount: matchedMitreThreats.length + categoryThreats.length,
      },
    });
  }
};

export const runThreatCorrelation = async ({ windowHours = 168 } = {}) => {
  const safeWindowHours = Math.max(1, Math.min(720, Number(windowHours) || 168));

  const [threats, indicators, networkEvents, intelEvents, actors] = await Promise.all([
    Threat.find().sort({ lastSeen: -1, createdAt: -1 }).limit(1500).lean(),
    Indicator.find().sort({ lastSeen: -1, createdAt: -1 }).limit(1500).lean(),
    NetworkEvent.find().sort({ capturedAt: -1, createdAt: -1 }).limit(500).lean(),
    IntelligenceEvent.find().sort({ eventTimestamp: -1, createdAt: -1 }).limit(500).lean(),
    ThreatActor.find().limit(200).lean(),
  ]);

  const store = createClusterStore();
  const mitreIndex = buildMitreThreatIndex(threats);

  await runEntityAndMultiSourcePasses({ store, threats, indicators, networkEvents });
  runTemporalPass({ store, networkEvents, intelEvents, windowHours: safeWindowHours });
  runBehavioralPass({ store, threats, networkEvents, actors, mitreIndex });

  const candidates = [...store.map.values()].filter((c) => {
    const totalLinked =
      c.indicators.size + c.threats.size + c.networkEvents.size + c.intelligenceEvents.size;
    return c.evidence.length > 0 && totalLinked >= 1;
  });

  // Sort strongest incidents first and cap upsert batch cleanly
  candidates.sort((a, b) => computeCorrelationScore(b) - computeCorrelationScore(a));
  const selected = candidates.slice(0, 60);

  const savedCampaigns = [];
  for (const cluster of selected) {
    const sortedDates = cluster.dates.sort((a, b) => a.getTime() - b.getTime());
    const startDate = sortedDates[0] || new Date();
    const endDate = sortedDates[sortedDates.length - 1] || new Date();
    const score = computeCorrelationScore(cluster);

    const payload = {
      name: cluster.name,
      correlationKey: cluster.correlationKey,
      description: cluster.description,
      threatActor: cluster.threatActor || null,
      indicators: [...cluster.indicators].slice(0, 30),
      threats: [...cluster.threats].slice(0, 30),
      networkEvents: [...cluster.networkEvents].slice(0, 50),
      intelligenceEvents: [...cluster.intelligenceEvents].slice(0, 20),
      correlationScore: score,
      correlationTypes: [...cluster.correlationTypes],
      mitreTechniques: [...cluster.mitreTechniques],
      evidence: cluster.evidence,
      source: 'trinetra-correlation-engine',
      status: score >= 65 ? 'active' : cluster.status,
      startDate,
      endDate,
    };

    const upserted = await Campaign.findOneAndUpdate(
      { correlationKey: cluster.correlationKey },
      { $set: payload },
      { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
    ).lean();

    savedCampaigns.push(upserted);
  }

  return {
    windowHours: safeWindowHours,
    scannedRecords: {
      threats: threats.length,
      indicators: indicators.length,
      networkEvents: networkEvents.length,
      intelligenceEvents: intelEvents.length,
    },
    incidentsCorrelated: savedCampaigns.length,
    byType: {
      entity: savedCampaigns.filter((c) => c.correlationTypes?.includes('entity')).length,
      multiSource: savedCampaigns.filter((c) => c.correlationTypes?.includes('multi-source')).length,
      temporal: savedCampaigns.filter((c) => c.correlationTypes?.includes('temporal')).length,
      behavioral: savedCampaigns.filter((c) => c.correlationTypes?.includes('behavioral')).length,
    },
    campaigns: savedCampaigns,
  };
};

export const getCorrelationSummary = async () => {
  const [totalCampaigns, typeCounts, topTechniques, linkedNetworkCount] = await Promise.all([
    Campaign.countDocuments(),
    Campaign.aggregate([
      { $unwind: { path: '$correlationTypes', preserveNullAndEmptyArrays: false } },
      { $group: { _id: '$correlationTypes', count: { $sum: 1 } } },
    ]),
    Campaign.aggregate([
      { $unwind: { path: '$mitreTechniques', preserveNullAndEmptyArrays: false } },
      { $group: { _id: '$mitreTechniques', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
      { $limit: 8 },
    ]),
    NetworkEvent.countDocuments({ 'relatedIndicators.0': { $exists: true } }),
  ]);

  const byType = { entity: 0, 'multi-source': 0, temporal: 0, behavioral: 0 };
  for (const row of typeCounts) {
    if (row._id && row._id in byType) {
      byType[row._id] = row.count;
    }
  }

  return {
    totalCampaigns,
    linkedNetworkEvents: linkedNetworkCount,
    byType,
    topMitreTechniques: topTechniques.map((t) => ({ technique: t._id, count: t.count })),
  };
};

export const listCorrelatedCampaigns = async ({ correlationType, status, skip = 0, limit = 15 }) => {
  const filter = {};
  if (correlationType && ['entity', 'multi-source', 'temporal', 'behavioral'].includes(correlationType)) {
    filter.correlationTypes = correlationType;
  }
  if (status && ['active', 'dormant', 'mitigated', 'unknown'].includes(status)) {
    filter.status = status;
  }

  const [items, total] = await Promise.all([
    Campaign.find(filter)
      .sort({ correlationScore: -1, updatedAt: -1 })
      .skip(skip)
      .limit(limit)
      .populate('threatActor', 'name mitreId')
      .lean(),
    Campaign.countDocuments(filter),
  ]);

  return { items, total };
};

export const getCorrelatedCampaignById = async (campaignId) => {
  const campaign = await Campaign.findById(campaignId)
    .populate('threatActor', 'name aliases mitreId motivation techniques')
    .populate('indicators', 'value type severity confidence sources isMalicious')
    .populate('threats', 'title category severity source externalId firstSeen')
    .populate(
      'networkEvents',
      'srcIp dstIp dstPort protocol anomalyScore isAnomaly predictedLabel classificationConfidence capturedAt'
    )
    .populate('intelligenceEvents', 'mode target source eventTimestamp')
    .lean();

  if (!campaign) {
    throw new AppError(404, 'Correlated campaign not found.');
  }

  return campaign;
};
