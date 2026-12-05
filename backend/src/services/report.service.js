import {
  Alert,
  Campaign,
  Indicator,
  IntelligenceEvent,
  NetworkEvent,
  Prediction,
  Threat,
} from '../models/index.js';
import { escapeRegex } from '../middleware/validate.middleware.js';

/**
 * Generates a consolidated overview report across all stored intelligence, ML, correlation & fusion collections.
 */
export const getReportsOverview = async () => {
  const [
    totalThreats,
    totalIndicators,
    totalEvents,
    totalNetworkEvents,
    totalCampaigns,
    totalPredictions,
    totalAlerts,
    recentPredictions,
    openCriticalAlerts,
    topThreats,
    topCampaigns,
    riskBandRows,
  ] = await Promise.all([
    Threat.countDocuments(),
    Indicator.countDocuments(),
    IntelligenceEvent.countDocuments(),
    NetworkEvent.countDocuments(),
    Campaign.countDocuments(),
    Prediction.countDocuments(),
    Alert.countDocuments(),
    Prediction.find().sort({ createdAt: -1 }).limit(10).lean(),
    Alert.find({ severity: { $in: ['high', 'critical'] }, status: { $in: ['open', 'investigating'] } })
      .sort({ riskScore: -1, createdAt: -1 })
      .limit(10)
      .lean(),
    Threat.find().sort({ createdAt: -1 }).limit(10).lean(),
    Campaign.find().sort({ correlationScore: -1, updatedAt: -1 }).limit(8).lean(),
    Prediction.aggregate([{ $group: { _id: '$riskLevel', count: { $sum: 1 } } }]),
  ]);

  const riskDistribution = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const row of riskBandRows) {
    if (row._id && row._id in riskDistribution) {
      riskDistribution[row._id] = row.count;
    }
  }

  const suggestedTargets = [
    ...new Set([
      ...recentPredictions.map((p) => p.target).filter(Boolean),
      ...openCriticalAlerts.map((a) => a.target).filter(Boolean),
    ]),
  ].slice(0, 6);

  return {
    reportType: 'platform-overview',
    generatedAt: new Date().toISOString(),
    summary: {
      totalThreats,
      totalIndicators,
      totalEvents,
      totalNetworkEvents,
      totalCampaigns,
      totalPredictions,
      totalAlerts,
    },
    riskDistribution,
    suggestedTargets,
    recentPredictions,
    topCampaigns,
    openCriticalAlerts,
    topThreats,
    dataOrigin: 'live-mongodb',
  };
};

/**
 * Generates a consolidated analysis report for a specific target (domain, IP, hash, CVE, etc.).
 */
export const getTargetReport = async (target) => {
  const normalizedTarget = target.trim().toLowerCase();
  const targetPattern = new RegExp(escapeRegex(normalizedTarget), 'i');

  const [events, indicators, predictions, alerts, networkEvents] = await Promise.all([
    IntelligenceEvent.find({ target: targetPattern }).sort({ eventTimestamp: -1 }).limit(20).lean(),
    Indicator.find({ normalizedValue: targetPattern }).sort({ lastSeen: -1 }).limit(20).lean(),
    Prediction.find({ target: targetPattern }).sort({ createdAt: -1 }).limit(10).lean(),
    Alert.find({ $or: [{ target: targetPattern }, { title: targetPattern }] })
      .sort({ createdAt: -1 })
      .limit(20)
      .lean(),
    NetworkEvent.find({ $or: [{ srcIp: targetPattern }, { dstIp: targetPattern }] })
      .sort({ capturedAt: -1 })
      .limit(20)
      .lean(),
  ]);

  const indIds = indicators.map((i) => i._id);
  const netIds = networkEvents.map((n) => n._id);
  const relatedThreatIds = indicators.flatMap((i) => i.relatedThreats || []);

  const [campaigns, threats] = await Promise.all([
    Campaign.find({
      $or: [
        { name: targetPattern },
        ...(indIds.length ? [{ indicators: { $in: indIds } }] : []),
        ...(netIds.length ? [{ networkEvents: { $in: netIds } }] : []),
      ],
    })
      .sort({ correlationScore: -1 })
      .limit(10)
      .lean(),
    Threat.find({
      $or: [
        ...(relatedThreatIds.length ? [{ _id: { $in: relatedThreatIds } }] : []),
        { externalId: targetPattern },
        { title: targetPattern },
        { tags: targetPattern },
      ],
    })
      .sort({ lastSeen: -1 })
      .limit(15)
      .lean(),
  ]);

  const mitreTechniques = [
    ...new Set(campaigns.flatMap((c) => (Array.isArray(c.mitreTechniques) ? c.mitreTechniques : []))),
  ];

  return {
    reportType: 'target-assessment',
    target: normalizedTarget,
    generatedAt: new Date().toISOString(),
    summary: {
      eventCount: events.length,
      indicatorCount: indicators.length,
      networkEventCount: networkEvents.length,
      campaignCount: campaigns.length,
      threatCount: threats.length,
      predictionCount: predictions.length,
      alertCount: alerts.length,
    },
    latestPrediction: predictions[0] || null,
    mitreTechniques,
    indicators,
    threats,
    campaigns,
    networkEvents,
    alerts,
    events,
    dataOrigin: 'live-mongodb',
  };
};
