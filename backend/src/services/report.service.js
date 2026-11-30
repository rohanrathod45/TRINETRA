import { Alert, Indicator, IntelligenceEvent, Prediction, Threat } from '../models/index.js';
import { escapeRegex } from '../middleware/validate.middleware.js';

/**
 * Generates a global overview report across all stored intelligence collections.
 */
export const getReportsOverview = async () => {
  const [
    totalThreats,
    totalIndicators,
    totalEvents,
    totalPredictions,
    totalAlerts,
    recentPredictions,
    openCriticalAlerts,
    topThreats,
  ] = await Promise.all([
    Threat.countDocuments(),
    Indicator.countDocuments(),
    IntelligenceEvent.countDocuments(),
    Prediction.countDocuments(),
    Alert.countDocuments(),
    Prediction.find().sort({ createdAt: -1 }).limit(10).lean(),
    Alert.find({ severity: { $in: ['high', 'critical'] }, status: { $in: ['open', 'investigating'] } })
      .sort({ createdAt: -1 })
      .limit(10)
      .lean(),
    Threat.find().sort({ createdAt: -1 }).limit(10).lean(),
  ]);

  return {
    reportType: 'platform-overview',
    generatedAt: new Date().toISOString(),
    summary: {
      totalThreats,
      totalIndicators,
      totalEvents,
      totalPredictions,
      totalAlerts,
    },
    recentPredictions,
    openCriticalAlerts,
    topThreats,
    dataOrigin: 'live-mongodb',
  };
};

/**
 * Generates a consolidated analysis report for a specific target (domain, IP, hash, etc.).
 */
export const getTargetReport = async (target) => {
  const normalizedTarget = target.trim().toLowerCase();
  const targetPattern = new RegExp(escapeRegex(normalizedTarget), 'i');

  const [events, indicators, predictions, alerts] = await Promise.all([
    IntelligenceEvent.find({ target: targetPattern }).sort({ eventTimestamp: -1 }).limit(20).lean(),
    Indicator.find({ normalizedValue: targetPattern }).sort({ lastSeen: -1 }).limit(20).lean(),
    Prediction.find({ target: targetPattern }).sort({ createdAt: -1 }).limit(10).lean(),
    Alert.find({ target: targetPattern }).sort({ createdAt: -1 }).limit(20).lean(),
  ]);

  return {
    reportType: 'target-assessment',
    target: normalizedTarget,
    generatedAt: new Date().toISOString(),
    summary: {
      eventCount: events.length,
      indicatorCount: indicators.length,
      predictionCount: predictions.length,
      alertCount: alerts.length,
    },
    latestPrediction: predictions[0] || null,
    indicators,
    alerts,
    events,
    dataOrigin: 'live-mongodb',
  };
};
