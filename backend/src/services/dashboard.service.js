import { Alert, Indicator, IntelligenceEvent, NetworkEvent, Prediction, Threat } from '../models/index.js';

/**
 * Aggregates live counts and recent records from MongoDB Atlas for the main dashboard.
 */
export const getDashboardSummary = async () => {
  const [
    totalThreats,
    totalIndicators,
    highRiskThreats,
    openAlerts,
    criticalAlerts,
    totalPredictions,
    totalNetworkEvents,
    riskAgg,
    severityAgg,
    recentEvents,
    recentAlerts,
  ] = await Promise.all([
    Threat.countDocuments(),
    Indicator.countDocuments(),
    Threat.countDocuments({ severity: { $in: ['high', 'critical'] } }),
    Alert.countDocuments({ status: { $in: ['open', 'investigating'] } }),
    Alert.countDocuments({ severity: 'critical', status: { $in: ['open', 'investigating'] } }),
    Prediction.countDocuments(),
    NetworkEvent.countDocuments(),
    Prediction.aggregate([{ $group: { _id: '$riskLevel', count: { $sum: 1 } } }]),
    Threat.aggregate([{ $group: { _id: '$severity', count: { $sum: 1 } } }]),
    IntelligenceEvent.find()
      .sort({ eventTimestamp: -1 })
      .limit(5)
      .select('mode target source status eventTimestamp')
      .lean(),
    Alert.find()
      .sort({ createdAt: -1 })
      .limit(5)
      .select('title severity status riskScore target createdAt')
      .lean(),
  ]);

  const riskDistribution = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const row of riskAgg) {
    if (row._id && Object.hasOwn(riskDistribution, row._id)) {
      riskDistribution[row._id] = row.count;
    }
  }

  const threatSeverityDistribution = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const row of severityAgg) {
    if (row._id && Object.hasOwn(threatSeverityDistribution, row._id)) {
      threatSeverityDistribution[row._id] = row.count;
    }
  }

  return {
    counts: {
      totalThreats,
      totalIndicators,
      highRiskThreats,
      openAlerts,
      criticalAlerts,
      totalPredictions,
      totalNetworkEvents,
    },
    riskDistribution,
    threatSeverityDistribution,
    recentEvents,
    recentAlerts,
    dataOrigin: 'live-mongodb',
  };
};
