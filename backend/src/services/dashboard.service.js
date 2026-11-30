import { Alert, Indicator, IntelligenceEvent, NetworkEvent, Prediction, Threat } from '../models/index.js';

const DEMO_SOURCE = 'demo-sample';
const DEMO_MODEL_VERSION = 'demo-sample-v0.1';
const DEMO_ALERT_EVIDENCE = 'source:demo-sample';

const buildDateRange = (days) => {
  const result = [];
  const now = new Date();
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));

  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(todayUtc);
    d.setUTCDate(todayUtc.getUTCDate() - i);
    const isoDate = d.toISOString().slice(0, 10);
    const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
    result.push({ date: isoDate, label, threats: 0, events: 0, alerts: 0 });
  }

  return {
    startDate: new Date(Date.UTC(todayUtc.getUTCFullYear(), todayUtc.getUTCMonth(), todayUtc.getUTCDate() - (days - 1))),
    series: result,
  };
};

const daysAgo = (n) => {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - n);
  return d;
};

/**
 * Aggregates live counts, distributions, daily trends, and recent activity from MongoDB Atlas.
 */
export const getDashboardSummary = async ({ days = 7 } = {}) => {
  const windowDays = Number(days) === 14 ? 14 : 7;
  const { startDate, series } = buildDateRange(windowDays);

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
    threatTrendAgg,
    eventTrendAgg,
    alertTrendAgg,
    recentEvents,
    recentAlerts,
    recentAnalysis,
    demoThreats,
    demoIndicators,
    demoEvents,
    demoPredictions,
    demoAlerts,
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
    Threat.aggregate([
      { $match: { firstSeen: { $gte: startDate } } },
      { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$firstSeen' } }, count: { $sum: 1 } } },
    ]),
    IntelligenceEvent.aggregate([
      { $match: { eventTimestamp: { $gte: startDate } } },
      { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$eventTimestamp' } }, count: { $sum: 1 } } },
    ]),
    Alert.aggregate([
      { $match: { createdAt: { $gte: startDate } } },
      { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } }, count: { $sum: 1 } } },
    ]),
    IntelligenceEvent.find()
      .sort({ eventTimestamp: -1 })
      .limit(5)
      .select('mode target source status eventTimestamp')
      .lean(),
    Alert.find()
      .sort({ createdAt: -1 })
      .limit(5)
      .select('title severity status riskScore target evidence createdAt')
      .lean(),
    Prediction.find()
      .sort({ createdAt: -1 })
      .limit(5)
      .select('target mode riskScore riskLevel confidence mlCategory modelVersion createdAt')
      .lean(),
    Threat.countDocuments({ source: DEMO_SOURCE }),
    Indicator.countDocuments({ sources: DEMO_SOURCE }),
    IntelligenceEvent.countDocuments({ source: DEMO_SOURCE }),
    Prediction.countDocuments({ modelVersion: DEMO_MODEL_VERSION }),
    Alert.countDocuments({ evidence: DEMO_ALERT_EVIDENCE }),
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

  const byDate = new Map(series.map((entry) => [entry.date, entry]));
  for (const row of threatTrendAgg) {
    if (byDate.has(row._id)) byDate.get(row._id).threats = row.count;
  }
  for (const row of eventTrendAgg) {
    if (byDate.has(row._id)) byDate.get(row._id).events = row.count;
  }
  for (const row of alertTrendAgg) {
    if (byDate.has(row._id)) byDate.get(row._id).alerts = row.count;
  }

  const demoRecordCount = demoThreats + demoIndicators + demoEvents + demoPredictions + demoAlerts;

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
    trends: {
      days: windowDays,
      series,
    },
    recentEvents,
    recentAlerts,
    recentAnalysis,
    demoStatus: {
      hasDemoData: demoRecordCount > 0,
      demoRecordCount,
    },
    dataOrigin: 'live-mongodb',
  };
};

/**
 * Removes only records explicitly tagged as demo-sample without affecting real intelligence.
 */
export const clearDemoDashboardData = async () => {
  const [threats, indicators, events, predictions, alerts] = await Promise.all([
    Threat.deleteMany({ source: DEMO_SOURCE }),
    Indicator.deleteMany({ sources: DEMO_SOURCE }),
    IntelligenceEvent.deleteMany({ source: DEMO_SOURCE }),
    Prediction.deleteMany({ modelVersion: DEMO_MODEL_VERSION }),
    Alert.deleteMany({ evidence: DEMO_ALERT_EVIDENCE }),
  ]);

  return {
    deleted: {
      threats: threats.deletedCount,
      indicators: indicators.deletedCount,
      events: events.deletedCount,
      predictions: predictions.deletedCount,
      alerts: alerts.deletedCount,
    },
  };
};

/**
 * Inserts clearly labeled demo-sample records into MongoDB Atlas so charts & feeds can be demonstrated cleanly.
 */
export const seedDemoDashboardData = async (userId = null) => {
  await clearDemoDashboardData();

  const createdIndicators = await Indicator.insertMany([
    {
      value: 'phish-login-demo.invalid',
      normalizedValue: 'phish-login-demo.invalid',
      type: 'domain',
      confidence: 88,
      severity: 'high',
      sources: [DEMO_SOURCE],
      tags: [DEMO_SOURCE, 'phishing'],
      isMalicious: true,
      firstSeen: daysAgo(4),
      lastSeen: daysAgo(0),
    },
    {
      value: '198.51.100.42',
      normalizedValue: '198.51.100.42',
      type: 'ipv4',
      confidence: 92,
      severity: 'critical',
      sources: [DEMO_SOURCE],
      tags: [DEMO_SOURCE, 'c2'],
      isMalicious: true,
      firstSeen: daysAgo(2),
      lastSeen: daysAgo(0),
    },
    {
      value: 'CVE-2024-3094',
      normalizedValue: 'cve-2024-3094',
      type: 'cve',
      confidence: 95,
      severity: 'critical',
      sources: [DEMO_SOURCE],
      tags: [DEMO_SOURCE, 'kev'],
      isMalicious: true,
      firstSeen: daysAgo(5),
      lastSeen: daysAgo(1),
    },
    {
      value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      normalizedValue: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      type: 'sha256',
      confidence: 70,
      severity: 'medium',
      sources: [DEMO_SOURCE],
      tags: [DEMO_SOURCE, 'sample-hash'],
      isMalicious: false,
      firstSeen: daysAgo(3),
      lastSeen: daysAgo(2),
    },
    {
      value: 'safe-portal-demo.invalid',
      normalizedValue: 'safe-portal-demo.invalid',
      type: 'domain',
      confidence: 80,
      severity: 'low',
      sources: [DEMO_SOURCE],
      tags: [DEMO_SOURCE, 'benign'],
      isMalicious: false,
      firstSeen: daysAgo(1),
      lastSeen: daysAgo(0),
    },
  ]);

  const createdThreats = await Threat.insertMany([
    {
      title: '[Demo Sample] Credential Harvesting Lookalike Domain',
      description: 'Simulated phishing indicator for dashboard trend and severity visualization.',
      category: 'phishing',
      severity: 'high',
      source: DEMO_SOURCE,
      tags: [DEMO_SOURCE],
      firstSeen: daysAgo(5),
      lastSeen: daysAgo(1),
    },
    {
      title: '[Demo Sample] Suspected Botnet C2 Beacon IP',
      description: 'Simulated command-and-control IP pattern using reserved TEST-NET-2 address.',
      category: 'c2',
      severity: 'critical',
      source: DEMO_SOURCE,
      tags: [DEMO_SOURCE],
      firstSeen: daysAgo(3),
      lastSeen: daysAgo(0),
    },
    {
      title: '[Demo Sample] Critical Supply-Chain Vulnerability Advisory',
      description: 'Sample CVE tracking entry demonstrating vulnerability intelligence correlation.',
      category: 'vulnerability',
      severity: 'critical',
      source: DEMO_SOURCE,
      tags: [DEMO_SOURCE],
      firstSeen: daysAgo(2),
      lastSeen: daysAgo(0),
    },
    {
      title: '[Demo Sample] Automated Port Scanning Probe',
      description: 'Sample reconnaissance activity recorded for prototype classification.',
      category: 'reconnaissance',
      severity: 'medium',
      source: DEMO_SOURCE,
      tags: [DEMO_SOURCE],
      firstSeen: daysAgo(1),
      lastSeen: daysAgo(1),
    },
    {
      title: '[Demo Sample] Outdated TLS Header Warning',
      description: 'Low-severity configuration observation on demo target.',
      category: 'other',
      severity: 'low',
      source: DEMO_SOURCE,
      tags: [DEMO_SOURCE],
      firstSeen: daysAgo(0),
      lastSeen: daysAgo(0),
    },
  ]);

  const createdEvents = await IntelligenceEvent.insertMany([
    {
      mode: 'A',
      target: 'phish-login-demo.invalid',
      source: DEMO_SOURCE,
      status: 'completed',
      rawSummary: 'Demo Mode A passive intelligence check',
      extractedIndicators: [createdIndicators[0]._id],
      createdBy: userId,
      eventTimestamp: daysAgo(4),
    },
    {
      mode: 'B',
      target: 'demo-portal.local',
      source: DEMO_SOURCE,
      status: 'completed',
      rawSummary: 'Demo Mode B controlled telemetry inspection',
      extractedIndicators: [createdIndicators[1]._id, createdIndicators[2]._id],
      createdBy: userId,
      eventTimestamp: daysAgo(2),
    },
    {
      mode: 'A',
      target: 'safe-portal-demo.invalid',
      source: DEMO_SOURCE,
      status: 'completed',
      rawSummary: 'Demo Mode A baseline passive check',
      extractedIndicators: [createdIndicators[4]._id],
      createdBy: userId,
      eventTimestamp: daysAgo(0),
    },
  ]);

  const createdPredictions = await Prediction.insertMany([
    {
      target: '198.51.100.42',
      mode: 'B',
      riskScore: 89,
      riskLevel: 'CRITICAL',
      confidence: 91,
      mlCategory: 'Command-and-control activity',
      anomalyScore: 0.87,
      factors: [{ name: 'Demo C2 Match', weight: 0.5, contribution: 45, reason: 'Sample C2 reputation match' }],
      correlatedEvents: [createdEvents[1]._id],
      modelVersion: DEMO_MODEL_VERSION,
      createdBy: userId,
      createdAt: daysAgo(2),
    },
    {
      target: 'phish-login-demo.invalid',
      mode: 'A',
      riskScore: 72,
      riskLevel: 'HIGH',
      confidence: 84,
      mlCategory: 'Phishing',
      anomalyScore: 0.65,
      factors: [{ name: 'Demo Phishing Feed', weight: 0.4, contribution: 35, reason: 'Sample lookalike pattern' }],
      correlatedEvents: [createdEvents[0]._id],
      modelVersion: DEMO_MODEL_VERSION,
      createdBy: userId,
      createdAt: daysAgo(1),
    },
    {
      target: 'demo-portal.local',
      mode: 'B',
      riskScore: 44,
      riskLevel: 'MEDIUM',
      confidence: 76,
      mlCategory: 'Suspicious',
      anomalyScore: 0.42,
      factors: [{ name: 'Demo Header Audit', weight: 0.3, contribution: 20, reason: 'Sample scan finding' }],
      correlatedEvents: [createdEvents[1]._id],
      modelVersion: DEMO_MODEL_VERSION,
      createdBy: userId,
      createdAt: daysAgo(0),
    },
    {
      target: 'safe-portal-demo.invalid',
      mode: 'A',
      riskScore: 15,
      riskLevel: 'LOW',
      confidence: 88,
      mlCategory: 'Benign',
      anomalyScore: 0.09,
      factors: [{ name: 'No Malicious Hits', weight: 0.2, contribution: 5, reason: 'Clean demo check' }],
      correlatedEvents: [createdEvents[2]._id],
      modelVersion: DEMO_MODEL_VERSION,
      createdBy: userId,
      createdAt: daysAgo(0),
    },
  ]);

  const createdAlerts = await Alert.insertMany([
    {
      title: '[Demo Sample] Critical C2 Beacon Pattern Detected',
      description: 'Triggered by demo-sample risk score 89/100.',
      severity: 'critical',
      confidence: 91,
      riskScore: 89,
      status: 'open',
      target: '198.51.100.42',
      indicators: [createdIndicators[1]._id],
      prediction: createdPredictions[0]._id,
      evidence: [DEMO_ALERT_EVIDENCE, 'Simulated C2 beacon pattern on TEST-NET-2 IP'],
      createdAt: daysAgo(2),
    },
    {
      title: '[Demo Sample] High-Risk Phishing Domain Flagged',
      description: 'Triggered by demo-sample risk score 72/100.',
      severity: 'high',
      confidence: 84,
      riskScore: 72,
      status: 'investigating',
      target: 'phish-login-demo.invalid',
      indicators: [createdIndicators[0]._id],
      prediction: createdPredictions[1]._id,
      evidence: [DEMO_ALERT_EVIDENCE, 'Simulated phishing domain signature'],
      createdAt: daysAgo(1),
    },
    {
      title: '[Demo Sample] Resolved Reconnaissance Probe',
      description: 'Sample resolved alert demonstrating analyst workflow.',
      severity: 'medium',
      confidence: 76,
      riskScore: 44,
      status: 'resolved',
      target: 'demo-portal.local',
      indicators: [createdIndicators[2]._id],
      prediction: createdPredictions[2]._id,
      evidence: [DEMO_ALERT_EVIDENCE, 'Simulated port scan alert'],
      resolvedAt: daysAgo(0),
      createdAt: daysAgo(3),
    },
  ]);

  return {
    inserted: {
      indicators: createdIndicators.length,
      threats: createdThreats.length,
      events: createdEvents.length,
      predictions: createdPredictions.length,
      alerts: createdAlerts.length,
    },
  };
};
