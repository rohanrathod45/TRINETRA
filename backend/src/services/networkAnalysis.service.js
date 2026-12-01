import axios from 'axios';
import NetworkEvent from '../models/NetworkEvent.model.js';
import AppError from '../utils/AppError.js';
import { callAiService } from './aiClient.service.js';

const SAMPLE_BENCHMARK_FLOWS = [
  {
    presetName: 'Normal HTTPS Web Browsing',
    expected: 'Benign',
    srcIp: '10.0.1.15',
    dstIp: '198.51.100.10',
    dstPort: 443,
    protocol: 'HTTPS',
    connectionCount: 6,
    bytesSent: 1850,
    bytesReceived: 14200,
    uniqueDestinations: 1,
    failedConnections: 0,
    connectionDuration: 1.25,
    requestFrequency: 3.4,
  },
  {
    presetName: 'Normal Internal DNS Lookup',
    expected: 'Benign',
    srcIp: '10.0.1.22',
    dstIp: '10.0.0.2',
    dstPort: 53,
    protocol: 'DNS',
    connectionCount: 3,
    bytesSent: 140,
    bytesReceived: 320,
    uniqueDestinations: 1,
    failedConnections: 0,
    connectionDuration: 0.08,
    requestFrequency: 1.8,
  },
  {
    presetName: 'Suspicious Port Scan Burst',
    expected: 'Anomaly',
    srcIp: '203.0.113.88',
    dstIp: '10.0.1.10',
    dstPort: 22,
    protocol: 'TCP',
    connectionCount: 240,
    bytesSent: 4200,
    bytesReceived: 180,
    uniqueDestinations: 85,
    failedConnections: 195,
    connectionDuration: 0.35,
    requestFrequency: 120.5,
  },
  {
    presetName: 'Suspected Outbound Data Exfiltration',
    expected: 'Anomaly',
    srcIp: '10.0.2.44',
    dstIp: '198.51.100.205',
    dstPort: 8443,
    protocol: 'HTTPS',
    connectionCount: 28,
    bytesSent: 890000,
    bytesReceived: 1100,
    uniqueDestinations: 1,
    failedConnections: 1,
    connectionDuration: 64.5,
    requestFrequency: 12.0,
  },
];

const toPythonFlow = (flow) => ({
  src_ip: flow.srcIp || null,
  dst_ip: flow.dstIp || null,
  dst_port: Number(flow.dstPort ?? 443),
  protocol: String(flow.protocol || 'TCP').toUpperCase(),
  connection_count: Number(flow.connectionCount ?? 1),
  bytes_sent: Number(flow.bytesSent ?? 0),
  bytes_received: Number(flow.bytesReceived ?? 0),
  unique_destinations: Number(flow.uniqueDestinations ?? 1),
  failed_connections: Number(flow.failedConnections ?? 0),
  connection_duration: Number(flow.connectionDuration ?? 0),
  request_frequency: Number(flow.requestFrequency ?? 0),
});

export const getSampleFlows = () => SAMPLE_BENCHMARK_FLOWS;

export const getNetworkStats = async () => {
  const [totalEvents, anomalyCount] = await Promise.all([
    NetworkEvent.countDocuments(),
    NetworkEvent.countDocuments({ isAnomaly: true }),
  ]);

  let modelInfo = { loaded: false };
  try {
    const baseUrl = process.env.AI_SERVICE_URL?.trim() || 'http://localhost:8000';
    const res = await axios.get(`${baseUrl}/ai/anomaly/model-info`, { timeout: 4000 });
    modelInfo = res.data?.data || { loaded: false };
  } catch {
    modelInfo = { loaded: false, message: 'Python AI service offline.' };
  }

  return {
    totalEvents,
    anomalyCount,
    benignCount: Math.max(0, totalEvents - anomalyCount),
    modelInfo,
  };
};

export const listNetworkEvents = async ({ isAnomaly, skip = 0, limit = 20 }) => {
  const filter = {};
  if (isAnomaly === 'true') filter.isAnomaly = true;
  if (isAnomaly === 'false') filter.isAnomaly = false;

  const [items, total] = await Promise.all([
    NetworkEvent.find(filter).sort({ capturedAt: -1, createdAt: -1 }).skip(skip).limit(limit).lean(),
    NetworkEvent.countDocuments(filter),
  ]);

  return { items, total };
};

/**
 * Sends one or more network flows to Python FastAPI IsolationForest and persists scored records.
 */
export const analyzeAndStoreFlows = async ({
  flows = [],
  datasetSource = 'demo-telemetry',
  isSimulated = true,
  save = true,
}) => {
  if (!Array.isArray(flows) || flows.length === 0) {
    throw new AppError(400, 'At least one network flow record is required.');
  }

  if (flows.length > 100) {
    throw new AppError(400, 'Maximum 100 flow records can be analyzed per request.');
  }

  const aiResponse = await callAiService('/ai/anomaly/detect', {
    flows: flows.map(toPythonFlow),
  });

  const aiResults = aiResponse.results || [];
  const savedEvents = [];

  if (save) {
    const docsToInsert = flows.map((flow, idx) => {
      const pred = aiResults[idx] || {};
      return {
        srcIp: flow.srcIp || null,
        dstIp: flow.dstIp || null,
        dstPort: Number(flow.dstPort ?? 0),
        protocol: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'OTHER'].includes(
          String(flow.protocol || 'TCP').toUpperCase()
        )
          ? String(flow.protocol || 'TCP').toUpperCase()
          : 'OTHER',
        connectionCount: Number(flow.connectionCount ?? 1),
        bytesSent: Number(flow.bytesSent ?? 0),
        bytesReceived: Number(flow.bytesReceived ?? 0),
        uniqueDestinations: Number(flow.uniqueDestinations ?? 1),
        failedConnections: Number(flow.failedConnections ?? 0),
        connectionDuration: Number(flow.connectionDuration ?? 0),
        requestFrequency: Number(flow.requestFrequency ?? 0),
        datasetSource,
        isSimulated: Boolean(isSimulated),
        anomalyScore: pred.anomaly_score ?? 0,
        isAnomaly: Boolean(pred.is_anomaly),
        predictedLabel: pred.is_anomaly ? 'Anomalous' : 'Benign',
        capturedAt: new Date(),
      };
    });

    const inserted = await NetworkEvent.insertMany(docsToInsert);
    savedEvents.push(...inserted);
  }

  return {
    modelVersion: aiResponse.model_version,
    totalFlows: aiResponse.total_flows,
    anomaliesDetected: aiResponse.anomalies_detected,
    saved: Boolean(save),
    results: aiResults,
    savedEvents,
  };
};
