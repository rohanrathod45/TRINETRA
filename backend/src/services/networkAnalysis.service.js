import axios from 'axios';
import NetworkEvent from '../models/NetworkEvent.model.js';
import AppError from '../utils/AppError.js';
import { callAiService } from './aiClient.service.js';

const SUPPORTED_PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'OTHER'];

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
    expected: 'Scanning',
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
    presetName: 'SSH Credential Brute Force',
    expected: 'CredentialAttack',
    srcIp: '192.0.2.77',
    dstIp: '10.0.1.50',
    dstPort: 22,
    protocol: 'TCP',
    connectionCount: 135,
    bytesSent: 9400,
    bytesReceived: 6100,
    uniqueDestinations: 1,
    failedConnections: 112,
    connectionDuration: 2.4,
    requestFrequency: 58.0,
  },
  {
    presetName: 'UDP / HTTP Flooding Spike',
    expected: 'Flooding',
    srcIp: '198.51.100.145',
    dstIp: '10.0.1.80',
    dstPort: 80,
    protocol: 'UDP',
    connectionCount: 640,
    bytesSent: 148000,
    bytesReceived: 920,
    uniqueDestinations: 2,
    failedConnections: 165,
    connectionDuration: 0.65,
    requestFrequency: 265.0,
  },
  {
    presetName: 'Suspected Outbound Data Exfiltration',
    expected: 'DataExfiltration',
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

const normalizeProtocol = (raw) => {
  const upper = String(raw || 'TCP').trim().toUpperCase();
  return SUPPORTED_PROTOCOLS.includes(upper) ? upper : 'OTHER';
};

const toPythonFlow = (flow) => ({
  src_ip: flow.srcIp || null,
  dst_ip: flow.dstIp || null,
  dst_port: Number(flow.dstPort ?? 443),
  protocol: normalizeProtocol(flow.protocol),
  connection_count: Number(flow.connectionCount ?? 1),
  bytes_sent: Number(flow.bytesSent ?? 0),
  bytes_received: Number(flow.bytesReceived ?? 0),
  unique_destinations: Number(flow.uniqueDestinations ?? 1),
  failed_connections: Number(flow.failedConnections ?? 0),
  connection_duration: Number(flow.connectionDuration ?? 0),
  request_frequency: Number(flow.requestFrequency ?? 0),
});

const validateFlowsInput = (flows) => {
  if (!Array.isArray(flows) || flows.length === 0) {
    throw new AppError(400, 'At least one network flow record is required.');
  }
  if (flows.length > 100) {
    throw new AppError(400, 'Maximum 100 flow records can be analyzed per request.');
  }
};

const fetchAiModelInfo = async (endpointPath, offlineMessage) => {
  const baseUrl = process.env.AI_SERVICE_URL?.trim() || 'http://localhost:8000';
  try {
    const res = await axios.get(`${baseUrl}${endpointPath}`, { timeout: 4000 });
    return res.data?.data || { loaded: false };
  } catch {
    return { loaded: false, message: offlineMessage };
  }
};

export const getSampleFlows = () => SAMPLE_BENCHMARK_FLOWS;

export const getNetworkStats = async () => {
  const [totalEvents, anomalyCount, labelRows, modelInfo, classifierInfo] = await Promise.all([
    NetworkEvent.countDocuments(),
    NetworkEvent.countDocuments({ isAnomaly: true }),
    NetworkEvent.aggregate([{ $group: { _id: '$predictedLabel', count: { $sum: 1 } } }]),
    fetchAiModelInfo('/ai/anomaly/model-info', 'Python AI service offline.'),
    fetchAiModelInfo('/ai/classify/model-info', 'Python threat classifier offline.'),
  ]);

  const labelBreakdown = {};
  for (const row of labelRows) {
    if (row._id) {
      labelBreakdown[row._id] = row.count;
    }
  }

  return {
    totalEvents,
    anomalyCount,
    benignCount: Math.max(0, totalEvents - anomalyCount),
    labelBreakdown,
    modelInfo,
    classifierInfo,
  };
};

export const listNetworkEvents = async ({ isAnomaly, predictedLabel, skip = 0, limit = 20 }) => {
  const filter = {};
  if (isAnomaly === 'true') filter.isAnomaly = true;
  if (isAnomaly === 'false') filter.isAnomaly = false;
  if (predictedLabel && typeof predictedLabel === 'string' && predictedLabel.trim()) {
    filter.predictedLabel = predictedLabel.trim();
  }

  const [items, total] = await Promise.all([
    NetworkEvent.find(filter).sort({ capturedAt: -1, createdAt: -1 }).skip(skip).limit(limit).lean(),
    NetworkEvent.countDocuments(filter),
  ]);

  return { items, total };
};

/**
 * Classifies one or more network flows using Python FastAPI supervised classifier.
 */
export const classifyFlows = async ({ flows = [] }) => {
  validateFlowsInput(flows);
  const aiResponse = await callAiService('/ai/classify/predict', {
    flows: flows.map(toPythonFlow),
  });

  return {
    modelVersion: aiResponse.model_version,
    selectedAlgorithm: aiResponse.selected_algorithm,
    totalFlows: aiResponse.total_flows,
    results: aiResponse.results || [],
  };
};

/**
 * Runs both Isolation Forest anomaly detection and supervised threat classification,
 * then persists unified NetworkEvent records to MongoDB.
 */
export const analyzeAndStoreFlows = async ({
  flows = [],
  datasetSource = 'demo-telemetry',
  isSimulated = true,
  save = true,
}) => {
  validateFlowsInput(flows);
  const pythonFlows = flows.map(toPythonFlow);

  const [anomalyOutcome, classifyOutcome] = await Promise.allSettled([
    callAiService('/ai/anomaly/detect', { flows: pythonFlows }),
    callAiService('/ai/classify/predict', { flows: pythonFlows }),
  ]);

  if (anomalyOutcome.status === 'rejected') {
    throw anomalyOutcome.reason;
  }

  const aiResponse = anomalyOutcome.value;
  const clsResponse = classifyOutcome.status === 'fulfilled' ? classifyOutcome.value : null;

  const anomalyResults = aiResponse.results || [];
  const clsResults = clsResponse?.results || [];

  const mergedResults = anomalyResults.map((anom, idx) => {
    const cls = clsResults[idx] || null;
    const predictedLabel = cls?.predicted_label || (anom.is_anomaly ? 'Anomalous' : 'Benign');
    return {
      ...anom,
      predicted_label: predictedLabel,
      classification_confidence: cls?.confidence ?? null,
      class_probabilities: cls?.probabilities || {},
      classifier_reasons: cls?.reasons || [],
    };
  });

  const savedEvents = [];
  if (save) {
    const docsToInsert = flows.map((flow, idx) => {
      const merged = mergedResults[idx] || {};
      return {
        srcIp: flow.srcIp || null,
        dstIp: flow.dstIp || null,
        dstPort: Number(flow.dstPort ?? 0),
        protocol: normalizeProtocol(flow.protocol),
        connectionCount: Number(flow.connectionCount ?? 1),
        bytesSent: Number(flow.bytesSent ?? 0),
        bytesReceived: Number(flow.bytesReceived ?? 0),
        uniqueDestinations: Number(flow.uniqueDestinations ?? 1),
        failedConnections: Number(flow.failedConnections ?? 0),
        connectionDuration: Number(flow.connectionDuration ?? 0),
        requestFrequency: Number(flow.requestFrequency ?? 0),
        datasetSource,
        isSimulated: Boolean(isSimulated),
        anomalyScore: merged.anomaly_score ?? 0,
        isAnomaly: Boolean(merged.is_anomaly),
        predictedLabel: merged.predicted_label || 'Benign',
        classificationConfidence: merged.classification_confidence ?? null,
        classProbabilities: merged.class_probabilities || {},
        classifierVersion: clsResponse?.model_version || null,
        capturedAt: new Date(),
      };
    });

    const inserted = await NetworkEvent.insertMany(docsToInsert);
    savedEvents.push(...inserted);
  }

  return {
    modelVersion: aiResponse.model_version,
    classifierVersion: clsResponse?.model_version || null,
    selectedAlgorithm: clsResponse?.selected_algorithm || null,
    totalFlows: aiResponse.total_flows,
    anomaliesDetected: aiResponse.anomalies_detected,
    saved: Boolean(save),
    results: mergedResults,
    savedEvents,
  };
};
