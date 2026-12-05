import 'dotenv/config';
import axios from 'axios';
import app from '../src/app.js';
import connectDB, { disconnectDB } from '../src/config/db.js';
import {
  Alert,
  AuditRecord,
  Campaign,
  Indicator,
  IntelligenceEvent,
  NetworkEvent,
  Prediction,
  Threat,
  User,
} from '../src/models/index.js';

let server = null;
let testUserEmail = null;

let beforeIds = {};

const snapshotCollections = async () => {
  const [preds, alerts, audits, camps, threats, inds, intel, nets] = await Promise.all([
    Prediction.find().select('_id').lean(),
    Alert.find().select('_id').lean(),
    AuditRecord.find().select('_id').lean(),
    Campaign.find().select('_id').lean(),
    Threat.find().select('_id').lean(),
    Indicator.find().select('_id').lean(),
    IntelligenceEvent.find().select('_id').lean(),
    NetworkEvent.find().select('_id').lean(),
  ]);
  const toSet = (arr) => new Set(arr.map((x) => String(x._id)));
  return {
    Prediction: toSet(preds),
    Alert: toSet(alerts),
    AuditRecord: toSet(audits),
    Campaign: toSet(camps),
    Threat: toSet(threats),
    Indicator: toSet(inds),
    IntelligenceEvent: toSet(intel),
    NetworkEvent: toSet(nets),
  };
};

try {
  await connectDB();
  beforeIds = await snapshotCollections();

  await new Promise((resolve) => {
    server = app.listen(5018, '127.0.0.1', resolve);
  });

  const api = axios.create({
    baseURL: 'http://127.0.0.1:5018',
    proxy: false,
    timeout: 25000,
  });

  // 1. Auth registration & health check
  const healthRes = await api.get('/health');
  if (healthRes.data?.database !== 'connected') throw new Error('Health DB check failed');

  testUserEmail = `e2e_suite_${Date.now()}@trinetra.test`;
  const regRes = await api.post('/api/v1/auth/register', {
    name: 'TRINETRA E2E Suite',
    email: testUserEmail,
    password: 'E2EVerify#12345',
  });
  const token = regRes.data?.data?.token;
  if (!token) throw new Error('Failed to issue JWT');
  const headers = { Authorization: `Bearer ${token}` };

  // 2. Website Passive Domain Check (real domain example.com in Mode A)
  const webRes = await api.post(
    '/api/v1/intel/website/analyze',
    { target: 'example.com', mode: 'A', runFusion: true },
    { headers }
  );
  console.log('E2E_WEBSITE_CHECK:', JSON.stringify({
    target: webRes.data?.data?.target,
    postureScore: webRes.data?.data?.postureScore,
    dnsACount: (webRes.data?.data?.dnsInfo?.a || []).length,
    tlsAvailable: webRes.data?.data?.tlsInfo?.available,
    riskScore: webRes.data?.data?.fusion?.prediction?.riskScore,
  }));

  // 3. Multi-signal Threat + IOC + Network -> Correlation -> AI Fusion -> Auto-Alert + Auto-Audit Seal
  const t = await Threat.create({
    title: 'E2E Smoke Critical Advisory CVE-2099-5555',
    category: 'c2',
    severity: 'critical',
    source: 'cisa-kev',
    externalId: 'CVE-2099-5555',
    tags: ['198.51.100.253', 'CVE-2099-5555'],
  });
  const ind = await Indicator.create({
    value: '198.51.100.253',
    normalizedValue: '198.51.100.253',
    type: 'ipv4',
    severity: 'critical',
    confidence: 95,
    sources: ['urlhaus', 'feodo-tracker'],
    isMalicious: true,
    relatedThreats: [t._id],
  });
  await NetworkEvent.create({
    srcIp: '198.51.100.253',
    dstIp: '10.0.1.50',
    dstPort: 8443,
    protocol: 'HTTPS',
    isAnomaly: true,
    anomalyScore: 0.93,
    predictedLabel: 'DataExfiltration',
    classificationConfidence: 0.99,
    datasetSource: 'e2e-suite',
    isSimulated: true,
    capturedAt: new Date(),
  });

  await api.post('/api/v1/correlation/run', { windowHours: 24 }, { headers });
  const fuseRes = await api.post(
    '/api/v1/predictions/fuse',
    { target: '198.51.100.253', mode: 'B', autoAlert: true },
    { headers }
  );
  const fused = fuseRes.data?.data;
  console.log('E2E_FUSION_AND_SEAL:', JSON.stringify({
    riskScore: fused?.prediction?.riskScore,
    riskLevel: fused?.prediction?.riskLevel,
    alertTriggered: Boolean(fused?.triggeredAlert?._id),
    auditHash: fused?.auditRecord?.evidenceHash?.slice(0, 16),
  }));

  // 4. Graph + Reports + Audit Verify
  const graphRes = await api.get('/api/v1/graph', { headers, params: { target: '198.51.100.253' } });
  const reportRes = await api.get('/api/v1/reports/target/198.51.100.253', { headers });
  const verifyRes = await api.get('/api/v1/audit/verify', { headers });

  console.log('E2E_GRAPH_REPORT_AUDIT:', JSON.stringify({
    graphNodes: graphRes.data?.data?.stats?.totalNodes,
    graphEdges: graphRes.data?.data?.stats?.totalEdges,
    reportAlertCount: reportRes.data?.data?.report?.summary?.alertCount,
    auditChainIntact: verifyRes.data?.data?.intact,
    auditTotalBlocks: verifyRes.data?.data?.totalRecords,
  }));

  if (!verifyRes.data?.data?.intact) {
    throw new Error('Audit hash chain verification returned intact=false');
  }

  console.log('FULL_STACK_E2E_SUITE: PASSED');
} finally {
  try {
    if (beforeIds.AuditRecord) {
      await AuditRecord.deleteMany({ _id: { $nin: [...beforeIds.AuditRecord] } });
      await Alert.deleteMany({ _id: { $nin: [...beforeIds.Alert] } });
      await Prediction.deleteMany({ _id: { $nin: [...beforeIds.Prediction] } });
      await Campaign.deleteMany({ _id: { $nin: [...beforeIds.Campaign] } });
      await NetworkEvent.deleteMany({ _id: { $nin: [...beforeIds.NetworkEvent] } });
      await IntelligenceEvent.deleteMany({ _id: { $nin: [...beforeIds.IntelligenceEvent] } });
      await Indicator.deleteMany({ _id: { $nin: [...beforeIds.Indicator] } });
      await Threat.deleteMany({ _id: { $nin: [...beforeIds.Threat] } });
    }
    if (testUserEmail) await User.deleteOne({ email: testUserEmail });
  } catch (cleanupErr) {
    console.error('CLEANUP_ERROR:', cleanupErr.message);
  }
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await disconnectDB();
}
