import api from './api.js';

export const fetchHealth = async () => {
  const response = await api.get('/health');
  return response.data;
};

export const fetchDashboardSummary = async (days = 7) => {
  const response = await api.get('/api/v1/dashboard/summary', { params: { days } });
  return response.data.data;
};

export const seedDemoData = async () => {
  const response = await api.post('/api/v1/dashboard/demo-seed');
  return response.data.data;
};

export const clearDemoData = async () => {
  const response = await api.delete('/api/v1/dashboard/demo-seed');
  return response.data.data;
};

export const fetchThreats = async (params = {}) => {
  const response = await api.get('/api/v1/threats', { params });
  return response.data;
};

export const fetchIndicators = async (params = {}) => {
  const response = await api.get('/api/v1/indicators', { params });
  return response.data;
};

export const fetchIndicatorStats = async () => {
  const response = await api.get('/api/v1/indicators/stats');
  return response.data.data;
};

export const fetchIndicatorById = async (id) => {
  const response = await api.get(`/api/v1/indicators/${id}`);
  return response.data.data.indicator;
};

export const extractIocsFromText = async (payload) => {
  const response = await api.post('/api/v1/indicators/extract', payload);
  return response.data.data;
};

export const scanStoredThreatsForIocs = async (limit = 50) => {
  const response = await api.post('/api/v1/indicators/scan-threats', null, {
    params: { limit },
  });
  return response.data.data;
};

export const fetchAlerts = async (params = {}) => {
  const response = await api.get('/api/v1/alerts', { params });
  return response.data;
};

export const updateAlertStatus = async (alertId, status) => {
  const response = await api.patch(`/api/v1/alerts/${alertId}/status`, { status });
  return response.data.data.alert;
};

export const fetchOverviewReport = async () => {
  const response = await api.get('/api/v1/reports/overview');
  return response.data.data.report;
};

export const fetchIntelSources = async () => {
  const response = await api.get('/api/v1/intel/sources');
  return response.data.data.sources;
};

export const syncIntelSource = async (sourceId, limit = 15) => {
  const response = await api.post(`/api/v1/intel/sync/${sourceId}`, null, {
    params: { limit },
  });
  return response.data.data;
};

export const fetchAiHealth = async () => {
  const response = await api.get('/api/v1/analysis/ai-health');
  return response.data.data;
};

export const processNlpAdvisory = async (payload) => {
  const response = await api.post('/api/v1/analysis/nlp/process', payload);
  return response.data.data;
};

export const processStoredThreatsWithNlp = async (limit = 5) => {
  const response = await api.post('/api/v1/analysis/nlp/process-threats', null, {
    params: { limit },
  });
  return response.data.data;
};

export const fetchNetworkStats = async () => {
  const response = await api.get('/api/v1/network/stats');
  return response.data.data;
};

export const fetchNetworkEvents = async (params = {}) => {
  const response = await api.get('/api/v1/network/events', { params });
  return response.data;
};

export const fetchNetworkSamples = async () => {
  const response = await api.get('/api/v1/network/sample-flows');
  return response.data.data.samples;
};

export const analyzeNetworkFlows = async (payload) => {
  const response = await api.post('/api/v1/network/analyze', payload);
  return response.data.data;
};

export const classifyNetworkFlows = async (payload) => {
  const response = await api.post('/api/v1/network/classify', payload);
  return response.data.data;
};

export const fetchCorrelationSummary = async () => {
  const response = await api.get('/api/v1/correlation/summary');
  return response.data.data;
};

export const runThreatCorrelation = async (payload = {}) => {
  const response = await api.post('/api/v1/correlation/run', payload);
  return response.data.data;
};

export const fetchCorrelatedCampaigns = async (params = {}) => {
  const response = await api.get('/api/v1/correlation/campaigns', { params });
  return response.data;
};

export const fetchCorrelatedCampaignById = async (id) => {
  const response = await api.get(`/api/v1/correlation/campaigns/${id}`);
  return response.data.data.campaign;
};

export const fetchPredictionSummary = async () => {
  const response = await api.get('/api/v1/predictions/summary');
  return response.data.data;
};

export const fetchPredictions = async (params = {}) => {
  const response = await api.get('/api/v1/predictions', { params });
  return response.data;
};

export const fetchPredictionById = async (id) => {
  const response = await api.get(`/api/v1/predictions/${id}`);
  return response.data.data.prediction;
};

export const runFusionPrediction = async (payload) => {
  const response = await api.post('/api/v1/predictions/fuse', payload);
  return response.data.data;
};

export const runBatchFusion = async (payload = {}) => {
  const response = await api.post('/api/v1/predictions/fuse-batch', payload);
  return response.data.data;
};

export const fetchThreatGraph = async (params = {}) => {
  const response = await api.get('/api/v1/graph', { params });
  return response.data.data;
};

export const fetchAlertStats = async () => {
  const response = await api.get('/api/v1/alerts/stats');
  return response.data.data;
};

export const fetchAlertById = async (id) => {
  const response = await api.get(`/api/v1/alerts/${id}`);
  return response.data.data.alert;
};

export const createManualAlert = async (payload) => {
  const response = await api.post('/api/v1/alerts', payload);
  return response.data.data.alert;
};

export const fetchTargetReport = async (target) => {
  const response = await api.get(`/api/v1/reports/target/${encodeURIComponent(target.trim())}`);
  return response.data.data.report;
};

export const analyzeWebsiteDomain = async (payload) => {
  const response = await api.post('/api/v1/intel/website/analyze', payload);
  return response.data.data;
};

export const fetchWebsiteCheckHistory = async (limit = 10) => {
  const response = await api.get('/api/v1/intel/website/history', { params: { limit } });
  return response.data.data.checks;
};

export const fetchAuditRecords = async (params = {}) => {
  const response = await api.get('/api/v1/audit', { params });
  return response.data;
};

export const verifyAuditChain = async () => {
  const response = await api.get('/api/v1/audit/verify');
  return response.data.data;
};

export const anchorAuditRecords = async (limit = 25) => {
  const response = await api.post('/api/v1/audit/anchor', { limit });
  return response.data.data;
};
