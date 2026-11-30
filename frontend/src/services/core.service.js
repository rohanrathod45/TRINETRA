import api from './api.js';

export const fetchHealth = async () => {
  const response = await api.get('/health');
  return response.data;
};

export const fetchDashboardSummary = async () => {
  const response = await api.get('/api/v1/dashboard/summary');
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
