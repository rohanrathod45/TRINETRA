import axios from 'axios';

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';
export const TOKEN_STORAGE_KEY = 'trinetra_token';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Attach JWT Bearer token to every outgoing API request
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    if (config.data === null) {
      config.data = {};
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Notify AuthContext if a protected API returns 401 Unauthorized
api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response?.status;
    const requestUrl = error.config?.url || '';
    const isAuthAttempt =
      requestUrl.includes('/api/v1/auth/login') || requestUrl.includes('/api/v1/auth/register');

    if (status === 401 && !isAuthAttempt) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      window.dispatchEvent(new Event('trinetra:unauthorized'));
    }

    return Promise.reject(error);
  }
);

export const extractApiError = (error, fallback = 'An unexpected error occurred.') => {
  if (error.response?.data?.message) {
    return error.response.data.message;
  }
  if (error.code === 'ECONNABORTED') {
    return 'Request timed out. Please check if the backend server is running.';
  }
  if (!error.response) {
    return 'Unable to reach TRINETRA backend. Confirm the Express server is running on port 5000.';
  }
  return error.message || fallback;
};

export default api;
