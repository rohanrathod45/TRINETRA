import axios from 'axios';
import AppError from '../../utils/AppError.js';

export const feedHttp = axios.create({
  timeout: 25000,
  headers: {
    'User-Agent': 'TRINETRA-Academic-CTI-Prototype/1.0',
    Accept: 'application/json',
  },
});

/**
 * Wraps external HTTP feed calls with consistent rate-limit and timeout error messages.
 */
export const fetchExternal = async (sourceName, requestConfig) => {
  try {
    const response = await feedHttp.request(requestConfig);
    return response.data;
  } catch (error) {
    const status = error.response?.status;

    if (status === 401 || status === 403) {
      throw new AppError(
        502,
        `${sourceName} rejected the request (HTTP ${status}). Verify API key or public rate limits.`
      );
    }

    if (status === 429) {
      throw new AppError(429, `${sourceName} rate limit exceeded. Please wait before retrying.`);
    }

    if (error.code === 'ECONNABORTED') {
      throw new AppError(504, `${sourceName} request timed out.`);
    }

    throw new AppError(502, `${sourceName} fetch failed: ${error.message}`);
  }
};
