import axios from 'axios';
import AppError from '../utils/AppError.js';

const getAiServiceBaseUrl = () => {
  return process.env.AI_SERVICE_URL?.trim() || 'http://localhost:8000';
};

/**
 * Checks whether the Python FastAPI AI microservice is reachable and healthy.
 */
export const checkAiHealth = async () => {
  const baseUrl = getAiServiceBaseUrl();
  try {
    const response = await axios.get(`${baseUrl}/health`, { timeout: 5000 });
    return {
      available: true,
      url: baseUrl,
      ...response.data,
    };
  } catch (error) {
    return {
      available: false,
      url: baseUrl,
      message: `Python AI Service is unreachable at ${baseUrl}. Start uvicorn in ai-service to enable AI/NLP features.`,
    };
  }
};

/**
 * Sends a POST request to the Python FastAPI microservice with clear timeout/offline errors.
 */
export const callAiService = async (endpointPath, payload, timeoutMs = 30000) => {
  const baseUrl = getAiServiceBaseUrl();
  try {
    const response = await axios.post(`${baseUrl}${endpointPath}`, payload, {
      timeout: timeoutMs,
      headers: { 'Content-Type': 'application/json' },
    });
    return response.data;
  } catch (error) {
    if (error.response) {
      const detail = error.response.data?.detail || error.response.data?.message || 'AI service rejected request.';
      throw new AppError(error.response.status >= 400 && error.response.status < 500 ? 400 : 502, `AI Service error: ${detail}`);
    }

    if (error.code === 'ECONNABORTED') {
      throw new AppError(504, 'Python AI Service timed out while processing the request.');
    }

    throw new AppError(
      503,
      `Python AI Service is offline at ${baseUrl}. Start ai-service (uvicorn app.main:app --port 8000) and retry.`
    );
  }
};
