import { checkAiHealth } from '../services/aiClient.service.js';
import {
  processAdvisoryWithNlp,
  processStoredAdvisoriesWithNlp,
} from '../services/nlpIntel.service.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getAiHealth = async (req, res, next) => {
  try {
    const status = await checkAiHealth();
    return sendSuccess(res, {
      message: status.available ? 'Python AI Service is online' : 'Python AI Service is offline',
      data: status,
    });
  } catch (error) {
    return next(error);
  }
};

export const runNlpExtraction = async (req, res, next) => {
  try {
    const { text, source, sourceUrl, target, save } = req.body || {};
    const result = await processAdvisoryWithNlp({
      text,
      source: source || 'manual-advisory',
      sourceUrl: sourceUrl || null,
      target: target || null,
      save: save !== false,
      userId: req.user?.id || null,
    });

    return sendSuccess(res, {
      statusCode: result.saved ? 201 : 200,
      message: result.nlp.summary,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const runNlpOnStoredThreats = async (req, res, next) => {
  try {
    const limit = req.query.limit || req.body?.limit || 5;
    const result = await processStoredAdvisoriesWithNlp({
      limit,
      userId: req.user?.id || null,
    });

    return sendSuccess(res, {
      message: `Processed ${result.advisoriesProcessed} stored advisories via Python NLP`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
