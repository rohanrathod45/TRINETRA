import {
  getIndicatorById,
  getIndicatorStats,
  listIndicators,
  upsertIndicator,
} from '../services/indicator.service.js';
import {
  extractAndPersistFromText,
  extractIocsFromStoredThreats,
} from '../services/iocExtractor.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getIndicators = async (req, res, next) => {
  try {
    const { type, severity, isMalicious, search } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listIndicators({
      type,
      severity,
      isMalicious,
      search,
      skip,
      limit,
    });

    return sendPaginated(res, {
      message: 'Indicators fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getIndicator = async (req, res, next) => {
  try {
    const indicator = await getIndicatorById(req.params.id);
    return sendSuccess(res, {
      message: 'Indicator details fetched successfully',
      data: { indicator },
    });
  } catch (error) {
    return next(error);
  }
};

export const addOrMergeIndicator = async (req, res, next) => {
  try {
    const { indicator, created } = await upsertIndicator(req.body);
    return sendSuccess(res, {
      statusCode: created ? 201 : 200,
      message: created ? 'Indicator created successfully' : 'Indicator updated with new intelligence',
      data: { indicator, created },
    });
  } catch (error) {
    return next(error);
  }
};

export const getStats = async (req, res, next) => {
  try {
    const stats = await getIndicatorStats();
    return sendSuccess(res, {
      message: 'Indicator statistics fetched successfully',
      data: stats,
    });
  } catch (error) {
    return next(error);
  }
};

export const extractIocs = async (req, res, next) => {
  try {
    const { text, source, target, confidence, severity, isMalicious, save } = req.body || {};
    const result = await extractAndPersistFromText({
      text,
      source: source || 'manual-text-extract',
      target: target || 'raw-intelligence-text',
      confidence: typeof confidence === 'number' ? confidence : 75,
      severity: severity || 'medium',
      isMalicious: Boolean(isMalicious),
      save: save !== false,
      userId: req.user?.id || null,
    });

    return sendSuccess(res, {
      statusCode: result.saved ? 201 : 200,
      message: result.saved
        ? `Extracted and persisted ${result.extractedCount} unique IOC(s)`
        : `Previewed ${result.extractedCount} unique IOC(s)`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const scanStoredThreats = async (req, res, next) => {
  try {
    const limit = req.query.limit || req.body?.limit || 50;
    const result = await extractIocsFromStoredThreats({ limit });
    return sendSuccess(res, {
      message: `Scanned ${result.threatsScanned} stored threats for embedded IOCs`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
