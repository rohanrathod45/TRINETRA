import {
  fuseTargetRisk,
  fuseTopActiveTargets,
  getPredictionById,
  getPredictionSummary,
  listPredictions,
} from '../services/fusion.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getSummary = async (req, res, next) => {
  try {
    const summary = await getPredictionSummary();
    return sendSuccess(res, {
      message: 'Prediction summary fetched successfully',
      data: summary,
    });
  } catch (error) {
    return next(error);
  }
};

export const getPredictions = async (req, res, next) => {
  try {
    const { riskLevel, mode, search } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listPredictions({
      riskLevel,
      mode,
      search,
      skip,
      limit,
    });

    return sendPaginated(res, {
      message: 'Predictions fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getPredictionDetails = async (req, res, next) => {
  try {
    const prediction = await getPredictionById(req.params.id);
    return sendSuccess(res, {
      message: 'Prediction details fetched successfully',
      data: { prediction },
    });
  } catch (error) {
    return next(error);
  }
};

export const fuseSingleTarget = async (req, res, next) => {
  try {
    const { target, mode, autoAlert } = req.body || {};
    const result = await fuseTargetRisk({
      target,
      mode,
      autoAlert,
      userId: req.user?._id || req.user?.id || null,
    });

    return sendSuccess(res, {
      statusCode: 201,
      message: `Computed fusion risk ${result.prediction.riskScore}/100 (${result.prediction.riskLevel}) for '${result.prediction.target}'`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const fuseActiveBatch = async (req, res, next) => {
  try {
    const { limit, autoAlert } = req.body || {};
    const result = await fuseTopActiveTargets({
      limit,
      autoAlert,
      userId: req.user?._id || req.user?.id || null,
    });

    return sendSuccess(res, {
      statusCode: 201,
      message: `Fused ${result.processedCount} active target(s); triggered/updated ${result.alertsTriggered} alert(s)`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
