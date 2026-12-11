import { listIntelSources, syncIntelSource } from '../services/intelSync.service.js';
import { analyzeWebsiteTarget, listWebsiteChecks } from '../services/websiteIntel.service.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getSources = async (req, res, next) => {
  try {
    const sources = await listIntelSources();
    return sendSuccess(res, {
      message: 'Threat intelligence sources fetched successfully',
      data: { sources },
    });
  } catch (error) {
    return next(error);
  }
};

export const triggerSourceSync = async (req, res, next) => {
  try {
    const { source } = req.params;
    const limit = req.query.limit || req.body?.limit || 25;
    const result = await syncIntelSource(source, {
      limit,
      userId: req.user?.id || null,
    });

    return sendSuccess(res, {
      message: `${result.name} synchronized successfully`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const analyzeWebsite = async (req, res, next) => {
  try {
    const { target, mode, runFusion, includeDemoTelemetry } = req.body || {};
    const result = await analyzeWebsiteTarget({
      target,
      mode,
      runFusion: runFusion !== false,
      includeDemoTelemetry: Boolean(includeDemoTelemetry),
      userId: req.user?._id || req.user?.id || null,
    });

    return sendSuccess(res, {
      statusCode: 201,
      message: `Completed Mode ${result.mode} website intelligence inspection for '${result.target}'`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const getWebsiteHistory = async (req, res, next) => {
  try {
    const items = await listWebsiteChecks({ limit: req.query.limit });
    return sendSuccess(res, {
      message: 'Website intelligence history fetched successfully',
      data: { checks: items },
    });
  } catch (error) {
    return next(error);
  }
};
