import { listIntelSources, syncIntelSource } from '../services/intelSync.service.js';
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
