import {
  getIndicatorById,
  listIndicators,
  upsertIndicator,
} from '../services/indicator.service.js';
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
