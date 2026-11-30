import {
  createThreat,
  deleteThreatById,
  getThreatById,
  listThreats,
} from '../services/threat.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getThreats = async (req, res, next) => {
  try {
    const { category, severity, source, search } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listThreats({ category, severity, source, search, skip, limit });

    return sendPaginated(res, {
      message: 'Threats fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getThreat = async (req, res, next) => {
  try {
    const threat = await getThreatById(req.params.id);
    return sendSuccess(res, {
      message: 'Threat details fetched successfully',
      data: { threat },
    });
  } catch (error) {
    return next(error);
  }
};

export const addThreat = async (req, res, next) => {
  try {
    const threat = await createThreat(req.body);
    return sendSuccess(res, {
      statusCode: 201,
      message: 'Threat created successfully',
      data: { threat },
    });
  } catch (error) {
    return next(error);
  }
};

export const removeThreat = async (req, res, next) => {
  try {
    await deleteThreatById(req.params.id);
    return sendSuccess(res, {
      message: 'Threat deleted successfully',
      data: null,
    });
  } catch (error) {
    return next(error);
  }
};
