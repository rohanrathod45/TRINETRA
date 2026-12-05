import {
  createAlert,
  getAlertById,
  getAlertStats,
  listAlerts,
  updateAlertStatus,
} from '../services/alert.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getStats = async (req, res, next) => {
  try {
    const stats = await getAlertStats();
    return sendSuccess(res, {
      message: 'Alert stats fetched successfully',
      data: stats,
    });
  } catch (error) {
    return next(error);
  }
};

export const getAlerts = async (req, res, next) => {
  try {
    const { status, severity, search } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listAlerts({ status, severity, search, skip, limit });

    return sendPaginated(res, {
      message: 'Alerts fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getAlert = async (req, res, next) => {
  try {
    const alert = await getAlertById(req.params.id);
    return sendSuccess(res, {
      message: 'Alert details fetched successfully',
      data: { alert },
    });
  } catch (error) {
    return next(error);
  }
};

export const addAlert = async (req, res, next) => {
  try {
    const alert = await createAlert(req.body);
    return sendSuccess(res, {
      statusCode: 201,
      message: 'Alert created successfully',
      data: { alert },
    });
  } catch (error) {
    return next(error);
  }
};

export const changeAlertStatus = async (req, res, next) => {
  try {
    const { status, assignedTo } = req.body;
    const alert = await updateAlertStatus(req.params.id, { status, assignedTo });

    return sendSuccess(res, {
      message: 'Alert status updated successfully',
      data: { alert },
    });
  } catch (error) {
    return next(error);
  }
};
