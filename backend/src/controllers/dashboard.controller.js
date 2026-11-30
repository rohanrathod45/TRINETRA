import {
  clearDemoDashboardData,
  getDashboardSummary,
  seedDemoDashboardData,
} from '../services/dashboard.service.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getSummary = async (req, res, next) => {
  try {
    const days = req.query.days === '14' ? 14 : 7;
    const summary = await getDashboardSummary({ days });
    return sendSuccess(res, {
      message: 'Dashboard summary fetched successfully',
      data: summary,
    });
  } catch (error) {
    return next(error);
  }
};

export const seedDemoData = async (req, res, next) => {
  try {
    const result = await seedDemoDashboardData(req.user?.id || null);
    return sendSuccess(res, {
      statusCode: 201,
      message: 'Clearly labeled demo sample data loaded into MongoDB',
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const clearDemoData = async (req, res, next) => {
  try {
    const result = await clearDemoDashboardData();
    return sendSuccess(res, {
      message: 'Demo sample data cleared cleanly from MongoDB',
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
