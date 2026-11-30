import { getDashboardSummary } from '../services/dashboard.service.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getSummary = async (req, res, next) => {
  try {
    const summary = await getDashboardSummary();
    return sendSuccess(res, {
      message: 'Dashboard summary fetched successfully',
      data: summary,
    });
  } catch (error) {
    return next(error);
  }
};
