import { getReportsOverview, getTargetReport } from '../services/report.service.js';
import AppError from '../utils/AppError.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getOverviewReport = async (req, res, next) => {
  try {
    const report = await getReportsOverview();
    return sendSuccess(res, {
      message: 'Overview report generated successfully',
      data: { report },
    });
  } catch (error) {
    return next(error);
  }
};

export const getReportByTarget = async (req, res, next) => {
  try {
    const { target } = req.params;
    if (!target || target.trim().length < 2) {
      return next(new AppError(400, 'A valid target parameter is required.'));
    }

    const report = await getTargetReport(target);
    return sendSuccess(res, {
      message: 'Target report generated successfully',
      data: { report },
    });
  } catch (error) {
    return next(error);
  }
};
