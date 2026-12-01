import {
  analyzeAndStoreFlows,
  getNetworkStats,
  getSampleFlows,
  listNetworkEvents,
} from '../services/networkAnalysis.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getStats = async (req, res, next) => {
  try {
    const stats = await getNetworkStats();
    return sendSuccess(res, {
      message: 'Network analysis stats fetched successfully',
      data: stats,
    });
  } catch (error) {
    return next(error);
  }
};

export const getEvents = async (req, res, next) => {
  try {
    const { isAnomaly } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listNetworkEvents({ isAnomaly, skip, limit });

    return sendPaginated(res, {
      message: 'Network events fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getSamples = (req, res) => {
  return sendSuccess(res, {
    message: 'Sample network flows fetched successfully',
    data: { samples: getSampleFlows() },
  });
};

export const analyzeFlows = async (req, res, next) => {
  try {
    const { flows, flow, datasetSource, isSimulated, save } = req.body || {};
    const flowList = Array.isArray(flows) ? flows : flow ? [flow] : [];

    const result = await analyzeAndStoreFlows({
      flows: flowList,
      datasetSource: datasetSource || 'mode-b-demo-telemetry',
      isSimulated: isSimulated !== false,
      save: save !== false,
    });

    return sendSuccess(res, {
      statusCode: result.saved ? 201 : 200,
      message: `Analyzed ${result.totalFlows} flow(s); detected ${result.anomaliesDetected} anomaly(ies)`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
