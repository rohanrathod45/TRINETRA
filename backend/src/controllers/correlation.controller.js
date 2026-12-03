import {
  getCorrelatedCampaignById,
  getCorrelationSummary,
  listCorrelatedCampaigns,
  runThreatCorrelation,
} from '../services/correlation.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getSummary = async (req, res, next) => {
  try {
    const summary = await getCorrelationSummary();
    return sendSuccess(res, {
      message: 'Correlation summary fetched successfully',
      data: summary,
    });
  } catch (error) {
    return next(error);
  }
};

export const runCorrelation = async (req, res, next) => {
  try {
    const { windowHours } = req.body || {};
    const result = await runThreatCorrelation({ windowHours });

    return sendSuccess(res, {
      statusCode: 200,
      message: `Correlated ${result.incidentsCorrelated} incident(s) across ${result.scannedRecords.threats} threats, ${result.scannedRecords.indicators} IOCs, and ${result.scannedRecords.networkEvents} network flows`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const getCampaigns = async (req, res, next) => {
  try {
    const { correlationType, status } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total } = await listCorrelatedCampaigns({
      correlationType,
      status,
      skip,
      limit,
    });

    return sendPaginated(res, {
      message: 'Correlated campaigns fetched successfully',
      items,
      page,
      limit,
      total,
    });
  } catch (error) {
    return next(error);
  }
};

export const getCampaignDetails = async (req, res, next) => {
  try {
    const campaign = await getCorrelatedCampaignById(req.params.id);
    return sendSuccess(res, {
      message: 'Correlated campaign details fetched successfully',
      data: { campaign },
    });
  } catch (error) {
    return next(error);
  }
};
