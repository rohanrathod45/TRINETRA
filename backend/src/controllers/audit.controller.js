import {
  anchorUnanchoredDecisions,
  listAuditRecords,
  verifyAuditChain,
} from '../services/audit.service.js';
import { sendPaginated, sendSuccess } from '../utils/apiResponse.js';

export const getAuditLedger = async (req, res, next) => {
  try {
    const { entityType } = req.query;
    const { page, limit, skip } = req.pagination;
    const { items, total, latestHead } = await listAuditRecords({ entityType, skip, limit });

    return sendPaginated(res, {
      message: 'Audit ledger fetched successfully',
      items,
      page,
      limit,
      total,
      meta: { latestHead },
    });
  } catch (error) {
    return next(error);
  }
};

export const verifyChain = async (req, res, next) => {
  try {
    const verification = await verifyAuditChain({ checkSourceRecords: true });
    return sendSuccess(res, {
      message: verification.intact
        ? `Audit hash chain verified cleanly (${verification.totalRecords} block(s))`
        : 'Audit integrity check detected anomalies in hash chain or source records',
      data: verification,
    });
  } catch (error) {
    return next(error);
  }
};

export const anchorRecords = async (req, res, next) => {
  try {
    const { limit } = req.body || {};
    const result = await anchorUnanchoredDecisions({ limit });
    return sendSuccess(res, {
      statusCode: 201,
      message: `Anchored ${result.anchoredCount} decision record(s) to SHA-256 hash chain`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};
