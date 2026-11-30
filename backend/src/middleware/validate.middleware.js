import mongoose from 'mongoose';
import AppError from '../utils/AppError.js';

const hasDangerousKeys = (value) => {
  if (!value || typeof value !== 'object') {
    return false;
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasDangerousKeys(item));
  }
  for (const key of Object.keys(value)) {
    if (key.startsWith('$') || key.includes('.')) {
      return true;
    }
    if (hasDangerousKeys(value[key])) {
      return true;
    }
  }
  return false;
};

/**
 * Rejects requests containing MongoDB query-operator style keys ($ or .) in body/query keys.
 */
export const rejectNoSqlOperatorKeys = (req, res, next) => {
  if (hasDangerousKeys(req.body) || hasDangerousKeys(req.query)) {
    return next(new AppError(400, 'Invalid characters detected in request keys.'));
  }
  return next();
};

/**
 * Validates that a route parameter (default :id) is a valid MongoDB ObjectId.
 */
export const validateObjectIdParam = (paramName = 'id') => {
  return (req, res, next) => {
    const value = req.params[paramName];
    if (!mongoose.Types.ObjectId.isValid(value)) {
      return next(new AppError(400, `Invalid ${paramName} identifier format.`));
    }
    return next();
  };
};

/**
 * Parses and safely clamps ?page and ?limit query params into req.pagination.
 */
export const parsePagination = (req, res, next) => {
  const rawPage = Number.parseInt(req.query.page, 10);
  const rawLimit = Number.parseInt(req.query.limit, 10);

  const page = Number.isFinite(rawPage) && rawPage > 0 ? rawPage : 1;
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 100) : 20;
  const skip = (page - 1) * limit;

  req.pagination = { page, limit, skip };
  return next();
};

/**
 * Validates that required body fields are present and non-empty strings/values.
 */
export const requireFields = (fields = []) => {
  return (req, res, next) => {
    const body = req.body || {};
    const missing = fields.filter((field) => {
      const val = body[field];
      return val === undefined || val === null || (typeof val === 'string' && val.trim() === '');
    });

    if (missing.length > 0) {
      return next(new AppError(400, `Missing required field(s): ${missing.join(', ')}`));
    }
    return next();
  };
};

/**
 * Escapes special regular-expression characters for safe MongoDB regex search filters.
 */
export const escapeRegex = (text = '') => {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
};
