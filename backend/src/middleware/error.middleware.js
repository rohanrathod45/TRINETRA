import AppError from '../utils/AppError.js';

/**
 * Handles unmatched API routes cleanly with a structured 404 JSON error.
 */
export const notFoundHandler = (req, res, next) => {
  next(new AppError(404, `Route not found: ${req.method} ${req.originalUrl}`));
};

/**
 * Centralized Express error handler translating Mongoose, JSON, and AppErrors safely.
 */
export const errorHandler = (err, req, res, next) => {
  let statusCode = err.statusCode || 500;
  let message = err.message || 'Internal Server Error';
  let details = err.details || null;

  // Malformed JSON request body
  if (err.type === 'entity.parse.failed') {
    statusCode = 400;
    message = 'Invalid JSON payload.';
  }

  // Invalid MongoDB ObjectId (e.g. malformed :id parameter)
  if (err.name === 'CastError') {
    statusCode = 400;
    message = `Invalid ${err.path || 'identifier'} format.`;
  }

  // Mongoose Schema validation errors
  if (err.name === 'ValidationError') {
    statusCode = 400;
    const fieldErrors = Object.values(err.errors || {}).map((e) => e.message);
    message = fieldErrors.length > 0 ? fieldErrors[0] : 'Validation failed.';
    details = fieldErrors;
  }

  // MongoDB duplicate key violation
  if (err.code === 11000) {
    statusCode = 409;
    const fields = Object.keys(err.keyPattern || {});
    message = fields.length > 0 ? `Duplicate value for: ${fields.join(', ')}` : 'Duplicate record already exists.';
  }

  if (statusCode >= 500 && process.env.NODE_ENV !== 'production') {
    console.error('Unhandled API Error:', err);
  }

  if (statusCode >= 500 && process.env.NODE_ENV === 'production') {
    message = 'Internal Server Error';
    details = null;
  }

  return res.status(statusCode).json({
    success: false,
    message,
    ...(details ? { details } : {}),
    meta: {
      timestamp: new Date().toISOString(),
    },
  });
};
