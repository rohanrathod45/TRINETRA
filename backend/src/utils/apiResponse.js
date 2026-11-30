/**
 * Sends a standardized JSON success response across all TRINETRA endpoints.
 */
export const sendSuccess = (res, { statusCode = 200, message = 'Success', data = null, meta = {} } = {}) => {
  return res.status(statusCode).json({
    success: true,
    message,
    data,
    meta: {
      timestamp: new Date().toISOString(),
      ...meta,
    },
  });
};

/**
 * Sends a standardized paginated list response with pagination metadata.
 */
export const sendPaginated = (
  res,
  { message = 'Success', items = [], page = 1, limit = 20, total = 0, meta = {} } = {}
) => {
  const totalPages = Math.max(1, Math.ceil(total / limit));

  return res.status(200).json({
    success: true,
    message,
    data: items,
    meta: {
      timestamp: new Date().toISOString(),
      pagination: {
        page,
        limit,
        total,
        totalPages,
      },
      ...meta,
    },
  });
};
