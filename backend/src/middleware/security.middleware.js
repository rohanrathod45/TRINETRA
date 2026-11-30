import rateLimit from 'express-rate-limit';

/**
 * General API rate limiter protecting all /api/v1 endpoints from excessive traffic.
 */
export const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      message: 'Too many requests. Please try again later.',
      meta: { timestamp: new Date().toISOString() },
    });
  },
});

/**
 * Stricter rate limiter protecting login and registration from brute-force attempts.
 */
export const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      message: 'Too many authentication attempts. Please wait 15 minutes and try again.',
      meta: { timestamp: new Date().toISOString() },
    });
  },
});
