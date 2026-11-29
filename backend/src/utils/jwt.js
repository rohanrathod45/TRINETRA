import jwt from 'jsonwebtoken';

const getJwtSecret = () => {
  const secret = process.env.JWT_SECRET?.trim();
  if (!secret) {
    throw new Error('JWT_SECRET is not configured in environment variables.');
  }
  return secret;
};

/**
 * Generates a signed JWT token containing minimal user identity claims.
 */
export const generateToken = (payload) => {
  const expiresIn = process.env.JWT_EXPIRES_IN?.trim() || '1d';
  return jwt.sign(payload, getJwtSecret(), { expiresIn });
};

/**
 * Verifies a JWT token and returns its decoded payload.
 */
export const verifyToken = (token) => {
  return jwt.verify(token, getJwtSecret());
};
