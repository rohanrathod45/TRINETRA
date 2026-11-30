import { getUserProfile, loginUser, registerUser } from '../services/auth.service.js';
import AppError from '../utils/AppError.js';
import { sendSuccess } from '../utils/apiResponse.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const register = async (req, res, next) => {
  try {
    const { name, email, password } = req.body || {};

    if (!name || typeof name !== 'string' || name.trim().length < 2) {
      return next(new AppError(400, 'Name is required and must be at least 2 characters.'));
    }

    if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
      return next(new AppError(400, 'A valid email address is required.'));
    }

    if (!password || typeof password !== 'string' || password.length < 8) {
      return next(new AppError(400, 'Password is required and must be at least 8 characters.'));
    }

    const result = await registerUser({ name, email, password });

    return sendSuccess(res, {
      statusCode: 201,
      message: 'User registered successfully',
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const login = async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
      return next(new AppError(400, 'A valid email address is required.'));
    }

    if (!password || typeof password !== 'string') {
      return next(new AppError(400, 'Password is required.'));
    }

    const result = await loginUser({ email, password });

    return sendSuccess(res, {
      statusCode: 200,
      message: 'Login successful',
      data: result,
    });
  } catch (error) {
    return next(error);
  }
};

export const getMe = async (req, res, next) => {
  try {
    const user = await getUserProfile(req.user.id);

    return sendSuccess(res, {
      message: 'User profile fetched successfully',
      data: { user },
    });
  } catch (error) {
    return next(error);
  }
};

export const logout = (req, res) => {
  return sendSuccess(res, {
    message: 'Logged out successfully. Please clear your client token.',
    data: null,
  });
};

export const adminCheck = (req, res) => {
  return sendSuccess(res, {
    message: 'Admin authorization verified',
    data: { user: req.user },
  });
};
