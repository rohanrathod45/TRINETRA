import bcrypt from 'bcrypt';
import User from '../models/User.model.js';
import { generateToken } from '../utils/jwt.js';

const SALT_ROUNDS = 12;

const createHttpError = (statusCode, message) => {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
};

const formatUserResponse = (user) => ({
  id: user._id.toString(),
  name: user.name,
  email: user.email,
  role: user.role,
  isActive: user.isActive,
  lastLogin: user.lastLogin,
  createdAt: user.createdAt,
});

/**
 * Registers a new analyst account with a bcrypt-hashed password and issues a JWT.
 */
export const registerUser = async ({ name, email, password }) => {
  const normalizedEmail = email.trim().toLowerCase();

  const existingUser = await User.findOne({ email: normalizedEmail });
  if (existingUser) {
    throw createHttpError(409, 'An account with this email already exists.');
  }

  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

  // Public registration always assigns the least-privilege 'analyst' role
  const user = await User.create({
    name: name.trim(),
    email: normalizedEmail,
    passwordHash,
    role: 'analyst',
  });

  const token = generateToken({
    id: user._id.toString(),
    role: user.role,
  });

  return {
    user: formatUserResponse(user),
    token,
  };
};

/**
 * Authenticates a user by email and password, updates lastLogin, and issues a JWT.
 */
export const loginUser = async ({ email, password }) => {
  const normalizedEmail = email.trim().toLowerCase();

  const user = await User.findOne({ email: normalizedEmail }).select('+passwordHash');
  if (!user) {
    throw createHttpError(401, 'Invalid email or password.');
  }

  if (!user.isActive) {
    throw createHttpError(403, 'Account is disabled. Please contact an administrator.');
  }

  const isPasswordValid = await bcrypt.compare(password, user.passwordHash);
  if (!isPasswordValid) {
    throw createHttpError(401, 'Invalid email or password.');
  }

  user.lastLogin = new Date();
  await user.save();

  const token = generateToken({
    id: user._id.toString(),
    role: user.role,
  });

  return {
    user: formatUserResponse(user),
    token,
  };
};

/**
 * Retrieves the public profile for an authenticated user ID.
 */
export const getUserProfile = async (userId) => {
  const user = await User.findById(userId);
  if (!user) {
    throw createHttpError(404, 'User not found.');
  }

  return formatUserResponse(user);
};
