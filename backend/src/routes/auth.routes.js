import { Router } from 'express';
import { adminCheck, getMe, login, logout, register } from '../controllers/auth.controller.js';
import { authorizeRoles, protect } from '../middleware/auth.middleware.js';
import { authLimiter } from '../middleware/security.middleware.js';

const router = Router();

router.post('/register', authLimiter, register);
router.post('/login', authLimiter, login);
router.get('/me', protect, getMe);
router.post('/logout', protect, logout);
router.get('/admin-check', protect, authorizeRoles('admin'), adminCheck);

export default router;
