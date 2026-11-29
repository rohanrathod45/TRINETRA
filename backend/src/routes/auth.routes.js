import { Router } from 'express';
import { adminCheck, getMe, login, logout, register } from '../controllers/auth.controller.js';
import { authorizeRoles, protect } from '../middleware/auth.middleware.js';

const router = Router();

router.post('/register', register);
router.post('/login', login);
router.get('/me', protect, getMe);
router.post('/logout', protect, logout);
router.get('/admin-check', protect, authorizeRoles('admin'), adminCheck);

export default router;
