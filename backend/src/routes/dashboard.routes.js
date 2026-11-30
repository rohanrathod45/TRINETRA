import { Router } from 'express';
import { clearDemoData, getSummary, seedDemoData } from '../controllers/dashboard.controller.js';
import { protect } from '../middleware/auth.middleware.js';

const router = Router();

router.use(protect);
router.get('/summary', getSummary);
router.post('/demo-seed', seedDemoData);
router.delete('/demo-seed', clearDemoData);

export default router;
