import { Router } from 'express';
import {
  analyzeFlows,
  classifyTrafficFlows,
  getEvents,
  getSamples,
  getStats,
} from '../controllers/network.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/stats', getStats);
router.get('/events', parsePagination, getEvents);
router.get('/sample-flows', getSamples);
router.post('/analyze', analyzeFlows);
router.post('/classify', classifyTrafficFlows);

export default router;
