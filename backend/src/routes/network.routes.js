import { Router } from 'express';
import {
  analyzeFlows,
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

export default router;
