import { Router } from 'express';
import {
  analyzeWebsite,
  getSources,
  getWebsiteHistory,
  triggerSourceSync,
} from '../controllers/intel.controller.js';
import { protect } from '../middleware/auth.middleware.js';

const router = Router();

router.use(protect);

router.get('/sources', getSources);
router.post('/sync/:source', triggerSourceSync);
router.get('/website/history', getWebsiteHistory);
router.post('/website/analyze', analyzeWebsite);

export default router;
