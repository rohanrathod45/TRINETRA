import { Router } from 'express';
import {
  getCampaignDetails,
  getCampaigns,
  getSummary,
  runCorrelation,
} from '../controllers/correlation.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination, validateObjectIdParam } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/summary', getSummary);
router.post('/run', runCorrelation);
router.get('/campaigns', parsePagination, getCampaigns);
router.get('/campaigns/:id', validateObjectIdParam('id'), getCampaignDetails);

export default router;
