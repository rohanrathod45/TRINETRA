import { Router } from 'express';
import { getOverviewReport, getReportByTarget } from '../controllers/report.controller.js';
import { protect } from '../middleware/auth.middleware.js';

const router = Router();

router.use(protect);

router.get('/overview', getOverviewReport);
router.get('/target/:target', getReportByTarget);

export default router;
