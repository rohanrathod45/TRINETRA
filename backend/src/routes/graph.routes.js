import { Router } from 'express';
import { getThreatGraph } from '../controllers/graph.controller.js';
import { protect } from '../middleware/auth.middleware.js';

const router = Router();

router.use(protect);
router.get('/', getThreatGraph);

export default router;
