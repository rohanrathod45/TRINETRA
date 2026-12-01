import { Router } from 'express';
import {
  getAiHealth,
  runNlpExtraction,
  runNlpOnStoredThreats,
} from '../controllers/analysis.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { requireFields } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/ai-health', getAiHealth);
router.post('/nlp/process', requireFields(['text']), runNlpExtraction);
router.post('/nlp/process-threats', runNlpOnStoredThreats);

export default router;
