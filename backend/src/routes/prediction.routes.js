import { Router } from 'express';
import {
  fuseActiveBatch,
  fuseSingleTarget,
  getPredictionDetails,
  getPredictions,
  getSummary,
} from '../controllers/prediction.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination, validateObjectIdParam } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/summary', getSummary);
router.post('/fuse', fuseSingleTarget);
router.post('/fuse-batch', fuseActiveBatch);
router.get('/', parsePagination, getPredictions);
router.get('/:id', validateObjectIdParam('id'), getPredictionDetails);

export default router;
