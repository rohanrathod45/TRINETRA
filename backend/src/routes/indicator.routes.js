import { Router } from 'express';
import { addOrMergeIndicator, getIndicator, getIndicators } from '../controllers/indicator.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination, requireFields, validateObjectIdParam } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/', parsePagination, getIndicators);
router.get('/:id', validateObjectIdParam('id'), getIndicator);
router.post('/', requireFields(['value', 'type']), addOrMergeIndicator);

export default router;
