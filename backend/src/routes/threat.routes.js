import { Router } from 'express';
import { addThreat, getThreat, getThreats, removeThreat } from '../controllers/threat.controller.js';
import { authorizeRoles, protect } from '../middleware/auth.middleware.js';
import { parsePagination, requireFields, validateObjectIdParam } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/', parsePagination, getThreats);
router.get('/:id', validateObjectIdParam('id'), getThreat);
router.post('/', requireFields(['title', 'source']), addThreat);
router.delete('/:id', authorizeRoles('admin'), validateObjectIdParam('id'), removeThreat);

export default router;
