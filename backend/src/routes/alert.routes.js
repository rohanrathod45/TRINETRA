import { Router } from 'express';
import { addAlert, changeAlertStatus, getAlert, getAlerts, getStats } from '../controllers/alert.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination, requireFields, validateObjectIdParam } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/stats', getStats);
router.get('/', parsePagination, getAlerts);
router.get('/:id', validateObjectIdParam('id'), getAlert);
router.post('/', requireFields(['title', 'severity']), addAlert);
router.patch('/:id/status', validateObjectIdParam('id'), requireFields(['status']), changeAlertStatus);

export default router;
