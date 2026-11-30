import { Router } from 'express';
import { getSources, triggerSourceSync } from '../controllers/intel.controller.js';
import { protect } from '../middleware/auth.middleware.js';

const router = Router();

router.use(protect);

router.get('/sources', getSources);
router.post('/sync/:source', triggerSourceSync);

export default router;
