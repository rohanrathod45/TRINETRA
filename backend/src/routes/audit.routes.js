import { Router } from 'express';
import { anchorRecords, getAuditLedger, verifyChain } from '../controllers/audit.controller.js';
import { protect } from '../middleware/auth.middleware.js';
import { parsePagination } from '../middleware/validate.middleware.js';

const router = Router();

router.use(protect);

router.get('/', parsePagination, getAuditLedger);
router.get('/verify', verifyChain);
router.post('/anchor', anchorRecords);

export default router;
