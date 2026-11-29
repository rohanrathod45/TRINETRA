import { Router } from 'express';
import { getDBStatus } from '../config/db.js';

const router = Router();

/**
 * @route   GET /health
 * @desc    Verifies that the TRINETRA Express backend and database connection are healthy
 * @access  Public
 */
router.get('/', (req, res) => {
  const database = getDBStatus();

  res.status(200).json({
    success: true,
    message: 'TRINETRA Backend is running',
    database,
  });
});

export default router;
