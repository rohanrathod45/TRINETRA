import { Router } from 'express';

const router = Router();

/**
 * @route   GET /health
 * @desc    Verifies that the TRINETRA Express backend is running
 * @access  Public
 */
router.get('/', (req, res) => {
  res.status(200).json({
    success: true,
    message: 'TRINETRA Backend is running',
  });
});

export default router;
