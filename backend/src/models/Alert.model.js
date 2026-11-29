import mongoose from 'mongoose';

/**
 * Alert Schema (Collection: alerts)
 * Stores actionable security alerts triggered by risk thresholds or ML detections.
 */
const alertSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      required: [true, 'Alert title is required'],
      trim: true,
    },
    description: {
      type: String,
      default: '',
    },
    severity: {
      type: String,
      required: true,
      enum: ['low', 'medium', 'high', 'critical'],
    },
    confidence: {
      type: Number,
      min: 0,
      max: 100,
      default: 50,
    },
    riskScore: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },
    status: {
      type: String,
      enum: ['open', 'investigating', 'resolved', 'false_positive'],
      default: 'open',
    },
    target: {
      type: String,
      trim: true,
      default: '',
    },
    indicators: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Indicator',
      },
    ],
    prediction: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Prediction',
      default: null,
    },
    evidence: {
      type: [String],
      default: [],
    },
    assignedTo: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    resolvedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

alertSchema.index({ status: 1, severity: 1, createdAt: -1 });

const Alert = mongoose.model('Alert', alertSchema);

export default Alert;
