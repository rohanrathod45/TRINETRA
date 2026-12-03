import mongoose from 'mongoose';

const factorSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    weight: { type: Number, default: 0 },
    contribution: { type: Number, default: 0 },
    reason: { type: String, default: '' },
  },
  { _id: false }
);

/**
 * Prediction Schema (Collection: predictions)
 * Stores AI Fusion risk assessments, confidence scores, factor explanations, and model versions.
 */
const predictionSchema = new mongoose.Schema(
  {
    target: {
      type: String,
      required: [true, 'Target is required'],
      trim: true,
    },
    mode: {
      type: String,
      enum: ['A', 'B'],
      default: 'A',
    },
    riskScore: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },
    riskLevel: {
      type: String,
      required: true,
      enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
    },
    confidence: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },
    mlCategory: {
      type: String,
      trim: true,
      default: 'Benign',
    },
    anomalyScore: {
      type: Number,
      default: 0,
    },
    factors: {
      type: [factorSchema],
      default: [],
    },
    correlatedEvents: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'IntelligenceEvent',
      },
    ],
    correlatedCampaigns: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Campaign',
      },
    ],
    relatedIndicators: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Indicator',
      },
    ],
    networkEvents: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'NetworkEvent',
      },
    ],
    alertTriggered: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Alert',
      default: null,
    },
    modelVersion: {
      type: String,
      trim: true,
      default: 'v0.1-prototype',
    },
    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

predictionSchema.index({ target: 1, createdAt: -1 });
predictionSchema.index({ riskLevel: 1, createdAt: -1 });

const Prediction = mongoose.model('Prediction', predictionSchema);

export default Prediction;
