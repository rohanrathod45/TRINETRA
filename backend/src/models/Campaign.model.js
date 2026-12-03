import mongoose from 'mongoose';

/**
 * Campaign Schema (Collection: campaigns)
 * Links coordinated threats, IOCs, and threat actors into trackable campaigns.
 */
const evidenceSchema = new mongoose.Schema(
  {
    correlationType: {
      type: String,
      enum: ['entity', 'multi-source', 'temporal', 'behavioral'],
      required: true,
    },
    summary: {
      type: String,
      required: true,
      trim: true,
    },
    weight: {
      type: Number,
      default: 20,
    },
    details: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
  },
  { _id: false }
);

const campaignSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Campaign name is required'],
      unique: true,
      trim: true,
    },
    correlationKey: {
      type: String,
      trim: true,
      default: null,
    },
    description: {
      type: String,
      default: '',
    },
    threatActor: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ThreatActor',
      default: null,
    },
    indicators: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Indicator',
      },
    ],
    threats: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Threat',
      },
    ],
    networkEvents: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'NetworkEvent',
      },
    ],
    intelligenceEvents: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'IntelligenceEvent',
      },
    ],
    correlationScore: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },
    correlationTypes: {
      type: [String],
      enum: ['entity', 'multi-source', 'temporal', 'behavioral'],
      default: [],
    },
    mitreTechniques: {
      type: [String],
      default: [],
    },
    evidence: {
      type: [evidenceSchema],
      default: [],
    },
    source: {
      type: String,
      trim: true,
      default: 'internal-correlation',
    },
    status: {
      type: String,
      enum: ['active', 'dormant', 'mitigated', 'unknown'],
      default: 'unknown',
    },
    startDate: {
      type: Date,
      default: null,
    },
    endDate: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

campaignSchema.index({ correlationKey: 1 }, { unique: true, sparse: true });
campaignSchema.index({ correlationScore: -1, updatedAt: -1 });

const Campaign = mongoose.model('Campaign', campaignSchema);

export default Campaign;
