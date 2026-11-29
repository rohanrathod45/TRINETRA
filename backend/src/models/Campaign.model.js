import mongoose from 'mongoose';

/**
 * Campaign Schema (Collection: campaigns)
 * Links coordinated threats, IOCs, and threat actors into trackable campaigns.
 */
const campaignSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Campaign name is required'],
      unique: true,
      trim: true,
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

const Campaign = mongoose.model('Campaign', campaignSchema);

export default Campaign;
