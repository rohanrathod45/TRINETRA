import mongoose from 'mongoose';

/**
 * Threat Schema (Collection: threats)
 * Stores normalized threat records imported from public feeds and advisories.
 */
const threatSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      required: [true, 'Threat title is required'],
      trim: true,
    },
    description: {
      type: String,
      default: '',
    },
    category: {
      type: String,
      enum: [
        'malware',
        'phishing',
        'c2',
        'vulnerability',
        'ransomware',
        'botnet',
        'reconnaissance',
        'other',
      ],
      default: 'other',
    },
    severity: {
      type: String,
      enum: ['low', 'medium', 'high', 'critical'],
      default: 'medium',
    },
    source: {
      type: String,
      required: [true, 'Source identifier is required'],
      trim: true,
    },
    externalId: {
      type: String,
      trim: true,
      default: null,
    },
    stixType: {
      type: String,
      default: 'threat',
      trim: true,
    },
    tags: {
      type: [String],
      default: [],
    },
    firstSeen: {
      type: Date,
      default: Date.now,
    },
    lastSeen: {
      type: Date,
      default: Date.now,
    },
    rawMetadata: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
  },
  {
    timestamps: true,
  }
);

threatSchema.index({ source: 1, externalId: 1 }, { sparse: true });

const Threat = mongoose.model('Threat', threatSchema);

export default Threat;
