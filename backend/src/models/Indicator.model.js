import mongoose from 'mongoose';

/**
 * Indicator Schema (Collection: indicators)
 * Stores extracted and normalized Indicators of Compromise (IOCs) without duplicates.
 */
const indicatorSchema = new mongoose.Schema(
  {
    value: {
      type: String,
      required: [true, 'Indicator value is required'],
      trim: true,
    },
    normalizedValue: {
      type: String,
      required: [true, 'Normalized value is required'],
      trim: true,
      lowercase: true,
    },
    type: {
      type: String,
      required: [true, 'Indicator type is required'],
      enum: ['ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'],
    },
    confidence: {
      type: Number,
      min: 0,
      max: 100,
      default: 50,
    },
    severity: {
      type: String,
      enum: ['low', 'medium', 'high', 'critical'],
      default: 'medium',
    },
    sources: {
      type: [String],
      default: [],
    },
    tags: {
      type: [String],
      default: [],
    },
    isMalicious: {
      type: Boolean,
      default: false,
    },
    firstSeen: {
      type: Date,
      default: Date.now,
    },
    lastSeen: {
      type: Date,
      default: Date.now,
    },
    relatedThreats: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Threat',
      },
    ],
  },
  {
    timestamps: true,
  }
);

// Prevent duplicate IOC records of the same normalized value and type
indicatorSchema.index({ normalizedValue: 1, type: 1 }, { unique: true });

const Indicator = mongoose.model('Indicator', indicatorSchema);

export default Indicator;
