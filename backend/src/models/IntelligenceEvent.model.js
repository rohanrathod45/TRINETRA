import mongoose from 'mongoose';

/**
 * IntelligenceEvent Schema (Collection: intelligenceevents)
 * Stores Mode A (external passive), Mode B (demo target), and feed collection events.
 */
const intelligenceEventSchema = new mongoose.Schema(
  {
    mode: {
      type: String,
      required: true,
      enum: ['A', 'B', 'FEED'],
    },
    target: {
      type: String,
      required: [true, 'Target identifier is required'],
      trim: true,
    },
    source: {
      type: String,
      required: [true, 'Event source is required'],
      trim: true,
    },
    status: {
      type: String,
      enum: ['pending', 'completed', 'failed'],
      default: 'completed',
    },
    rawSummary: {
      type: String,
      default: '',
    },
    extractedIndicators: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Indicator',
      },
    ],
    metadata: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    eventTimestamp: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

intelligenceEventSchema.index({ target: 1, eventTimestamp: -1 });

const IntelligenceEvent = mongoose.model('IntelligenceEvent', intelligenceEventSchema);

export default IntelligenceEvent;
