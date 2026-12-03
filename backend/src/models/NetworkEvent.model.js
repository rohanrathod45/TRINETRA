import mongoose from 'mongoose';

/**
 * NetworkEvent Schema (Collection: networkevents)
 * Stores network flow features from research datasets or Mode B demo telemetry for AI/ML analysis.
 */
const networkEventSchema = new mongoose.Schema(
  {
    srcIp: {
      type: String,
      trim: true,
      default: null,
    },
    dstIp: {
      type: String,
      trim: true,
      default: null,
    },
    dstPort: {
      type: Number,
      min: 0,
      max: 65535,
      default: 0,
    },
    protocol: {
      type: String,
      enum: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'OTHER'],
      default: 'TCP',
    },
    connectionCount: {
      type: Number,
      min: 0,
      default: 1,
    },
    bytesSent: {
      type: Number,
      min: 0,
      default: 0,
    },
    bytesReceived: {
      type: Number,
      min: 0,
      default: 0,
    },
    uniqueDestinations: {
      type: Number,
      min: 0,
      default: 1,
    },
    failedConnections: {
      type: Number,
      min: 0,
      default: 0,
    },
    connectionDuration: {
      type: Number,
      min: 0,
      default: 0,
    },
    requestFrequency: {
      type: Number,
      min: 0,
      default: 0,
    },
    datasetSource: {
      type: String,
      trim: true,
      default: 'demo-telemetry',
    },
    isSimulated: {
      type: Boolean,
      default: true,
    },
    anomalyScore: {
      type: Number,
      default: null,
    },
    isAnomaly: {
      type: Boolean,
      default: false,
    },
    predictedLabel: {
      type: String,
      trim: true,
      default: 'Benign',
    },
    classificationConfidence: {
      type: Number,
      default: null,
    },
    classProbabilities: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    classifierVersion: {
      type: String,
      trim: true,
      default: null,
    },
    relatedIndicators: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Indicator',
      },
    ],
    capturedAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

networkEventSchema.index({ capturedAt: -1, isAnomaly: 1 });
networkEventSchema.index({ predictedLabel: 1, capturedAt: -1 });

const NetworkEvent = mongoose.model('NetworkEvent', networkEventSchema);

export default NetworkEvent;
