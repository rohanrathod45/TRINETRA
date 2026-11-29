import mongoose from 'mongoose';

/**
 * AuditRecord Schema (Collection: auditrecords)
 * Stores tamper-evident hash-chain integrity metadata (Module 15) without duplicating sensitive payloads.
 */
const auditRecordSchema = new mongoose.Schema(
  {
    eventId: {
      type: String,
      required: [true, 'Event ID is required'],
      unique: true,
      trim: true,
    },
    entityType: {
      type: String,
      trim: true,
      default: 'Prediction',
    },
    evidenceHash: {
      type: String,
      required: [true, 'Evidence SHA-256 hash is required'],
      trim: true,
    },
    previousHash: {
      type: String,
      required: true,
      default: 'GENESIS',
      trim: true,
    },
    decisionId: {
      type: String,
      trim: true,
      default: null,
    },
    modelVersion: {
      type: String,
      trim: true,
      default: 'v0.1-prototype',
    },
    transactionId: {
      type: String,
      trim: true,
      default: null,
    },
    ledgerType: {
      type: String,
      enum: ['hash-chain-prototype', 'hyperledger-fabric'],
      default: 'hash-chain-prototype',
    },
    recordedAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

const AuditRecord = mongoose.model('AuditRecord', auditRecordSchema);

export default AuditRecord;
