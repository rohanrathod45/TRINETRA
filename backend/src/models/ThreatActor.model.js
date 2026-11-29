import mongoose from 'mongoose';

/**
 * ThreatActor Schema (Collection: threatactors)
 * Stores known adversary profiles and MITRE ATT&CK groups/techniques.
 */
const threatActorSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Threat actor name is required'],
      unique: true,
      trim: true,
    },
    aliases: {
      type: [String],
      default: [],
    },
    mitreId: {
      type: String,
      trim: true,
      default: null,
    },
    motivation: {
      type: String,
      trim: true,
      default: 'unknown',
    },
    techniques: {
      type: [String],
      default: [],
    },
    description: {
      type: String,
      default: '',
    },
    source: {
      type: String,
      trim: true,
      default: 'MITRE ATT&CK',
    },
    stixType: {
      type: String,
      default: 'threat-actor',
      trim: true,
    },
  },
  {
    timestamps: true,
  }
);

const ThreatActor = mongoose.model('ThreatActor', threatActorSchema);

export default ThreatActor;
