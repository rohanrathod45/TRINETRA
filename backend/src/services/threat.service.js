import Threat from '../models/Threat.model.js';
import AppError from '../utils/AppError.js';
import { escapeRegex } from '../middleware/validate.middleware.js';

export const listThreats = async ({ category, severity, source, search, skip = 0, limit = 20 }) => {
  const filter = {};
  if (category) filter.category = category;
  if (severity) filter.severity = severity;
  if (source) filter.source = source.trim();
  if (search) {
    const pattern = new RegExp(escapeRegex(search.trim()), 'i');
    filter.$or = [{ title: pattern }, { description: pattern }, { externalId: pattern }];
  }

  const [items, total] = await Promise.all([
    Threat.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
    Threat.countDocuments(filter),
  ]);

  return { items, total };
};

export const getThreatById = async (id) => {
  const threat = await Threat.findById(id).lean();
  if (!threat) {
    throw new AppError(404, 'Threat record not found.');
  }
  return threat;
};

export const createThreat = async (payload) => {
  const threat = await Threat.create({
    title: payload.title,
    description: payload.description || '',
    category: payload.category || 'other',
    severity: payload.severity || 'medium',
    source: payload.source,
    externalId: payload.externalId || null,
    stixType: payload.stixType || 'threat',
    tags: Array.isArray(payload.tags) ? payload.tags : [],
    firstSeen: payload.firstSeen || new Date(),
    lastSeen: payload.lastSeen || new Date(),
  });

  return threat;
};

export const deleteThreatById = async (id) => {
  const deleted = await Threat.findByIdAndDelete(id);
  if (!deleted) {
    throw new AppError(404, 'Threat record not found.');
  }
  return deleted;
};
