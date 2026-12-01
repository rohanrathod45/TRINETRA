import Indicator from '../models/Indicator.model.js';
import AppError from '../utils/AppError.js';
import { escapeRegex } from '../middleware/validate.middleware.js';
import { SUPPORTED_IOC_TYPES, validateIoc } from './iocExtractor.service.js';

export const listIndicators = async ({ type, severity, isMalicious, search, skip = 0, limit = 20 }) => {
  const filter = {};
  if (type) filter.type = type;
  if (severity) filter.severity = severity;
  if (isMalicious === 'true') filter.isMalicious = true;
  if (isMalicious === 'false') filter.isMalicious = false;
  if (search) {
    const pattern = new RegExp(escapeRegex(search.trim()), 'i');
    filter.$or = [{ value: pattern }, { normalizedValue: pattern }, { tags: pattern }];
  }

  const [items, total] = await Promise.all([
    Indicator.find(filter).sort({ lastSeen: -1, createdAt: -1 }).skip(skip).limit(limit).lean(),
    Indicator.countDocuments(filter),
  ]);

  return { items, total };
};

export const getIndicatorById = async (id) => {
  const indicator = await Indicator.findById(id)
    .populate('relatedThreats', 'title category severity source')
    .lean();

  if (!indicator) {
    throw new AppError(404, 'Indicator (IOC) not found.');
  }
  return indicator;
};

/**
 * Returns aggregated counts of stored indicators grouped by IOC type and malicious flag.
 */
export const getIndicatorStats = async () => {
  const [byTypeAgg, total, maliciousCount] = await Promise.all([
    Indicator.aggregate([{ $group: { _id: '$type', count: { $sum: 1 } } }]),
    Indicator.countDocuments(),
    Indicator.countDocuments({ isMalicious: true }),
  ]);

  const byType = {};
  for (const type of SUPPORTED_IOC_TYPES) {
    byType[type] = 0;
  }
  for (const row of byTypeAgg) {
    if (row._id && Object.hasOwn(byType, row._id)) {
      byType[row._id] = row.count;
    }
  }

  return { total, maliciousCount, byType };
};

/**
 * Validates, normalizes, and creates or merges an indicator without duplicates.
 */
export const upsertIndicator = async (payload) => {
  const validation = validateIoc(payload.value, payload.type);
  if (!validation.valid) {
    throw new AppError(400, validation.reason);
  }

  const normalizedValue = validation.normalizedValue;
  const existing = await Indicator.findOne({ normalizedValue, type: payload.type });

  if (existing) {
    const incomingSources = Array.isArray(payload.sources)
      ? payload.sources
      : payload.source
        ? [payload.source]
        : [];
    const incomingTags = Array.isArray(payload.tags) ? payload.tags : [];

    existing.sources = [...new Set([...existing.sources, ...incomingSources])];
    existing.tags = [...new Set([...existing.tags, ...incomingTags])];
    if (typeof payload.confidence === 'number') existing.confidence = Math.max(existing.confidence, payload.confidence);
    if (payload.severity) existing.severity = payload.severity;
    if (typeof payload.isMalicious === 'boolean') existing.isMalicious = existing.isMalicious || payload.isMalicious;
    existing.lastSeen = new Date();

    await existing.save();
    return { indicator: existing, created: false };
  }

  const sources = Array.isArray(payload.sources)
    ? payload.sources
    : payload.source
      ? [payload.source]
      : ['manual-entry'];

  const indicator = await Indicator.create({
    value: validation.value,
    normalizedValue,
    type: payload.type,
    confidence: typeof payload.confidence === 'number' ? payload.confidence : 50,
    severity: payload.severity || 'medium',
    sources,
    tags: Array.isArray(payload.tags) ? payload.tags : [],
    isMalicious: Boolean(payload.isMalicious),
  });

  return { indicator, created: true };
};
