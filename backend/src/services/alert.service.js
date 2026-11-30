import Alert from '../models/Alert.model.js';
import AppError from '../utils/AppError.js';

const VALID_ALERT_STATUSES = ['open', 'investigating', 'resolved', 'false_positive'];

export const listAlerts = async ({ status, severity, skip = 0, limit = 20 }) => {
  const filter = {};
  if (status) filter.status = status;
  if (severity) filter.severity = severity;

  const [items, total] = await Promise.all([
    Alert.find(filter)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .populate('indicators', 'value type severity')
      .lean(),
    Alert.countDocuments(filter),
  ]);

  return { items, total };
};

export const getAlertById = async (id) => {
  const alert = await Alert.findById(id)
    .populate('indicators', 'value type severity confidence sources')
    .populate('prediction', 'target riskScore riskLevel confidence mlCategory modelVersion')
    .populate('assignedTo', 'name email role')
    .lean();

  if (!alert) {
    throw new AppError(404, 'Alert not found.');
  }
  return alert;
};

export const createAlert = async (payload) => {
  const alert = await Alert.create({
    title: payload.title,
    description: payload.description || '',
    severity: payload.severity,
    confidence: typeof payload.confidence === 'number' ? payload.confidence : 50,
    riskScore: typeof payload.riskScore === 'number' ? payload.riskScore : 0,
    status: 'open',
    target: payload.target || '',
    indicators: Array.isArray(payload.indicators) ? payload.indicators : [],
    prediction: payload.prediction || null,
    evidence: Array.isArray(payload.evidence) ? payload.evidence : [],
    assignedTo: payload.assignedTo || null,
  });

  return alert;
};

export const updateAlertStatus = async (id, { status, assignedTo }) => {
  if (!VALID_ALERT_STATUSES.includes(status)) {
    throw new AppError(400, `Invalid status. Allowed values: ${VALID_ALERT_STATUSES.join(', ')}`);
  }

  const alert = await Alert.findById(id);
  if (!alert) {
    throw new AppError(404, 'Alert not found.');
  }

  alert.status = status;
  if (assignedTo !== undefined) {
    alert.assignedTo = assignedTo;
  }
  alert.resolvedAt = status === 'resolved' || status === 'false_positive' ? new Date() : null;

  await alert.save();
  return alert;
};
