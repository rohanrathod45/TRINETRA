import mongoose from 'mongoose';
import Alert from '../models/Alert.model.js';
import Campaign from '../models/Campaign.model.js';
import Indicator from '../models/Indicator.model.js';
import NetworkEvent from '../models/NetworkEvent.model.js';
import Prediction from '../models/Prediction.model.js';
import Threat from '../models/Threat.model.js';
import { escapeRegex } from '../middleware/validate.middleware.js';

const createGraphBuilder = () => {
  const nodesMap = new Map();
  const edgesMap = new Map();

  const addNode = ({ id, nodeType, label, subtitle = '', severity = 'medium', layer = 2, data = {} }) => {
    if (!nodesMap.has(id)) {
      nodesMap.set(id, {
        id,
        nodeType,
        label: String(label || id),
        subtitle: String(subtitle || ''),
        severity: String(severity || 'medium').toLowerCase(),
        layer,
        data,
      });
    }
    return id;
  };

  const addEdge = ({ source, target, relationship, label, evidence = '' }) => {
    if (!nodesMap.has(source) || !nodesMap.has(target) || source === target) return;
    const edgeId = `${source}__${relationship}__${target}`;
    if (!edgesMap.has(edgeId)) {
      edgesMap.set(edgeId, {
        id: edgeId,
        source,
        target,
        relationship,
        label: label || relationship,
        evidence,
      });
    }
  };

  const finalizeLayout = () => {
    const byLayer = new Map();
    for (const node of nodesMap.values()) {
      if (!byLayer.has(node.layer)) byLayer.set(node.layer, []);
      byLayer.get(node.layer).push(node);
    }

    const positionedNodes = [];
    for (const [layer, items] of byLayer.entries()) {
      items.forEach((node, idx) => {
        positionedNodes.push({
          ...node,
          position: {
            x: layer * 310 + 40,
            y: idx * 120 + 40,
          },
        });
      });
    }

    const countsByType = {};
    for (const n of positionedNodes) {
      countsByType[n.nodeType] = (countsByType[n.nodeType] || 0) + 1;
    }

    return {
      nodes: positionedNodes,
      edges: [...edgesMap.values()],
      stats: {
        totalNodes: positionedNodes.length,
        totalEdges: edgesMap.size,
        countsByType,
      },
    };
  };

  return { addNode, addEdge, finalizeLayout, nodesMap };
};

/**
 * Builds an interactive threat intelligence node-and-edge graph across MongoDB collections.
 */
export const buildThreatGraph = async ({ campaignId = '', target = '', limit = 8 } = {}) => {
  const safeLimit = Math.max(1, Math.min(20, Number(limit) || 8));
  const targetClean = typeof target === 'string' && target.trim() ? target.trim().toLowerCase() : '';
  const targetRegex = targetClean ? new RegExp(escapeRegex(targetClean), 'i') : null;

  const campaignFilter = {};
  if (campaignId && mongoose.Types.ObjectId.isValid(campaignId)) {
    campaignFilter._id = campaignId;
  } else if (targetRegex) {
    campaignFilter.name = targetRegex;
  }

  let campaigns = await Campaign.find(campaignFilter)
    .sort({ correlationScore: -1, updatedAt: -1 })
    .limit(safeLimit)
    .populate('threatActor', 'name aliases mitreId motivation techniques source')
    .populate('indicators', 'value type severity confidence sources isMalicious firstSeen lastSeen')
    .populate('threats', 'title category severity source externalId firstSeen lastSeen')
    .populate(
      'networkEvents',
      'srcIp dstIp dstPort protocol anomalyScore isAnomaly predictedLabel classificationConfidence capturedAt'
    )
    .lean();

  // If target query matched an IOC or NetworkEvent rather than Campaign name, look up connected Campaigns
  if (targetRegex && campaigns.length === 0 && !campaignId) {
    const [matchedInds, matchedNet] = await Promise.all([
      Indicator.find({ normalizedValue: targetRegex }).select('_id').limit(10).lean(),
      NetworkEvent.find({ $or: [{ srcIp: targetRegex }, { dstIp: targetRegex }] }).select('_id').limit(10).lean(),
    ]);
    const indIds = matchedInds.map((i) => i._id);
    const netIds = matchedNet.map((n) => n._id);

    if (indIds.length || netIds.length) {
      campaigns = await Campaign.find({
        $or: [
          ...(indIds.length ? [{ indicators: { $in: indIds } }] : []),
          ...(netIds.length ? [{ networkEvents: { $in: netIds } }] : []),
        ],
      })
        .sort({ correlationScore: -1 })
        .limit(safeLimit)
        .populate('threatActor', 'name aliases mitreId motivation techniques source')
        .populate('indicators', 'value type severity confidence sources isMalicious firstSeen lastSeen')
        .populate('threats', 'title category severity source externalId firstSeen lastSeen')
        .populate(
          'networkEvents',
          'srcIp dstIp dstPort protocol anomalyScore isAnomaly predictedLabel classificationConfidence capturedAt'
        )
        .lean();
    }
  }

  const predFilter = targetRegex ? { target: targetRegex } : {};
  const alertFilter = targetRegex ? { $or: [{ target: targetRegex }, { title: targetRegex }] } : {};

  const [predictions, alerts] = await Promise.all([
    Prediction.find(predFilter)
      .sort({ riskScore: -1, createdAt: -1 })
      .limit(12)
      .populate('relatedIndicators', 'value type severity sources firstSeen lastSeen')
      .populate('correlatedCampaigns', '_id name')
      .lean(),
    Alert.find(alertFilter)
      .sort({ riskScore: -1, createdAt: -1 })
      .limit(12)
      .populate('indicators', 'value type severity')
      .lean(),
  ]);

  const builder = createGraphBuilder();

  // Fallback helper if no correlated campaigns exist yet: populate top indicators/threats
  if (campaigns.length === 0 && predictions.length === 0 && alerts.length === 0 && !targetClean) {
    const [topIndicators, topThreats] = await Promise.all([
      Indicator.find({ relatedThreats: { $exists: true, $ne: [] } })
        .sort({ confidence: -1 })
        .limit(8)
        .populate('relatedThreats', 'title category severity source externalId firstSeen')
        .lean(),
      Threat.find().sort({ severity: -1, createdAt: -1 }).limit(6).lean(),
    ]);

    for (const ind of topIndicators) {
      const indNodeId = `indicator:${ind._id}`;
      builder.addNode({
        id: indNodeId,
        nodeType: 'indicator',
        label: ind.value,
        subtitle: `${ind.type.toUpperCase()} · ${(ind.sources || []).join(', ')}`,
        severity: ind.severity,
        layer: 2,
        data: ind,
      });
      for (const th of (ind.relatedThreats || []).slice(0, 3)) {
        const thNodeId = `threat:${th._id}`;
        builder.addNode({
          id: thNodeId,
          nodeType: 'threat',
          label: th.externalId || th.title.slice(0, 40),
          subtitle: `${th.source} · ${th.category}`,
          severity: th.severity,
          layer: 1,
          data: th,
        });
        builder.addEdge({
          source: indNodeId,
          target: thNodeId,
          relationship: 'LINKED_TO_THREAT',
          label: 'observed in',
          evidence: `IOC '${ind.value}' referenced in ${th.source} threat record`,
        });
      }
    }

    for (const th of topThreats) {
      builder.addNode({
        id: `threat:${th._id}`,
        nodeType: 'threat',
        label: th.externalId || th.title.slice(0, 40),
        subtitle: `${th.source} · ${th.category}`,
        severity: th.severity,
        layer: 1,
        data: th,
      });
    }
  }

  // 1. Campaigns → ThreatActor, Indicators, Threats, NetworkEvents
  for (const camp of campaigns) {
    const campNodeId = `campaign:${camp._id}`;
    builder.addNode({
      id: campNodeId,
      nodeType: 'campaign',
      label: camp.name,
      subtitle: `Correlation ${camp.correlationScore ?? 0}/100 · ${(camp.correlationTypes || []).join(', ')}`,
      severity: camp.correlationScore >= 80 ? 'critical' : camp.correlationScore >= 60 ? 'high' : 'medium',
      layer: 1,
      data: {
        name: camp.name,
        description: camp.description,
        correlationScore: camp.correlationScore,
        correlationTypes: camp.correlationTypes,
        mitreTechniques: camp.mitreTechniques,
        evidence: camp.evidence,
        startDate: camp.startDate,
        endDate: camp.endDate,
      },
    });

    if (camp.threatActor) {
      const actor = camp.threatActor;
      const actorNodeId = `actor:${actor._id}`;
      builder.addNode({
        id: actorNodeId,
        nodeType: 'actor',
        label: actor.name,
        subtitle: actor.mitreId ? `MITRE ${actor.mitreId}` : actor.source || 'Threat Actor',
        severity: 'high',
        layer: 0,
        data: actor,
      });
      builder.addEdge({
        source: actorNodeId,
        target: campNodeId,
        relationship: 'ATTRIBUTED_TO',
        label: 'attributed',
        evidence: `MITRE technique overlap with campaign ${camp.name}`,
      });
    }

    const campEvidenceText = (camp.evidence || [])
      .slice(0, 2)
      .map((e) => e.summary)
      .join(' | ');

    for (const ind of (camp.indicators || []).slice(0, 8)) {
      const indNodeId = `indicator:${ind._id}`;
      builder.addNode({
        id: indNodeId,
        nodeType: 'indicator',
        label: ind.value,
        subtitle: `${ind.type?.toUpperCase()} · ${(ind.sources || []).join(', ')}`,
        severity: ind.severity,
        layer: 2,
        data: ind,
      });
      builder.addEdge({
        source: campNodeId,
        target: indNodeId,
        relationship: 'CORRELATES_IOC',
        label: 'IOC link',
        evidence: campEvidenceText || `Correlated IOC '${ind.value}'`,
      });
    }

    for (const th of (camp.threats || []).slice(0, 6)) {
      const thNodeId = `threat:${th._id}`;
      builder.addNode({
        id: thNodeId,
        nodeType: 'threat',
        label: th.externalId || th.title.slice(0, 42),
        subtitle: `${th.source} · ${th.category}`,
        severity: th.severity,
        layer: 2,
        data: th,
      });
      builder.addEdge({
        source: campNodeId,
        target: thNodeId,
        relationship: 'CORRELATES_THREAT',
        label: 'advisory',
        evidence: campEvidenceText || `Threat record '${th.title}' correlated with campaign`,
      });
    }

    for (const ev of (camp.networkEvents || []).slice(0, 6)) {
      const netNodeId = `network:${ev._id}`;
      builder.addNode({
        id: netNodeId,
        nodeType: 'network',
        label: `${ev.srcIp || '0.0.0.0'} → ${ev.dstIp || '0.0.0.0'}`,
        subtitle: `${ev.predictedLabel} (${Math.round((ev.anomalyScore || 0) * 100)}%)`,
        severity: ev.isAnomaly ? 'high' : 'low',
        layer: 2,
        data: ev,
      });
      builder.addEdge({
        source: campNodeId,
        target: netNodeId,
        relationship: 'CORRELATES_FLOW',
        label: ev.predictedLabel || 'flow',
        evidence: campEvidenceText || `Flow (${ev.protocol}:${ev.dstPort}) correlated in ${camp.name}`,
      });

      // Entity cross-link if indicator shares IP
      for (const ind of camp.indicators || []) {
        if (
          ind.type === 'ipv4' &&
          (ind.value === ev.srcIp || ind.value === ev.dstIp)
        ) {
          builder.addEdge({
            source: netNodeId,
            target: `indicator:${ind._id}`,
            relationship: 'OBSERVED_IN_TRAFFIC',
            label: 'IP match',
            evidence: `Network flow endpoint matched stored malicious IOC '${ind.value}'`,
          });
        }
      }
    }
  }

  // 2. Fusion Predictions → Campaigns / Indicators / NetworkEvents
  for (const pred of predictions) {
    const predNodeId = `prediction:${pred._id}`;
    builder.addNode({
      id: predNodeId,
      nodeType: 'prediction',
      label: `Risk ${pred.riskScore}/100 · ${pred.target}`,
      subtitle: `${pred.riskLevel} · Conf ${pred.confidence}% · ${pred.mlCategory}`,
      severity: String(pred.riskLevel || 'LOW').toLowerCase(),
      layer: 3,
      data: pred,
    });

    for (const c of pred.correlatedCampaigns || []) {
      const campNodeId = `campaign:${c._id || c}`;
      if (builder.nodesMap.has(campNodeId)) {
        builder.addEdge({
          source: campNodeId,
          target: predNodeId,
          relationship: 'RISK_ASSESSED_FOR',
          label: `${pred.riskScore}/100`,
          evidence: `AI Fusion scored '${pred.target}' using campaign correlation`,
        });
      }
    }

    for (const ind of pred.relatedIndicators || []) {
      const indNodeId = `indicator:${ind._id}`;
      builder.addNode({
        id: indNodeId,
        nodeType: 'indicator',
        label: ind.value,
        subtitle: `${ind.type?.toUpperCase()} · ${(ind.sources || []).join(', ')}`,
        severity: ind.severity,
        layer: 2,
        data: ind,
      });
      builder.addEdge({
        source: indNodeId,
        target: predNodeId,
        relationship: 'RISK_ASSESSED_FOR',
        label: 'IOC input',
        evidence: `IOC '${ind.value}' contributed to fusion score ${pred.riskScore}/100`,
      });
    }

    for (const netId of (pred.networkEvents || []).slice(0, 4)) {
      const idStr = `network:${netId._id || netId}`;
      if (builder.nodesMap.has(idStr)) {
        builder.addEdge({
          source: idStr,
          target: predNodeId,
          relationship: 'RISK_ASSESSED_FOR',
          label: 'ML telemetry',
          evidence: `Network ML score integrated into prediction for '${pred.target}'`,
        });
      }
    }
  }

  // 3. Alerts → Predictions / Indicators
  for (const alert of alerts) {
    const alertNodeId = `alert:${alert._id}`;
    builder.addNode({
      id: alertNodeId,
      nodeType: 'alert',
      label: alert.title,
      subtitle: `${alert.severity?.toUpperCase()} · Status: ${alert.status}`,
      severity: alert.severity,
      layer: 4,
      data: alert,
    });

    if (alert.prediction) {
      const predNodeId = `prediction:${alert.prediction}`;
      if (builder.nodesMap.has(predNodeId)) {
        builder.addEdge({
          source: predNodeId,
          target: alertNodeId,
          relationship: 'TRIGGERED_ALERT',
          label: 'triggered',
          evidence: `Threshold (${alert.riskScore}/100) triggered ${alert.severity} alert`,
        });
      }
    }

    for (const ind of (alert.indicators || []).slice(0, 4)) {
      const indNodeId = `indicator:${ind._id}`;
      if (builder.nodesMap.has(indNodeId)) {
        builder.addEdge({
          source: indNodeId,
          target: alertNodeId,
          relationship: 'ALERT_ON_IOC',
          label: 'alert IOC',
          evidence: `Alert flagged involving indicator '${ind.value}'`,
        });
      }
    }
  }

  const campaignOptions = await Campaign.find()
    .sort({ correlationScore: -1, updatedAt: -1 })
    .limit(25)
    .select('name correlationScore')
    .lean();

  return {
    ...builder.finalizeLayout(),
    campaignOptions,
  };
};
