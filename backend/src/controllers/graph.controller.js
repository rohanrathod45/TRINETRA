import { buildThreatGraph } from '../services/graph.service.js';
import { sendSuccess } from '../utils/apiResponse.js';

export const getThreatGraph = async (req, res, next) => {
  try {
    const { campaignId, target, limit } = req.query;
    const graph = await buildThreatGraph({ campaignId, target, limit });

    return sendSuccess(res, {
      message: `Threat intelligence graph generated (${graph.stats.totalNodes} nodes, ${graph.stats.totalEdges} edges)`,
      data: graph,
    });
  } catch (error) {
    return next(error);
  }
};
