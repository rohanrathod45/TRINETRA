import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GitBranch, RefreshCw, Search } from 'lucide-react';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState } from '../components/common/StatusStates.jsx';
import GraphInspectorDrawer from '../components/graph/GraphInspectorDrawer.jsx';
import { extractApiError } from '../services/api.js';
import { fetchThreatGraph } from '../services/core.service.js';

const NODE_COLORS = {
  actor: { border: '#f43f5e', bg: '#4c0519', tag: 'Actor' },
  campaign: { border: '#d946ef', bg: '#4a044e', tag: 'Campaign' },
  threat: { border: '#f59e0b', bg: '#451a03', tag: 'Threat' },
  indicator: { border: '#06b6d4', bg: '#083344', tag: 'IOC' },
  network: { border: '#38bdf8', bg: '#0c4a6e', tag: 'Flow' },
  prediction: { border: '#10b981', bg: '#064e3b', tag: 'Fusion Risk' },
  alert: { border: '#ef4444', bg: '#450a0a', tag: 'Alert' },
};

const ALL_NODE_TYPES = Object.keys(NODE_COLORS);

const toFlowNodes = (rawNodes, visibleTypes) =>
  rawNodes
    .filter((n) => visibleTypes.includes(n.nodeType))
    .map((n) => {
      const style = NODE_COLORS[n.nodeType] || NODE_COLORS.indicator;
      return {
        id: n.id,
        position: n.position,
        data: {
          label: (
            <div className="text-left">
              <div className="text-[10px] font-bold uppercase tracking-wider opacity-85">
                {style.tag}
              </div>
              <div className="text-xs font-semibold text-slate-50 truncate max-w-[210px]">
                {n.label}
              </div>
              {n.subtitle && (
                <div className="text-[10px] text-slate-300 truncate max-w-[210px] mt-0.5">
                  {n.subtitle}
                </div>
              )}
            </div>
          ),
          rawNode: n,
        },
        style: {
          background: style.bg,
          border: `1.5px solid ${style.border}`,
          borderRadius: '10px',
          padding: '8px 12px',
          color: '#f8fafc',
          width: 240,
          boxShadow: '0 4px 12px rgba(0, 0, 0, 0.35)',
        },
      };
    });

const toFlowEdges = (rawEdges, visibleNodeIds) =>
  rawEdges
    .filter((e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target))
    .map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      animated: e.relationship === 'TRIGGERED_ALERT' || e.relationship === 'OBSERVED_IN_TRAFFIC',
      markerEnd: { type: MarkerType.ArrowClosed, color: '#38bdf8' },
      style: { stroke: '#475569', strokeWidth: 1.6 },
      labelStyle: { fill: '#cbd5e1', fontSize: 10, fontWeight: 500 },
      labelBgStyle: { fill: '#0f172a', fillOpacity: 0.85 },
      data: e,
    }));

const ThreatGraphPage = () => {
  const [searchParams] = useSearchParams();
  const [targetInput, setTargetInput] = useState(searchParams.get('target') || '');
  const [appliedTarget, setAppliedTarget] = useState(searchParams.get('target') || '');
  const [campaignId, setCampaignId] = useState(searchParams.get('campaignId') || '');

  const [graphPayload, setGraphPayload] = useState(null);
  const [visibleTypes, setVisibleTypes] = useState(ALL_NODE_TYPES);
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);

  const [selectedNode, setSelectedNode] = useState(null);
  const [selectedEdge, setSelectedEdge] = useState(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { limit: 8 };
      if (campaignId) params.campaignId = campaignId;
      if (appliedTarget) params.target = appliedTarget;
      const data = await fetchThreatGraph(params);
      setGraphPayload(data);
      setSelectedNode(null);
      setSelectedEdge(null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load Threat Intelligence Graph.'));
    } finally {
      setLoading(false);
    }
  }, [campaignId, appliedTarget]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    if (!graphPayload) return;
    const flowNodes = toFlowNodes(graphPayload.nodes || [], visibleTypes);
    const idSet = new Set(flowNodes.map((n) => n.id));
    const flowEdges = toFlowEdges(graphPayload.edges || [], idSet);
    setNodes(flowNodes);
    setEdges(flowEdges);
  }, [graphPayload, visibleTypes, setNodes, setEdges]);

  const toggleNodeType = (type) => {
    setVisibleTypes((prev) =>
      prev.includes(type) ? prev.filter((t) => t !== type) : [...prev, type]
    );
  };

  const stats = graphPayload?.stats || { totalNodes: 0, totalEdges: 0, countsByType: {} };
  const legendItems = useMemo(
    () =>
      ALL_NODE_TYPES.map((key) => ({
        key,
        ...NODE_COLORS[key],
        count: stats.countsByType?.[key] || 0,
      })),
    [stats.countsByType]
  );

  if (loading && !graphPayload) {
    return (
      <LoadingState
        title="Building Threat Intelligence Graph..."
        message="Querying correlated campaigns, IOCs, threats, flows, fusion predictions, and alerts."
      />
    );
  }

  if (error && !graphPayload) {
    return <ErrorState title="Threat Graph Error" message={error} onRetry={loadGraph} />;
  }

  return (
    <div className="space-y-6">
      {/* Header & Focus Controls */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <GitBranch className="h-3.5 w-3.5" />
            Module 14 · Interactive Threat Intelligence Graph
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Threat Relationship &amp; Attack Path Explorer
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Trace evidence-backed paths across Threat Actors, Campaigns, Vulnerabilities, IOCs, Network Flows, Predictions, and Alerts.
          </p>
        </div>

        <button
          type="button"
          onClick={loadGraph}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Graph
        </button>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          title="Visible Graph Nodes"
          value={nodes.length}
          subtitle={`${stats.totalNodes} loaded from Atlas`}
          icon={GitBranch}
          accent="cyan"
        />
        <StatCard
          title="Evidence Edges"
          value={edges.length}
          subtitle="Verified entity & correlation links"
          accent="emerald"
        />
        <StatCard
          title="Campaign Scope"
          value={campaignId ? 'Focused Campaign' : appliedTarget ? `Target: ${appliedTarget}` : 'Global Top Incidents'}
          subtitle={`${(graphPayload?.campaignOptions || []).length} correlated campaign(s) available`}
          accent="amber"
        />
      </div>

      {/* Filter Bar */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setAppliedTarget(targetInput.trim());
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <div className="relative">
              <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2.5" />
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="Focus target (IP, CVE, domain)..."
                className="rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none w-56"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
            >
              Filter
            </button>
            {(appliedTarget || campaignId) && (
              <button
                type="button"
                onClick={() => {
                  setTargetInput('');
                  setAppliedTarget('');
                  setCampaignId('');
                }}
                className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-500 cursor-pointer"
              >
                Reset
              </button>
            )}
          </form>

          <select
            value={campaignId}
            onChange={(e) => setCampaignId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none max-w-xs"
          >
            <option value="">All Top Correlated Campaigns</option>
            {(graphPayload?.campaignOptions || []).map((c) => (
              <option key={c._id} value={c._id}>
                {c.name} ({c.correlationScore}/100)
              </option>
            ))}
          </select>
        </div>

        {/* Entity Layer Toggle Pills */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-medium text-slate-400 mr-1">Entity Layers:</span>
          {legendItems.map((item) => {
            const active = visibleTypes.includes(item.key);
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => toggleNodeType(item.key)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition-opacity cursor-pointer ${
                  active ? 'opacity-100' : 'opacity-40'
                }`}
                style={{
                  borderColor: item.border,
                  backgroundColor: active ? item.bg : '#020617',
                  color: '#f8fafc',
                }}
              >
                <span>{item.tag}</span>
                <span className="font-mono opacity-80">({item.count})</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Graph Canvas + Node/Edge Inspector */}
      {nodes.length === 0 ? (
        <EmptyState
          icon={GitBranch}
          title="No relationship graph nodes found for this filter"
          description="Run Module 12 Threat Correlation or Module 13 AI Fusion first, or reset your target/campaign filters to explore live intelligence."
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-8 h-[560px] rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={(_, node) => {
                const raw = node.data?.rawNode;
                setSelectedEdge(null);
                setSelectedNode(
                  raw
                    ? {
                        nodeType: raw.nodeType,
                        label: raw.label,
                        subtitle: raw.subtitle,
                        severity: raw.severity,
                        meta: raw.data,
                      }
                    : null
                );
              }}
              onEdgeClick={(_, edge) => {
                setSelectedNode(null);
                setSelectedEdge(edge.data || { label: edge.label, source: edge.source, target: edge.target });
              }}
              fitView
              colorMode="dark"
            >
              <Background color="#1e293b" gap={20} />
              <Controls />
              <MiniMap
                nodeColor={(n) => NODE_COLORS[n.data?.rawNode?.nodeType]?.border || '#38bdf8'}
                style={{ backgroundColor: '#020617', border: '1px solid #1e293b' }}
              />
            </ReactFlow>
          </div>

          <div className="lg:col-span-4">
            <GraphInspectorDrawer selectedNode={selectedNode} selectedEdge={selectedEdge} />
          </div>
        </div>
      )}
    </div>
  );
};

export default ThreatGraphPage;
