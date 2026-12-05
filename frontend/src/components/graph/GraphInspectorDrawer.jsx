import { Activity, Bell, Brain, GitBranch, Network, SearchCode, ShieldAlert, UserX } from 'lucide-react';
import { EmptyState, SeverityBadge } from '../common/StatusStates.jsx';

const NODE_ICONS = {
  actor: UserX,
  campaign: Network,
  threat: ShieldAlert,
  indicator: SearchCode,
  network: Activity,
  prediction: Brain,
  alert: Bell,
};

const NODE_TYPE_LABELS = {
  actor: 'Threat Actor',
  campaign: 'Correlated Campaign',
  threat: 'Threat / Vulnerability',
  indicator: 'Indicator (IOC)',
  network: 'Network Flow',
  prediction: 'AI Fusion Prediction',
  alert: 'Security Alert',
};

const GraphInspectorDrawer = ({ selectedNode, selectedEdge }) => {
  if (!selectedNode && !selectedEdge) {
    return (
      <EmptyState
        icon={GitBranch}
        title="Click any node or edge"
        description="Inspect supporting intelligence feeds, timestamps, correlation evidence, ML risk factors, or alert details directly from the graph."
      />
    );
  }

  if (selectedEdge) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <span className="rounded-full border border-cyan-500/35 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-mono text-cyan-300">
            {selectedEdge.relationship || 'RELATIONSHIP'}
          </span>
          <span className="text-[11px] text-slate-400">Evidence Edge</span>
        </div>

        <div className="space-y-1 text-xs">
          <p className="text-slate-400">
            Edge Label: <strong className="text-slate-100">{selectedEdge.label}</strong>
          </p>
          <p className="text-slate-400 font-mono text-[11px]">
            {selectedEdge.source} → {selectedEdge.target}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-200 leading-relaxed">
          <p className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">Supporting Evidence</p>
          {selectedEdge.evidence || 'Direct foreign-key entity reference stored in MongoDB.'}
        </div>
      </div>
    );
  }

  const meta = selectedNode.meta || {};
  const Icon = NODE_ICONS[selectedNode.nodeType] || GitBranch;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="border-b border-slate-800 pb-3 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
            <Icon className="h-3.5 w-3.5" />
            {NODE_TYPE_LABELS[selectedNode.nodeType] || selectedNode.nodeType}
          </span>
          <SeverityBadge value={selectedNode.severity || 'medium'} />
        </div>

        <h3 className="text-sm font-bold text-slate-100 break-words">{selectedNode.label}</h3>
        {selectedNode.subtitle && <p className="text-xs text-slate-400">{selectedNode.subtitle}</p>}
      </div>

      {/* Type-specific structured fields */}
      <div className="space-y-2.5 text-xs">
        {meta.description && (
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-slate-300 leading-relaxed">
            {meta.description}
          </div>
        )}

        {Array.isArray(meta.sources) && meta.sources.length > 0 && (
          <div className="flex flex-wrap gap-1.5 items-center">
            <span className="text-[11px] text-slate-400">Sources:</span>
            {meta.sources.map((src) => (
              <span
                key={src}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-cyan-300"
              >
                {src}
              </span>
            ))}
          </div>
        )}

        {meta.source && (
          <p className="text-slate-400">
            Source Feed: <strong className="text-slate-200">{meta.source}</strong>
          </p>
        )}

        {Array.isArray(meta.mitreTechniques) && meta.mitreTechniques.length > 0 && (
          <div className="flex flex-wrap gap-1.5 items-center">
            <span className="text-[11px] text-slate-400">MITRE ATT&amp;CK:</span>
            {meta.mitreTechniques.map((tech) => (
              <span
                key={tech}
                className="rounded border border-fuchsia-500/30 bg-fuchsia-500/10 px-2 py-0.5 text-[11px] font-mono text-fuchsia-300"
              >
                {tech}
              </span>
            ))}
          </div>
        )}

        {Array.isArray(meta.evidence) && meta.evidence.length > 0 && (
          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Evidence ({meta.evidence.length})
            </p>
            <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
              {meta.evidence.map((ev, i) => (
                <div
                  key={i}
                  className="rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-[11px] text-slate-300"
                >
                  {typeof ev === 'string' ? ev : ev.summary}
                </div>
              ))}
            </div>
          </div>
        )}

        {Array.isArray(meta.factors) && meta.factors.length > 0 && (
          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Fusion Factors
            </p>
            <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
              {meta.factors.map((f, i) => (
                <div
                  key={i}
                  className="rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-[11px] text-slate-300"
                >
                  <strong className="text-cyan-300">{f.name}</strong> (+{f.contribution}): {f.reason}
                </div>
              ))}
            </div>
          </div>
        )}

        {(meta.firstSeen || meta.capturedAt || meta.createdAt || meta.lastSeen) && (
          <div className="border-t border-slate-800 pt-2.5 text-[11px] text-slate-400 space-y-1">
            {meta.firstSeen && <p>First Seen: {new Date(meta.firstSeen).toLocaleString()}</p>}
            {meta.lastSeen && <p>Last Seen: {new Date(meta.lastSeen).toLocaleString()}</p>}
            {meta.capturedAt && <p>Captured: {new Date(meta.capturedAt).toLocaleString()}</p>}
            {meta.createdAt && <p>Created: {new Date(meta.createdAt).toLocaleString()}</p>}
          </div>
        )}
      </div>
    </div>
  );
};

export default GraphInspectorDrawer;
