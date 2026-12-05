import { Link } from 'react-router-dom';
import { Bell, Brain, FileText, GitBranch, SearchCode } from 'lucide-react';
import { EmptyState, LoadingState, SeverityBadge } from '../common/StatusStates.jsx';

const AlertDetailPanel = ({ alert, loading, onStatusChange }) => {
  if (loading) {
    return (
      <LoadingState
        title="Loading Alert Investigation Details..."
        message="Fetching linked Fusion prediction, indicators, and evidence."
      />
    );
  }

  if (!alert) {
    return (
      <EmptyState
        icon={Bell}
        title="Select an alert to investigate"
        description="Click any alert card on the left to inspect evidence bullets, linked AI Fusion score, matched IOCs, and investigation status controls."
      />
    );
  }

  const targetQuery = alert.target ? encodeURIComponent(alert.target) : '';

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5">
      <div className="border-b border-slate-800 pb-4 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge value={alert.severity} />
            <SeverityBadge value={alert.status} />
          </div>
          <select
            value={alert.status}
            onChange={(e) => onStatusChange(alert._id, e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
        </div>

        <h3 className="text-base font-bold text-slate-100">{alert.title}</h3>
        {alert.description && <p className="text-xs text-slate-300 leading-relaxed">{alert.description}</p>}

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
          <span>
            Target: <strong className="font-mono text-cyan-300">{alert.target || 'N/A'}</strong>
          </span>
          <span>Risk Score: <strong className="text-slate-100">{alert.riskScore ?? 0}/100</strong></span>
          <span>Confidence: <strong className="text-cyan-300">{alert.confidence ?? 0}%</strong></span>
        </div>
      </div>

      {/* Evidence Bullets */}
      <div className="space-y-2">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Investigation Evidence ({(alert.evidence || []).length})
        </h4>
        {(alert.evidence || []).length === 0 ? (
          <p className="text-xs text-slate-500">No structured evidence bullets attached.</p>
        ) : (
          <ul className="space-y-1.5">
            {alert.evidence.map((ev, idx) => (
              <li
                key={idx}
                className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200"
              >
                {ev}
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Linked AI Fusion Prediction */}
      {alert.prediction && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-3 space-y-1">
          <div className="flex items-center justify-between text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
              <Brain className="h-3.5 w-3.5" />
              Linked AI Fusion Prediction
            </span>
            <span className="font-mono text-emerald-200">
              {alert.prediction.riskScore}/100 ({alert.prediction.riskLevel})
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Category: <strong className="text-slate-200">{alert.prediction.mlCategory}</strong> · Model:{' '}
            {alert.prediction.modelVersion}
          </p>
        </div>
      )}

      {/* Linked IOCs */}
      {(alert.indicators || []).length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <SearchCode className="h-3.5 w-3.5 text-cyan-400" />
            Linked Indicators ({alert.indicators.length})
          </h4>
          <div className="flex flex-wrap gap-1.5">
            {alert.indicators.map((ind) => (
              <span
                key={ind._id}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-mono text-cyan-300"
              >
                {ind.value} ({ind.type})
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Cross-module Navigation Actions */}
      {alert.target && (
        <div className="flex flex-wrap items-center gap-2 border-t border-slate-800 pt-3">
          <Link
            to={`/threat-graph?target=${targetQuery}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
          >
            <GitBranch className="h-3.5 w-3.5" />
            Inspect in Threat Graph
          </Link>
          <Link
            to={`/reports?target=${targetQuery}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
          >
            <FileText className="h-3.5 w-3.5" />
            Generate Target Report
          </Link>
        </div>
      )}

      <div className="text-[11px] text-slate-500 space-y-0.5">
        <p>Created: {alert.createdAt ? new Date(alert.createdAt).toLocaleString() : '—'}</p>
        {alert.resolvedAt && <p>Resolved: {new Date(alert.resolvedAt).toLocaleString()}</p>}
      </div>
    </div>
  );
};

export default AlertDetailPanel;
