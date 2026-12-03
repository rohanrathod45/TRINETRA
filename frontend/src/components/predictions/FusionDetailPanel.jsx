import { AlertTriangle, Brain, Cpu, GitMerge, ShieldCheck } from 'lucide-react';
import { EmptyState, LoadingState, SeverityBadge } from '../common/StatusStates.jsx';

const RISK_STYLES = {
  LOW: 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300',
  MEDIUM: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
  HIGH: 'border-orange-500/35 bg-orange-500/15 text-orange-300',
  CRITICAL: 'border-rose-500/40 bg-rose-500/20 text-rose-300',
};

const BAR_COLORS = {
  LOW: 'bg-emerald-500',
  MEDIUM: 'bg-amber-500',
  HIGH: 'bg-orange-500',
  CRITICAL: 'bg-rose-500',
};

export const RiskLevelBadge = ({ level = 'LOW' }) => (
  <span
    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
      RISK_STYLES[level] || RISK_STYLES.LOW
    }`}
  >
    {level}
  </span>
);

const FusionDetailPanel = ({ prediction, loading }) => {
  if (loading) {
    return (
      <LoadingState
        title="Loading Fusion Breakdown..."
        message="Retrieving factor contributions, correlated incidents, and alert traceability."
      />
    );
  }

  if (!prediction) {
    return (
      <EmptyState
        icon={Brain}
        title="Select a prediction to inspect"
        description="Choose any prediction from the list or assess a target above to view the factor-by-factor risk breakdown and model traceability."
      />
    );
  }

  const maxBar = Math.max(10, prediction.riskScore || 0);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5">
      {/* Header Score Banner */}
      <div className="border-b border-slate-800 pb-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <RiskLevelBadge level={prediction.riskLevel} />
            <span className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
              Mode {prediction.mode}
            </span>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-mono text-cyan-300">
              {prediction.mlCategory || 'Benign'}
            </span>
          </div>

          <span className="text-xs font-mono text-slate-400">
            {prediction.modelVersion}
          </span>
        </div>

        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-slate-400">Assessed Target</p>
            <h2 className="text-lg font-bold font-mono text-slate-50 break-all">{prediction.target}</h2>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Scored at {prediction.createdAt ? new Date(prediction.createdAt).toLocaleString() : '—'}
            </p>
          </div>

          <div className="text-right">
            <div className="text-3xl font-extrabold font-mono text-slate-50">
              {prediction.riskScore}
              <span className="text-sm font-normal text-slate-400">/100</span>
            </div>
            <p className="text-xs text-cyan-300 font-mono">
              Confidence: {prediction.confidence}%
            </p>
          </div>
        </div>

        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full transition-all ${BAR_COLORS[prediction.riskLevel] || 'bg-cyan-500'}`}
            style={{ width: `${Math.min(100, Math.max(4, maxBar))}%` }}
          />
        </div>
      </div>

      {/* Auto-Alert Status */}
      {prediction.alertTriggered && (
        <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 px-3.5 py-2.5 text-xs text-rose-200 flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" />
            <strong>Auto-Alert Linked:</strong> {prediction.alertTriggered.title}
          </span>
          <SeverityBadge value={prediction.alertTriggered.status || 'open'} />
        </div>
      )}

      {/* Factor Breakdown */}
      <div className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
          <Cpu className="h-3.5 w-3.5 text-cyan-400" />
          Explainable Factor Contributions ({(prediction.factors || []).length})
        </h3>

        <div className="space-y-2.5">
          {(prediction.factors || []).map((factor, idx) => {
            const maxPossible = Number(((factor.weight || 0) * 100).toFixed(1));
            const pctFill =
              maxPossible > 0
                ? Math.min(100, Math.round(((factor.contribution || 0) / maxPossible) * 100))
                : 0;

            return (
              <div
                key={`${factor.name}-${idx}`}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-200">{factor.name}</span>
                  <span className="font-mono text-cyan-300">
                    +{factor.contribution} pts{' '}
                    <span className="text-slate-500">(wt {Math.round((factor.weight || 0) * 100)}%)</span>
                  </span>
                </div>

                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full ${factor.contribution > 0 ? 'bg-cyan-500' : 'bg-slate-700'}`}
                    style={{ width: `${Math.max(2, pctFill)}%` }}
                  />
                </div>

                <p className="text-[11px] text-slate-400">{factor.reason}</p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Linked Intelligence Context */}
      {((prediction.correlatedCampaigns || []).length > 0 || (prediction.relatedIndicators || []).length > 0) && (
        <div className="space-y-3 border-t border-slate-800 pt-4">
          {(prediction.correlatedCampaigns || []).length > 0 && (
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5 flex items-center gap-1.5">
                <GitMerge className="h-3.5 w-3.5 text-fuchsia-400" />
                Correlated Campaigns ({prediction.correlatedCampaigns.length})
              </p>
              <div className="space-y-1.5">
                {prediction.correlatedCampaigns.map((camp) => (
                  <div
                    key={camp._id}
                    className="flex items-center justify-between rounded-md border border-slate-800 bg-slate-950/50 px-3 py-1.5 text-xs"
                  >
                    <span className="truncate text-slate-200">{camp.name}</span>
                    <span className="font-mono text-cyan-300 ml-2 shrink-0">
                      {camp.correlationScore}/100
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {(prediction.relatedIndicators || []).length > 0 && (
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5 flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                Matched Indicators ({prediction.relatedIndicators.length})
              </p>
              <div className="flex flex-wrap gap-1.5">
                {prediction.relatedIndicators.map((ind) => (
                  <span
                    key={ind._id}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] font-mono text-cyan-300"
                  >
                    {ind.value} ({ind.severity})
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default FusionDetailPanel;
