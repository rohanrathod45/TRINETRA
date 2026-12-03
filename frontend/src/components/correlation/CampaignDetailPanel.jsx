import { Activity, Clock, GitMerge, ShieldAlert, Tag } from 'lucide-react';
import { EmptyState, LoadingState, SeverityBadge } from '../common/StatusStates.jsx';

const TYPE_STYLES = {
  entity: 'border-cyan-500/35 bg-cyan-500/15 text-cyan-300',
  'multi-source': 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300',
  temporal: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
  behavioral: 'border-fuchsia-500/35 bg-fuchsia-500/15 text-fuchsia-300',
};

const TYPE_LABELS = {
  entity: 'Entity Link',
  'multi-source': 'Multi-Source',
  temporal: 'Temporal Burst',
  behavioral: 'Behavioral / MITRE',
};

export const CorrelationTypeBadge = ({ type }) => (
  <span
    className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${
      TYPE_STYLES[type] || 'border-slate-700 bg-slate-800 text-slate-300'
    }`}
  >
    {TYPE_LABELS[type] || type}
  </span>
);

const CampaignDetailPanel = ({ campaign, loading }) => {
  if (loading) {
    return (
      <LoadingState
        title="Loading Incident Evidence..."
        message="Fetching linked Threats, IOCs, and Network Events."
      />
    );
  }

  if (!campaign) {
    return (
      <EmptyState
        icon={GitMerge}
        title="Select a correlated incident"
        description="Click any correlated campaign on the left to inspect why records were grouped and view matched Threats, IOCs, and Network Flows."
      />
    );
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5">
      <div className="space-y-2 border-b border-slate-800 pb-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {(campaign.correlationTypes || []).map((t) => (
              <CorrelationTypeBadge key={t} type={t} />
            ))}
          </div>
          <span className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3 py-0.5 text-xs font-mono font-semibold text-cyan-300">
            Score: {campaign.correlationScore ?? 0}/100
          </span>
        </div>

        <h2 className="text-base font-bold text-slate-100">{campaign.name}</h2>
        <p className="text-xs leading-relaxed text-slate-400">{campaign.description}</p>

        <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1">
            <Clock className="h-3.5 w-3.5 text-slate-500" />
            {campaign.startDate ? new Date(campaign.startDate).toLocaleDateString() : '—'} →{' '}
            {campaign.endDate ? new Date(campaign.endDate).toLocaleDateString() : '—'}
          </span>
          <span>Status: <strong className="text-slate-200 uppercase">{campaign.status}</strong></span>
          {campaign.threatActor?.name && (
            <span>Actor: <strong className="text-rose-300">{campaign.threatActor.name}</strong></span>
          )}
        </div>
      </div>

      {/* Explainable Evidence Rules */}
      <div className="space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Correlation Evidence ({(campaign.evidence || []).length})
        </h3>
        <div className="space-y-2">
          {(campaign.evidence || []).map((ev, idx) => (
            <div
              key={`${ev.correlationType}-${idx}`}
              className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <CorrelationTypeBadge type={ev.correlationType} />
                <span className="text-[11px] font-mono text-slate-500">Weight +{ev.weight}</span>
              </div>
              <p className="text-xs text-slate-200">{ev.summary}</p>
            </div>
          ))}
        </div>
      </div>

      {/* MITRE ATT&CK Techniques */}
      {(campaign.mitreTechniques || []).length > 0 && (
        <div className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Tag className="h-3.5 w-3.5 text-fuchsia-400" />
            Mapped MITRE ATT&amp;CK Techniques
          </h3>
          <div className="flex flex-wrap gap-1.5">
            {campaign.mitreTechniques.map((tech) => (
              <span
                key={tech}
                className="rounded-md border border-fuchsia-500/30 bg-fuchsia-500/10 px-2 py-0.5 text-[11px] font-mono text-fuchsia-300"
              >
                {tech}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Linked Records Breakdown */}
      <div className="space-y-4">
        {(campaign.indicators || []).length > 0 && (
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              Matched IOCs ({campaign.indicators.length})
            </h3>
            <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
              {campaign.indicators.map((ind) => (
                <div
                  key={ind._id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-mono text-cyan-300">{ind.value}</span>{' '}
                    <span className="text-[11px] uppercase text-slate-500">({ind.type})</span>
                    {Array.isArray(ind.sources) && ind.sources.length > 0 && (
                      <span className="ml-2 text-[11px] text-slate-400">
                        Feeds: {ind.sources.join(', ')}
                      </span>
                    )}
                  </div>
                  <SeverityBadge value={ind.severity} />
                </div>
              ))}
            </div>
          </div>
        )}

        {(campaign.networkEvents || []).length > 0 && (
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2 flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              Linked Network Flows ({campaign.networkEvents.length})
            </h3>
            <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
              {campaign.networkEvents.map((ev) => (
                <div
                  key={ev._id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                >
                  <div className="font-mono text-slate-200">
                    {ev.srcIp || '0.0.0.0'} → {ev.dstIp || '0.0.0.0'} ({ev.protocol} :{ev.dstPort})
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-300">
                      {ev.predictedLabel}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {typeof ev.anomalyScore === 'number' ? `${(ev.anomalyScore * 100).toFixed(0)}%` : '—'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {(campaign.threats || []).length > 0 && (
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              Correlated Threat Advisories ({campaign.threats.length})
            </h3>
            <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
              {campaign.threats.map((th) => (
                <div
                  key={th._id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-slate-200">{th.title}</p>
                    <p className="text-[11px] text-slate-400">
                      {th.source} · {th.category} {th.externalId ? `· ${th.externalId}` : ''}
                    </p>
                  </div>
                  <SeverityBadge value={th.severity} />
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default CampaignDetailPanel;
