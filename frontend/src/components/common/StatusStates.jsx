import { AlertCircle, Inbox, Loader2, RefreshCw } from 'lucide-react';

export const LoadingState = ({ title = 'Loading intelligence...', message = 'Fetching live data from TRINETRA backend.' }) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center">
    <Loader2 className="h-8 w-8 animate-spin text-cyan-400 mb-3" />
    <p className="text-sm font-semibold text-slate-100">{title}</p>
    <p className="mt-1 text-xs text-slate-400">{message}</p>
  </div>
);

export const EmptyState = ({
  icon: Icon = Inbox,
  title = 'No records available yet',
  description = 'Data will appear here once ingested or analyzed.',
  badge = null,
}) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center">
    <div className="rounded-full bg-slate-800/80 p-3 text-cyan-400 mb-3">
      <Icon className="h-6 w-6" />
    </div>
    {badge && (
      <span className="mb-2 inline-flex items-center rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
        {badge}
      </span>
    )}
    <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
    <p className="mt-1.5 max-w-md text-xs leading-relaxed text-slate-400">{description}</p>
  </div>
);

export const ErrorState = ({
  title = 'Failed to load data',
  message = 'Unable to retrieve records from the backend.',
  onRetry = null,
}) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-rose-500/30 bg-rose-950/20 p-8 text-center">
    <AlertCircle className="h-7 w-7 text-rose-400 mb-3" />
    <h3 className="text-sm font-semibold text-rose-200">{title}</h3>
    <p className="mt-1 max-w-md text-xs text-rose-300/80">{message}</p>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 transition-colors cursor-pointer"
      >
        <RefreshCw className="h-3.5 w-3.5" />
        Retry
      </button>
    )}
  </div>
);

const BADGE_STYLES = {
  low: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  medium: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  high: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
  critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  open: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  investigating: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  resolved: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  false_positive: 'border-slate-600 bg-slate-800 text-slate-300',
};

export const SeverityBadge = ({ value = 'medium' }) => {
  const key = String(value).toLowerCase();
  const style = BADGE_STYLES[key] || 'border-slate-700 bg-slate-800 text-slate-300';

  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium uppercase tracking-wide ${style}`}>
      {String(value).replace('_', ' ')}
    </span>
  );
};
