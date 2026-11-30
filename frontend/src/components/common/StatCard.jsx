const ACCENTS = {
  cyan: 'border-cyan-500/20 bg-cyan-500/10 text-cyan-400',
  amber: 'border-amber-500/20 bg-amber-500/10 text-amber-400',
  orange: 'border-orange-500/20 bg-orange-500/10 text-orange-400',
  rose: 'border-rose-500/20 bg-rose-500/10 text-rose-400',
  emerald: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-400',
};

const StatCard = ({ title, value, subtitle, icon: Icon, accent = 'cyan' }) => {
  const iconStyle = ACCENTS[accent] || ACCENTS.cyan;

  return (
    <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-sm transition hover:border-slate-700">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-50">{value}</p>
          {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`rounded-lg border p-2.5 ${iconStyle}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  );
};

export default StatCard;
