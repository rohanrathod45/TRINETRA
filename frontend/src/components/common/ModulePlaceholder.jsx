import { EmptyState } from './StatusStates.jsx';

/**
 * Reusable structured shell for upcoming TRINETRA modules (Modules 7–15)
 * before their specialized backends/ML pipelines are connected.
 */
const ModulePlaceholder = ({
  icon,
  title,
  subtitle,
  moduleBadge,
  plannedCapabilities = [],
  safetyNote = null,
}) => {
  return (
    <div className="space-y-6">
      <div>
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="text-xl font-bold text-slate-100">{title}</h2>
          <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
            {moduleBadge}
          </span>
        </div>
        <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
      </div>

      {safetyNote && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          {safetyNote}
        </div>
      )}

      <EmptyState
        icon={icon}
        badge="Ready for Integration"
        title={`${title} Workspace Prepared`}
        description="This screen is wired into the TRINETRA navigation and waiting for its corresponding backend/AI module to be enabled. No simulated or fake results are shown here."
      />

      {plannedCapabilities.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Planned Module Capabilities
          </h3>
          <ul className="mt-3 grid gap-2.5 sm:grid-cols-2">
            {plannedCapabilities.map((item) => (
              <li
                key={item}
                className="flex items-start gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-2 text-xs text-slate-300"
              >
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
};

export default ModulePlaceholder;
