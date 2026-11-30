import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, AlertTriangle, ArrowRight, RefreshCw, SearchCode, ShieldAlert } from 'lucide-react';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchDashboardSummary } from '../services/core.service.js';

const DashboardPage = () => {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadSummary = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchDashboardSummary();
      setSummary(data);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load dashboard summary.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  if (loading) {
    return <LoadingState title="Loading Security Overview" message="Querying live MongoDB intelligence collections..." />;
  }

  if (error) {
    return <ErrorState title="Dashboard Load Failed" message={error} onRetry={loadSummary} />;
  }

  const counts = summary?.counts || {};
  const recentEvents = summary?.recentEvents || [];
  const recentAlerts = summary?.recentAlerts || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Security Operations Overview</h2>
          <p className="mt-1 text-xs text-slate-400">
            Live metrics fetched from MongoDB Atlas (<code className="text-cyan-300">{summary?.dataOrigin || 'live-mongodb'}</code>).
          </p>
        </div>

        <button
          type="button"
          onClick={loadSummary}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300 transition-colors cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Overview KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Total Threats"
          value={counts.totalThreats ?? 0}
          subtitle="Normalized threat records"
          icon={ShieldAlert}
          accent="cyan"
        />
        <StatCard
          title="Total IOCs"
          value={counts.totalIndicators ?? 0}
          subtitle="Deduplicated indicators"
          icon={SearchCode}
          accent="emerald"
        />
        <StatCard
          title="High-Risk Threats"
          value={counts.highRiskThreats ?? 0}
          subtitle="High & critical severity"
          icon={Activity}
          accent="orange"
        />
        <StatCard
          title="Critical / Open Alerts"
          value={`${counts.criticalAlerts ?? 0} / ${counts.openAlerts ?? 0}`}
          subtitle="Active analyst queue"
          icon={AlertTriangle}
          accent="rose"
        />
      </div>

      {/* Recent Activity Panels */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Recent Intelligence Events */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">Recent Intelligence Events</h3>
            <Link
              to="/website-intelligence"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Website Intel <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {recentEvents.length === 0 ? (
            <EmptyState
              title="No intelligence events yet"
              description="Events will appear here once public threat feeds (Module 7) or Mode A/B scans run."
            />
          ) : (
            <ul className="space-y-2.5">
              {recentEvents.map((ev) => (
                <li
                  key={ev._id}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-200">{ev.target}</p>
                    <p className="text-slate-400">
                      Mode {ev.mode} • {ev.source}
                    </p>
                  </div>
                  <SeverityBadge value={ev.status || 'completed'} />
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Recent Alerts */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">Recent Security Alerts</h3>
            <Link
              to="/alerts"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {recentAlerts.length === 0 ? (
            <EmptyState
              title="No security alerts triggered"
              description="Threshold-based alerts generated from high-risk threats or ML anomalies will appear here."
            />
          ) : (
            <ul className="space-y-2.5">
              {recentAlerts.map((alert) => (
                <li
                  key={alert._id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-200">{alert.title}</p>
                    <p className="text-slate-400">
                      {alert.target || 'General'} • Risk Score: {alert.riskScore ?? 0}
                    </p>
                  </div>
                  <SeverityBadge value={alert.severity} />
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
};

export default DashboardPage;
