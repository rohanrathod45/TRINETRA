import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  RefreshCw,
  SearchCode,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import RiskDistributionChart from '../components/dashboard/RiskDistributionChart.jsx';
import ThreatTrendsChart from '../components/dashboard/ThreatTrendsChart.jsx';
import { extractApiError } from '../services/api.js';
import { clearDemoData, fetchDashboardSummary, seedDemoData } from '../services/core.service.js';

const DashboardPage = () => {
  const [summary, setSummary] = useState(null);
  const [days, setDays] = useState(7);
  const [loading, setLoading] = useState(true);
  const [mutatingDemo, setMutatingDemo] = useState(false);
  const [error, setError] = useState('');

  const loadSummary = useCallback(async (selectedDays = days) => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchDashboardSummary(selectedDays);
      setSummary(data);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load dashboard summary.'));
    } finally {
      setLoading(false);
    }
  }, [days]);

  useEffect(() => {
    loadSummary(days);
  }, [days, loadSummary]);

  const handleSeedDemo = async () => {
    setMutatingDemo(true);
    setError('');
    try {
      await seedDemoData();
      await loadSummary(days);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load demo sample data.'));
    } finally {
      setMutatingDemo(false);
    }
  };

  const handleClearDemo = async () => {
    setMutatingDemo(true);
    setError('');
    try {
      await clearDemoData();
      await loadSummary(days);
    } catch (err) {
      setError(extractApiError(err, 'Failed to clear demo sample data.'));
    } finally {
      setMutatingDemo(false);
    }
  };

  if (loading && !summary) {
    return <LoadingState title="Loading Security Overview" message="Querying live MongoDB intelligence collections..." />;
  }

  if (error && !summary) {
    return <ErrorState title="Dashboard Load Failed" message={error} onRetry={() => loadSummary(days)} />;
  }

  const counts = summary?.counts || {};
  const recentEvents = summary?.recentEvents || [];
  const recentAlerts = summary?.recentAlerts || [];
  const recentAnalysis = summary?.recentAnalysis || [];
  const hasDemoData = Boolean(summary?.demoStatus?.hasDemoData);
  const demoRecordCount = summary?.demoStatus?.demoRecordCount || 0;

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Security Operations Overview</h2>
          <p className="mt-1 text-xs text-slate-400">
            Live metrics aggregated from MongoDB Atlas (<code className="text-cyan-300">{summary?.dataOrigin || 'live-mongodb'}</code>).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!hasDemoData ? (
            <button
              type="button"
              onClick={handleSeedDemo}
              disabled={mutatingDemo}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs font-medium text-amber-200 hover:bg-amber-500/20 disabled:opacity-60 transition-colors cursor-pointer"
            >
              <Database className="h-3.5 w-3.5" />
              {mutatingDemo ? 'Loading Demo...' : 'Load Demo Sample Data'}
            </button>
          ) : (
            <button
              type="button"
              onClick={handleClearDemo}
              disabled={mutatingDemo}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-60 transition-colors cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {mutatingDemo ? 'Clearing...' : 'Clear Demo Data'}
            </button>
          )}

          <button
            type="button"
            onClick={() => loadSummary(days)}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <ErrorState title="Action Failed" message={error} onRetry={() => loadSummary(days)} />
      )}

      {/* Explicit Demo Sample Data Banner */}
      {hasDemoData && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <span>
            <strong>Demo Sample Data Active:</strong> {demoRecordCount} clearly labeled <code className="text-amber-100">demo-sample</code> records are currently stored in MongoDB for demonstration—these are not real-world attacks.
          </span>
          <button
            type="button"
            onClick={handleClearDemo}
            disabled={mutatingDemo}
            className="font-semibold underline hover:text-amber-100 cursor-pointer"
          >
            Remove Demo Records
          </button>
        </div>
      )}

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

      {/* Interactive Recharts Analytics */}
      <div className="grid gap-6 lg:grid-cols-2">
        <RiskDistributionChart
          riskDistribution={summary?.riskDistribution}
          threatSeverityDistribution={summary?.threatSeverityDistribution}
        />
        <ThreatTrendsChart trends={summary?.trends} onDaysChange={setDays} />
      </div>

      {/* Recent Activity Panels */}
      <div className="grid gap-6 lg:grid-cols-3">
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
              description="Events will appear here once public feeds (Module 7) or Mode A/B scans run."
            />
          ) : (
            <ul className="space-y-2.5">
              {recentEvents.map((ev) => (
                <li
                  key={ev._id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-200">{ev.target}</p>
                    <p className="text-slate-400">
                      Mode {ev.mode} • {ev.source}
                    </p>
                  </div>
                  {ev.source === 'demo-sample' ? (
                    <span className="shrink-0 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                      DEMO
                    </span>
                  ) : (
                    <SeverityBadge value={ev.status || 'completed'} />
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Recent Security Alerts */}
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
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-200">{alert.title}</p>
                    <p className="text-slate-400">
                      {alert.target || 'General'} • Risk: {alert.riskScore ?? 0}/100
                    </p>
                  </div>
                  <SeverityBadge value={alert.severity} />
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Recent Analysis Activity */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">Recent Analysis Activity</h3>
            <Link
              to="/predictions"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Predictions <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {recentAnalysis.length === 0 ? (
            <EmptyState
              title="No risk analyses yet"
              description="AI Fusion risk scores and classifications (Modules 10–13) will appear here."
            />
          ) : (
            <ul className="space-y-2.5">
              {recentAnalysis.map((pred) => (
                <li
                  key={pred._id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-200">{pred.target}</p>
                    <p className="text-slate-400">
                      Mode {pred.mode} • {pred.mlCategory} ({pred.riskScore}/100)
                    </p>
                  </div>
                  <SeverityBadge value={pred.riskLevel} />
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
