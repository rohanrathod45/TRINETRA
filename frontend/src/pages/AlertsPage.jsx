import { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, CheckCircle2, Plus, RefreshCw, Search, ShieldAlert, Wrench } from 'lucide-react';
import AlertDetailPanel from '../components/alerts/AlertDetailPanel.jsx';
import PaginationBar from '../components/common/PaginationBar.jsx';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import {
  createManualAlert,
  fetchAlertById,
  fetchAlerts,
  fetchAlertStats,
  updateAlertStatus,
} from '../services/core.service.js';

const AlertsPage = () => {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');

  const [selectedId, setSelectedId] = useState(null);
  const selectedIdRef = useRef(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newTarget, setNewTarget] = useState('');
  const [newSeverity, setNewSeverity] = useState('high');
  const [newDescription, setNewDescription] = useState('');
  const [creating, setCreating] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const selectAlert = useCallback(async (id) => {
    selectedIdRef.current = id;
    setSelectedId(id);
    if (!id) {
      setSelectedAlert(null);
      return;
    }
    setLoadingDetail(true);
    try {
      const detail = await fetchAlertById(id);
      setSelectedAlert(detail);
    } catch {
      setSelectedAlert(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 10 };
      if (statusFilter) params.status = statusFilter;
      if (severityFilter) params.severity = severityFilter;
      if (appliedSearch) params.search = appliedSearch;

      const [statsRes, listRes] = await Promise.all([fetchAlertStats(), fetchAlerts(params)]);
      const items = listRes.data || [];

      setStats(statsRes);
      setAlerts(items);
      setPagination(listRes.meta?.pagination || null);

      const activeId = selectedIdRef.current;
      if (items.length > 0 && (!activeId || !items.some((a) => a._id === activeId))) {
        await selectAlert(items[0]._id);
      } else if (items.length === 0) {
        await selectAlert(null);
      }
    } catch (err) {
      setError(extractApiError(err, 'Unable to load alerts.'));
    } finally {
      setLoading(false);
    }
  }, [page, statusFilter, severityFilter, appliedSearch, selectAlert]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleStatusChange = async (alertId, nextStatus) => {
    try {
      const updated = await updateAlertStatus(alertId, nextStatus);
      setAlerts((prev) => prev.map((a) => (a._id === alertId ? { ...a, status: updated.status } : a)));
      if (selectedIdRef.current === alertId) {
        setSelectedAlert((prev) =>
          prev ? { ...prev, status: updated.status, resolvedAt: updated.resolvedAt } : prev
        );
      }
      const nextStats = await fetchAlertStats();
      setStats(nextStats);
    } catch (err) {
      setError(extractApiError(err, 'Unable to update alert status.'));
    }
  };

  const handleCreateAlert = async (e) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setCreating(true);
    setError('');
    try {
      const created = await createManualAlert({
        title: newTitle.trim(),
        target: newTarget.trim(),
        severity: newSeverity,
        description: newDescription.trim(),
        riskScore: newSeverity === 'critical' ? 90 : newSeverity === 'high' ? 75 : 45,
        confidence: 80,
        evidence: ['Analyst manual alert triage entry'],
      });
      setNewTitle('');
      setNewTarget('');
      setNewDescription('');
      setShowCreateForm(false);
      setPage(1);
      await loadAlerts();
      await selectAlert(created._id);
    } catch (err) {
      setError(extractApiError(err, 'Failed to create analyst alert.'));
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <Bell className="h-3.5 w-3.5" />
            Module 14 · Security Alerts Triage
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Alerts Investigation &amp; Response Workflow
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Investigate AI Fusion threshold alerts, verify evidence, transition statuses, and jump directly to Target Reports or the Threat Graph.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setShowCreateForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Analyst Alert
          </button>
          <button
            type="button"
            onClick={loadAlerts}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Alerts"
          value={stats?.total ?? 0}
          subtitle={`${stats?.activeCount ?? 0} open or investigating`}
          icon={Bell}
          accent="cyan"
        />
        <StatCard
          title="High / Critical Severity"
          value={stats?.highCriticalCount ?? 0}
          subtitle={`${stats?.bySeverity?.critical ?? 0} Critical · ${stats?.bySeverity?.high ?? 0} High`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Investigating"
          value={stats?.byStatus?.investigating ?? 0}
          subtitle={`${stats?.byStatus?.open ?? 0} awaiting triage`}
          icon={Wrench}
          accent="amber"
        />
        <StatCard
          title="Resolved"
          value={stats?.byStatus?.resolved ?? 0}
          subtitle={`${stats?.byStatus?.false_positive ?? 0} marked false positive`}
          icon={CheckCircle2}
          accent="emerald"
        />
      </div>

      {/* Collapsible Manual Alert Creator */}
      {showCreateForm && (
        <form
          onSubmit={handleCreateAlert}
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 grid grid-cols-1 gap-3 md:grid-cols-12 items-end"
        >
          <div className="md:col-span-4">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Alert Title</label>
            <input
              type="text"
              required
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="e.g. Verified C2 Beacon Activity"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Target (IP / Domain / CVE)</label>
            <input
              type="text"
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              placeholder="e.g. 203.0.113.88"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Severity</label>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="md:col-span-3 flex gap-2">
            <input
              type="text"
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Analyst notes..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={creating}
              className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
            >
              {creating ? 'Saving...' : 'Create'}
            </button>
          </div>
        </form>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => {
              setPage(1);
              setSeverityFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedSearch(searchInput.trim());
            setPage(1);
          }}
          className="flex items-center gap-2"
        >
          <div className="relative">
            <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search title or target..."
              className="rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none w-52"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            Search
          </button>
        </form>
      </div>

      {/* Main Split Workspace */}
      {loading && alerts.length === 0 ? (
        <LoadingState title="Loading Security Alerts" />
      ) : error && alerts.length === 0 ? (
        <ErrorState message={error} onRetry={loadAlerts} />
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No security alerts found"
          description="Alerts generated automatically by AI Fusion risk thresholds (Module 13) or created manually by analysts will appear here."
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-7 space-y-3">
            {alerts.map((alert) => {
              const isDemo = (alert.evidence || []).includes('source:demo-sample');
              const isSelected = alert._id === selectedId;
              return (
                <div
                  key={alert._id}
                  onClick={() => selectAlert(alert._id)}
                  className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border p-4 transition-colors cursor-pointer ${
                    isSelected
                      ? 'border-cyan-500/60 bg-slate-900 shadow-sm'
                      : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                  }`}
                >
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-100 truncate">{alert.title}</h3>
                      <SeverityBadge value={alert.severity} />
                      <SeverityBadge value={alert.status} />
                      {isDemo && (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                          Demo Sample
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400">
                      Target: <strong className="font-mono text-slate-300">{alert.target || 'N/A'}</strong> · Risk:{' '}
                      {alert.riskScore ?? 0}/100 · Conf: {alert.confidence ?? 0}%
                    </p>
                  </div>

                  <select
                    value={alert.status}
                    onClick={(e) => e.stopPropagation()}
                    onChange={(e) => handleStatusChange(alert._id, e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>
              );
            })}
            <PaginationBar pagination={pagination} onPageChange={setPage} />
          </div>

          <div className="lg:col-span-5">
            <AlertDetailPanel
              alert={selectedAlert}
              loading={loadingDetail}
              onStatusChange={handleStatusChange}
            />
          </div>
        </div>
      )}
    </div>
  );
};

export default AlertsPage;
