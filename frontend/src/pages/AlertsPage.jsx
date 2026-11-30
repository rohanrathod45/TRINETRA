import { useCallback, useEffect, useState } from 'react';
import { Bell, RefreshCw } from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchAlerts, updateAlertStatus } from '../services/core.service.js';

const AlertsPage = () => {
  const [alerts, setAlerts] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 10 };
      if (statusFilter) params.status = statusFilter;
      const res = await fetchAlerts(params);
      setAlerts(res.data || []);
      setPagination(res.meta?.pagination || null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load alerts.'));
    } finally {
      setLoading(false);
    }
  }, [page, statusFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleStatusChange = async (alertId, nextStatus) => {
    try {
      const updated = await updateAlertStatus(alertId, nextStatus);
      setAlerts((prev) => prev.map((a) => (a._id === alertId ? { ...a, status: updated.status } : a)));
    } catch (err) {
      setError(extractApiError(err, 'Unable to update alert status.'));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Security Alerts</h2>
          <p className="mt-1 text-xs text-slate-400">
            Track threshold-triggered alerts and update investigation statuses.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>

          <button
            type="button"
            onClick={loadAlerts}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {loading ? (
        <LoadingState title="Loading Security Alerts" />
      ) : error ? (
        <ErrorState message={error} onRetry={loadAlerts} />
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No security alerts found"
          description="Alerts generated automatically by risk thresholds (Module 13–14) will appear here."
        />
      ) : (
        <>
          <div className="space-y-3">
            {alerts.map((alert) => {
              const isDemo = (alert.evidence || []).includes('source:demo-sample');
              return (
                <div
                  key={alert._id}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-100">{alert.title}</h3>
                      <SeverityBadge value={alert.severity} />
                      <SeverityBadge value={alert.status} />
                      {isDemo && (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                          Demo Sample
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400">
                      Target: {alert.target || 'N/A'} • Risk Score: {alert.riskScore ?? 0}/100 • Confidence:{' '}
                      {alert.confidence ?? 0}%
                    </p>
                  </div>

                  <select
                    value={alert.status}
                    onChange={(e) => handleStatusChange(alert._id, e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>
              );
            })}
          </div>
          <PaginationBar pagination={pagination} onPageChange={setPage} />
        </>
      )}
    </div>
  );
};

export default AlertsPage;
