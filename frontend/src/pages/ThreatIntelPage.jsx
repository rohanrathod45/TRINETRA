import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldAlert } from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchThreats } from '../services/core.service.js';

const ThreatIntelPage = () => {
  const [threats, setThreats] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');

  const loadThreats = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 10 };
      if (severity) params.severity = severity;
      if (search.trim()) params.search = search.trim();
      const res = await fetchThreats(params);
      setThreats(res.data || []);
      setPagination(res.meta?.pagination || null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load threats.'));
    } finally {
      setLoading(false);
    }
  }, [page, severity, search]);

  useEffect(() => {
    loadThreats();
  }, [loadThreats]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Threat Intelligence Feed</h2>
          <p className="mt-1 text-xs text-slate-400">
            Normalized threats stored in MongoDB (public feeds will populate automatically in Module 7).
          </p>
        </div>

        <button
          type="button"
          onClick={loadThreats}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search threat title, description, or ID..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All Severities</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
      </div>

      {loading ? (
        <LoadingState title="Loading Threats" />
      ) : error ? (
        <ErrorState message={error} onRetry={loadThreats} />
      ) : threats.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No threat records found"
          description="Your MongoDB threats collection is currently empty. Public feeds (MITRE ATT&CK, NVD, CISA KEV, URLhaus) will populate this view in Module 7, or load Demo Sample Data on the Dashboard."
        />
      ) : (
        <>
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Title</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {threats.map((item) => (
                  <tr key={item._id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-medium text-slate-100">{item.title}</td>
                    <td className="px-4 py-3 capitalize text-slate-300">{item.category}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge value={item.severity} />
                    </td>
                    <td className="px-4 py-3">
                      {item.source === 'demo-sample' ? (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                          Demo Sample
                        </span>
                      ) : (
                        <span className="text-slate-300">{item.source}</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {new Date(item.updatedAt).toLocaleDateString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar pagination={pagination} onPageChange={setPage} />
        </>
      )}
    </div>
  );
};

export default ThreatIntelPage;
