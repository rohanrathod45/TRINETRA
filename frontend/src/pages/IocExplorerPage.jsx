import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search, SearchCode } from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchIndicators } from '../services/core.service.js';

const IocExplorerPage = () => {
  const [indicators, setIndicators] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [type, setType] = useState('');
  const [search, setSearch] = useState('');

  const loadIndicators = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 10 };
      if (type) params.type = type;
      if (search.trim()) params.search = search.trim();
      const res = await fetchIndicators(params);
      setIndicators(res.data || []);
      setPagination(res.meta?.pagination || null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load IOCs.'));
    } finally {
      setLoading(false);
    }
  }, [page, type, search]);

  useEffect(() => {
    loadIndicators();
  }, [loadIndicators]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">IOC Explorer</h2>
          <p className="mt-1 text-xs text-slate-400">
            Browse deduplicated Indicators of Compromise (IPv4, Domain, URL, MD5, SHA-1, SHA-256, CVE).
          </p>
        </div>

        <button
          type="button"
          onClick={loadIndicators}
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
            placeholder="Search IP, domain, hash, or CVE..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={type}
          onChange={(e) => {
            setPage(1);
            setType(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All IOC Types</option>
          <option value="ipv4">IPv4</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="md5">MD5</option>
          <option value="sha1">SHA-1</option>
          <option value="sha256">SHA-256</option>
          <option value="cve">CVE</option>
        </select>
      </div>

      {loading ? (
        <LoadingState title="Loading Indicators" />
      ) : error ? (
        <ErrorState message={error} onRetry={loadIndicators} />
      ) : indicators.length === 0 ? (
        <EmptyState
          icon={SearchCode}
          title="No IOCs stored yet"
          description="Normalized indicators extracted from threat feeds and scan inputs will appear here (Module 8)."
        />
      ) : (
        <>
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Indicator Value</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Confidence</th>
                  <th className="px-4 py-3">Sources</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {indicators.map((ioc) => (
                  <tr key={ioc._id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-cyan-300">{ioc.normalizedValue}</td>
                    <td className="px-4 py-3 uppercase text-slate-300">{ioc.type}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge value={ioc.severity} />
                    </td>
                    <td className="px-4 py-3 text-slate-300">{ioc.confidence}%</td>
                    <td className="px-4 py-3">
                      {(ioc.sources || []).includes('demo-sample') ? (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                          Demo Sample
                        </span>
                      ) : (
                        <span className="text-slate-400">{(ioc.sources || []).join(', ') || '—'}</span>
                      )}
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

export default IocExplorerPage;
