import { useCallback, useEffect, useState } from 'react';
import { CloudDownload, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchIntelSources, fetchThreats, syncIntelSource } from '../services/core.service.js';
import NlpAnalyzerPanel from '../components/intel/NlpAnalyzerPanel.jsx';

const ThreatIntelPage = () => {
  const [sources, setSources] = useState([]);
  const [syncingId, setSyncingId] = useState('');
  const [syncFeedback, setSyncFeedback] = useState(null);

  const [threats, setThreats] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [severity, setSeverity] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [search, setSearch] = useState('');

  const loadSources = useCallback(async () => {
    try {
      const data = await fetchIntelSources();
      setSources(data || []);
    } catch {
      // Non-fatal; main error handler surfaces connectivity issues
    }
  }, []);

  const loadThreats = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 10 };
      if (severity) params.severity = severity;
      if (sourceFilter) params.source = sourceFilter;
      if (search.trim()) params.search = search.trim();
      const res = await fetchThreats(params);
      setThreats(res.data || []);
      setPagination(res.meta?.pagination || null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load threats.'));
    } finally {
      setLoading(false);
    }
  }, [page, severity, sourceFilter, search]);

  useEffect(() => {
    loadSources();
  }, [loadSources]);

  useEffect(() => {
    loadThreats();
  }, [loadThreats]);

  const handleSyncSource = async (src) => {
    setSyncingId(src.id);
    setSyncFeedback(null);
    try {
      const result = await syncIntelSource(src.id, 15);
      setSyncFeedback({
        ok: true,
        text: `${result.name}: ${result.summary} (Threats +${result.threats.inserted}/~${result.threats.updated}, IOCs +${result.indicators.inserted}/~${result.indicators.updated})`,
      });
      await Promise.all([loadSources(), loadThreats()]);
    } catch (err) {
      setSyncFeedback({
        ok: false,
        text: extractApiError(err, `Failed to sync ${src.name}.`),
      });
    } finally {
      setSyncingId('');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Threat Intelligence Feeds</h2>
          <p className="mt-1 text-xs text-slate-400">
            Ingest normalized threats incrementally from approved public intelligence sources into MongoDB Atlas.
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            loadSources();
            loadThreats();
          }}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Public Connectors Panel */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Public Intelligence Connectors ({sources.length})
          </h3>
          <span className="text-[11px] text-slate-400">Sync one source at a time (15 recent items/run)</span>
        </div>

        {syncFeedback && (
          <div
            className={`rounded-lg border px-3 py-2 text-xs ${
              syncFeedback.ok
                ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-200'
                : 'border-rose-500/30 bg-rose-950/30 text-rose-200'
            }`}
          >
            {syncFeedback.text}
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {sources.map((src) => (
            <div
              key={src.id}
              className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{src.name}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      src.isConfigured
                        ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30'
                        : 'bg-amber-500/10 text-amber-300 border border-amber-500/30'
                    }`}
                  >
                    {src.isConfigured ? (src.accessMode === 'optional-key' ? 'Optional Key' : 'Public') : `Needs ${src.envVar}`}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] leading-snug text-slate-400">{src.description}</p>
              </div>

              <div className="mt-3 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-2">
                <span className="text-[10px] text-slate-500">
                  {src.lastSyncedAt
                    ? `Synced ${new Date(src.lastSyncedAt).toLocaleDateString()}`
                    : 'Not synced yet'}
                </span>
                <button
                  type="button"
                  disabled={!src.isConfigured || syncingId !== ''}
                  onClick={() => handleSyncSource(src)}
                  className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <CloudDownload className={`h-3 w-3 ${syncingId === src.id ? 'animate-bounce' : ''}`} />
                  {syncingId === src.id ? 'Syncing...' : 'Sync'}
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* AI / NLP Advisory Analyzer */}
      <NlpAnalyzerPanel onPersisted={loadThreats} />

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
            placeholder="Search threat title, description, or CVE/MITRE ID..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={sourceFilter}
          onChange={(e) => {
            setPage(1);
            setSourceFilter(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All Sources</option>
          <option value="CISA KEV">CISA KEV</option>
          <option value="NVD">NVD</option>
          <option value="MITRE ATT&CK">MITRE ATT&amp;CK</option>
          <option value="Feodo Tracker">Feodo Tracker</option>
          <option value="Public CERT Advisories">Public CERT Advisories</option>
          <option value="URLhaus">URLhaus</option>
          <option value="MalwareBazaar">MalwareBazaar</option>
          <option value="demo-sample">Demo Sample</option>
        </select>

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
          title="No threat records match your filters"
          description="Use the Public Intelligence Connectors above to sync CISA KEV, NVD, MITRE ATT&CK, Feodo Tracker, or Public CERT Advisories."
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
