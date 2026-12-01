import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  FileSearch,
  RefreshCw,
  ScanText,
  Search,
  SearchCode,
  Sparkles,
  X,
} from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import {
  extractIocsFromText,
  fetchIndicatorById,
  fetchIndicators,
  fetchIndicatorStats,
  scanStoredThreatsForIocs,
} from '../services/core.service.js';

const TYPE_LABELS = [
  { key: 'ipv4', label: 'IPv4' },
  { key: 'domain', label: 'Domains' },
  { key: 'url', label: 'URLs' },
  { key: 'cve', label: 'CVEs' },
  { key: 'sha256', label: 'SHA-256' },
  { key: 'sha1', label: 'SHA-1' },
  { key: 'md5', label: 'MD5' },
];

const IocExplorerPage = () => {
  const [indicators, setIndicators] = useState([]);
  const [stats, setStats] = useState(null);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [type, setType] = useState('');
  const [search, setSearch] = useState('');

  // Extraction & Scanner states
  const [rawText, setRawText] = useState('');
  const [extracting, setExtracting] = useState(false);
  const [scanningThreats, setScanningThreats] = useState(false);
  const [extractResult, setExtractResult] = useState(null);
  const [actionError, setActionError] = useState('');

  // Detail modal state
  const [selectedIoc, setSelectedIoc] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const loadStats = useCallback(async () => {
    try {
      const data = await fetchIndicatorStats();
      setStats(data);
    } catch {
      // Non-fatal
    }
  }, []);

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
    loadStats();
  }, [loadStats]);

  useEffect(() => {
    loadIndicators();
  }, [loadIndicators]);

  const handleExtract = async (saveToDb) => {
    if (!rawText.trim()) return;
    setExtracting(true);
    setActionError('');
    setExtractResult(null);
    try {
      const res = await extractIocsFromText({
        text: rawText,
        source: 'ioc-explorer-extractor',
        save: saveToDb,
      });
      setExtractResult(res);
      if (saveToDb) {
        await Promise.all([loadStats(), loadIndicators()]);
      }
    } catch (err) {
      setActionError(extractApiError(err, 'IOC extraction failed.'));
    } finally {
      setExtracting(false);
    }
  };

  const handleScanStoredThreats = async () => {
    setScanningThreats(true);
    setActionError('');
    setExtractResult(null);
    try {
      const res = await scanStoredThreatsForIocs(50);
      setExtractResult({
        fromThreatScan: true,
        ...res,
      });
      await Promise.all([loadStats(), loadIndicators()]);
    } catch (err) {
      setActionError(extractApiError(err, 'Unable to scan stored threats.'));
    } finally {
      setScanningThreats(false);
    }
  };

  const handleInspectIoc = async (id) => {
    setLoadingDetail(true);
    try {
      const fullIoc = await fetchIndicatorById(id);
      setSelectedIoc(fullIoc);
    } catch (err) {
      setActionError(extractApiError(err, 'Unable to fetch IOC details.'));
    } finally {
      setLoadingDetail(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">IOC Extraction &amp; Explorer</h2>
          <p className="mt-1 text-xs text-slate-400">
            Extract, refang, validate, and deduplicate IPv4, Domain, URL, MD5, SHA-1, SHA-256, and CVE indicators.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleScanStoredThreats}
            disabled={scanningThreats}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-55 cursor-pointer"
          >
            <FileSearch className={`h-3.5 w-3.5 ${scanningThreats ? 'animate-pulse' : ''}`} />
            {scanningThreats ? 'Scanning Threats...' : 'Scan Stored Threats for IOCs'}
          </button>

          <button
            type="button"
            onClick={() => {
              loadStats();
              loadIndicators();
            }}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Type Breakdown Stats */}
      {stats && (
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-8">
          <button
            type="button"
            onClick={() => {
              setPage(1);
              setType('');
            }}
            className={`rounded-lg border p-2.5 text-left transition cursor-pointer ${
              type === '' ? 'border-cyan-500/50 bg-cyan-500/10' : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
            }`}
          >
            <span className="block text-[10px] uppercase tracking-wider text-slate-400">Total IOCs</span>
            <span className="mt-0.5 block text-lg font-bold text-slate-100">{stats.total ?? 0}</span>
          </button>

          {TYPE_LABELS.map(({ key, label }) => (
            <button
              key={key}
              type="button"
              onClick={() => {
                setPage(1);
                setType(key === type ? '' : key);
              }}
              className={`rounded-lg border p-2.5 text-left transition cursor-pointer ${
                type === key
                  ? 'border-cyan-500/50 bg-cyan-500/10'
                  : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
              }`}
            >
              <span className="block text-[10px] uppercase tracking-wider text-slate-400">{label}</span>
              <span className="mt-0.5 block text-lg font-bold text-cyan-300">{stats.byType?.[key] ?? 0}</span>
            </button>
          ))}
        </div>
      )}

      {/* Rule-Based IOC Extractor Box */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-200">
            <ScanText className="h-4 w-4 text-cyan-400" />
            Extract &amp; Normalize IOCs from Intelligence Text
          </div>
          <span className="text-[11px] text-slate-400">
            Supports refanging (e.g., <code className="text-cyan-300">hxxps://evil[.]com</code>)
          </span>
        </div>

        <textarea
          rows={3}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder="Paste advisory text, logs, or threat notes containing IPs, domains, URLs, MD5/SHA-1/SHA-256 hashes, or CVE IDs..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
        />

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={extracting || !rawText.trim()}
            onClick={() => handleExtract(false)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-45 cursor-pointer"
          >
            <Eye className="h-3.5 w-3.5" />
            Preview Only
          </button>
          <button
            type="button"
            disabled={extracting || !rawText.trim()}
            onClick={() => handleExtract(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-45 cursor-pointer"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {extracting ? 'Extracting...' : 'Extract & Save to Atlas'}
          </button>
        </div>

        {actionError && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
            {actionError}
          </div>
        )}

        {extractResult && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs text-emerald-200 space-y-2">
            <div className="flex items-center gap-2 font-medium">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              {extractResult.fromThreatScan ? (
                <span>
                  Scanned {extractResult.threatsScanned} stored threats → Extracted {extractResult.totalExtracted} IOC(s) (+{extractResult.inserted} new, ~{extractResult.updated} merged).
                </span>
              ) : (
                <span>
                  {extractResult.saved
                    ? `Extracted ${extractResult.extractedCount} unique IOC(s) (+${extractResult.persistence.inserted} new, ~${extractResult.persistence.updated} merged).`
                    : `Preview found ${extractResult.extractedCount} unique IOC(s) (not saved yet).`}
                </span>
              )}
            </div>

            {Array.isArray(extractResult.extracted) && extractResult.extracted.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {extractResult.extracted.map((ioc) => (
                  <span
                    key={`${ioc.type}:${ioc.normalizedValue}`}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
                  >
                    <span className="uppercase text-[10px] text-slate-400">{ioc.type}</span>
                    {ioc.normalizedValue}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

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
          title="No IOCs match your filters"
          description="Use the extractor above, scan stored threats, or sync public feeds in Threat Intelligence."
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
                  <th className="px-4 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {indicators.map((ioc) => (
                  <tr key={ioc._id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-cyan-300 break-all max-w-xs">{ioc.normalizedValue}</td>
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
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleInspectIoc(ioc._id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300 cursor-pointer"
                      >
                        <Eye className="h-3 w-3" />
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar pagination={pagination} onPageChange={setPage} />
        </>
      )}

      {/* Detail Inspection Modal */}
      {(selectedIoc || loadingDetail) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-semibold text-slate-100">Indicator Details</h3>
              <button
                type="button"
                onClick={() => setSelectedIoc(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {loadingDetail ? (
              <LoadingState title="Loading IOC metadata..." />
            ) : (
              selectedIoc && (
                <div className="space-y-3 text-xs">
                  <div>
                    <span className="text-slate-400">Normalized Value:</span>
                    <p className="mt-1 break-all rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-cyan-300">
                      {selectedIoc.normalizedValue}
                    </p>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                      <span className="text-slate-400">Type:</span>
                      <p className="mt-0.5 uppercase font-semibold text-slate-200">{selectedIoc.type}</p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                      <span className="text-slate-400">Confidence:</span>
                      <p className="mt-0.5 font-semibold text-slate-200">{selectedIoc.confidence}%</p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                      <span className="text-slate-400">First Seen:</span>
                      <p className="mt-0.5 text-slate-200">{new Date(selectedIoc.firstSeen).toLocaleString()}</p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                      <span className="text-slate-400">Last Seen:</span>
                      <p className="mt-0.5 text-slate-200">{new Date(selectedIoc.lastSeen).toLocaleString()}</p>
                    </div>
                  </div>

                  <div>
                    <span className="text-slate-400">Sources:</span>
                    <p className="mt-1 text-slate-200">{(selectedIoc.sources || []).join(', ') || '—'}</p>
                  </div>

                  {Array.isArray(selectedIoc.relatedThreats) && selectedIoc.relatedThreats.length > 0 && (
                    <div>
                      <span className="text-slate-400">Linked Threats:</span>
                      <ul className="mt-1.5 space-y-1.5">
                        {selectedIoc.relatedThreats.map((t) => (
                          <li
                            key={t._id}
                            className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5"
                          >
                            <span className="truncate text-slate-200">{t.title}</span>
                            <SeverityBadge value={t.severity} />
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default IocExplorerPage;
