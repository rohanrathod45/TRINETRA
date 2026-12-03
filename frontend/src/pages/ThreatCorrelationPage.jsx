import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Clock,
  GitMerge,
  Layers,
  Link2,
  Network,
  Play,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState } from '../components/common/StatusStates.jsx';
import CampaignDetailPanel, { CorrelationTypeBadge } from '../components/correlation/CampaignDetailPanel.jsx';
import { extractApiError } from '../services/api.js';
import {
  fetchCorrelatedCampaignById,
  fetchCorrelatedCampaigns,
  fetchCorrelationSummary,
  runThreatCorrelation,
} from '../services/core.service.js';

const TYPE_FILTERS = [
  { value: '', label: 'All Types' },
  { value: 'entity', label: 'Entity' },
  { value: 'multi-source', label: 'Multi-Source' },
  { value: 'temporal', label: 'Temporal' },
  { value: 'behavioral', label: 'Behavioral' },
];

const WINDOW_OPTIONS = [
  { value: 24, label: 'Last 24 Hours' },
  { value: 72, label: 'Last 72 Hours' },
  { value: 168, label: 'Last 7 Days' },
  { value: 720, label: 'Last 30 Days' },
];

const ThreatCorrelationPage = () => {
  const [summary, setSummary] = useState(null);
  const [campaigns, setCampaigns] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [typeFilter, setTypeFilter] = useState('');
  const [page, setPage] = useState(1);

  const [selectedId, setSelectedId] = useState(null);
  const selectedIdRef = useRef(null);
  const [selectedCampaign, setSelectedCampaign] = useState(null);
  const [loadingDetails, setLoadingDetails] = useState(false);

  const [windowHours, setWindowHours] = useState(168);
  const [runningEngine, setRunningEngine] = useState(false);
  const [lastRunStats, setLastRunStats] = useState(null);

  const [loadingPage, setLoadingPage] = useState(true);
  const [pageError, setPageError] = useState('');

  const selectCampaign = useCallback(async (id) => {
    selectedIdRef.current = id;
    setSelectedId(id);
    if (!id) {
      setSelectedCampaign(null);
      return;
    }
    setLoadingDetails(true);
    try {
      const detail = await fetchCorrelatedCampaignById(id);
      setSelectedCampaign(detail);
    } catch {
      setSelectedCampaign(null);
    } finally {
      setLoadingDetails(false);
    }
  }, []);

  const loadData = useCallback(
    async (targetPage = page, targetType = typeFilter) => {
      setLoadingPage(true);
      setPageError('');
      try {
        const params = { page: targetPage, limit: 8 };
        if (targetType) params.correlationType = targetType;

        const [summaryRes, listRes] = await Promise.all([
          fetchCorrelationSummary(),
          fetchCorrelatedCampaigns(params),
        ]);

        const items = listRes?.data || [];
        setSummary(summaryRes);
        setCampaigns(items);
        setPagination(listRes?.meta?.pagination || null);

        const activeId = selectedIdRef.current;
        if (items.length > 0 && (!activeId || !items.some((c) => c._id === activeId))) {
          await selectCampaign(items[0]._id);
        } else if (items.length === 0) {
          await selectCampaign(null);
        }
      } catch (err) {
        setPageError(extractApiError(err, 'Failed to load threat correlation data.'));
      } finally {
        setLoadingPage(false);
      }
    },
    [page, typeFilter, selectCampaign]
  );

  useEffect(() => {
    loadData(page, typeFilter);
  }, [loadData, page, typeFilter]);

  const handleRunEngine = async () => {
    setRunningEngine(true);
    setPageError('');
    try {
      const result = await runThreatCorrelation({ windowHours });
      setLastRunStats(result);
      setPage(1);
      await loadData(1, typeFilter);
      if (result.campaigns?.length > 0) {
        await selectCampaign(result.campaigns[0]._id);
      }
    } catch (err) {
      setPageError(extractApiError(err, 'Failed to execute threat correlation engine.'));
    } finally {
      setRunningEngine(false);
    }
  };

  if (loadingPage && !summary) {
    return (
      <LoadingState
        title="Loading Threat Correlation Engine..."
        message="Retrieving correlated incidents, entity matches, and MITRE behavior links."
      />
    );
  }

  if (pageError && !summary) {
    return <ErrorState title="Correlation Error" message={pageError} onRetry={() => loadData(page, typeFilter)} />;
  }

  const byType = summary?.byType || {};

  return (
    <div className="space-y-6">
      {/* Header & Correlation Controls */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <Network className="h-3.5 w-3.5" />
            Module 12 · Threat Correlation Engine
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Cross-Source &amp; Behavioral Threat Correlation
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Link isolated Threats, IOCs, Network Flows, and MITRE ATT&amp;CK behaviors into explainable incident campaigns.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={windowHours}
            onChange={(e) => setWindowHours(Number(e.target.value))}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            {WINDOW_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={handleRunEngine}
            disabled={runningEngine}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors cursor-pointer disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {runningEngine ? 'Correlating Records...' : 'Run Correlation Engine'}
          </button>

          <button
            type="button"
            onClick={() => loadData(page, typeFilter)}
            disabled={loadingPage}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingPage ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {lastRunStats && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
            Correlation pass completed over <strong>{lastRunStats.scannedRecords?.threats ?? 0}</strong> threats,{' '}
            <strong>{lastRunStats.scannedRecords?.indicators ?? 0}</strong> IOCs, and{' '}
            <strong>{lastRunStats.scannedRecords?.networkEvents ?? 0}</strong> network flows.
          </span>
          <span className="font-mono font-semibold text-emerald-300">
            {lastRunStats.incidentsCorrelated} Incident(s) Upserted
          </span>
        </div>
      )}

      {pageError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 text-xs text-rose-200">
          {pageError}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Correlated Incidents"
          value={summary?.totalCampaigns ?? 0}
          subtitle={`${summary?.linkedNetworkEvents ?? 0} network flows linked to IOCs`}
          icon={GitMerge}
          accent="cyan"
        />
        <StatCard
          title="Entity Correlations"
          value={byType.entity ?? 0}
          subtitle="Shared IP, CVE & IOC matches"
          icon={Link2}
          accent="emerald"
        />
        <StatCard
          title="Multi-Source IOCs"
          value={byType['multi-source'] ?? 0}
          subtitle="Confirmed by 2+ feeds"
          icon={Layers}
          accent="amber"
        />
        <StatCard
          title="Temporal / Behavioral"
          value={(byType.temporal ?? 0) + (byType.behavioral ?? 0)}
          subtitle="Burst windows & MITRE chains"
          icon={Clock}
          accent="rose"
        />
      </div>

      {/* Top Correlated MITRE Techniques */}
      {(summary?.topMitreTechniques || []).length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-400 mr-1">Top Correlated MITRE Techniques:</span>
          {summary.topMitreTechniques.map((item) => (
            <span
              key={item.technique}
              className="rounded-full border border-fuchsia-500/30 bg-fuchsia-500/10 px-2.5 py-0.5 text-[11px] font-mono text-fuchsia-300"
            >
              {item.technique} ({item.count})
            </span>
          ))}
        </div>
      )}

      {/* Split Workspace: Incidents List + Explainable Detail Inspector */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">Correlated Threat Campaigns</h2>
            <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
              {TYPE_FILTERS.map((tab) => (
                <button
                  key={tab.label}
                  type="button"
                  onClick={() => {
                    setTypeFilter(tab.value);
                    setPage(1);
                  }}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                    typeFilter === tab.value
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {campaigns.length === 0 ? (
            <EmptyState
              icon={Network}
              title="No correlated campaigns yet"
              description="Click Run Correlation Engine above to analyze stored Threats, Indicators, and Network Flows for entity, multi-source, temporal, and behavioral links."
            />
          ) : (
            <div className="space-y-3">
              {campaigns.map((camp) => {
                const isSelected = camp._id === selectedId;
                return (
                  <button
                    key={camp._id}
                    type="button"
                    onClick={() => selectCampaign(camp._id)}
                    className={`w-full text-left rounded-xl border p-4 transition-colors cursor-pointer space-y-2.5 ${
                      isSelected
                        ? 'border-cyan-500/60 bg-slate-900 shadow-sm'
                        : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <h3 className="text-sm font-semibold text-slate-100 line-clamp-1">{camp.name}</h3>
                      <span className="shrink-0 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-mono text-cyan-300">
                        {camp.correlationScore ?? 0}/100
                      </span>
                    </div>

                    <p className="text-xs text-slate-400 line-clamp-2">{camp.description}</p>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                      <div className="flex flex-wrap gap-1.5">
                        {(camp.correlationTypes || []).map((t) => (
                          <CorrelationTypeBadge key={t} type={t} />
                        ))}
                      </div>
                      <span className="text-[11px] font-mono text-slate-400">
                        {(camp.threats || []).length} Threats · {(camp.indicators || []).length} IOCs ·{' '}
                        {(camp.networkEvents || []).length} Flows
                      </span>
                    </div>
                  </button>
                );
              })}

              <PaginationBar pagination={pagination} onPageChange={(nextPage) => setPage(nextPage)} />
            </div>
          )}
        </div>

        <div className="lg:col-span-6">
          <CampaignDetailPanel campaign={selectedCampaign} loading={loadingDetails} />
        </div>
      </div>
    </div>
  );
};

export default ThreatCorrelationPage;
