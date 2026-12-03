import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Brain,
  FlaskConical,
  Gauge,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState } from '../components/common/StatusStates.jsx';
import FusionDetailPanel, { RiskLevelBadge } from '../components/predictions/FusionDetailPanel.jsx';
import { extractApiError } from '../services/api.js';
import {
  fetchPredictionById,
  fetchPredictions,
  fetchPredictionSummary,
  runBatchFusion,
  runFusionPrediction,
} from '../services/core.service.js';

const BAND_FILTERS = [
  { value: '', label: 'All Bands' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
];

const PredictionsPage = () => {
  const [summary, setSummary] = useState(null);
  const [predictions, setPredictions] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [riskFilter, setRiskFilter] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [page, setPage] = useState(1);

  const [selectedId, setSelectedId] = useState(null);
  const selectedIdRef = useRef(null);
  const [selectedPrediction, setSelectedPrediction] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [targetInput, setTargetInput] = useState('');
  const [modeInput, setModeInput] = useState('A');
  const [autoAlert, setAutoAlert] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [batchRunning, setBatchRunning] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [actionError, setActionError] = useState('');

  const [loadingPage, setLoadingPage] = useState(true);
  const [pageError, setPageError] = useState('');

  const selectPrediction = useCallback(async (id) => {
    selectedIdRef.current = id;
    setSelectedId(id);
    if (!id) {
      setSelectedPrediction(null);
      return;
    }
    setLoadingDetail(true);
    try {
      const detail = await fetchPredictionById(id);
      setSelectedPrediction(detail);
    } catch {
      setSelectedPrediction(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const loadData = useCallback(
    async (targetPage = page, targetBand = riskFilter, targetSearch = appliedSearch) => {
      setLoadingPage(true);
      setPageError('');
      try {
        const params = { page: targetPage, limit: 8 };
        if (targetBand) params.riskLevel = targetBand;
        if (targetSearch) params.search = targetSearch;

        const [sumRes, listRes] = await Promise.all([
          fetchPredictionSummary(),
          fetchPredictions(params),
        ]);

        const items = listRes?.data || [];
        setSummary(sumRes);
        setPredictions(items);
        setPagination(listRes?.meta?.pagination || null);

        if (sumRes?.suggestedTargets?.length > 0) {
          setTargetInput((prev) => prev || sumRes.suggestedTargets[0]);
        }

        const activeId = selectedIdRef.current;
        if (items.length > 0 && (!activeId || !items.some((p) => p._id === activeId))) {
          await selectPrediction(items[0]._id);
        } else if (items.length === 0) {
          await selectPrediction(null);
        }
      } catch (err) {
        setPageError(extractApiError(err, 'Failed to load AI Fusion predictions.'));
      } finally {
        setLoadingPage(false);
      }
    },
    [page, riskFilter, appliedSearch, selectPrediction]
  );

  useEffect(() => {
    loadData(page, riskFilter, appliedSearch);
  }, [loadData, page, riskFilter, appliedSearch]);

  const handleFuseSingle = async (e) => {
    e.preventDefault();
    if (!targetInput.trim()) return;

    setSubmitting(true);
    setActionError('');
    setActionMessage('');
    try {
      const res = await runFusionPrediction({
        target: targetInput.trim(),
        mode: modeInput,
        autoAlert,
      });
      const pred = res.prediction;
      setActionMessage(
        `Scored '${pred.target}' at ${pred.riskScore}/100 (${pred.riskLevel}) · Confidence ${pred.confidence}%${
          res.triggeredAlert ? ' · Alert auto-triggered/updated' : ''
        }`
      );
      setPage(1);
      await loadData(1, riskFilter, appliedSearch);
      await selectPrediction(pred._id);
    } catch (err) {
      setActionError(extractApiError(err, 'Failed to run AI Fusion risk scoring.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBatchFuse = async () => {
    setBatchRunning(true);
    setActionError('');
    setActionMessage('');
    try {
      const res = await runBatchFusion({ limit: 8, autoAlert });
      setActionMessage(
        `Auto-fused ${res.processedCount} active target(s); triggered or updated ${res.alertsTriggered} alert(s).`
      );
      setPage(1);
      await loadData(1, riskFilter, appliedSearch);
      if (res.predictions?.length > 0) {
        await selectPrediction(res.predictions[0]._id);
      }
    } catch (err) {
      setActionError(extractApiError(err, 'Failed to auto-fuse active targets.'));
    } finally {
      setBatchRunning(false);
    }
  };

  if (loadingPage && !summary) {
    return (
      <LoadingState
        title="Loading AI Fusion Risk Console..."
        message="Fetching predictive risk scores, confidence tiers, and factor breakdowns."
      />
    );
  }

  if (pageError && !summary) {
    return (
      <ErrorState
        title="Predictions Error"
        message={pageError}
        onRetry={() => loadData(page, riskFilter, appliedSearch)}
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <Brain className="h-3.5 w-3.5" />
            Module 13 · AI Fusion, Risk Scoring &amp; Prediction
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Unified Explainable Threat Risk Scoring
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Fuse IOC reputation, CVE/threat impact, Isolation Forest anomaly scores, ML threat classes, and Module 12 correlations into actionable 0–100 risk scores.
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadData(page, riskFilter, appliedSearch)}
          disabled={loadingPage}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loadingPage ? 'animate-spin' : ''}`} />
          Refresh Predictions
        </button>
      </div>

      {/* Prototype Risk Bands Notice */}
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs leading-relaxed text-amber-200 flex items-start gap-3">
        <FlaskConical className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <strong className="font-semibold text-amber-100">Prototype Risk Bands (Decision Support Only):</strong>{' '}
          <code>0–30 LOW</code> · <code>31–60 MEDIUM</code> · <code>61–80 HIGH</code> · <code>81–100 CRITICAL</code>.
          Scores represent explainable weighted academic fusion outputs across ingested intelligence and controlled Mode A/B telemetry.
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Stored Predictions"
          value={summary?.totalPredictions ?? 0}
          subtitle={`Engine ${summary?.modelVersion || 'trinetra-fusion-v1.0'}`}
          icon={Brain}
          accent="cyan"
        />
        <StatCard
          title="High & Critical Risk"
          value={summary?.highOrCriticalCount ?? 0}
          subtitle={`${summary?.riskDistribution?.CRITICAL ?? 0} Critical · ${summary?.riskDistribution?.HIGH ?? 0} High`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Avg Fusion Risk / Conf"
          value={`${summary?.avgRiskScore ?? 0}/100`}
          subtitle={`Mean confidence: ${summary?.avgConfidence ?? 0}%`}
          icon={Gauge}
          accent="amber"
        />
        <StatCard
          title="Auto-Triggered Alerts"
          value={summary?.autoGeneratedAlerts ?? 0}
          subtitle="Threshold >= 61 (HIGH/CRITICAL)"
          icon={AlertTriangle}
          accent="emerald"
        />
      </div>

      {/* Run Fusion Form */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Assess Target Risk via AI Fusion</h2>
            <p className="text-xs text-slate-400">
              Enter any domain, IPv4, CVE, URL, or hash observed in TRINETRA, or auto-fuse active threats/anomalies.
            </p>
          </div>

          <button
            type="button"
            onClick={handleBatchFuse}
            disabled={batchRunning}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-45"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {batchRunning ? 'Fusing Active Targets...' : 'Auto-Fuse Active Targets'}
          </button>
        </div>

        {(summary?.suggestedTargets || []).length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Suggested targets:</span>
            {summary.suggestedTargets.map((sug) => (
              <button
                key={sug}
                type="button"
                onClick={() => setTargetInput(sug)}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300 hover:border-cyan-500/50 cursor-pointer"
              >
                {sug}
              </button>
            ))}
          </div>
        )}

        <form onSubmit={handleFuseSingle} className="grid grid-cols-1 gap-3 md:grid-cols-12 items-end">
          <div className="md:col-span-5">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Target Identifier</label>
            <input
              type="text"
              required
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="e.g. 203.0.113.88, CVE-2024-..., evil.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="md:col-span-2">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Analysis Mode</label>
            <select
              value={modeInput}
              onChange={(e) => setModeInput(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="A">Mode A (Passive OSINT)</option>
              <option value="B">Mode B (Demo Telemetry)</option>
            </select>
          </div>

          <div className="md:col-span-3 flex items-center pb-2">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={autoAlert}
                onChange={(e) => setAutoAlert(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
              />
              Auto-create Alert on HIGH / CRITICAL
            </label>
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={submitting || !targetInput.trim()}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors cursor-pointer disabled:opacity-45"
            >
              <Play className="h-3.5 w-3.5" />
              {submitting ? 'Scoring...' : 'Assess Risk'}
            </button>
          </div>
        </form>

        {actionMessage && (
          <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 px-3.5 py-2 text-xs text-emerald-200">
            {actionMessage}
          </div>
        )}
        {actionError && (
          <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 px-3.5 py-2 text-xs text-rose-200">
            {actionError}
          </div>
        )}
      </div>

      {/* Split Workspace: Prediction History + Explainable Factor Inspector */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
              {BAND_FILTERS.map((band) => (
                <button
                  key={band.label}
                  type="button"
                  onClick={() => {
                    setRiskFilter(band.value);
                    setPage(1);
                  }}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                    riskFilter === band.value
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {band.label}
                </button>
              ))}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                setAppliedSearch(searchInput.trim());
                setPage(1);
              }}
              className="flex items-center gap-1.5"
            >
              <div className="relative">
                <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2" />
                <input
                  type="text"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Filter target..."
                  className="rounded-lg border border-slate-800 bg-slate-950 pl-8 pr-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none w-40"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40 cursor-pointer"
              >
                Go
              </button>
            </form>
          </div>

          {predictions.length === 0 ? (
            <EmptyState
              icon={Brain}
              title="No risk predictions recorded yet"
              description="Enter a target or click Auto-Fuse Active Targets above to compute composite 0–100 AI Fusion scores."
            />
          ) : (
            <div className="space-y-3">
              {predictions.map((pred) => {
                const isSelected = pred._id === selectedId;
                return (
                  <button
                    key={pred._id}
                    type="button"
                    onClick={() => selectPrediction(pred._id)}
                    className={`w-full text-left rounded-xl border p-4 transition-colors cursor-pointer space-y-2 ${
                      isSelected
                        ? 'border-cyan-500/60 bg-slate-900 shadow-sm'
                        : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3">
                      <span className="font-mono text-sm font-semibold text-slate-100 truncate">
                        {pred.target}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <RiskLevelBadge level={pred.riskLevel} />
                        <span className="font-mono text-sm font-bold text-slate-100">
                          {pred.riskScore}/100
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span>
                        Mode {pred.mode} · Class: <strong className="text-slate-300">{pred.mlCategory}</strong> · Conf{' '}
                        <strong className="text-cyan-300">{pred.confidence}%</strong>
                      </span>
                      <span>
                        {pred.alertTriggered ? '🔔 Alert Linked' : pred.modelVersion}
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
          <FusionDetailPanel prediction={selectedPrediction} loading={loadingDetail} />
        </div>
      </div>
    </div>
  );
};

export default PredictionsPage;
