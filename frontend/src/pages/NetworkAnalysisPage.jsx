import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FlaskConical,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import PaginationBar from '../components/common/PaginationBar.jsx';
import StatCard from '../components/common/StatCard.jsx';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SeverityBadge,
} from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import {
  analyzeNetworkFlows,
  fetchNetworkEvents,
  fetchNetworkSamples,
  fetchNetworkStats,
} from '../services/core.service.js';

const PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'OTHER'];

const INITIAL_FLOW_FORM = {
  srcIp: '10.0.1.15',
  dstIp: '198.51.100.10',
  dstPort: 443,
  protocol: 'HTTPS',
  connectionCount: 6,
  bytesSent: 1850,
  bytesReceived: 14200,
  uniqueDestinations: 1,
  failedConnections: 0,
  connectionDuration: 1.25,
  requestFrequency: 3.4,
};

const NUMERIC_FIELDS = [
  { key: 'dstPort', label: 'Destination Port', min: 0, max: 65535, step: '1' },
  { key: 'connectionCount', label: 'Connection Count', min: 0, step: '1' },
  { key: 'bytesSent', label: 'Bytes Sent', min: 0, step: '1' },
  { key: 'bytesReceived', label: 'Bytes Received', min: 0, step: '1' },
  { key: 'uniqueDestinations', label: 'Unique Destinations', min: 0, step: '1' },
  { key: 'failedConnections', label: 'Failed Connections', min: 0, step: '1' },
  { key: 'connectionDuration', label: 'Duration (sec)', min: 0, step: '0.01' },
  { key: 'requestFrequency', label: 'Request Freq (/s)', min: 0, step: '0.1' },
];

const FILTER_TABS = [
  { value: '', label: 'All Events' },
  { value: 'true', label: 'Anomalies Only' },
  { value: 'false', label: 'Benign Only' },
];

const formatPct = (val) => (typeof val === 'number' ? `${(val * 100).toFixed(1)}%` : '—');

const formatBytes = (num) => {
  const value = Number(num || 0);
  if (value >= 1048576) return `${(value / 1048576).toFixed(2)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
};

const toFlowPayload = (form) => ({
  srcIp: form.srcIp?.trim() || null,
  dstIp: form.dstIp?.trim() || null,
  dstPort: Number(form.dstPort) || 0,
  protocol: form.protocol || 'TCP',
  connectionCount: Number(form.connectionCount) || 0,
  bytesSent: Number(form.bytesSent) || 0,
  bytesReceived: Number(form.bytesReceived) || 0,
  uniqueDestinations: Number(form.uniqueDestinations) || 0,
  failedConnections: Number(form.failedConnections) || 0,
  connectionDuration: Number(form.connectionDuration) || 0,
  requestFrequency: Number(form.requestFrequency) || 0,
});

const NetworkAnalysisPage = () => {
  const [stats, setStats] = useState(null);
  const [samples, setSamples] = useState([]);
  const [events, setEvents] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [anomalyFilter, setAnomalyFilter] = useState('');
  const [page, setPage] = useState(1);

  const [loadingPage, setLoadingPage] = useState(true);
  const [pageError, setPageError] = useState('');

  const [flowForm, setFlowForm] = useState(INITIAL_FLOW_FORM);
  const [saveToDb, setSaveToDb] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState('');
  const [analysisOutput, setAnalysisOutput] = useState(null);

  const loadData = useCallback(async (targetPage = page, targetFilter = anomalyFilter) => {
    setLoadingPage(true);
    setPageError('');
    try {
      const params = { page: targetPage, limit: 10 };
      if (targetFilter) params.isAnomaly = targetFilter;

      const [statsRes, samplesRes, eventsRes] = await Promise.all([
        fetchNetworkStats(),
        fetchNetworkSamples(),
        fetchNetworkEvents(params),
      ]);

      setStats(statsRes);
      setSamples(samplesRes || []);
      setEvents(eventsRes?.data || []);
      setPagination(eventsRes?.meta?.pagination || null);
    } catch (err) {
      setPageError(extractApiError(err, 'Failed to load network anomaly data.'));
    } finally {
      setLoadingPage(false);
    }
  }, [page, anomalyFilter]);

  useEffect(() => {
    loadData(page, anomalyFilter);
  }, [loadData, page, anomalyFilter]);

  const handleFieldChange = (key, value) => {
    setFlowForm((prev) => ({ ...prev, [key]: value }));
  };

  const applySamplePreset = (sample) => {
    setFlowForm({
      srcIp: sample.srcIp || '',
      dstIp: sample.dstIp || '',
      dstPort: sample.dstPort ?? 443,
      protocol: sample.protocol || 'TCP',
      connectionCount: sample.connectionCount ?? 1,
      bytesSent: sample.bytesSent ?? 0,
      bytesReceived: sample.bytesReceived ?? 0,
      uniqueDestinations: sample.uniqueDestinations ?? 1,
      failedConnections: sample.failedConnections ?? 0,
      connectionDuration: sample.connectionDuration ?? 0,
      requestFrequency: sample.requestFrequency ?? 0,
    });
    setAnalyzeError('');
  };

  const runAnalysis = async (flowsPayload, datasetSource) => {
    setAnalyzing(true);
    setAnalyzeError('');
    try {
      const result = await analyzeNetworkFlows({
        flows: flowsPayload,
        datasetSource,
        isSimulated: true,
        save: saveToDb,
      });
      setAnalysisOutput(result);
      await loadData(1, anomalyFilter);
      setPage(1);
    } catch (err) {
      setAnalyzeError(extractApiError(err, 'Failed to run Isolation Forest anomaly detection.'));
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAnalyzeSingle = async (e) => {
    e.preventDefault();
    await runAnalysis([toFlowPayload(flowForm)], 'mode-b-demo-telemetry');
  };

  const handleRunAllPresets = async () => {
    if (!samples.length) return;
    await runAnalysis(samples.map(toFlowPayload), 'research-benchmark-presets');
  };

  const modelInfo = stats?.modelInfo;
  const metrics = modelInfo?.metrics;
  const cm = metrics?.confusion_matrix;

  if (loadingPage && !stats) {
    return (
      <LoadingState
        title="Loading Network Anomaly Console..."
        message="Checking Isolation Forest model status and stored network events."
      />
    );
  }

  if (pageError && !stats) {
    return <ErrorState title="Network Console Error" message={pageError} onRetry={() => loadData(page, anomalyFilter)} />;
  }

  return (
    <div className="space-y-6">
      {/* Header & Academic Scope Banner */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <Activity className="h-3.5 w-3.5" />
            Module 10 · AI Network Anomaly Detection
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Isolation Forest Network Flow Analyzer
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Score 9 flow-level traffic features using a scikit-learn StandardScaler + Isolation Forest pipeline via Python FastAPI.
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadData(page, anomalyFilter)}
          disabled={loadingPage}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loadingPage ? 'animate-spin' : ''}`} />
          Refresh Telemetry
        </button>
      </div>

      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs leading-relaxed text-amber-200 flex items-start gap-3">
        <FlaskConical className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <strong className="font-semibold text-amber-100">Research Benchmark &amp; Mode B Demo Telemetry Scope:</strong>{' '}
          This academic prototype evaluates flow records using a schema compatible with CICIDS2017 / UNSW-NB15 CSV exports and controlled simulated flows stored in MongoDB (<code className="text-amber-100">isSimulated: true</code>). It does not capture live production kernel packets.
        </div>
      </div>

      {/* KPI Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Analyzed Flow Events"
          value={stats?.totalEvents ?? 0}
          subtitle="Persisted NetworkEvent logs"
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Anomalies Flagged"
          value={stats?.anomalyCount ?? 0}
          subtitle="Isolation Forest outliers"
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Benign Flows"
          value={stats?.benignCount ?? 0}
          subtitle="Within normal baseline"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Model Status"
          value={modelInfo?.loaded ? modelInfo.model_version : 'Offline'}
          subtitle={
            modelInfo?.loaded && metrics
              ? `F1 ${formatPct(metrics.f1_score)} · Acc ${formatPct(metrics.accuracy)}`
              : modelInfo?.message || 'Start FastAPI service on :8000'
          }
          icon={Cpu}
          accent={modelInfo?.loaded ? 'cyan' : 'amber'}
        />
      </div>

      {/* Model Evaluation Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Trained Pipeline &amp; Held-Out Evaluation Metrics
              </h2>
              <p className="text-xs text-slate-400">
                Dataset: <span className="text-slate-200">{modelInfo?.dataset_source || 'Not loaded'}</span> ·{' '}
                Algorithm: <span className="text-slate-200">{modelInfo?.algorithm || 'IsolationForest'}</span>
              </p>
            </div>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
              modelInfo?.loaded
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            {modelInfo?.loaded ? (
              <>
                <CheckCircle2 className="h-3.5 w-3.5" />
                Artifact Loaded ({modelInfo.total_rows} training/eval rows)
              </>
            ) : (
              <>
                <AlertTriangle className="h-3.5 w-3.5" />
                FastAPI Model Offline
              </>
            )}
          </span>
        </div>

        {modelInfo?.loaded && metrics ? (
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Accuracy</p>
              <p className="mt-1 text-lg font-bold text-slate-100">{formatPct(metrics.accuracy)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Precision</p>
              <p className="mt-1 text-lg font-bold text-cyan-300">{formatPct(metrics.precision)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Recall</p>
              <p className="mt-1 text-lg font-bold text-emerald-300">{formatPct(metrics.recall)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">F1 Score</p>
              <p className="mt-1 text-lg font-bold text-slate-100">{formatPct(metrics.f1_score)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 col-span-2">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">
                Held-Out Confusion Matrix ({metrics.test_samples} test flows)
              </p>
              <div className="mt-1.5 flex flex-wrap gap-3 text-xs">
                <span className="text-emerald-300">TN: <strong>{cm?.tn ?? 0}</strong></span>
                <span className="text-amber-300">FP: <strong>{cm?.fp ?? 0}</strong></span>
                <span className="text-rose-300">FN: <strong>{cm?.fn ?? 0}</strong></span>
                <span className="text-cyan-300">TP: <strong>{cm?.tp ?? 0}</strong></span>
              </div>
            </div>
          </div>
        ) : (
          <p className="mt-4 text-xs text-slate-400">
            Start <code className="text-slate-200">ai-service</code> with <code className="text-slate-200">uvicorn app.main:app --port 8000</code> to view live pipeline metadata and score incoming flows.
          </p>
        )}
      </div>

      {/* Interactive Analyzer + Results */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Form & Benchmark Presets */}
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Test Network Flow Features</h2>
              <p className="text-xs text-slate-400">
                Select a Mode B benchmark preset or enter custom feature counts to score anomaly risk.
              </p>
            </div>

            <button
              type="button"
              onClick={handleRunAllPresets}
              disabled={analyzing || samples.length === 0 || !modelInfo?.loaded}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Run All {samples.length} Benchmark Flows
            </button>
          </div>

          {/* Preset Pills */}
          {samples.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {samples.map((sample) => {
                const isBenign = sample.expected === 'Benign';
                return (
                  <button
                    key={sample.presetName}
                    type="button"
                    onClick={() => applySamplePreset(sample)}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                      isBenign
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20'
                        : 'border-rose-500/30 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20'
                    }`}
                  >
                    {sample.presetName}
                  </button>
                );
              })}
            </div>
          )}

          <form onSubmit={handleAnalyzeSingle} className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="block text-[11px] font-medium text-slate-400 mb-1">Source IP</label>
                <input
                  type="text"
                  value={flowForm.srcIp}
                  onChange={(e) => handleFieldChange('srcIp', e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-400 mb-1">Destination IP</label>
                <input
                  type="text"
                  value={flowForm.dstIp}
                  onChange={(e) => handleFieldChange('dstIp', e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-400 mb-1">Protocol</label>
                <select
                  value={flowForm.protocol}
                  onChange={(e) => handleFieldChange('protocol', e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  {PROTOCOLS.map((proto) => (
                    <option key={proto} value={proto}>
                      {proto}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {NUMERIC_FIELDS.map((field) => (
                <div key={field.key}>
                  <label className="block text-[11px] font-medium text-slate-400 mb-1">{field.label}</label>
                  <input
                    type="number"
                    min={field.min}
                    max={field.max}
                    step={field.step}
                    value={flowForm[field.key]}
                    onChange={(e) => handleFieldChange(field.key, e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              ))}
            </div>

            {analyzeError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
                {analyzeError}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveToDb}
                  onChange={(e) => setSaveToDb(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
                />
                Persist analyzed events to MongoDB
              </label>

              <button
                type="submit"
                disabled={analyzing || !modelInfo?.loaded}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Play className="h-3.5 w-3.5" />
                {analyzing ? 'Scoring Flow...' : 'Analyze Flow'}
              </button>
            </div>
          </form>
        </div>

        {/* Scored Results Panel */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-slate-100">Latest Detection Output</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Calibrated anomaly score, severity tier, and contributing feature deviations.
          </p>

          {!analysisOutput ? (
            <div className="mt-4 flex-1 flex items-center justify-center">
              <EmptyState
                icon={Activity}
                title="No flow scored in this session"
                description="Pick a preset or enter custom traffic counts and click Analyze Flow to inspect Isolation Forest scoring."
              />
            </div>
          ) : (
            <div className="mt-4 space-y-3 overflow-y-auto max-h-[380px] pr-1">
              <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs">
                <span className="text-slate-400">
                  Analyzed <strong className="text-slate-100">{analysisOutput.totalFlows}</strong> flow(s)
                </span>
                <span className={analysisOutput.anomaliesDetected > 0 ? 'text-rose-300 font-semibold' : 'text-emerald-300 font-semibold'}>
                  {analysisOutput.anomaliesDetected} Anomaly(ies) Detected
                </span>
              </div>

              {(analysisOutput.results || []).map((res) => (
                <div
                  key={res.index}
                  className={`rounded-lg border p-3.5 space-y-2 ${
                    res.is_anomaly
                      ? 'border-rose-500/35 bg-rose-950/15'
                      : 'border-emerald-500/30 bg-emerald-950/10'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-100">
                        Flow #{res.index + 1} · {res.is_anomaly ? 'Anomalous' : 'Benign'}
                      </span>
                      <SeverityBadge value={res.severity} />
                    </div>
                    <span className="text-xs font-mono text-slate-200">
                      Score: {formatPct(res.anomaly_score)}
                    </span>
                  </div>

                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full transition-all ${res.is_anomaly ? 'bg-rose-500' : 'bg-emerald-500'}`}
                      style={{ width: `${Math.min(100, Math.max(4, Math.round((res.anomaly_score || 0) * 100)))}%` }}
                    />
                  </div>

                  <ul className="space-y-1 text-[11px] text-slate-300 list-disc pl-4">
                    {(res.reasons || []).map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Persisted Network Events Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Persisted Network Event History</h2>
            <p className="text-xs text-slate-400">
              Flow telemetry stored in MongoDB <code className="text-slate-300">NetworkEvent</code> collection.
            </p>
          </div>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950 p-1">
            {FILTER_TABS.map((tab) => (
              <button
                key={tab.label}
                type="button"
                onClick={() => {
                  setAnomalyFilter(tab.value);
                  setPage(1);
                }}
                className={`rounded-md px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  anomalyFilter === tab.value
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {events.length === 0 ? (
          <EmptyState
            icon={Activity}
            title="No network events found"
            description="Analyze a benchmark preset or custom flow above to populate persisted anomaly detection events."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="py-2.5 pr-4">Flow Endpoint</th>
                    <th className="py-2.5 pr-4">Proto / Port</th>
                    <th className="py-2.5 pr-4">Traffic Metrics</th>
                    <th className="py-2.5 pr-4">Source Mode</th>
                    <th className="py-2.5 pr-4">Score</th>
                    <th className="py-2.5">Prediction</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {events.map((ev) => (
                    <tr key={ev._id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-4 font-mono text-slate-200">
                        <div>{ev.srcIp || '0.0.0.0'} → {ev.dstIp || '0.0.0.0'}</div>
                        <div className="text-[11px] text-slate-500">
                          {ev.capturedAt ? new Date(ev.capturedAt).toLocaleString() : '—'}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-slate-200">
                          {ev.protocol} :{ev.dstPort}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-slate-300">
                        <div>
                          Conns: <strong>{ev.connectionCount}</strong> · Failed: <strong>{ev.failedConnections}</strong>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          Sent {formatBytes(ev.bytesSent)} · Recv {formatBytes(ev.bytesReceived)} · {ev.requestFrequency}/s
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300">
                          {ev.isSimulated ? 'Demo / Benchmark' : 'External CSV'}
                        </span>
                        <div className="text-[10px] text-slate-500 mt-0.5">{ev.datasetSource}</div>
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-200">
                        {formatPct(ev.anomalyScore)}
                      </td>
                      <td className="py-3">
                        <span
                          className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                            ev.isAnomaly
                              ? 'border-rose-500/35 bg-rose-500/15 text-rose-300'
                              : 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                          }`}
                        >
                          {ev.predictedLabel || (ev.isAnomaly ? 'Anomalous' : 'Benign')}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <PaginationBar pagination={pagination} onPageChange={(nextPage) => setPage(nextPage)} />
          </>
        )}
      </div>
    </div>
  );
};

export default NetworkAnalysisPage;
