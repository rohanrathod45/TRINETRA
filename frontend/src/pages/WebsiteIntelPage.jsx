import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  GitBranch,
  Globe,
  Lock,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { RiskLevelBadge } from '../components/predictions/FusionDetailPanel.jsx';
import { extractApiError } from '../services/api.js';
import { analyzeWebsiteDomain, fetchWebsiteCheckHistory } from '../services/core.service.js';

const MODE_A_PRESETS = [{ label: 'example.com', value: 'example.com' }, { label: 'cloudflare.com', value: 'cloudflare.com' }, { label: 'github.com', value: 'github.com' }];
const MODE_B_PRESETS = [
  { label: 'Low-Risk Hardened (:6001)', value: 'http://localhost:6001', safe: true },
  { label: 'High-Risk Vulnerable (:6002)', value: 'http://localhost:6002', safe: false },
];

const WebsiteIntelPage = () => {
  const [mode, setMode] = useState('A');
  const [target, setTarget] = useState('example.com');
  const [runFusion, setRunFusion] = useState(true);
  const [includeDemoTelemetry, setIncludeDemoTelemetry] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);

  const loadHistory = useCallback(async () => {
    try {
      const checks = await fetchWebsiteCheckHistory(8);
      setHistory(checks || []);
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleModeSwitch = (nextMode) => {
    setMode(nextMode);
    setError('');
    if (nextMode === 'B' && !target.includes('localhost')) {
      setTarget('http://localhost:6001');
    } else if (nextMode === 'A' && target.includes('localhost')) {
      setTarget('example.com');
    }
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!target.trim()) return;
    setAnalyzing(true);
    setError('');
    try {
      const res = await analyzeWebsiteDomain({
        target: target.trim(),
        mode,
        runFusion,
        includeDemoTelemetry: mode === 'B' ? includeDemoTelemetry : false,
      });
      setResult(res);
      await loadHistory();
    } catch (err) {
      setError(extractApiError(err, 'Website intelligence lookup failed.'));
    } finally {
      setAnalyzing(false);
    }
  };

  const fusionPred = result?.fusion?.prediction;
  const triggeredAlert = result?.fusion?.triggeredAlert;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <Globe className="h-3.5 w-3.5" />
            Mode A Passive &amp; Mode B Demo Website Intelligence
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Website Domain Threat Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect real public websites passively (Mode A) or compare your hardened vs vulnerable local demo sites (Mode B).
          </p>
        </div>

        <button
          type="button"
          onClick={loadHistory}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh History
        </button>
      </div>

      {/* Mode Selector */}
      <div className="grid gap-4 md:grid-cols-2">
        <button
          type="button"
          onClick={() => handleModeSwitch('A')}
          className={`rounded-xl border p-4 text-left transition cursor-pointer ${
            mode === 'A'
              ? 'border-cyan-500/60 bg-cyan-500/10'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center gap-2 text-cyan-300 font-semibold text-sm">
            <Globe className="h-4 w-4" />
            Mode A: External Website Intelligence (Passive Only)
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Safely queries public DNS, RDAP, TLS certificate, and HTTP security headers while blocking private IPs (no active scanning or exploitation).
          </p>
        </button>

        <button
          type="button"
          onClick={() => handleModeSwitch('B')}
          className={`rounded-xl border p-4 text-left transition cursor-pointer ${
            mode === 'B'
              ? 'border-emerald-500/60 bg-emerald-500/10'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center gap-2 text-emerald-300 font-semibold text-sm">
            <ShieldCheck className="h-4 w-4" />
            Mode B: Own Demo Target Inspection (:6001 / :6002)
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Live comparison between your Hardened Low-Risk Demo Site (:6001) and High-Vulnerability Demo Site (:6002) with ML telemetry &amp; Fusion alerts.
          </p>
        </button>
      </div>

      {/* Input Form */}
      <form
        onSubmit={handleAnalyze}
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12 items-end">
          <div className="md:col-span-5">
            <label className="block text-[11px] font-medium text-slate-400 mb-1">
              Website Domain or URL
            </label>
            <input
              type="text"
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={mode === 'B' ? 'http://localhost:6001 or http://localhost:6002' : 'e.g. example.com, cloudflare.com'}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="md:col-span-4 pb-1.5 space-y-1.5">
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={runFusion}
                onChange={(e) => setRunFusion(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
              />
              Compute AI Fusion Risk Score
            </label>
            {mode === 'B' && (
              <label className="flex items-center gap-2 text-xs text-emerald-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeDemoTelemetry}
                  onChange={(e) => setIncludeDemoTelemetry(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-emerald-500 focus:ring-emerald-500"
                />
                Include Mode B Traffic &amp; CVE Telemetry Demo
              </label>
            )}
          </div>

          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={analyzing || !target.trim()}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              {analyzing ? 'Inspecting Target...' : `Run Mode ${mode} Check`}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-400">
            {mode === 'B' ? 'Authorized Demo Sites:' : 'Sample public domains:'}
          </span>
          {mode === 'B'
            ? MODE_B_PRESETS.map((preset) => (
                <button
                  key={preset.value}
                  type="button"
                  onClick={() => setTarget(preset.value)}
                  className={`rounded-md border px-2.5 py-1 font-mono text-[11px] cursor-pointer ${
                    preset.safe
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                      : 'border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                  }`}
                >
                  {preset.label}
                </button>
              ))
            : MODE_A_PRESETS.map((preset) => (
                <button
                  key={preset.value}
                  type="button"
                  onClick={() => setTarget(preset.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-0.5 font-mono text-[11px] text-cyan-300 hover:border-cyan-500/40 cursor-pointer"
                >
                  {preset.label}
                </button>
              ))}
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 px-3 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}
      </form>

      {/* Inspection Result */}
      {!result ? (
        <EmptyState
          icon={Globe}
          badge={`Mode ${mode} Ready`}
          title={mode === 'B' ? 'Select a Mode B demo website above' : 'Enter a real domain above to inspect passively'}
          description={
            mode === 'B'
              ? 'Run node demo-targets/server.mjs and test http://localhost:6001 (Low Risk) vs http://localhost:6002 (High Risk) end-to-end.'
              : 'TRINETRA will resolve public DNS & RDAP records, inspect the TLS certificate and security headers, cross-match stored threat feeds, and compute an AI Fusion risk score.'
          }
        />
      ) : (
        <div className="space-y-6">
          {/* Top Result KPIs */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard
              title="Security Hygiene Posture"
              value={`${result.postureScore}%`}
              subtitle={`${result.httpHeaders?.passedCount ?? 0}/5 security headers present`}
              icon={ShieldCheck}
              accent={result.postureScore >= 70 ? 'emerald' : result.postureScore >= 40 ? 'amber' : 'rose'}
            />
            <StatCard
              title="DNS Resolved IPv4"
              value={result.dnsInfo?.a?.length ?? 0}
              subtitle={result.dnsInfo?.a?.[0] || 'None resolved'}
              icon={Server}
              accent="cyan"
            />
            <StatCard
              title="Feed Malicious Matches"
              value={result.feedMatches?.maliciousIndicators?.length ?? 0}
              subtitle={`${result.feedMatches?.relatedThreats?.length ?? 0} related threat advisories`}
              icon={ShieldAlert}
              accent={(result.feedMatches?.maliciousIndicators?.length ?? 0) > 0 ? 'rose' : 'emerald'}
            />
            <StatCard
              title="AI Fusion Risk Score"
              value={fusionPred ? `${fusionPred.riskScore}/100` : 'Skipped'}
              subtitle={fusionPred ? `${fusionPred.riskLevel} · Conf ${fusionPred.confidence}%` : 'Disabled for this check'}
              icon={Lock}
              accent={fusionPred?.riskLevel === 'CRITICAL' || fusionPred?.riskLevel === 'HIGH' ? 'rose' : 'cyan'}
            />
          </div>

          {triggeredAlert && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-3 text-xs text-rose-200 flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" />
                <strong>Auto-Alert Generated:</strong> {triggeredAlert.title} ({triggeredAlert.riskScore}/100)
              </span>
              <Link to="/alerts" className="underline text-rose-300 font-semibold">
                View in Alerts Console →
              </Link>
            </div>
          )}

          {/* Action Bar */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-mono font-bold text-cyan-300 text-sm">{result.target}</span>
              <span className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-[11px] text-slate-300">
                Mode {result.mode}
              </span>
              {fusionPred && <RiskLevelBadge level={fusionPred.riskLevel} />}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Link
                to={`/reports?target=${encodeURIComponent(result.target)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
              >
                <FileText className="h-3.5 w-3.5" />
                View Target Report
              </Link>
              <Link
                to={`/threat-graph?target=${encodeURIComponent(result.target)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
              >
                <GitBranch className="h-3.5 w-3.5" />
                Open in Threat Graph
              </Link>
            </div>
          </div>

          {/* Details Grid */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* DNS, RDAP & Mode B Exposures */}
            <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-100">DNS, Registration &amp; Surface Findings</h2>

              <div className="space-y-2 text-xs">
                <p className="text-slate-400">
                  IPv4 (A):{' '}
                  <span className="font-mono text-cyan-300">
                    {(result.dnsInfo?.a || []).join(', ') || 'None'}
                  </span>
                </p>
                <p className="text-slate-400">
                  Nameservers (NS):{' '}
                  <span className="font-mono text-slate-200">
                    {(result.dnsInfo?.ns || []).join(', ') || 'None'}
                  </span>
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] ${
                      result.dnsInfo?.spfPresent
                        ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                        : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                    }`}
                  >
                    SPF: {result.dnsInfo?.spfPresent ? 'Configured' : 'Missing'}
                  </span>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] ${
                      result.dnsInfo?.dmarcPresent
                        ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                        : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                    }`}
                  >
                    DMARC: {result.dnsInfo?.dmarcPresent ? 'Configured' : 'Missing'}
                  </span>
                </div>
              </div>

              {result.httpHeaders?.leakyBannerDetected && (
                <div className="rounded-lg border border-rose-500/35 bg-rose-950/20 p-3 text-xs text-rose-200 space-y-1">
                  <p className="font-semibold">Outdated / Leaky Server Fingerprints Detected:</p>
                  {result.httpHeaders.serverHeader && <p className="font-mono">Server: {result.httpHeaders.serverHeader}</p>}
                  {result.httpHeaders.poweredByHeader && (
                    <p className="font-mono">X-Powered-By: {result.httpHeaders.poweredByHeader}</p>
                  )}
                </div>
              )}

              {(result.modeBArtifacts || []).length > 0 && (
                <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3 text-xs text-amber-200 space-y-1">
                  <p className="font-semibold">Mode B Exposed Artifacts:</p>
                  <ul className="list-disc pl-4 space-y-0.5">
                    {result.modeBArtifacts.map((msg, i) => (
                      <li key={i}>{msg}</li>
                    ))}
                  </ul>
                </div>
              )}

              {result.rdapInfo?.available && (
                <div className="border-t border-slate-800 pt-3 text-xs space-y-1 text-slate-400">
                  <p>
                    Registrar: <strong className="text-slate-200">{result.rdapInfo.registrar || 'Unknown'}</strong>
                  </p>
                  {result.rdapInfo.registeredAt && (
                    <p>Registered: {new Date(result.rdapInfo.registeredAt).toLocaleDateString()}</p>
                  )}
                  {result.rdapInfo.expiresAt && (
                    <p>Expires: {new Date(result.rdapInfo.expiresAt).toLocaleDateString()}</p>
                  )}
                </div>
              )}
            </div>

            {/* TLS & HTTP Security Headers */}
            <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-100">TLS Certificate &amp; HTTP Security Headers</h2>

              {result.tlsInfo?.available ? (
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200">
                      Issuer: {result.tlsInfo.issuer}
                    </span>
                    <SeverityBadge value={result.tlsInfo.expired ? 'critical' : 'low'} />
                  </div>
                  <p className="text-slate-400">
                    Expires: {result.tlsInfo.validTo || '—'} ({result.tlsInfo.daysRemaining ?? '?'} days left) ·{' '}
                    {result.tlsInfo.protocol || 'TLS'}
                  </p>
                </div>
              ) : (
                <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3 text-xs text-amber-200">
                  {result.tlsInfo?.error || 'TLS handshake unavailable'}
                </div>
              )}

              {result.httpHeaders?.reachable ? (
                <div className="space-y-1.5">
                  {(result.httpHeaders.checks || []).map((chk) => (
                    <div
                      key={chk.header}
                      className="flex items-center justify-between rounded-md border border-slate-800 bg-slate-950/50 px-3 py-1.5 text-xs"
                    >
                      <span className="text-slate-300">{chk.label}</span>
                      {chk.present ? (
                        <span className="inline-flex items-center gap-1 text-emerald-300 font-medium">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Present
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-300 font-medium">
                          <XCircle className="h-3.5 w-3.5" /> Missing
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400">
                  HTTP header check unreachable ({result.httpHeaders?.error || 'connection refused — make sure target is running'}).
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* History */}
      {history.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">Recent Website Intelligence Checks</h2>
          <div className="space-y-2">
            {history.map((item) => (
              <div
                key={item._id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-cyan-300">{item.target}</span>
                  <span className="ml-2 text-slate-400">{item.rawSummary}</span>
                </div>
                <span className="text-[11px] text-slate-500">
                  Mode {item.mode} · {new Date(item.eventTimestamp).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default WebsiteIntelPage;
