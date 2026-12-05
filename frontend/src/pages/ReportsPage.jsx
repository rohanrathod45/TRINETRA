import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Download,
  FileDown,
  FileText,
  GitBranch,
  Printer,
  RefreshCw,
  Search,
} from 'lucide-react';
import StatCard from '../components/common/StatCard.jsx';
import { EmptyState, ErrorState, LoadingState, SeverityBadge } from '../components/common/StatusStates.jsx';
import { RiskLevelBadge } from '../components/predictions/FusionDetailPanel.jsx';
import { extractApiError } from '../services/api.js';
import { fetchOverviewReport, fetchTargetReport } from '../services/core.service.js';
import { exportOverviewReportPdf, exportTargetReportPdf } from '../utils/reportPdf.js';

const ReportsPage = () => {
  const [searchParams] = useSearchParams();
  const initialTarget = searchParams.get('target') || '';

  const [reportMode, setReportMode] = useState(initialTarget ? 'target' : 'overview');
  const [targetInput, setTargetInput] = useState(initialTarget);
  const [activeTarget, setActiveTarget] = useState(initialTarget);

  const [overviewReport, setOverviewReport] = useState(null);
  const [targetReport, setTargetReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchOverviewReport();
      setOverviewReport(data);
    } catch (err) {
      setError(extractApiError(err, 'Unable to generate overview report.'));
    } finally {
      setLoading(false);
    }
  }, []);

  const loadTarget = useCallback(async (targetValue) => {
    if (!targetValue || targetValue.trim().length < 2) return;
    setLoading(true);
    setError('');
    try {
      const data = await fetchTargetReport(targetValue.trim());
      setTargetReport(data);
      setActiveTarget(targetValue.trim());
    } catch (err) {
      setError(extractApiError(err, 'Unable to generate target assessment report.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
    if (initialTarget) {
      loadTarget(initialTarget);
    }
  }, [initialTarget, loadOverview, loadTarget]);

  const currentReport = reportMode === 'overview' ? overviewReport : targetReport;

  const handleDownloadJson = () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const slug =
      reportMode === 'target' && activeTarget
        ? `target-${activeTarget.replace(/[^a-zA-Z0-9._-]/g, '_')}`
        : 'overview';
    link.download = `trinetra-${slug}-report-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadPdf = () => {
    if (!currentReport) return;
    if (reportMode === 'overview') {
      exportOverviewReportPdf(currentReport);
    } else {
      exportTargetReportPdf(currentReport);
    }
  };

  const summary = overviewReport?.summary || {};
  const hasAnyOverview = Object.values(summary).some((count) => count > 0);

  return (
    <div className="space-y-6">
      {/* Header & Export Controls */}
      <div className="flex flex-wrap items-start justify-between gap-4 print:hidden">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            <FileText className="h-3.5 w-3.5" />
            Module 14 · Analysis &amp; Executive Reports
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-50">
            Overview &amp; Target Threat Intelligence Reports
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Generate structured security summaries across feeds, IOCs, network ML, correlation campaigns, fusion scores, and alerts with JSON and PDF export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => (reportMode === 'overview' ? loadOverview() : loadTarget(activeTarget))}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            disabled={!currentReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-45 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleDownloadPdf}
            disabled={!currentReport}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-45 cursor-pointer"
          >
            <FileDown className="h-3.5 w-3.5" />
            Download PDF
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            disabled={!currentReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-45 cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print
          </button>
        </div>
      </div>

      {/* Mode Switcher & Target Lookup */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3 print:hidden">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-1">
            <button
              type="button"
              onClick={() => setReportMode('overview')}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium cursor-pointer ${
                reportMode === 'overview'
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Platform Overview Report
            </button>
            <button
              type="button"
              onClick={() => setReportMode('target')}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium cursor-pointer ${
                reportMode === 'target'
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Target Assessment Report
            </button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              setReportMode('target');
              loadTarget(targetInput);
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <div className="relative">
              <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2.5" />
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="Target IP, domain, CVE..."
                className="rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none w-56"
              />
            </div>
            <button
              type="submit"
              disabled={!targetInput.trim()}
              className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-45 cursor-pointer"
            >
              Build Target Report
            </button>
          </form>
        </div>

        {(overviewReport?.suggestedTargets || []).length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Quick Targets:</span>
            {overviewReport.suggestedTargets.map((sug) => (
              <button
                key={sug}
                type="button"
                onClick={() => {
                  setTargetInput(sug);
                  setReportMode('target');
                  loadTarget(sug);
                }}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300 hover:border-cyan-500/40 cursor-pointer"
              >
                {sug}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Report Body */}
      {loading && !currentReport ? (
        <LoadingState title="Generating Intelligence Report..." />
      ) : error && !currentReport ? (
        <ErrorState
          message={error}
          onRetry={() => (reportMode === 'overview' ? loadOverview() : loadTarget(activeTarget))}
        />
      ) : reportMode === 'overview' ? (
        !hasAnyOverview ? (
          <EmptyState
            icon={FileText}
            title="No intelligence records to report yet"
            description="Ingest public threat feeds, run network analysis, correlate campaigns, or fuse predictions to generate platform reports."
          />
        ) : (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
              <StatCard title="Threats" value={summary.totalThreats ?? 0} accent="amber" />
              <StatCard title="IOCs" value={summary.totalIndicators ?? 0} accent="cyan" />
              <StatCard title="Intel Scans" value={summary.totalEvents ?? 0} accent="cyan" />
              <StatCard title="Network Flows" value={summary.totalNetworkEvents ?? 0} accent="emerald" />
              <StatCard title="Campaigns" value={summary.totalCampaigns ?? 0} accent="amber" />
              <StatCard title="Predictions" value={summary.totalPredictions ?? 0} accent="emerald" />
              <StatCard title="Alerts" value={summary.totalAlerts ?? 0} accent="rose" />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">
                  Recent AI Fusion Predictions
                </h2>
                {(overviewReport.recentPredictions || []).length === 0 ? (
                  <p className="text-xs text-slate-500">No predictions scored yet.</p>
                ) : (
                  <div className="space-y-2">
                    {overviewReport.recentPredictions.map((pred) => (
                      <div
                        key={pred._id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <p className="font-mono font-semibold text-slate-200 truncate">{pred.target}</p>
                          <p className="text-[11px] text-slate-400">
                            Class: {pred.mlCategory} · Conf {pred.confidence}%
                          </p>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <RiskLevelBadge level={pred.riskLevel} />
                          <span className="font-mono font-bold text-slate-100">{pred.riskScore}/100</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">
                  Open High &amp; Critical Alerts
                </h2>
                {(overviewReport.openCriticalAlerts || []).length === 0 ? (
                  <p className="text-xs text-slate-500">No open high or critical alerts.</p>
                ) : (
                  <div className="space-y-2">
                    {overviewReport.openCriticalAlerts.map((al) => (
                      <div
                        key={al._id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <p className="font-semibold text-slate-200 truncate">{al.title}</p>
                          <p className="text-[11px] text-slate-400">
                            Target: {al.target || 'N/A'} · Risk {al.riskScore}/100
                          </p>
                        </div>
                        <SeverityBadge value={al.severity} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {(overviewReport.topCampaigns || []).length > 0 && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Top Correlated Campaigns</h2>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {overviewReport.topCampaigns.map((camp) => (
                    <div
                      key={camp._id}
                      className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-1.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100 truncate">{camp.name}</span>
                        <span className="font-mono text-cyan-300 shrink-0">{camp.correlationScore}/100</span>
                      </div>
                      <p className="text-[11px] text-slate-400 line-clamp-2">{camp.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )
      ) : !targetReport ? (
        <EmptyState
          icon={Search}
          title="Enter a target to generate a consolidated report"
          description="Type an IPv4 address, domain, hash, or CVE above (or select a Quick Target chip) to inspect all correlated intelligence."
        />
      ) : (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Target Assessment</p>
              <h2 className="text-xl font-bold font-mono text-cyan-300">{targetReport.target}</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Generated {new Date(targetReport.generatedAt).toLocaleString()}
              </p>
            </div>
            <Link
              to={`/threat-graph?target=${encodeURIComponent(targetReport.target)}`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 print:hidden"
            >
              <GitBranch className="h-3.5 w-3.5" />
              Open in Threat Graph
            </Link>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
            <StatCard title="Indicators" value={targetReport.summary?.indicatorCount ?? 0} accent="cyan" />
            <StatCard title="Threats" value={targetReport.summary?.threatCount ?? 0} accent="amber" />
            <StatCard title="Campaigns" value={targetReport.summary?.campaignCount ?? 0} accent="amber" />
            <StatCard title="Network Flows" value={targetReport.summary?.networkEventCount ?? 0} accent="emerald" />
            <StatCard title="Intel Scans" value={targetReport.summary?.eventCount ?? 0} accent="cyan" />
            <StatCard title="Predictions" value={targetReport.summary?.predictionCount ?? 0} accent="emerald" />
            <StatCard title="Alerts" value={targetReport.summary?.alertCount ?? 0} accent="rose" />
          </div>

          {targetReport.latestPrediction && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">Latest AI Fusion Risk Assessment</h3>
                <div className="flex items-center gap-2">
                  <RiskLevelBadge level={targetReport.latestPrediction.riskLevel} />
                  <span className="font-mono text-sm font-bold text-slate-100">
                    {targetReport.latestPrediction.riskScore}/100
                  </span>
                </div>
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {(targetReport.latestPrediction.factors || []).map((f, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1"
                  >
                    <div className="flex justify-between font-semibold text-slate-200">
                      <span>{f.name}</span>
                      <span className="font-mono text-cyan-300">+{f.contribution}</span>
                    </div>
                    <p className="text-[11px] text-slate-400">{f.reason}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {(targetReport.mitreTechniques || []).length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-slate-400">Observed MITRE ATT&amp;CK Techniques:</span>
              {targetReport.mitreTechniques.map((t) => (
                <span
                  key={t}
                  className="rounded-full border border-fuchsia-500/30 bg-fuchsia-500/10 px-2.5 py-0.5 text-[11px] font-mono text-fuchsia-300"
                >
                  {t}
                </span>
              ))}
            </div>
          )}

          {(targetReport.alerts || []).length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-2">
              <h3 className="text-sm font-semibold text-slate-100">Triggered Security Alerts</h3>
              {targetReport.alerts.map((al) => (
                <div
                  key={al._id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                >
                  <span className="font-medium text-slate-200">{al.title}</span>
                  <div className="flex items-center gap-2">
                    <SeverityBadge value={al.severity} />
                    <SeverityBadge value={al.status} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default ReportsPage;
