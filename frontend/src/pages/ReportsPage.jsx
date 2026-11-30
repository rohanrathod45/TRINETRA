import { useCallback, useEffect, useState } from 'react';
import { Download, FileText, RefreshCw } from 'lucide-react';
import { EmptyState, ErrorState, LoadingState } from '../components/common/StatusStates.jsx';
import { extractApiError } from '../services/api.js';
import { fetchOverviewReport } from '../services/core.service.js';

const ReportsPage = () => {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchOverviewReport();
      setReport(data);
    } catch (err) {
      setError(extractApiError(err, 'Unable to generate overview report.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReport();
  }, [loadReport]);

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `trinetra-overview-report-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  if (loading) return <LoadingState title="Generating Overview Report" />;
  if (error) return <ErrorState message={error} onRetry={loadReport} />;

  const summary = report?.summary || {};
  const hasAnyData = Object.values(summary).some((count) => count > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Analysis Reports</h2>
          <p className="mt-1 text-xs text-slate-400">
            Structured platform intelligence summary generated from MongoDB Atlas records.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={loadReport}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            disabled={!report}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {!hasAnyData ? (
        <EmptyState
          icon={FileText}
          title="No intelligence records to report yet"
          description="Once threat feeds, IOCs, predictions, or alerts exist in MongoDB, detailed overview and target-specific reports (plus PDF export in Module 14) will render here."
        />
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 text-xs text-slate-400">
            <span>Report Type: <strong className="text-slate-200">{report.reportType}</strong></span>
            <span>Generated: {new Date(report.generatedAt).toLocaleString()}</span>
          </div>

          <div className="grid gap-3 sm:grid-cols-5">
            {Object.entries(summary).map(([key, val]) => (
              <div key={key} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-center">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">{key.replace('total', '')}</p>
                <p className="mt-1 text-xl font-bold text-cyan-300">{val}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default ReportsPage;
