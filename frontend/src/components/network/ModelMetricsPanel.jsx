import { AlertTriangle, CheckCircle2, Cpu, Layers } from 'lucide-react';

const formatPct = (val) => (typeof val === 'number' ? `${(val * 100).toFixed(1)}%` : '—');

const ModelMetricsPanel = ({ modelInfo, classifierInfo }) => {
  const anomMetrics = modelInfo?.metrics;
  const anomCm = anomMetrics?.confusion_matrix;

  const clfMetrics = classifierInfo?.metrics;
  const clfCm = clfMetrics?.confusion_matrix;
  const perClass = clfMetrics?.per_class || {};
  const comparison = classifierInfo?.model_comparison || [];

  return (
    <div className="space-y-6">
      {/* Module 10 Anomaly Detector Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Module 10 · Unsupervised Anomaly Detection Pipeline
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
                {modelInfo.model_version} ({modelInfo.total_rows} rows)
              </>
            ) : (
              <>
                <AlertTriangle className="h-3.5 w-3.5" />
                Anomaly Model Offline
              </>
            )}
          </span>
        </div>

        {modelInfo?.loaded && anomMetrics ? (
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Accuracy</p>
              <p className="mt-1 text-lg font-bold text-slate-100">{formatPct(anomMetrics.accuracy)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Precision</p>
              <p className="mt-1 text-lg font-bold text-cyan-300">{formatPct(anomMetrics.precision)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Recall</p>
              <p className="mt-1 text-lg font-bold text-emerald-300">{formatPct(anomMetrics.recall)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">F1 Score</p>
              <p className="mt-1 text-lg font-bold text-slate-100">{formatPct(anomMetrics.f1_score)}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 col-span-2">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">
                Binary Held-Out Matrix ({anomMetrics.test_samples} flows)
              </p>
              <div className="mt-1.5 flex flex-wrap gap-3 text-xs">
                <span className="text-emerald-300">TN: <strong>{anomCm?.tn ?? 0}</strong></span>
                <span className="text-amber-300">FP: <strong>{anomCm?.fp ?? 0}</strong></span>
                <span className="text-rose-300">FN: <strong>{anomCm?.fn ?? 0}</strong></span>
                <span className="text-cyan-300">TP: <strong>{anomCm?.tp ?? 0}</strong></span>
              </div>
            </div>
          </div>
        ) : (
          <p className="mt-4 text-xs text-slate-400">
            Start <code className="text-slate-200">ai-service</code> to inspect live Isolation Forest metrics.
          </p>
        )}
      </div>

      {/* Module 11 Supervised Threat Classifier Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Module 11 · Supervised Multi-Class Threat Classifier
              </h2>
              <p className="text-xs text-slate-400">
                Selected Model: <span className="text-slate-200">{classifierInfo?.selected_algorithm || 'Not loaded'}</span> ·{' '}
                Classes: <span className="text-slate-200">{(classifierInfo?.classes || []).join(', ') || '—'}</span>
              </p>
            </div>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
              classifierInfo?.loaded
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            {classifierInfo?.loaded ? (
              <>
                <CheckCircle2 className="h-3.5 w-3.5" />
                {classifierInfo.model_version}
              </>
            ) : (
              <>
                <AlertTriangle className="h-3.5 w-3.5" />
                Classifier Offline
              </>
            )}
          </span>
        </div>

        {classifierInfo?.loaded && clfMetrics ? (
          <>
            {/* Top Summary & Model Benchmark Comparison */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">Accuracy</p>
                <p className="mt-1 text-lg font-bold text-slate-100">{formatPct(clfMetrics.accuracy)}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">Macro Precision</p>
                <p className="mt-1 text-lg font-bold text-cyan-300">{formatPct(clfMetrics.macro_precision)}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">Macro Recall</p>
                <p className="mt-1 text-lg font-bold text-emerald-300">{formatPct(clfMetrics.macro_recall)}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">Macro / Weighted F1</p>
                <p className="mt-1 text-lg font-bold text-slate-100">
                  {formatPct(clfMetrics.macro_f1)} / {formatPct(clfMetrics.weighted_f1)}
                </p>
              </div>
            </div>

            {comparison.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                  Model Benchmark Comparison ({clfMetrics.test_samples} Held-Out Test Flows)
                </p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {comparison.map((row) => (
                    <div
                      key={row.algorithm}
                      className="flex items-center justify-between rounded-md border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs"
                    >
                      <span className="font-medium text-slate-200">{row.algorithm}</span>
                      <span className="font-mono text-cyan-300">
                        Acc {formatPct(row.accuracy)} · Macro-F1 {formatPct(row.macro_f1)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Per-Class Metrics & Confusion Matrix */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <div className="lg:col-span-6 overflow-x-auto">
                <p className="text-xs font-semibold text-slate-200 mb-2">Per-Class Evaluation Report</p>
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="py-2 pr-3">Class</th>
                      <th className="py-2 pr-3">Precision</th>
                      <th className="py-2 pr-3">Recall</th>
                      <th className="py-2 pr-3">F1</th>
                      <th className="py-2">Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {Object.entries(perClass).map(([cls, row]) => (
                      <tr key={cls}>
                        <td className="py-2 pr-3 font-medium text-slate-200">{cls}</td>
                        <td className="py-2 pr-3 font-mono text-cyan-300">{formatPct(row.precision)}</td>
                        <td className="py-2 pr-3 font-mono text-emerald-300">{formatPct(row.recall)}</td>
                        <td className="py-2 pr-3 font-mono text-slate-100">{formatPct(row.f1_score)}</td>
                        <td className="py-2 font-mono text-slate-400">{row.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {clfCm?.labels?.length > 0 && (
                <div className="lg:col-span-6 overflow-x-auto">
                  <p className="text-xs font-semibold text-slate-200 mb-2">
                    Multi-Class Confusion Matrix (Actual rows × Predicted columns)
                  </p>
                  <table className="w-full text-center text-[11px] border-collapse">
                    <thead>
                      <tr className="text-slate-400 border-b border-slate-800">
                        <th className="py-1.5 px-2 text-left">Actual \ Pred</th>
                        {clfCm.labels.map((lbl) => (
                          <th key={lbl} className="py-1.5 px-2 font-medium">
                            {lbl.replace('CredentialAttack', 'Cred').replace('DataExfiltration', 'Exfil')}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {clfCm.labels.map((rowLbl, rIdx) => (
                        <tr key={rowLbl}>
                          <td className="py-1.5 px-2 text-left font-medium text-slate-300">
                            {rowLbl.replace('CredentialAttack', 'Cred').replace('DataExfiltration', 'Exfil')}
                          </td>
                          {(clfCm.matrix?.[rIdx] || []).map((val, cIdx) => {
                            const isDiag = rIdx === cIdx;
                            return (
                              <td
                                key={`${rIdx}-${cIdx}`}
                                className={`py-1.5 px-2 font-mono ${
                                  isDiag
                                    ? 'bg-emerald-500/15 text-emerald-300 font-bold'
                                    : val > 0
                                      ? 'bg-rose-500/15 text-rose-300 font-semibold'
                                      : 'text-slate-500'
                                }`}
                              >
                                {val}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <p className="text-[11px] text-slate-400">
              Note: Held-out metrics reflect the synthetic research-benchmark sample CSV (distributional archetypes modeled after CICIDS2017 / UNSW-NB15). Retrain via <code className="text-slate-300">training.train_classifier --data &lt;external_csv&gt;</code> for noisy external datasets.
            </p>
          </>
        ) : (
          <p className="text-xs text-slate-400">
            Train and run <code className="text-slate-200">ai-service</code> (<code className="text-slate-200">python -m training.train_classifier</code>) to display supervised threat classification metrics.
          </p>
        )}
      </div>
    </div>
  );
};

export default ModelMetricsPanel;
