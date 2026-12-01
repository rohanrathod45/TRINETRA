import { useCallback, useEffect, useState } from 'react';
import { BrainCircuit, CheckCircle2, FileSearch, Sparkles } from 'lucide-react';
import { extractApiError } from '../../services/api.js';
import {
  fetchAiHealth,
  processNlpAdvisory,
  processStoredThreatsWithNlp,
} from '../../services/core.service.js';

const EntityGroup = ({ title, items, colorClass }) => {
  if (!items || items.length === 0) return null;
  return (
    <div className="space-y-1.5">
      <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</p>
      <div className="flex flex-wrap gap-1.5">
        {items.map((ent) => (
          <span
            key={`${ent.entity_type}:${ent.name}`}
            title={ent.evidence_snippet}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] ${colorClass}`}
          >
            <strong>{ent.name}</strong>
            <span className="opacity-70">({ent.confidence}%)</span>
          </span>
        ))}
      </div>
    </div>
  );
};

const NlpAnalyzerPanel = ({ onPersisted }) => {
  const [aiStatus, setAiStatus] = useState(null);
  const [text, setText] = useState('');
  const [sourceName, setSourceName] = useState('Public Security Advisory');
  const [running, setRunning] = useState(false);
  const [batchRunning, setBatchRunning] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [batchSummary, setBatchSummary] = useState('');

  const loadAiStatus = useCallback(async () => {
    try {
      const status = await fetchAiHealth();
      setAiStatus(status);
    } catch {
      setAiStatus({ available: false });
    }
  }, []);

  useEffect(() => {
    loadAiStatus();
  }, [loadAiStatus]);

  const handleAnalyze = async (save = true) => {
    if (!text.trim()) return;
    setRunning(true);
    setError('');
    setResult(null);
    setBatchSummary('');
    try {
      const data = await processNlpAdvisory({
        text,
        source: sourceName.trim() || 'manual-advisory',
        save,
      });
      setResult(data);
      if (save && onPersisted) await onPersisted();
    } catch (err) {
      setError(extractApiError(err, 'NLP processing failed.'));
    } finally {
      setRunning(false);
    }
  };

  const handleBatchProcess = async () => {
    setBatchRunning(true);
    setError('');
    setBatchSummary('');
    try {
      const data = await processStoredThreatsWithNlp(5);
      setBatchSummary(`Processed ${data.advisoriesProcessed} stored advisory record(s) via Python FastAPI NLP.`);
      if (onPersisted) await onPersisted();
    } catch (err) {
      setError(extractApiError(err, 'Batch advisory NLP failed.'));
    } finally {
      setBatchRunning(false);
    }
  };

  const nlp = result?.nlp;

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <BrainCircuit className="h-4 w-4 text-cyan-400" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            AI / NLP Advisory Entity Extractor (Python FastAPI)
          </h3>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-medium ${
              aiStatus?.available
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                aiStatus?.available ? 'bg-emerald-400' : 'bg-amber-400'
              }`}
            />
            {aiStatus?.available
              ? `AI Online (${aiStatus.nlp_engine || 'nlp'})`
              : 'AI Service Offline (port 8000)'}
          </span>

          <button
            type="button"
            disabled={!aiStatus?.available || batchRunning}
            onClick={handleBatchProcess}
            className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
          >
            <FileSearch className="h-3 w-3" />
            {batchRunning ? 'Processing...' : 'Analyze Recent Advisories'}
          </button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <input
          type="text"
          value={sourceName}
          onChange={(e) => setSourceName(e.target.value)}
          placeholder="Source reference (e.g., CISA Advisory)"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
        />
        <textarea
          rows={2}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste a cybersecurity report mentioning malware (e.g., LockBit, Emotet), threat actors (APT29), campaigns, organizations, CVEs, or IOCs..."
          className="md:col-span-3 rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
        />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={!aiStatus?.available || running || text.trim().length < 5}
          onClick={() => handleAnalyze(false)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-45 cursor-pointer"
        >
          Preview Entities
        </button>
        <button
          type="button"
          disabled={!aiStatus?.available || running || text.trim().length < 5}
          onClick={() => handleAnalyze(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-45 cursor-pointer"
        >
          <Sparkles className="h-3.5 w-3.5" />
          {running ? 'Analyzing...' : 'Extract & Save Entities'}
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {batchSummary && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-950/20 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>{batchSummary}</span>
        </div>
      )}

      {nlp && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 space-y-3 text-xs">
          <p className="font-medium text-emerald-200">{nlp.summary}</p>
          <EntityGroup
            title="Malware"
            items={nlp.malware}
            colorClass="border-rose-500/30 bg-rose-500/10 text-rose-200"
          />
          <EntityGroup
            title="Threat Actors"
            items={nlp.threat_actors}
            colorClass="border-orange-500/30 bg-orange-500/10 text-orange-200"
          />
          <EntityGroup
            title="Campaigns"
            items={nlp.campaigns}
            colorClass="border-amber-500/30 bg-amber-500/10 text-amber-200"
          />
          <EntityGroup
            title="Organizations / Vendors"
            items={nlp.organizations}
            colorClass="border-cyan-500/30 bg-cyan-500/10 text-cyan-200"
          />
          {Array.isArray(nlp.iocs) && nlp.iocs.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Extracted IOCs</p>
              <div className="flex flex-wrap gap-1.5">
                {nlp.iocs.map((ioc) => (
                  <span
                    key={`${ioc.type}:${ioc.normalized_value}`}
                    className="rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
                  >
                    <span className="mr-1 uppercase text-[10px] text-slate-400">{ioc.type}</span>
                    {ioc.normalized_value}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
};

export default NlpAnalyzerPanel;
