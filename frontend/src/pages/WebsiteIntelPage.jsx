import { useState } from 'react';
import { Globe, ShieldCheck } from 'lucide-react';
import { EmptyState } from '../components/common/StatusStates.jsx';

const WebsiteIntelPage = () => {
  const [mode, setMode] = useState('A');

  return (
    <div className="space-y-6">
      <div>
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="text-xl font-bold text-slate-100">Website Domain Threat Intelligence</h2>
          <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
            Modules 7–8 &amp; 12–13
          </span>
        </div>
        <p className="mt-1 text-sm text-slate-400">
          Dual-mode workflow separating passive external OSINT (Mode A) from authorized demo testing (Mode B).
        </p>
      </div>

      {/* Mode Selector */}
      <div className="grid gap-4 md:grid-cols-2">
        <button
          type="button"
          onClick={() => setMode('A')}
          className={`rounded-xl border p-4 text-left transition cursor-pointer ${
            mode === 'A'
              ? 'border-cyan-500/60 bg-cyan-500/10'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center gap-2 text-cyan-300 font-semibold text-sm">
            <Globe className="h-4 w-4" />
            Mode A: External Website Intelligence
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Passive lookups using approved public feeds (MITRE, NVD, CISA KEV, URLhaus) and IOC correlation. Never performs active scanning against third-party sites.
          </p>
        </button>

        <button
          type="button"
          onClick={() => setMode('B')}
          className={`rounded-xl border p-4 text-left transition cursor-pointer ${
            mode === 'B'
              ? 'border-cyan-500/60 bg-cyan-500/10'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center gap-2 text-emerald-300 font-semibold text-sm">
            <ShieldCheck className="h-4 w-4" />
            Mode B: Own Demo Website Analysis
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Controlled telemetry and security checks strictly against an authorized demo website owned by your project team.
          </p>
        </button>
      </div>

      <EmptyState
        icon={mode === 'A' ? Globe : ShieldCheck}
        badge={`Mode ${mode} Selected`}
        title={mode === 'A' ? 'Passive Domain Intelligence Pipeline Upcoming' : 'Owned Demo Target Analysis Pipeline Upcoming'}
        description={
          mode === 'A'
            ? 'In Modules 7–8 and 12–13, entering a domain here will query authorized public threat feeds, extract IOCs, correlate findings, and compute a 0–100 prototype risk score.'
            : 'In upcoming modules, Mode B will analyze controlled demo telemetry and sample events from your own authorized target without risking external systems.'
        }
      />
    </div>
  );
};

export default WebsiteIntelPage;
