import { useState } from 'react';
import { CheckCircle2, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import AuditIntegrityPanel from '../components/audit/AuditIntegrityPanel.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { API_BASE_URL, extractApiError } from '../services/api.js';
import { fetchHealth } from '../services/core.service.js';

const SettingsPage = () => {
  const { user } = useAuth();
  const [health, setHealth] = useState(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');

  const handleCheckConnection = async () => {
    setChecking(true);
    setError('');
    try {
      const res = await fetchHealth();
      setHealth(res);
    } catch (err) {
      setError(extractApiError(err, 'Backend health check failed.'));
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-100">System & Profile Settings</h2>
        <p className="mt-1 text-xs text-slate-400">
          Inspect your active analyst session and verify connectivity to the TRINETRA backend.
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        {/* Profile Card */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2 text-cyan-400">
            <ShieldCheck className="h-5 w-5" />
            <h3 className="text-sm font-semibold text-slate-100">Authenticated Profile</h3>
          </div>
          <dl className="space-y-2 text-xs">
            <div className="flex justify-between border-b border-slate-800/80 py-2">
              <dt className="text-slate-400">Name</dt>
              <dd className="font-medium text-slate-200">{user?.name || '—'}</dd>
            </div>
            <div className="flex justify-between border-b border-slate-800/80 py-2">
              <dt className="text-slate-400">Email</dt>
              <dd className="font-medium text-slate-200">{user?.email || '—'}</dd>
            </div>
            <div className="flex justify-between border-b border-slate-800/80 py-2">
              <dt className="text-slate-400">Role</dt>
              <dd className="uppercase font-semibold text-cyan-300">{user?.role || 'analyst'}</dd>
            </div>
          </dl>
        </section>

        {/* Backend Connection Card */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center gap-2 text-cyan-400">
            <Server className="h-5 w-5" />
            <h3 className="text-sm font-semibold text-slate-100">Backend API Connection</h3>
          </div>
          <p className="text-xs text-slate-400">
            Configured endpoint: <code className="text-cyan-300">{API_BASE_URL}</code>
          </p>

          <button
            type="button"
            onClick={handleCheckConnection}
            disabled={checking}
            className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-60 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} />
            {checking ? 'Testing...' : 'Test /health Endpoint'}
          </button>

          {health && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              <span>
                {health.message} • Database: <strong>{health.database}</strong>
              </span>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}
        </section>
      </div>

      <AuditIntegrityPanel />
    </div>
  );
};

export default SettingsPage;
