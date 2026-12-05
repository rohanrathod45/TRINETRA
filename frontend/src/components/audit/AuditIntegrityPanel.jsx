import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Link2, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import PaginationBar from '../common/PaginationBar.jsx';
import { EmptyState, ErrorState, LoadingState } from '../common/StatusStates.jsx';
import { extractApiError } from '../../services/api.js';
import {
  anchorAuditRecords,
  fetchAuditRecords,
  verifyAuditChain,
} from '../../services/core.service.js';

const shortHash = (h) => (h && h.length > 16 ? `${h.slice(0, 12)}…${h.slice(-6)}` : h || '—');

const AuditIntegrityPanel = () => {
  const [records, setRecords] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [entityFilter, setEntityFilter] = useState('');
  const [verification, setVerification] = useState(null);

  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [anchoring, setAnchoring] = useState(false);
  const [actionMsg, setActionMsg] = useState('');
  const [error, setError] = useState('');

  const loadLedger = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, limit: 8 };
      if (entityFilter) params.entityType = entityFilter;
      const res = await fetchAuditRecords(params);
      setRecords(res.data || []);
      setPagination(res.meta?.pagination || null);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load tamper-evident audit ledger.'));
    } finally {
      setLoading(false);
    }
  }, [page, entityFilter]);

  const handleVerifyChain = useCallback(async () => {
    setVerifying(true);
    setError('');
    try {
      const result = await verifyAuditChain();
      setVerification(result);
    } catch (err) {
      setError(extractApiError(err, 'Failed to verify SHA-256 hash chain.'));
    } finally {
      setVerifying(false);
    }
  }, []);

  useEffect(() => {
    loadLedger();
    handleVerifyChain();
  }, [loadLedger, handleVerifyChain]);

  const handleAnchorExisting = async () => {
    setAnchoring(true);
    setActionMsg('');
    setError('');
    try {
      const res = await anchorAuditRecords(25);
      setActionMsg(`Anchored ${res.anchoredCount} unsealed decision record(s) to the SHA-256 hash chain.`);
      setPage(1);
      await loadLedger();
      await handleVerifyChain();
    } catch (err) {
      setError(extractApiError(err, 'Failed to anchor unsealed records.'));
    } finally {
      setAnchoring(false);
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="inline-flex items-center gap-2 text-cyan-400 text-xs font-semibold uppercase tracking-wider">
            <Lock className="h-4 w-4" />
            Module 15 · Tamper-Evident Evidence Ledger (SHA-256 Hash-Chain)
          </div>
          <h3 className="mt-1 text-base font-bold text-slate-100">
            Cryptographic Decision Integrity &amp; Verification
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Chains canonical SHA-256 hashes of AI Fusion predictions, correlated campaigns, and alert decisions without exposing raw sensitive payloads.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleAnchorExisting}
            disabled={anchoring}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-45 cursor-pointer"
          >
            <Link2 className="h-3.5 w-3.5" />
            {anchoring ? 'Sealing...' : 'Seal Un-Anchored Records'}
          </button>

          <button
            type="button"
            onClick={handleVerifyChain}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-45 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${verifying ? 'animate-spin' : ''}`} />
            {verifying ? 'Verifying...' : 'Verify Hash Chain'}
          </button>
        </div>
      </div>

      {/* Verification Status Banner */}
      {verification && (
        <div
          className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-3 ${
            verification.intact
              ? 'border-emerald-500/35 bg-emerald-950/20 text-emerald-200'
              : 'border-rose-500/40 bg-rose-950/25 text-rose-200'
          }`}
        >
          <div className="flex items-start gap-2.5">
            {verification.intact ? (
              <ShieldCheck className="h-5 w-5 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div className="text-xs space-y-0.5">
              <p className="font-bold text-sm">
                {verification.intact
                  ? `HASH CHAIN INTACT (${verification.totalRecords} sealed block(s) verified)`
                  : 'INTEGRITY ANOMALY DETECTED'}
              </p>
              <p className="opacity-85 font-mono text-[11px]">
                Genesis: {shortHash(verification.genesisHash)} · Head: {shortHash(verification.latestHash)}
              </p>
              {!verification.intact && (
                <p className="text-rose-300">
                  Broken Links: {verification.brokenLinks?.length ?? 0} · Hash Mismatches:{' '}
                  {verification.hashMismatches?.length ?? 0} · Tampered Source Records:{' '}
                  {verification.tamperedSources?.length ?? 0}
                </p>
              )}
            </div>
          </div>

          <span className="inline-flex items-center gap-1 text-[11px] font-mono opacity-85">
            <CheckCircle2 className="h-3.5 w-3.5" />
            Verified {new Date(verification.verifiedAt).toLocaleTimeString()}
          </span>
        </div>
      )}

      {actionMsg && (
        <div className="rounded-lg border border-cyan-500/35 bg-cyan-950/20 px-3 py-2 text-xs text-cyan-200">
          {actionMsg}
        </div>
      )}
      {error && <ErrorState message={error} onRetry={loadLedger} />}

      {/* Filter & Ledger Table */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-slate-200">Sealed Audit Ledger Blocks</span>
        <select
          value={entityFilter}
          onChange={(e) => {
            setEntityFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All Entity Types</option>
          <option value="Prediction">Prediction</option>
          <option value="Alert">Alert</option>
          <option value="Campaign">Campaign</option>
        </select>
      </div>

      {loading ? (
        <LoadingState title="Loading Audit Blocks..." />
      ) : records.length === 0 ? (
        <EmptyState
          icon={Lock}
          title="No audit blocks sealed yet"
          description="Score a target on Predictions or click Seal Un-Anchored Records above to create the genesis SHA-256 block."
        />
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Entity</th>
                  <th className="py-2 pr-3">Decision Summary</th>
                  <th className="py-2 pr-3">Evidence Hash (SHA-256)</th>
                  <th className="py-2 pr-3">Previous Hash</th>
                  <th className="py-2">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {records.map((rec) => (
                  <tr key={rec._id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                        {rec.entityType}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-200 max-w-xs truncate">
                      {rec.metadataSummary || rec.eventId}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-300" title={rec.evidenceHash}>
                      {shortHash(rec.evidenceHash)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400" title={rec.previousHash}>
                      {shortHash(rec.previousHash)}
                    </td>
                    <td className="py-2.5 text-[11px] text-slate-400">
                      {rec.recordedAt ? new Date(rec.recordedAt).toLocaleString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar pagination={pagination} onPageChange={setPage} />
        </>
      )}
    </section>
  );
};

export default AuditIntegrityPanel;
