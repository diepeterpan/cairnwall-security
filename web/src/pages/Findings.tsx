import { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

interface Finding {
  id: string;
  module: string;
  severity: string;
  title: string;
  target: string;
  detail: string;
  status: string;
  last_seen: string;
}

export function Findings() {
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') ?? 'open');
  const [moduleFilter, setModuleFilter] = useState(searchParams.get('module') ?? 'all');
  const [severityFilter, setSeverityFilter] = useState(searchParams.get('severity') ?? 'all');
  const [hideLynisLow, setHideLynisLow] = useState((searchParams.get('severity') ?? 'all') !== 'low');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [allowlistingId, setAllowlistingId] = useState<string | null>(null);
  const [allowlistReason, setAllowlistReason] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ['findings', statusFilter],
    queryFn: () => apiFetch<{ findings: Finding[] }>(`/api/v1/findings?status=${encodeURIComponent(statusFilter)}`),
  });

  const updateStatus = async (id: string, status: string, extra?: { snooze_hours?: number; reason?: string }) => {
    setBusyId(id);
    try {
      await toast.runAction(
        `Updating finding to ${status}...`,
        `Finding marked as ${status}.`,
        () =>
          apiFetch(`/api/v1/findings/${id}/status`, {
            method: 'POST',
            body: JSON.stringify({ status, ...extra }),
          }),
      );
      await qc.invalidateQueries({ queryKey: ['findings'] });
    } finally {
      setBusyId(null);
    }
  };

  const quarantineFinding = async (f: Finding) => {
    setMsg(''); setErr('');
    setBusyId(f.id);
    try {
      await toast.runAction(
        `Quarantining ${f.target}...`,
        `Quarantined ${f.target} (${f.module.toUpperCase()}).`,
        async () => {
          const res = await apiFetch<{ success: boolean; message: string }>('/api/v1/quarantine', {
            method: 'POST',
            body: JSON.stringify({ path: f.target, reason: f.title, source_tool: f.module }),
          });
          if (!res.success) {
            throw new Error(res.message || 'Failed to quarantine file');
          }
          await apiFetch(`/api/v1/findings/${f.id}/status`, {
            method: 'POST',
            body: JSON.stringify({ status: 'resolved' }),
          });
          return res;
        },
      );
      setMsg(`Quarantined ${f.target} (${f.module.toUpperCase()}).`);
      await qc.invalidateQueries({ queryKey: ['findings'] });
      await qc.invalidateQueries({ queryKey: ['quarantine'] });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const allFindings = data?.findings ?? [];
  const lynisLowCount = allFindings.filter((f) => f.module === 'lynis' && f.severity === 'low').length;
  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const filteredFindings = allFindings
    .filter((f) => {
      if (moduleFilter !== 'all' && f.module !== moduleFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (hideLynisLow && severityFilter !== 'low' && f.module === 'lynis' && f.severity === 'low') return false;
      return true;
    })
    .sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));

  const syncParams = (next: { status?: string; module?: string; severity?: string }) => {
    const p = new URLSearchParams();
    const st = next.status ?? statusFilter;
    const mod = next.module ?? moduleFilter;
    const sev = next.severity ?? severityFilter;
    if (st !== 'open') p.set('status', st);
    if (mod !== 'all') p.set('module', mod);
    if (sev !== 'all') p.set('severity', sev);
    setSearchParams(p, { replace: true });
  };

  const hasCustomFilter = statusFilter !== 'open' || moduleFilter !== 'all' || severityFilter !== 'all' || !hideLynisLow;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Security Findings</h1>
          <p className="text-sm text-stone-500">Unified issues detected across scanners, rootkit checks, and port audits.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => { setStatusFilter(e.target.value); syncParams({ status: e.target.value }); }}
            className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
          >
            <option value="open">Status: Open</option>
            <option value="active">Status: Active (Open + Ack)</option>
            <option value="acknowledged">Status: Acknowledged</option>
            <option value="snoozed">Status: Snoozed</option>
            <option value="allowlisted">Status: Allowlisted</option>
            <option value="resolved">Status: Resolved</option>
            <option value="">Status: All</option>
          </select>
          <select
            aria-label="Filter by module"
            value={moduleFilter}
            onChange={(e) => { setModuleFilter(e.target.value); syncParams({ module: e.target.value }); }}
            className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
          >
            <option value="all">All Modules</option>
            <option value="yara">YARA</option>
            <option value="rkhunter">rkhunter</option>
            <option value="clamav">ClamAV</option>
            <option value="aide">AIDE</option>
            <option value="lynis">Lynis</option>
            <option value="hardening">Hardening</option>
            <option value="port_audit">Port Audit</option>
            <option value="docker_audit">Docker Posture</option>
            <option value="trivy">Trivy CVEs</option>
            <option value="agent">Agent / Certs</option>
          </select>
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => {
              const v = e.target.value;
              setSeverityFilter(v);
              if (v === 'low') setHideLynisLow(false);
              syncParams({ severity: v });
            }}
            className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          {lynisLowCount > 0 && severityFilter !== 'low' && (
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-stone-200 dark:border-stone-800 bg-white dark:bg-stone-900 cursor-pointer">
              <input
                type="checkbox"
                checked={hideLynisLow}
                onChange={(e) => setHideLynisLow(e.target.checked)}
              />
              <span>Hide Lynis low ({lynisLowCount})</span>
            </label>
          )}
          {hasCustomFilter && (
            <button
              type="button"
              onClick={() => {
                setStatusFilter('open');
                setModuleFilter('all');
                setSeverityFilter('all');
                setHideLynisLow(true);
                setSearchParams({}, { replace: true });
              }}
              className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800"
            >
              Reset
            </button>
          )}
          <span className="text-stone-500">
            {filteredFindings.length} of {allFindings.length}
          </span>
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl divide-y divide-stone-100 dark:divide-stone-800">
        {isLoading ? (
          <div className="p-6 text-sm text-stone-500 text-center">Loading findings...</div>
        ) : filteredFindings.length === 0 ? (
          <div className="p-6 text-sm text-stone-500 text-center">No findings match this filter.</div>
        ) : (
          filteredFindings.map((f) => (
            <div key={f.id} className={`p-4 space-y-1.5 ${f.status === 'resolved' || f.status === 'allowlisted' ? 'opacity-75' : ''}`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className={`px-2 py-0.5 rounded text-xs font-medium uppercase shrink-0 ${
                    f.severity === 'critical' || f.severity === 'high' ? 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300'
                    : f.severity === 'medium' ? 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
                    : 'bg-stone-100 text-stone-700 dark:bg-stone-800 dark:text-stone-300'
                  }`}>
                    {f.severity}
                  </span>
                  <span className="font-medium text-sm">{f.title}</span>
                  <span className="text-xs text-stone-400">({f.module})</span>
                  <span className={`px-2 py-0.5 rounded text-[11px] font-medium uppercase shrink-0 ${
                    f.status === 'allowlisted' || f.status === 'resolved'
                      ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                      : f.status === 'acknowledged'
                        ? 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300'
                        : f.status === 'snoozed'
                          ? 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
                          : 'bg-stone-100 text-stone-600 dark:bg-stone-800 dark:text-stone-300'
                  }`}>
                    {f.status}
                  </span>
                  {f.module === 'trivy' && f.detail?.includes('Update Available Upstream:') && (
                    <span className="px-2 py-0.5 rounded text-[11px] font-medium shrink-0 bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
                      Update Available
                    </span>
                  )}
                  {f.module === 'trivy' && f.detail?.includes('Awaiting Upstream Rebuild:') && (
                    <span className="px-2 py-0.5 rounded text-[11px] font-medium shrink-0 bg-stone-100 text-stone-600 dark:bg-stone-800 dark:text-stone-300">
                      Awaiting Upstream Rebuild
                    </span>
                  )}
                </div>

                {canOperate && (
                  <div className="flex flex-wrap items-center gap-2 text-xs shrink-0">
                    {f.status !== 'resolved' && f.module === 'hardening' && (
                      <Link
                        to="/hardening"
                        className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                      >
                        Fix on Hardening →
                      </Link>
                    )}
                    {f.status !== 'resolved' && ['yara', 'rkhunter', 'clamav'].includes(f.module) && f.target.startsWith('/') && (
                      <InlineConfirmButton
                        confirmLabel="Confirm Quarantine"
                        tone="warning"
                        compact
                        onConfirm={() => quarantineFinding(f)}
                        className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white font-medium"
                      >
                        Quarantine File
                      </InlineConfirmButton>
                    )}
                    {f.status !== 'resolved' && f.status !== 'acknowledged' && (
                      <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'acknowledged')} className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50">Acknowledge</button>
                    )}
                    {f.status !== 'resolved' && f.status !== 'snoozed' && (
                      <>
                        <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'snoozed', { snooze_hours: 24 })} className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50">Snooze 24h</button>
                        <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'snoozed', { snooze_hours: 168 })} className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50">Snooze 7d</button>
                      </>
                    )}
                    {f.status !== 'resolved' && f.status !== 'allowlisted' && (
                      <button
                        type="button"
                        disabled={busyId === f.id}
                        onClick={() => {
                          if (allowlistingId === f.id) {
                            setAllowlistingId(null);
                          } else {
                            setAllowlistingId(f.id);
                            setAllowlistReason('');
                          }
                        }}
                        className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50"
                      >
                        Allowlist
                      </button>
                    )}
                    {f.status !== 'resolved' && (
                      <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'resolved')} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white disabled:opacity-50">Resolve</button>
                    )}
                    {f.status !== 'open' && (
                      <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'open')} className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50">Reopen</button>
                    )}
                    {busyId === f.id && <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-500" aria-label="Updating finding" />}
                  </div>
                )}
              </div>
              <div className="text-xs font-mono text-stone-500 break-all">{f.target}</div>
              {f.detail && <div className="text-xs text-stone-600 dark:text-stone-400 break-words">{f.detail}</div>}
              {canOperate && allowlistingId === f.id && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    const reason = allowlistReason.trim();
                    if (!reason) return;
                    setAllowlistingId(null);
                    setAllowlistReason('');
                    void updateStatus(f.id, 'allowlisted', { reason });
                  }}
                  className="mt-2 p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 space-y-2 text-xs"
                >
                  <div className="font-medium">Reason for allowlisting this finding</div>
                  <input
                    type="text"
                    autoFocus
                    placeholder="Required reason (e.g. expected service/configuration on this host)..."
                    value={allowlistReason}
                    onChange={(e) => setAllowlistReason(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setAllowlistingId(null)}
                      className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={!allowlistReason.trim() || busyId === f.id}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 font-medium disabled:opacity-50"
                    >
                      {busyId === f.id && <Loader2 className="h-3 w-3 animate-spin" />}
                      Save Allowlist
                    </button>
                  </div>
                </form>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
