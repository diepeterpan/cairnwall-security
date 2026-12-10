import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ShieldAlert, CheckCircle2, Lock, Loader2 } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { LastRunSummary } from '../components/LastRunStatus';
import { useActiveJobs } from '../components/ActiveScanBanner';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

interface HardeningCheck {
  id: string;
  title: string;
  description: string;
  status: 'pass' | 'action_needed' | 'blocked';
  block_reason: string;
  fix_supported: boolean;
  requires_confirm: boolean;
  risk_accepted?: boolean;
  exception_reason?: string;
  exception_by?: string;
  exception_at?: string;
  exception_expires_at?: string;
}

interface LynisWarningFinding {
  id: string;
  module: string;
  severity: string;
  title: string;
  target: string;
  detail: string;
  status: string;
  allowlist_reason?: string;
}

export function Hardening() {
  const { user } = useAuth();
  const { beginBlockingOperation, endBlockingOperation } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const isAdmin = user?.role === 'admin';
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [busyFix, setBusyFix] = useState<string | null>(null);
  const [acceptingId, setAcceptingId] = useState<string | null>(null);
  const [riskReason, setRiskReason] = useState('');
  const [riskDays, setRiskDays] = useState<number>(0);
  const [acceptingFindingId, setAcceptingFindingId] = useState<string | null>(null);
  const [findingReason, setFindingReason] = useState('');
  const [savingException, setSavingException] = useState(false);
  const [busyFindingId, setBusyFindingId] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ['hardening'],
    queryFn: () =>
      apiFetch<{
        lynis_score: number;
        lynis_installed: boolean;
        ssh_confirm_pending: boolean;
        checks: HardeningCheck[];
      }>('/api/v1/hardening'),
    refetchInterval: 10_000,
  });

  const { data: openFindingsData } = useQuery({
    queryKey: ['findings', 'active', 'lynis-hardening'],
    queryFn: () => apiFetch<{ findings: LynisWarningFinding[] }>('/api/v1/findings?status=active'),
    refetchInterval: 10_000,
  });
  const [upgradingOS, setUpgradingOS] = useState(false);

  const { data: acceptedFindingsData } = useQuery({
    queryKey: ['findings', 'allowlisted', 'lynis-hardening'],
    queryFn: () => apiFetch<{ findings: LynisWarningFinding[] }>('/api/v1/findings?status=allowlisted'),
    refetchInterval: 10_000,
  });

  const { data: activeJobsData } = useActiveJobs();
  const osUpgrading = upgradingOS || Boolean(activeJobsData?.jobs?.some((j) => j.module === 'os_upgrade'));

  const applyFix = async (fixId: string) => {
    setMsg(''); setErr(''); setBusyFix(fixId);
    try {
      const res = await toast.runAction(
        `Applying hardening fix (${fixId})...`,
        (r) => r.message || 'Hardening fix applied.',
        () =>
          apiFetch<{ message: string }>('/api/v1/hardening/fix', {
            method: 'POST',
            body: JSON.stringify({ fix_id: fixId }),
          }),
      );
      setMsg(res.message);
      await qc.invalidateQueries({ queryKey: ['hardening'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setBusyFix(null); }
  };

  const confirmSSH = async () => {
    setMsg(''); setErr('');
    try {
      const res = await toast.runAction(
        'Confirming SSH hardening...',
        (r) => r.message || 'SSH hardening confirmed.',
        () => apiFetch<{ message: string }>('/api/v1/hardening/confirm', { method: 'POST' }),
      );
      setMsg(res.message);
      await qc.invalidateQueries({ queryKey: ['hardening'] });
    } catch (e) { setErr((e as Error).message); }
  };

  const acceptRisk = async (checkId: string) => {
    if (!riskReason.trim()) return;
    setMsg(''); setErr('');
    setSavingException(true);
    try {
      await toast.runAction(
        'Recording risk acceptance...',
        'Hardening exception recorded.',
        () =>
          apiFetch('/api/v1/hardening/exception', {
            method: 'POST',
            body: JSON.stringify({ check_id: checkId, reason: riskReason.trim(), expires_days: riskDays }),
          }),
      );
      setAcceptingId(null);
      setRiskReason('');
      setRiskDays(0);
      setMsg('Hardening exception recorded.');
      await qc.invalidateQueries({ queryKey: ['hardening'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setSavingException(false); }
  };

  const revokeRisk = async (checkId: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        'Reverting risk acceptance...',
        'Hardening exception reverted.',
        () => apiFetch(`/api/v1/hardening/exception/${encodeURIComponent(checkId)}`, { method: 'DELETE' }),
      );
      setMsg('Hardening exception reverted.');
      await qc.invalidateQueries({ queryKey: ['hardening'] });
    } catch (e) { setErr((e as Error).message); }
  };

  const updateFindingStatus = async (id: string, status: 'allowlisted' | 'resolved' | 'open', reason?: string) => {
    setMsg(''); setErr('');
    setBusyFindingId(id);
    try {
      await toast.runAction(
        status === 'allowlisted' ? 'Accepting Lynis warning risk...' : status === 'resolved' ? 'Resolving Lynis warning...' : 'Reverting Lynis warning...',
        status === 'allowlisted' ? 'Lynis warning risk accepted.' : status === 'resolved' ? 'Lynis warning resolved.' : 'Lynis warning reopened.',
        () =>
          apiFetch(`/api/v1/findings/${id}/status`, {
            method: 'POST',
            body: JSON.stringify({ status, reason: reason ?? '' }),
          }),
      );
      setAcceptingFindingId(null);
      setFindingReason('');
      await qc.invalidateQueries({ queryKey: ['findings'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setBusyFindingId(null); }
  };

  if (isLoading || !data) return <div className="text-sm text-stone-500">Loading hardening status...</div>;

  const isHighCritLynis = (f: LynisWarningFinding) =>
    f.module === 'lynis' && (f.severity === 'high' || f.severity === 'critical');
  const openLynisWarnings = (openFindingsData?.findings ?? []).filter(isHighCritLynis);
  const acceptedLynisWarnings = (acceptedFindingsData?.findings ?? []).filter(isHighCritLynis);

  const unacceptedCount =
    data.checks.filter((c) => c.status !== 'pass' && !c.risk_accepted).length + openLynisWarnings.length;
  const acceptedCount =
    data.checks.filter((c) => c.risk_accepted).length + acceptedLynisWarnings.length;

  const scoreColor =
    unacceptedCount === 0 && (data.lynis_score > 0 || acceptedCount > 0)
      ? 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-950/30 dark:border-emerald-900'
      : data.lynis_score >= 75
        ? 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-950/30 dark:border-emerald-900'
        : data.lynis_score >= 55
          ? 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-950/30 dark:border-amber-900'
          : 'text-red-700 bg-red-50 border-red-200 dark:text-red-300 dark:bg-red-950/30 dark:border-red-900';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Host Hardening</h1>
        <p className="text-sm text-stone-500">Safe, pre-checked system hardening with automatic rollback protection.</p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

      {(() => {
        const osUpd = (openFindingsData?.findings ?? []).find((f) => f.module === 'hardening' && f.target === 'os-updates');
        const rebootReq = (openFindingsData?.findings ?? []).find((f) => f.module === 'hardening' && f.target === 'reboot-required');
        if (!osUpd && !rebootReq) return null;
        return (
          <div className="space-y-2">
            {osUpd && (
              <div className="p-3.5 rounded-xl bg-amber-50 dark:bg-amber-950/35 border border-amber-200 dark:border-amber-900 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
                <div>
                  <strong>{osUpd.title}:</strong> {osUpd.detail}
                </div>
                {isAdmin && (
                  <button
                    type="button"
                    disabled={osUpgrading}
                    onClick={async () => {
                      setMsg(''); setErr('');
                      setUpgradingOS(true);
                      try {
                        await apiFetch('/api/v1/hardening/os-upgrade', { method: 'POST' });
                        toast.push('info', 'OS package updates started.');
                        setMsg('OS package updates started in background.');
                        await qc.invalidateQueries({ queryKey: ['active-jobs'] });
                      } catch (e) {
                        const m = (e as Error).message;
                        setErr(m);
                        toast.push('error', m);
                      } finally {
                        setUpgradingOS(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium disabled:opacity-50 shrink-0"
                  >
                    {osUpgrading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    {osUpgrading ? 'Applying Updates...' : 'Apply Security Updates'}
                  </button>
                )}
              </div>
            )}
            {rebootReq && (
              <div className="p-3.5 rounded-xl bg-amber-50 dark:bg-amber-950/35 border border-amber-200 dark:border-amber-900 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
                <div>
                  <strong>{rebootReq.title}:</strong> {rebootReq.detail}
                </div>
                {isAdmin && (
                  <InlineConfirmButton
                    confirmLabel="Confirm Reboot"
                    tone="warning"
                    compact
                    onConfirm={async () => {
                      beginBlockingOperation('Scheduling host reboot...');
                      try {
                        await toast.runAction('Scheduling host reboot...', 'Host rebooting...', () => apiFetch('/api/v1/agent/reboot', { method: 'POST' }));
                        setMsg('Host reboot scheduled.');
                      } finally {
                        endBlockingOperation();
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium shrink-0"
                  >
                    Reboot Host
                  </InlineConfirmButton>
                )}
              </div>
            )}
          </div>
        );
      })()}

      {data.ssh_confirm_pending && (
        <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm text-amber-900 dark:text-amber-200">
            <strong>SSH change pending confirmation:</strong> Confirm within 60 seconds or Cairnwall will automatically restore SSH password logins.
          </div>
          {isAdmin && (
            <button onClick={() => void confirmSSH()} className="px-4 py-2 rounded-lg bg-amber-600 text-white text-xs font-medium hover:bg-amber-700">
              Confirm SSH Works
            </button>
          )}
        </div>
      )}

      <div className={`p-5 rounded-xl border flex items-center justify-between ${data.lynis_score > 0 ? scoreColor : 'bg-white dark:bg-stone-900 border-stone-200 dark:border-stone-800'}`}>
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-6 w-6" />
          <div>
            <div className="font-semibold">
              Lynis Hardening Score: {data.lynis_score > 0 ? `${data.lynis_score} / 100` : 'Not scanned yet'}
            </div>
            <div className="text-xs opacity-80">
              {data.lynis_installed ? 'Run a Lynis scan from Schedules & Runs to refresh this score.' : 'Install Lynis from Modules & Agent to measure host hardening.'}
            </div>
            {data.lynis_installed && <LastRunSummary module="lynis" className="mt-1.5" />}
          </div>
        </div>
      </div>

      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl divide-y divide-stone-100 dark:divide-stone-800">
        {data.checks.map((c) => (
          <div key={c.id} className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  {c.status === 'pass' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 text-xs font-medium">
                      <CheckCircle2 className="h-3 w-3" /> Good
                    </span>
                  ) : c.risk_accepted ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 text-xs font-medium">
                      <ShieldCheck className="h-3 w-3" /> Risk Accepted
                    </span>
                  ) : c.status === 'blocked' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300 text-xs font-medium">
                      <Lock className="h-3 w-3" /> Protected
                    </span>
                  ) : c.id === 'ssh_disable_password_auth' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300 text-xs font-medium">
                      <ShieldAlert className="h-3 w-3" /> High Risk
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300 text-xs font-medium">
                      <ShieldAlert className="h-3 w-3" /> Recommended
                    </span>
                  )}
                  <span className="font-medium text-sm">{c.title}</span>
                </div>
                <p className="text-xs text-stone-500">{c.description}</p>
                {c.block_reason && !c.risk_accepted && <p className="text-xs text-red-600 dark:text-red-400">{c.block_reason}</p>}
                {c.risk_accepted && (
                  <p className="text-xs text-slate-600 dark:text-slate-300">
                    Accepted on{' '}
                    <span className="font-mono">
                      {c.exception_at ? new Date(c.exception_at).toLocaleString() : '—'}
                    </span>
                    {c.exception_by ? ` by ${c.exception_by}` : ''}: &ldquo;{c.exception_reason}&rdquo;
                    {c.exception_expires_at && (
                      <span> (expires {new Date(c.exception_expires_at).toLocaleDateString()})</span>
                    )}
                  </p>
                )}
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  {c.fix_supported && c.status === 'action_needed' && !c.risk_accepted && (
                    <button
                      onClick={() => void applyFix(c.id)}
                      disabled={busyFix !== null}
                      className="px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium disabled:opacity-50"
                    >
                      {busyFix === c.id ? 'Applying...' : 'Apply Safe Fix'}
                    </button>
                  )}
                  {c.status !== 'pass' && !c.risk_accepted && acceptingId !== c.id && (
                    <button
                      type="button"
                      onClick={() => {
                        setAcceptingId(c.id);
                        setRiskReason('');
                        setRiskDays(0);
                      }}
                      className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium"
                    >
                      Accept Risk
                    </button>
                  )}
                  {c.risk_accepted && (
                    <InlineConfirmButton
                      confirmLabel="Confirm Revert"
                      tone="warning"
                      onConfirm={() => revokeRisk(c.id)}
                      className="px-3 py-1.5 rounded-lg border border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30 text-xs font-medium"
                    >
                      Revert Acceptance
                    </InlineConfirmButton>
                  )}
                </div>
              )}
            </div>

            {isAdmin && acceptingId === c.id && (
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                <div className="font-medium">Accept Risk for &ldquo;{c.title}&rdquo;</div>
                <input
                  type="text"
                  placeholder="Required reason (e.g. Tailscale/LAN only, password required for console access)..."
                  value={riskReason}
                  onChange={(e) => setRiskReason(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
                />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="flex items-center gap-2 text-stone-600 dark:text-stone-400">
                    Review / Expiry:
                    <select
                      value={riskDays}
                      onChange={(e) => setRiskDays(Number(e.target.value))}
                      className="px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
                    >
                      <option value={0}>Never (permanent until reverted)</option>
                      <option value={30}>30 days</option>
                      <option value={90}>90 days</option>
                    </select>
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setAcceptingId(null)}
                      className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={!riskReason.trim() || savingException}
                      onClick={() => void acceptRisk(c.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 font-medium disabled:opacity-50"
                    >
                      {savingException && <Loader2 className="h-3 w-3 animate-spin" />}
                      Save Exception
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>

      {(openLynisWarnings.length > 0 || acceptedLynisWarnings.length > 0) && (
        <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl divide-y divide-stone-100 dark:divide-stone-800">
          <div className="px-4 py-3 flex items-center justify-between">
            <div>
              <h2 className="font-semibold text-sm">Lynis Report Warnings</h2>
              <p className="text-xs text-stone-500">High/critical warnings reported by Lynis scans (affecting the Overview Lynis tile).</p>
            </div>
            <span className="text-xs text-stone-500">{openLynisWarnings.length} open</span>
          </div>
          {openLynisWarnings.map((f) => (
            <div key={f.id} className="p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300 text-xs font-medium uppercase">
                      <ShieldAlert className="h-3 w-3" /> {f.severity}
                    </span>
                    <span className="font-medium text-sm">{f.title}</span>
                  </div>
                  <p className="text-xs text-stone-600 dark:text-stone-300 font-mono break-all">{f.target || f.detail}</p>
                </div>
                {canOperate && acceptingFindingId !== f.id && (
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={busyFindingId === f.id}
                      onClick={() => {
                        setAcceptingFindingId(f.id);
                        setFindingReason('');
                      }}
                      className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium disabled:opacity-50"
                    >
                      Accept Risk
                    </button>
                    <button
                      type="button"
                      disabled={busyFindingId === f.id}
                      onClick={() => void updateFindingStatus(f.id, 'resolved')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-50"
                    >
                      {busyFindingId === f.id && <Loader2 className="h-3 w-3 animate-spin" />}
                      Resolve
                    </button>
                  </div>
                )}
              </div>
              {canOperate && acceptingFindingId === f.id && (
                <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                  <div className="font-medium">Accept Risk for Lynis Warning</div>
                  <input
                    type="text"
                    placeholder="Required reason (e.g. Lab VM without security repo, internal network only)..."
                    value={findingReason}
                    onChange={(e) => setFindingReason(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setAcceptingFindingId(null)}
                      className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={!findingReason.trim() || busyFindingId === f.id}
                      onClick={() => void updateFindingStatus(f.id, 'allowlisted', findingReason.trim())}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 font-medium disabled:opacity-50"
                    >
                      {busyFindingId === f.id && <Loader2 className="h-3 w-3 animate-spin" />}
                      Save Exception
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
          {acceptedLynisWarnings.map((f) => (
            <div key={f.id} className="p-4 flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 text-xs font-medium">
                    <ShieldCheck className="h-3 w-3" /> Risk Accepted
                  </span>
                  <span className="font-medium text-sm">{f.title}</span>
                </div>
                <p className="text-xs text-stone-600 dark:text-stone-300 font-mono break-all">{f.target || f.detail}</p>
                {f.allowlist_reason && (
                  <p className="text-xs text-slate-600 dark:text-slate-300">Reason: &ldquo;{f.allowlist_reason}&rdquo;</p>
                )}
              </div>
              {canOperate && (
                <InlineConfirmButton
                  confirmLabel="Confirm Revert"
                  tone="warning"
                  onConfirm={() => updateFindingStatus(f.id, 'open')}
                  className="px-3 py-1.5 rounded-lg border border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30 text-xs font-medium"
                >
                  Revert Acceptance
                </InlineConfirmButton>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
