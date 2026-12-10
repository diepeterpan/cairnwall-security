import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck, ShieldOff, Loader2, ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { StatusBadge } from '../components/StatusUI';
import { ModuleNotInstalledNotice } from '../components/ModuleNotInstalled';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

interface ListeningPort {
  protocol: string;
  bind_address: string;
  port: number;
  process_name: string;
  pid: number;
  scope: string;
  docker_exposed: boolean;
  container_name: string;
  ufw_bypass_risk: boolean;
  risk_level: string;
  summary: string;
  port_key: string;
  risk_accepted?: boolean;
  exception_reason?: string;
  exception_by?: string;
  exception_at?: string;
  exception_expires_at?: string;
}

interface FirewallRule {
  port: number;
  protocol: string;
  action: string;
  from_cidr: string;
  comment: string;
}

export function PortsAudit() {
  const { user } = useAuth();
  const { beginBlockingOperation, endBlockingOperation } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const [fwBusy, setFwBusy] = useState(false);
  const isAdmin = user?.role === 'admin';

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['ports-audit'],
    queryFn: () =>
      apiFetch<{
        ufw_installed: boolean;
        ufw_active: boolean;
        ufw_default_incoming: string;
        ports: ListeningPort[];
      }>('/api/v1/ports/audit'),
  });

  const { data: fwCfg } = useQuery({
    queryKey: ['firewall-config'],
    queryFn: () =>
      apiFetch<{
        ownership_mode: 'readonly' | 'managed' | 'disabled';
        ufw_installed: boolean;
        ufw_active: boolean;
        docker_user_enforced: boolean;
        rules: FirewallRule[];
        rollback_pending: boolean;
        rollback_seconds_left: number;
      }>('/api/v1/firewall/config'),
    refetchInterval: (q) => (q.state.data?.rollback_pending ? 2000 : false),
  });

  const [mode, setMode] = useState<'readonly' | 'managed' | 'disabled' | null>(null);
  const [dockerUser, setDockerUser] = useState<boolean | null>(null);
  const [newPort, setNewPort] = useState('');
  const [rules, setRules] = useState<FirewallRule[] | null>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [acceptingKey, setAcceptingKey] = useState<string | null>(null);
  const [riskReason, setRiskReason] = useState('');
  const [riskDays, setRiskDays] = useState<number>(0);
  const [savingException, setSavingException] = useState(false);
  const [sortBy, setSortBy] = useState<'risk' | 'port' | 'scope' | 'process'>('risk');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  const toggleSort = (col: 'risk' | 'port' | 'scope' | 'process') => {
    if (sortBy === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(col);
      setSortDir('asc');
    }
  };

  const riskRank = (p: ListeningPort) => {
    if (p.risk_accepted) return 3;
    if (p.risk_level === 'high' || p.ufw_bypass_risk) return 0;
    if (p.risk_level === 'medium') return 1;
    return 2;
  };
  const scopeRank = (p: ListeningPort) => (p.scope === 'localhost' ? 1 : 0);
  const processLabel = (p: ListeningPort) => (p.container_name ? `Docker: ${p.container_name}` : (p.process_name || 'unknown'));

  const sortedPorts = [...(data?.ports ?? [])].sort((a, b) => {
    const dir = sortDir === 'asc' ? 1 : -1;
    let cmp = 0;
    if (sortBy === 'risk') {
      cmp = riskRank(a) - riskRank(b);
      if (cmp !== 0) return cmp * dir;
      cmp = scopeRank(a) - scopeRank(b);
      if (cmp !== 0) return cmp;
      return a.port - b.port || a.protocol.localeCompare(b.protocol);
    }
    if (sortBy === 'port') {
      cmp = a.port - b.port || a.protocol.localeCompare(b.protocol) || a.bind_address.localeCompare(b.bind_address);
      return cmp * dir;
    }
    if (sortBy === 'scope') {
      cmp = scopeRank(a) - scopeRank(b);
      if (cmp !== 0) return cmp * dir;
      return riskRank(a) - riskRank(b) || a.port - b.port;
    }
    cmp = processLabel(a).localeCompare(processLabel(b));
    if (cmp !== 0) return cmp * dir;
    return a.port - b.port;
  });

  const renderSortIcon = (col: 'risk' | 'port' | 'scope' | 'process') => {
    if (sortBy !== col) return <ArrowUpDown className="h-3 w-3 opacity-40" />;
    return sortDir === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />;
  };

  const curMode = mode ?? fwCfg?.ownership_mode ?? 'readonly';
  const curDockerUser = dockerUser ?? fwCfg?.docker_user_enforced ?? false;
  const curRules = rules ?? fwCfg?.rules ?? [];
  const unacceptedBypasses = (data?.ports ?? []).filter((p) => p.ufw_bypass_risk && !p.risk_accepted);
  const acceptedBypasses = (data?.ports ?? []).filter((p) => p.ufw_bypass_risk && p.risk_accepted);
  const bypassCount = unacceptedBypasses.length;

  const acceptFirewallRisk = async (keys: string[]) => {
    if (!riskReason.trim() || keys.length === 0) return;
    setMsg(''); setErr('');
    setSavingException(true);
    try {
      await toast.runAction(
        'Recording firewall risk acceptance...',
        'Firewall exception recorded.',
        () =>
          apiFetch('/api/v1/firewall/exception', {
            method: 'POST',
            body: JSON.stringify({ port_keys: keys, reason: riskReason.trim(), expires_days: riskDays }),
          }),
      );
      setAcceptingKey(null);
      setRiskReason('');
      setRiskDays(0);
      setMsg('Risk exception recorded and excluded from firewall alerts.');
      await qc.invalidateQueries({ queryKey: ['ports-audit'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setSavingException(false); }
  };

  const revokeFirewallRisk = async (portKey: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        'Reverting firewall risk acceptance...',
        'Firewall risk acceptance reverted.',
        () => apiFetch(`/api/v1/firewall/exception/${encodeURIComponent(portKey)}`, { method: 'DELETE' }),
      );
      setMsg('Firewall exception reverted.');
      await qc.invalidateQueries({ queryKey: ['ports-audit'] });
    } catch (e) { setErr((e as Error).message); }
  };

  const applyFirewall = async (targetMode: 'readonly' | 'managed' | 'disabled') => {
    setMsg(''); setErr('');
    setFwBusy(true);
    beginBlockingOperation(`Applying firewall mode (${targetMode})...`);
    try {
      const res = await toast.runAction(
        `Applying firewall mode (${targetMode})...`,
        (r) => r.message || `Firewall mode set to ${targetMode}.`,
        () =>
          apiFetch<{ message: string }>('/api/v1/firewall/apply', {
            method: 'POST',
            body: JSON.stringify({
              ownership_mode: targetMode,
              docker_user_enforced: curDockerUser,
              rules: curRules,
              web_port: Number(window.location.port) || 8443,
            }),
          }),
      );
      setMsg(res.message);
      await qc.invalidateQueries({ queryKey: ['firewall-config'] });
      await qc.invalidateQueries({ queryKey: ['ports-audit'] });
    } catch (e) { setErr((e as Error).message); }
    finally {
      setFwBusy(false);
      endBlockingOperation();
    }
  };

  const confirmFirewall = async () => {
    setMsg(''); setErr('');
    try {
      const res = await toast.runAction(
        'Confirming firewall ruleset...',
        (r) => r.message || 'Firewall ruleset confirmed.',
        () => apiFetch<{ message: string }>('/api/v1/firewall/confirm', { method: 'POST' }),
      );
      setMsg(res.message);
      await qc.invalidateQueries({ queryKey: ['firewall-config'] });
    } catch (e) { setErr((e as Error).message); }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Ports & Firewall</h1>
          <p className="text-sm text-stone-500">Choose whether Cairnwall audits your firewall read-only or manages it with 60-second rollback protection.</p>
        </div>
        <button
          onClick={() => void toast.runAction('Refreshing port audit...', 'Port audit refreshed.', () => refetch())}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh Audit
        </button>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

      {fwCfg?.rollback_pending && (
        <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm text-amber-900 dark:text-amber-200">
            <strong>Confirm Firewall Changes ({fwCfg.rollback_seconds_left}s left):</strong> Click confirm or Cairnwall will automatically roll back to prevent locking you out.
          </div>
          {isAdmin && (
            <button onClick={() => void confirmFirewall()} className="px-4 py-2 rounded-lg bg-amber-600 text-white text-xs font-medium hover:bg-amber-700">
              Confirm Ruleset Now
            </button>
          )}
        </div>
      )}

      {/* UFW Host Status Bar */}
      {fwCfg && (
        <div className="p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <StatusBadge tone={!fwCfg.ufw_installed ? 'neutral' : fwCfg.ufw_active ? 'good' : 'error'} dot>
              {!fwCfg.ufw_installed ? 'UFW Not Installed' : fwCfg.ufw_active ? 'UFW Active' : 'UFW Inactive'}
            </StatusBadge>
            <span className="text-xs text-stone-500">
              Mode: <strong className="capitalize">{fwCfg.ownership_mode}</strong>
            </span>
          </div>
          {isAdmin && fwCfg.ufw_installed && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={fwBusy || fwCfg.ufw_active}
                onClick={() => {
                  setMode('managed');
                  void applyFirewall('managed');
                }}
                className="px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium disabled:opacity-40 disabled:pointer-events-none"
              >
                Start UFW (Full Managed)
              </button>
              <InlineConfirmButton
                confirmLabel="Confirm Stop UFW"
                disabled={fwBusy || !fwCfg.ufw_active}
                onConfirm={() => {
                  setMode('disabled');
                  void applyFirewall('disabled');
                }}
                className="px-3 py-1.5 rounded-lg border border-red-300 dark:border-red-800 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40 text-xs font-medium disabled:opacity-40 disabled:pointer-events-none"
              >
                Stop UFW
              </InlineConfirmButton>
            </div>
          )}
        </div>
      )}

      {/* Firewall Ownership Mode Selector */}
      {fwCfg && !fwCfg.ufw_installed ? (
        <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3 opacity-80">
          <div>
            <h2 className="font-semibold text-sm">Firewall Management Mode</h2>
            <p className="text-xs text-stone-500">UFW is not installed on this host.</p>
          </div>
          <ModuleNotInstalledNotice name="UFW Firewall" />
        </div>
      ) : (
      <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-semibold text-sm">Firewall Management Mode</h2>
            <p className="text-xs text-stone-500">Already using another UFW tool? Keep Cairnwall in Read-Only Audit mode.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {([
              { id: 'readonly', label: 'Read-Only Audit', color: 'border-blue-300 text-blue-800 dark:text-blue-300' },
              { id: 'managed', label: 'Full Managed', color: 'border-emerald-300 text-emerald-800 dark:text-emerald-300' },
              { id: 'disabled', label: 'Disabled', color: 'border-stone-300 text-stone-600 dark:text-stone-400' },
            ] as const).map((opt) => (
              <button
                key={opt.id}
                type="button"
                disabled={!isAdmin || fwBusy}
                onClick={() => {
                  setMode(opt.id);
                  void applyFirewall(opt.id);
                }}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
                  curMode === opt.id
                    ? 'bg-slate-700 text-white border-slate-700 dark:bg-slate-600 dark:text-white dark:border-slate-500'
                    : opt.color
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {curMode === 'managed' && (
          <div className="pt-3 border-t border-stone-200 dark:border-stone-800 space-y-3">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={curDockerUser}
                onChange={(e) => setDockerUser(e.target.checked)}
              />
              Stop Docker containers from bypassing UFW (govern DOCKER-USER chain)
            </label>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="number"
                placeholder="Allow TCP port (e.g. 443)"
                value={newPort}
                onChange={(e) => setNewPort(e.target.value)}
                className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs w-48"
              />
              <button
                type="button"
                disabled={!isAdmin || !newPort}
                onClick={() => {
                  const p = Number(newPort);
                  if (p > 0 && p <= 65535) {
                    setRules([...curRules, { port: p, protocol: 'tcp', action: 'allow', from_cidr: 'any', comment: 'Allowed via Cairnwall' }]);
                    setNewPort('');
                  }
                }}
                className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium"
              >
                Add Allow Port
              </button>
              {isAdmin && (
                <button
                  type="button"
                  onClick={() => void applyFirewall('managed')}
                  className="px-4 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium"
                >
                  Apply Rules (60s Safety Rollback)
                </button>
              )}
            </div>

            {curRules.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {curRules.map((r, i) => (
                  <span key={i} className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 text-xs font-mono">
                    {r.action.toUpperCase()} {r.port}/{r.protocol}
                    {isAdmin && (
                      <button onClick={() => setRules(curRules.filter((_, idx) => idx !== i))} className="text-red-600">×</button>
                    )}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
      )}

      {data && (
        <div className={`p-4 rounded-xl border space-y-3 ${
          curMode === 'disabled'
            ? 'bg-stone-100 border-stone-300 dark:bg-stone-900 dark:border-stone-800'
            : bypassCount > 0
            ? 'bg-amber-50 border-amber-300 dark:bg-amber-950/30 dark:border-amber-900'
            : 'bg-emerald-50 border-emerald-200 dark:bg-emerald-950/30 dark:border-emerald-900'
        }`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {curMode === 'disabled' ? <ShieldOff className="h-5 w-5 text-stone-500 shrink-0" />
                : bypassCount > 0 ? <ShieldAlert className="h-5 w-5 text-amber-600 shrink-0" />
                : <ShieldCheck className="h-5 w-5 text-emerald-600 shrink-0" />}
              <div className="text-sm">
                <div className="font-medium">
                  UFW Firewall: {data.ufw_installed ? (data.ufw_active ? 'Active' : 'Installed (Inactive)') : 'Not installed'}
                  {data.ufw_default_incoming ? ` · ${data.ufw_default_incoming}` : ''}
                </div>
                {bypassCount > 0 ? (
                  <div className="text-xs text-amber-800 dark:text-amber-200">
                    {bypassCount} Docker-published port(s) bypass UFW rules directly.
                    {acceptedBypasses.length > 0 ? ` (${acceptedBypasses.length} already accepted)` : ''}
                  </div>
                ) : acceptedBypasses.length > 0 ? (
                  <div className="text-xs text-emerald-800 dark:text-emerald-200">
                    All {acceptedBypasses.length} Docker-published UFW bypass(es) accepted as risk exceptions.
                  </div>
                ) : null}
              </div>
            </div>
            {isAdmin && bypassCount > 0 && acceptingKey !== '__ALL__' && (
              <button
                type="button"
                onClick={() => { setAcceptingKey('__ALL__'); setRiskReason(''); setRiskDays(0); }}
                className="px-3 py-1.5 rounded-lg border border-amber-400 dark:border-amber-700 text-amber-900 dark:text-amber-200 text-xs font-medium hover:bg-amber-100/60 dark:hover:bg-amber-900/40"
              >
                Accept All Bypasses
              </button>
            )}
          </div>
          {acceptingKey === '__ALL__' && isAdmin && (
            <div className="p-3 rounded-lg bg-white/80 dark:bg-stone-950/60 border border-amber-200 dark:border-amber-800 space-y-2">
              <div className="text-xs font-medium">Accept all {bypassCount} current Docker UFW bypass(es) as an exception</div>
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={riskReason}
                  onChange={(e) => setRiskReason(e.target.value)}
                  placeholder="Reason (e.g., Docker containers intentionally exposed on LAN)"
                  className="flex-1 min-w-[220px] px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                />
                <select
                  value={riskDays}
                  onChange={(e) => setRiskDays(Number(e.target.value))}
                  className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                >
                  <option value={0}>Permanent (until reverted)</option>
                  <option value={30}>Expires in 30 days</option>
                  <option value={90}>Expires in 90 days</option>
                  <option value={180}>Expires in 180 days</option>
                </select>
                <button
                  type="button"
                  disabled={!riskReason.trim() || savingException}
                  onClick={() => void acceptFirewallRisk(unacceptedBypasses.map((p) => p.port_key))}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
                >
                  {savingException && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Save Exception
                </button>
                <button
                  type="button"
                  onClick={() => setAcceptingKey(null)}
                  className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs"
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-stone-200 dark:border-stone-800 text-xs text-stone-500 uppercase">
            <tr>
              <th className="px-4 py-3">
                <button type="button" onClick={() => toggleSort('port')} className="inline-flex items-center gap-1 hover:text-stone-800 dark:hover:text-stone-200 uppercase">
                  Port {renderSortIcon('port')}
                </button>
              </th>
              <th className="px-4 py-3">
                <button type="button" onClick={() => toggleSort('scope')} className="inline-flex items-center gap-1 hover:text-stone-800 dark:hover:text-stone-200 uppercase">
                  Reachability {renderSortIcon('scope')}
                </button>
              </th>
              <th className="px-4 py-3">
                <button type="button" onClick={() => toggleSort('process')} className="inline-flex items-center gap-1 hover:text-stone-800 dark:hover:text-stone-200 uppercase">
                  Process / Container {renderSortIcon('process')}
                </button>
              </th>
              <th className="px-4 py-3">
                <button type="button" onClick={() => toggleSort('risk')} className="inline-flex items-center gap-1 hover:text-stone-800 dark:hover:text-stone-200 uppercase">
                  Risk {renderSortIcon('risk')}
                </button>
              </th>
              <th className="px-4 py-3">Explanation &amp; Exceptions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-stone-100 dark:divide-stone-800">
            {isLoading ? (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-stone-500">Scanning open ports...</td></tr>
            ) : sortedPorts.map((p, idx) => (
              <tr key={p.port_key || idx} className="hover:bg-stone-50 dark:hover:bg-stone-800/40">
                <td className="px-4 py-2.5 font-mono text-xs">{p.protocol.toUpperCase()} {p.bind_address}:{p.port}</td>
                <td className="px-4 py-2.5 text-xs">{p.scope === 'localhost' ? 'Local Only' : 'LAN / Network'}</td>
                <td className="px-4 py-2.5 text-xs">{p.container_name ? `Docker: ${p.container_name}` : (p.process_name || 'unknown')}</td>
                <td className="px-4 py-2.5">
                  {p.risk_accepted ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium uppercase bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" /> Accepted
                    </span>
                  ) : (
                    <span className={`px-2 py-0.5 rounded text-xs font-medium uppercase ${
                      p.risk_level === 'high' ? 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300'
                      : p.risk_level === 'medium' ? 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
                      : 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                    }`}>
                      {p.risk_level}
                    </span>
                  )}
                </td>
                <td className="px-4 py-2.5 text-xs text-stone-600 dark:text-stone-300 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>{p.summary}</span>
                    {isAdmin && (p.risk_accepted ? (
                      <InlineConfirmButton
                        confirmLabel="Confirm Revert"
                        tone="warning"
                        compact
                        onConfirm={() => revokeFirewallRisk(p.port_key)}
                        className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs hover:bg-stone-100 dark:hover:bg-stone-800 shrink-0"
                      >
                        Revert Acceptance
                      </InlineConfirmButton>
                    ) : (p.ufw_bypass_risk || p.risk_level !== 'low') && acceptingKey !== p.port_key ? (
                      <button
                        type="button"
                        onClick={() => { setAcceptingKey(p.port_key); setRiskReason(''); setRiskDays(0); }}
                        className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs hover:bg-stone-100 dark:hover:bg-stone-800 shrink-0"
                      >
                        Accept Risk
                      </button>
                    ) : null)}
                  </div>
                  {p.risk_accepted && p.exception_reason && (
                    <div className="p-2 rounded bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200">
                      <strong>Accepted:</strong> {p.exception_reason}
                      <span className="opacity-75">
                        {' '}— by {p.exception_by || 'admin'}
                        {p.exception_at ? ` on ${new Date(p.exception_at).toLocaleString()}` : ''}
                        {p.exception_expires_at ? ` (expires ${new Date(p.exception_expires_at).toLocaleDateString()})` : ' (permanent)'}
                      </span>
                    </div>
                  )}
                  {acceptingKey === p.port_key && isAdmin && (
                    <div className="p-2.5 rounded-lg bg-stone-50 dark:bg-stone-950/60 border border-stone-200 dark:border-stone-800 space-y-2">
                      <div className="flex flex-wrap gap-2">
                        <input
                          type="text"
                          value={riskReason}
                          onChange={(e) => setRiskReason(e.target.value)}
                          placeholder="Reason (e.g., Reverse proxy / LAN-only service)"
                          className="flex-1 min-w-[200px] px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                        />
                        <select
                          value={riskDays}
                          onChange={(e) => setRiskDays(Number(e.target.value))}
                          className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                        >
                          <option value={0}>Permanent</option>
                          <option value={30}>30 days</option>
                          <option value={90}>90 days</option>
                          <option value={180}>180 days</option>
                        </select>
                        <button
                          type="button"
                          disabled={!riskReason.trim()}
                          onClick={() => void acceptFirewallRisk([p.port_key])}
                          className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setAcceptingKey(null)}
                          className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
