import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Square, RotateCw, Ban, ShieldCheck, Loader2, KeyRound, Copy, Check, Trash2 } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { StatusBadge } from '../components/StatusUI';
import { ModuleNotInstalledNotice, useToolsMap } from '../components/ModuleNotInstalled';
import { useActiveJobs } from '../components/ActiveScanBanner';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

interface Fail2banConfig {
  preset: string;
  sshd_enabled: boolean;
  max_retry: number;
  find_time_minutes: number;
  ban_time_minutes: number;
  auto_allowlist_lan: boolean;
  extra_allowlist_ips: string[];
}

interface Fail2banResponse {
  status: {
    installed: boolean;
    service_active: boolean;
    configured_by_cairnwall: boolean;
    jails: Array<{
      name: string;
      currently_banned: number;
      total_banned: number;
      banned_ips: string[];
    }>;
    recent_logs: string[];
  };
  active_preset: string;
  active_config: Fail2banConfig;
  presets: Record<string, Fail2banConfig>;
}

interface CrowdSecDecision {
  id: number;
  value: string;
  type: string;
  scenario: string;
  duration: string;
}

interface CrowdSecBouncer {
  name: string;
  ip_address: string;
  valid: boolean;
  type: string;
  last_pull: string;
  version: string;
}

interface CrowdSecResponse {
  installed: boolean;
  service_active: boolean;
  bouncer_active: boolean;
  decisions?: CrowdSecDecision[];
  bouncers?: CrowdSecBouncer[];
  recent_logs?: string[];
  lapi_listen_uri?: string;
  port_reassigned_note?: string;
  bouncer_logs?: string[];
  bouncer_error?: string;
}

const presetLabels: Record<string, { title: string; desc: string }> = {
  quiet: { title: 'Quiet Homelab', desc: 'Forgiving (6 attempts / 10m → 30m ban)' },
  balanced: { title: 'Balanced', desc: 'Recommended (5 attempts / 10m → 1h ban)' },
  strict: { title: 'Strict', desc: 'Aggressive (3 attempts / 15m → 24h ban)' },
};

export function IDSBans() {
  const { user } = useAuth();
  const { activeNodeId } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const { isInstalled } = useToolsMap();
  const [searchParams, setSearchParams] = useSearchParams();
  const [serviceBusy, setServiceBusy] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [banning, setBanning] = useState(false);
  const isAdmin = user?.role === 'admin';
  const canOperate = user?.role === 'admin' || user?.role === 'operator';

  const { data, isLoading } = useQuery({
    queryKey: ['fail2ban', activeNodeId],
    queryFn: () => apiFetch<Fail2banResponse>('/api/v1/ids/fail2ban'),
    refetchInterval: 15_000,
  });

  const { data: csData, isLoading: csLoading } = useQuery({
    queryKey: ['crowdsec', activeNodeId],
    queryFn: () => apiFetch<CrowdSecResponse>('/api/v1/ids/crowdsec'),
    refetchInterval: 15_000,
  });
  const { data: activeFindingsData } = useQuery({
    queryKey: ['findings', activeNodeId, 'active'],
    queryFn: () => apiFetch<{ findings: Array<{ id: string; module: string; target?: string; detail?: string }> }>('/api/v1/findings?status=active'),
    refetchInterval: 30_000,
  });
  const hubFinding = (activeFindingsData?.findings ?? []).find((f) => f.module === 'crowdsec' && f.target === 'crowdsec-hub');
  const [updatingHub, setUpdatingHub] = useState(false);
  const { data: activeJobsData } = useActiveJobs();
  const hubUpdating = updatingHub || Boolean(activeJobsData?.jobs?.some((j) => j.module === 'crowdsec_hub_update'));

  const [selectedPreset, setSelectedPreset] = useState<string | null>(null);
  const [customCfg, setCustomCfg] = useState<Fail2banConfig | null>(null);
  const [manualIP, setManualIP] = useState('');
  const [csIP, setCsIP] = useState('');
  const [csDuration, setCsDuration] = useState('4h');
  const [csReason, setCsReason] = useState('');
  const [csBanning, setCsBanning] = useState(false);
  const [bouncerBusy, setBouncerBusy] = useState(false);
  const [lapiBind, setLapiBind] = useState('127.0.0.1');
  const [lapiPort, setLapiPort] = useState('8080');
  const [savingLapi, setSavingLapi] = useState(false);
  const [newBouncerName, setNewBouncerName] = useState('');
  const [addingBouncer, setAddingBouncer] = useState(false);
  const [createdBouncer, setCreatedBouncer] = useState<{ name: string; apiKey: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  useEffect(() => {
    const uri = csData?.lapi_listen_uri;
    if (!uri) return;
    const idx = uri.lastIndexOf(':');
    if (idx > 0) {
      setLapiBind(uri.slice(0, idx).replace(/^\[|\]$/g, ''));
      setLapiPort(uri.slice(idx + 1));
    }
  }, [csData?.lapi_listen_uri]);

  const requestedTab = searchParams.get('tab');
  const activeTab: 'fail2ban' | 'crowdsec' =
    requestedTab === 'crowdsec' || requestedTab === 'fail2ban'
      ? requestedTab
      : !isInstalled('fail2ban') && isInstalled('crowdsec')
        ? 'crowdsec'
        : 'fail2ban';

  const switchTab = (tab: 'fail2ban' | 'crowdsec') => {
    setMsg('');
    setErr('');
    setSearchParams({ tab });
  };

  const handleCrowdSecService = async (action: 'start' | 'stop' | 'restart') => {
    setMsg(''); setErr('');
    setServiceBusy(true);
    try {
      await toast.runAction(
        `${action === 'start' ? 'Starting' : action === 'stop' ? 'Stopping' : 'Restarting'} CrowdSec...`,
        `CrowdSec service ${action}ed.`,
        () => apiFetch('/api/v1/ids/crowdsec/service', { method: 'POST', body: JSON.stringify({ action }) }),
      );
      setMsg(`CrowdSec service ${action}ed.`);
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
      await qc.invalidateQueries({ queryKey: ['tools'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setServiceBusy(false); }
  };

  const handleBouncerService = async (action: 'start' | 'stop' | 'restart') => {
    setMsg(''); setErr('');
    setBouncerBusy(true);
    try {
      await toast.runAction(
        `${action === 'start' ? 'Starting' : action === 'stop' ? 'Stopping' : 'Restarting'} CrowdSec Firewall Bouncer...`,
        `CrowdSec Firewall Bouncer ${action}ed.`,
        () => apiFetch('/api/v1/ids/crowdsec/bouncer/service', { method: 'POST', body: JSON.stringify({ action }) }),
      );
      setMsg(`CrowdSec Firewall Bouncer ${action}ed.`);
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
      await qc.invalidateQueries({ queryKey: ['tools'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setBouncerBusy(false); }
  };

  const handleCrowdSecBan = async (ip: string) => {
    setMsg(''); setErr('');
    setCsBanning(true);
    try {
      await toast.runAction(
        `Banning ${ip} via CrowdSec...`,
        `Banned ${ip} via CrowdSec.`,
        () =>
          apiFetch('/api/v1/ids/crowdsec/ban', {
            method: 'POST',
            body: JSON.stringify({ ip: ip.trim(), duration: csDuration.trim() || '4h', reason: csReason.trim() }),
          }),
      );
      setCsIP('');
      setCsReason('');
      setMsg(`Banned ${ip} via CrowdSec.`);
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setCsBanning(false); }
  };

  const handleCrowdSecUnban = async (ip: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        `Unbanning ${ip} from CrowdSec...`,
        `Unbanned ${ip} from CrowdSec.`,
        () => apiFetch('/api/v1/ids/crowdsec/unban', { method: 'POST', body: JSON.stringify({ ip }) }),
      );
      setMsg(`Unbanned ${ip} from CrowdSec.`);
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
    } catch (e) { setErr((e as Error).message); }
  };

  const handleSaveLapi = async () => {
    const portNum = Number(lapiPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setErr('LAPI port must be between 1 and 65535.');
      return;
    }
    setMsg(''); setErr('');
    setSavingLapi(true);
    try {
      const res = await toast.runAction(
        'Updating CrowdSec LAPI listener...',
        'CrowdSec LAPI updated.',
        () =>
          apiFetch<{ success: boolean; listen_uri: string; message: string }>('/api/v1/ids/crowdsec/lapi', {
            method: 'POST',
            body: JSON.stringify({ bind_address: lapiBind.trim() || '127.0.0.1', port: portNum }),
          }),
      );
      if (!res.success) {
        setErr(res.message);
        toast.push('error', res.message);
      } else {
        setMsg(res.message);
      }
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
    } catch (e) {
      const m = (e as Error).message;
      setErr(m);
      toast.push('error', m);
    } finally {
      setSavingLapi(false);
    }
  };

  const handleAddBouncer = async () => {
    const name = newBouncerName.trim();
    if (!name) return;
    setMsg(''); setErr('');
    setAddingBouncer(true);
    try {
      const res = await apiFetch<{ success: boolean; name: string; api_key: string; message: string }>(
        '/api/v1/ids/crowdsec/bouncers',
        {
          method: 'POST',
          body: JSON.stringify({ name }),
        },
      );
      if (!res.success) {
        setErr(res.message);
        toast.push('error', res.message);
      } else {
        setCreatedBouncer({ name: res.name || name, apiKey: res.api_key });
        setNewBouncerName('');
        setCopiedKey(false);
        toast.push('success', `Bouncer "${name}" created. Copy the API key now.`);
      }
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
    } catch (e) {
      const m = (e as Error).message;
      setErr(m);
      toast.push('error', m);
    } finally {
      setAddingBouncer(false);
    }
  };

  const handleDeleteBouncer = async (name: string) => {
    setMsg(''); setErr('');
    try {
      const res = await toast.runAction(
        `Revoking bouncer ${name}...`,
        `Revoked bouncer ${name}.`,
        () =>
          apiFetch<{ success: boolean; message: string }>(
            `/api/v1/ids/crowdsec/bouncers/${encodeURIComponent(name)}`,
            { method: 'DELETE' },
          ),
      );
      if (!res.success) {
        setErr(res.message);
        toast.push('error', res.message);
      } else {
        setMsg(res.message);
        if (createdBouncer?.name === name) setCreatedBouncer(null);
      }
      await qc.invalidateQueries({ queryKey: ['crowdsec'] });
    } catch (e) {
      const m = (e as Error).message;
      setErr(m);
      toast.push('error', m);
    }
  };

  if (activeTab === 'crowdsec') {
    const csInstalled = isInstalled('crowdsec') || Boolean(csData?.installed);
    const decisions = csData?.decisions ?? [];
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">Intrusion Prevention (CrowdSec)</h1>
            <p className="text-sm text-stone-500">Collaborative intrusion prevention with local LAPI decisions and firewall bouncer.</p>
          </div>
          {isAdmin && csInstalled && (
            <div className="flex items-center gap-2">
              <button
                onClick={() => void handleCrowdSecService('start')}
                disabled={serviceBusy || Boolean(csData?.service_active)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
              >
                <Play className="h-3.5 w-3.5" /> Start
              </button>
              <button
                onClick={() => void handleCrowdSecService('restart')}
                disabled={serviceBusy || !csData?.service_active}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
              >
                <RotateCw className="h-3.5 w-3.5" /> Restart
              </button>
              <InlineConfirmButton
                confirmLabel="Confirm Stop"
                disabled={serviceBusy || !csData?.service_active}
                onConfirm={() => handleCrowdSecService('stop')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 disabled:opacity-40 disabled:pointer-events-none"
              >
                <Square className="h-3.5 w-3.5" /> Stop
              </InlineConfirmButton>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2 border-b border-stone-200 dark:border-stone-800">
          <button
            type="button"
            onClick={() => switchTab('fail2ban')}
            className="px-3 py-2 text-xs font-medium border-b-2 border-transparent text-stone-500 hover:text-stone-900 dark:hover:text-stone-100"
          >
            Fail2ban
          </button>
          <button
            type="button"
            onClick={() => switchTab('crowdsec')}
            className="px-3 py-2 text-xs font-medium border-b-2 border-slate-700 dark:border-slate-300 text-slate-900 dark:text-stone-100"
          >
            CrowdSec
          </button>
        </div>

        {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
        {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

        {!csInstalled ? (
          <ModuleNotInstalledNotice name="CrowdSec" />
        ) : csLoading || !csData ? (
          <div className="text-sm text-stone-500">Loading CrowdSec status...</div>
        ) : (
          <>
            <div className="p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <ShieldCheck className={`h-5 w-5 ${csData.service_active ? 'text-emerald-600' : 'text-amber-500'}`} />
                <div>
                  <div className="flex flex-wrap items-center gap-2 font-medium text-sm">
                    <StatusBadge tone={csData.service_active ? 'good' : 'error'} dot>
                      {csData.service_active ? 'CrowdSec Running' : 'CrowdSec Stopped'}
                    </StatusBadge>
                    <StatusBadge tone={csData.bouncer_active ? 'good' : 'error'} dot>
                      {csData.bouncer_active ? 'Firewall Bouncer Active' : 'Firewall Bouncer Inactive'}
                    </StatusBadge>
                    {csData.lapi_listen_uri && (
                      <span className="px-2 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300 text-xs font-mono">
                        LAPI: {csData.lapi_listen_uri}
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-stone-500 mt-1">
                    {csData.service_active
                      ? `${decisions.length} active decision(s)`
                      : 'Start the CrowdSec daemon above to inspect and enforce decisions.'}
                  </div>
                </div>
              </div>
              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-stone-500 mr-1">Bouncer:</span>
                  <button
                    onClick={() => void handleBouncerService('start')}
                    disabled={bouncerBusy || csData.bouncer_active}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
                  >
                    <Play className="h-3 w-3" /> Start
                  </button>
                  <button
                    onClick={() => void handleBouncerService('restart')}
                    disabled={bouncerBusy || !csData.bouncer_active}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
                  >
                    <RotateCw className="h-3 w-3" /> Restart
                  </button>
                  <InlineConfirmButton
                    confirmLabel="Confirm Stop"
                    disabled={bouncerBusy || !csData.bouncer_active}
                    onConfirm={() => handleBouncerService('stop')}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 disabled:opacity-40 disabled:pointer-events-none"
                  >
                    <Square className="h-3 w-3" /> Stop
                  </InlineConfirmButton>
                </div>
              )}
            </div>

            {csData.port_reassigned_note && (
              <div className="p-3 rounded-lg bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-900 text-xs text-sky-900 dark:text-sky-200">
                <strong>Self-Healed Port:</strong> {csData.port_reassigned_note}
              </div>
            )}

            {!csData.bouncer_active && csData.bouncer_error && (
              <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-xs text-red-800 dark:text-red-200 font-mono break-all">
                <strong className="font-sans">Firewall Bouncer Self-Heal Error:</strong> {csData.bouncer_error}
              </div>
            )}

            {hubFinding && (
              <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 text-xs text-amber-900 dark:text-amber-200 flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong>CrowdSec Hub Updates Available:</strong> {hubFinding.detail}
                </span>
                {canOperate && (
                  <button
                    type="button"
                    disabled={hubUpdating}
                    onClick={async () => {
                      setMsg(''); setErr('');
                      setUpdatingHub(true);
                      try {
                        await apiFetch('/api/v1/ids/crowdsec/hub/update', { method: 'POST' });
                        toast.push('info', 'CrowdSec Hub update started.');
                        setMsg('CrowdSec Hub update started.');
                        await qc.invalidateQueries({ queryKey: ['active-jobs'] });
                      } catch (e) {
                        const m = (e as Error).message;
                        setErr(m);
                        toast.push('error', m);
                      } finally { setUpdatingHub(false); }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium disabled:opacity-50 shrink-0"
                  >
                    {hubUpdating && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    {hubUpdating ? 'Updating Hub...' : 'Update Hub'}
                  </button>
                )}
              </div>
            )}

            <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-semibold text-sm">Active CrowdSec Decisions</h2>
                {canOperate && csData.service_active && (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      placeholder="IP to ban (e.g. 203.0.113.10)"
                      value={csIP}
                      onChange={(e) => setCsIP(e.target.value)}
                      className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                    <input
                      placeholder="Duration (4h)"
                      value={csDuration}
                      onChange={(e) => setCsDuration(e.target.value)}
                      className="w-24 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                    <input
                      placeholder="Reason (optional)"
                      value={csReason}
                      onChange={(e) => setCsReason(e.target.value)}
                      className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                    <button
                      onClick={() => void handleCrowdSecBan(csIP)}
                      disabled={!csIP.trim() || csBanning}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium disabled:opacity-50"
                    >
                      {csBanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Ban className="h-3.5 w-3.5" />} Ban IP
                    </button>
                  </div>
                )}
              </div>

              {decisions.length === 0 ? (
                <p className="text-sm text-stone-500">No active CrowdSec decisions.</p>
              ) : (
                <div className="divide-y divide-stone-100 dark:divide-stone-800">
                  {decisions.map((d) => (
                    <div key={`${d.id}-${d.value}`} className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-medium text-red-700 dark:text-red-300">{d.value}</span>
                          <span className="px-1.5 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-stone-600 dark:text-stone-300 uppercase">{d.type || 'ban'}</span>
                          <span className="text-stone-500">{d.duration}</span>
                        </div>
                        {d.scenario && <div className="text-stone-500">{d.scenario}</div>}
                      </div>
                      {canOperate && (
                        <InlineConfirmButton
                          confirmLabel="Confirm Unban"
                          tone="warning"
                          compact
                          onConfirm={() => handleCrowdSecUnban(d.value)}
                          className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800"
                        >
                          Unban
                        </InlineConfirmButton>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* LAPI Network Listener */}
            <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-semibold text-sm">LAPI Network Listener</h2>
                  <p className="text-xs text-stone-500 dark:text-stone-400">
                    Bind CrowdSec Local API to <code className="font-mono">0.0.0.0</code> or a LAN IP to serve external bouncers (e.g., OpenWrt).
                  </p>
                </div>
                {csData.lapi_listen_uri && (
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300">
                    Current: {csData.lapi_listen_uri}
                  </span>
                )}
              </div>
              {isAdmin && (
                <div className="flex flex-wrap items-end gap-2">
                  <div>
                    <label className="block text-[11px] text-stone-500 mb-1">Bind Address</label>
                    <select
                      value={lapiBind === '127.0.0.1' || lapiBind === '0.0.0.0' ? lapiBind : '__custom'}
                      onChange={(e) => {
                        if (e.target.value !== '__custom') setLapiBind(e.target.value);
                      }}
                      className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    >
                      <option value="127.0.0.1">127.0.0.1 (Local Only)</option>
                      <option value="0.0.0.0">0.0.0.0 (All Interfaces / LAN)</option>
                      {lapiBind !== '127.0.0.1' && lapiBind !== '0.0.0.0' && (
                        <option value="__custom">Custom ({lapiBind})</option>
                      )}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-stone-500 mb-1">IP / Interface</label>
                    <input
                      value={lapiBind}
                      onChange={(e) => setLapiBind(e.target.value)}
                      placeholder="127.0.0.1 or 0.0.0.0"
                      className="w-40 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-stone-500 mb-1">Port</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={lapiPort}
                      onChange={(e) => setLapiPort(e.target.value)}
                      className="w-24 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs font-mono"
                    />
                  </div>
                  <button
                    onClick={() => void handleSaveLapi()}
                    disabled={savingLapi}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium disabled:opacity-50"
                  >
                    {savingLapi && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    Save &amp; Restart CrowdSec
                  </button>
                </div>
              )}
              {lapiBind !== '127.0.0.1' && (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  If UFW is enabled on this host, allow TCP port <code className="font-mono">{lapiPort}</code> only from your router&apos;s IP (e.g.{' '}
                  <code className="font-mono">ufw allow from &lt;openwrt-ip&gt; to any port {lapiPort} proto tcp</code>).
                </p>
              )}
            </div>

            {/* External Bouncers & API Keys */}
            <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-semibold text-sm flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-slate-600 dark:text-slate-400" />
                    External Bouncers &amp; API Keys
                  </h2>
                  <p className="text-xs text-stone-500 dark:text-stone-400">
                    Register external firewall bouncers (such as OpenWrt) and manage their LAPI keys.
                  </p>
                </div>
                {isAdmin && csData.service_active && (
                  <div className="flex items-center gap-2">
                    <input
                      placeholder="Bouncer name (e.g. openwrt-router)"
                      value={newBouncerName}
                      onChange={(e) => setNewBouncerName(e.target.value)}
                      className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                    <button
                      onClick={() => void handleAddBouncer()}
                      disabled={!newBouncerName.trim() || addingBouncer}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium disabled:opacity-50"
                    >
                      {addingBouncer ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
                      Generate Key
                    </button>
                  </div>
                )}
              </div>

              {createdBouncer && (
                <div className="p-3.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-emerald-900 dark:text-emerald-200">
                      One-time API Key for &ldquo;{createdBouncer.name}&rdquo; (save this now — it cannot be retrieved again):
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(createdBouncer.apiKey);
                        setCopiedKey(true);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-300 dark:border-emerald-700 bg-white dark:bg-stone-900 text-emerald-800 dark:text-emerald-200"
                    >
                      {copiedKey ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copiedKey ? 'Copied' : 'Copy Key'}
                    </button>
                  </div>
                  <div className="font-mono p-2 rounded bg-white dark:bg-stone-950 border border-emerald-200 dark:border-emerald-900 break-all select-all">
                    {createdBouncer.apiKey}
                  </div>
                  <div className="text-stone-600 dark:text-stone-300">
                    OpenWrt <code className="font-mono">/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml</code> snippet:
                    <pre className="mt-1 p-2 rounded bg-stone-900 text-stone-100 font-mono text-[11px] overflow-x-auto">
{`api_url: http://<this-host-lan-ip>:${lapiPort}/
api_key: ${createdBouncer.apiKey}`}
                    </pre>
                  </div>
                </div>
              )}

              {(csData.bouncers ?? []).length === 0 ? (
                <p className="text-sm text-stone-500">No CrowdSec bouncers registered.</p>
              ) : (
                <div className="divide-y divide-stone-100 dark:divide-stone-800 text-xs">
                  {(csData.bouncers ?? []).map((b) => {
                    const isHostBouncer = b.name === 'cairnwall-firewall-bouncer' || b.name.startsWith('FirewallBouncer-');
                    return (
                      <div key={b.name} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-medium text-stone-900 dark:text-stone-100">{b.name}</span>
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-medium uppercase ${
                                b.valid
                                  ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                                  : 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300'
                              }`}
                            >
                              {b.valid ? 'valid' : 'invalid'}
                            </span>
                            {isHostBouncer && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-medium uppercase bg-stone-100 text-stone-600 dark:bg-stone-800 dark:text-stone-300">
                                Host Bouncer
                              </span>
                            )}
                            {b.type && <span className="text-stone-500">{b.type}</span>}
                            {b.version && <span className="text-stone-400 font-mono">{b.version}</span>}
                          </div>
                          <div className="text-stone-500">
                            IP: <span className="font-mono">{b.ip_address || '—'}</span>
                            {b.last_pull ? ` · Last pull: ${b.last_pull}` : ''}
                          </div>
                        </div>
                        {isAdmin && !isHostBouncer && (
                          <InlineConfirmButton
                            confirmLabel="Confirm Revoke"
                            tone="danger"
                            compact
                            onConfirm={() => handleDeleteBouncer(b.name)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 dark:border-red-800 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40"
                          >
                            <Trash2 className="h-3 w-3" /> Revoke
                          </InlineConfirmButton>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {(csData.recent_logs ?? []).length > 0 && (
              <div className="p-4 rounded-xl bg-stone-900 text-stone-100 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-stone-300">CrowdSec Daemon Log (startup, errors &amp; decision activity)</span>
                  <span className="text-stone-400">
                    {decisions.length === 0
                      ? '0 active decisions — startup/status messages only'
                      : `${decisions.length} active decision(s)`}
                  </span>
                </div>
                <pre className="text-xs font-mono max-h-48 overflow-y-auto whitespace-pre-wrap">{csData.recent_logs!.join('\n')}</pre>
              </div>
            )}

            {(csData.bouncer_logs ?? []).length > 0 && (
              <div className="p-4 rounded-xl bg-stone-900 text-stone-100 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-stone-300">Firewall Bouncer Log (enforcement, nftables/iptables &amp; LAPI errors)</span>
                  <span className="text-stone-400">
                    {csData.bouncer_active ? 'Bouncer active' : 'Bouncer inactive'}
                  </span>
                </div>
                <pre className="text-xs font-mono max-h-48 overflow-y-auto whitespace-pre-wrap">{csData.bouncer_logs!.join('\n')}</pre>
              </div>
            )}
          </>
        )}
      </div>
    );
  }

  if (isLoading) return <div className="text-sm text-stone-500">Loading Fail2ban status...</div>;
  if (!data?.status.installed) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-2 border-b border-stone-200 dark:border-stone-800">
          <button
            type="button"
            onClick={() => switchTab('fail2ban')}
            className="px-3 py-2 text-xs font-medium border-b-2 border-slate-700 dark:border-slate-300 text-slate-900 dark:text-stone-100"
          >
            Fail2ban
          </button>
          <button
            type="button"
            onClick={() => switchTab('crowdsec')}
            className="px-3 py-2 text-xs font-medium border-b-2 border-transparent text-stone-500 hover:text-stone-900 dark:hover:text-stone-100"
          >
            CrowdSec
          </button>
        </div>
        <div className="p-6 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-2">
          <h1 className="text-xl font-semibold">Intrusion Prevention (Fail2ban)</h1>
          <p className="text-sm text-stone-500">Fail2ban is not installed yet. Go to <strong>Modules &amp; Agent</strong> to install it with 1 click.</p>
        </div>
      </div>
    );
  }

  const currentTab = selectedPreset ?? data.active_preset ?? 'balanced';
  const isCustom = currentTab === 'custom';
  const displayedCfg: Fail2banConfig = isCustom
    ? (customCfg ?? data.active_config)
    : (data.presets[currentTab] ?? data.active_config);

  const handleService = async (action: 'start' | 'stop' | 'restart') => {
    setMsg(''); setErr('');
    setServiceBusy(true);
    try {
      await toast.runAction(
        `${action === 'start' ? 'Starting' : action === 'stop' ? 'Stopping' : 'Restarting'} Fail2ban...`,
        `Fail2ban service ${action}ed.`,
        () => apiFetch('/api/v1/ids/fail2ban/service', { method: 'POST', body: JSON.stringify({ action }) }),
      );
      setMsg(`Fail2ban service ${action}ed.`);
      await qc.invalidateQueries({ queryKey: ['fail2ban'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setServiceBusy(false); }
  };

  const handleSaveConfig = async (preset: string, cfg: Fail2banConfig) => {
    setMsg(''); setErr('');
    setSavingConfig(true);
    try {
      await toast.runAction(
        `Applying "${preset}" Fail2ban settings...`,
        `Activated "${preset}" Fail2ban settings.`,
        () =>
          apiFetch('/api/v1/ids/fail2ban/config', {
            method: 'POST',
            body: JSON.stringify({ preset, config: cfg }),
          }),
      );
      setMsg(`Activated "${preset}" Fail2ban settings with automatic LAN protection.`);
      await qc.invalidateQueries({ queryKey: ['fail2ban'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setSavingConfig(false); }
  };

  const handleBan = async (ip: string) => {
    setMsg(''); setErr('');
    setBanning(true);
    try {
      await toast.runAction(
        `Banning ${ip}...`,
        `Banned ${ip}.`,
        () => apiFetch('/api/v1/ids/fail2ban/ban', { method: 'POST', body: JSON.stringify({ jail: 'sshd', ip }) }),
      );
      setManualIP('');
      setMsg(`Banned ${ip}.`);
      await qc.invalidateQueries({ queryKey: ['fail2ban'] });
    } catch (e) { setErr((e as Error).message); }
    finally { setBanning(false); }
  };

  const handleUnban = async (jail: string, ip: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        `Unbanning ${ip}...`,
        `Unbanned ${ip}.`,
        () => apiFetch('/api/v1/ids/fail2ban/unban', { method: 'POST', body: JSON.stringify({ jail, ip }) }),
      );
      setMsg(`Unbanned ${ip}.`);
      await qc.invalidateQueries({ queryKey: ['fail2ban'] });
    } catch (e) { setErr((e as Error).message); }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Intrusion Prevention (Fail2ban)</h1>
          <p className="text-sm text-stone-500">Blocks repeated failed logins while automatically protecting your home LAN.</p>
        </div>
        {isAdmin && isInstalled('fail2ban') && (
          <div className="flex items-center gap-2">
            <button
              onClick={() => void handleService('start')}
              disabled={serviceBusy || data.status.service_active}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
            >
              <Play className="h-3.5 w-3.5" /> Start
            </button>
            <button
              onClick={() => void handleService('restart')}
              disabled={serviceBusy || !data.status.service_active}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
            >
              <RotateCw className="h-3.5 w-3.5" /> Restart
            </button>
            <InlineConfirmButton
              confirmLabel="Confirm Stop"
              disabled={serviceBusy || !data.status.service_active}
              onConfirm={() => handleService('stop')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 disabled:opacity-40 disabled:pointer-events-none"
            >
              <Square className="h-3.5 w-3.5" /> Stop
            </InlineConfirmButton>
          </div>
        )}
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

      <div className="flex items-center gap-2 border-b border-stone-200 dark:border-stone-800">
        <button
          type="button"
          onClick={() => switchTab('fail2ban')}
          className="px-3 py-2 text-xs font-medium border-b-2 border-slate-700 dark:border-slate-300 text-slate-900 dark:text-stone-100"
        >
          Fail2ban
        </button>
        <button
          type="button"
          onClick={() => switchTab('crowdsec')}
          className="px-3 py-2 text-xs font-medium border-b-2 border-transparent text-stone-500 hover:text-stone-900 dark:hover:text-stone-100"
        >
          CrowdSec
        </button>
      </div>

      {!isInstalled('fail2ban') && <ModuleNotInstalledNotice name="Fail2ban" />}

      <div className="p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <ShieldCheck className={`h-5 w-5 ${data.status.service_active ? 'text-emerald-600' : 'text-amber-500'}`} />
          <div>
            <div className="flex items-center gap-2 font-medium text-sm">
              <StatusBadge tone={data.status.service_active ? 'good' : 'error'} dot>
                {data.status.service_active ? 'Running' : 'Stopped'}
              </StatusBadge>
              <span>Preset: <span className="capitalize">{data.active_preset}</span></span>
            </div>
            <div className="text-xs text-stone-500">
              {data.status.configured_by_cairnwall ? 'Managed safely by Cairnwall' : 'Using default OS settings — activate a preset below to protect your LAN'}
            </div>
          </div>
        </div>
      </div>

      {/* Guided Presets + Custom Configurator */}
      <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
        <div className="flex flex-wrap gap-2">
          {(['quiet', 'balanced', 'strict'] as const).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => setSelectedPreset(p)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
                currentTab === p
                  ? 'bg-slate-700 text-white border-slate-700 dark:bg-slate-600 dark:text-white dark:border-slate-500'
                  : 'border-stone-300 dark:border-stone-700 text-stone-700 dark:text-stone-300'
              }`}
            >
              {presetLabels[p].title}
            </button>
          ))}
          <button
            type="button"
            onClick={() => {
              setCustomCfg(displayedCfg);
              setSelectedPreset('custom');
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
              isCustom
                ? 'bg-slate-700 text-white border-slate-700 dark:bg-slate-600 dark:text-white dark:border-slate-500'
                : 'border-stone-300 dark:border-stone-700 text-stone-700 dark:text-stone-300'
            }`}
          >
            Custom
          </button>
        </div>

        {!isCustom && presetLabels[currentTab] && (
          <p className="text-xs text-stone-500">
            <strong>{presetLabels[currentTab].title}:</strong> {presetLabels[currentTab].desc} (Read-only preview — click <em>Customize</em> to edit values).
          </p>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!isCustom}
              checked={displayedCfg.sshd_enabled}
              onChange={(e) => setCustomCfg({ ...displayedCfg, sshd_enabled: e.target.checked })}
            />
            Protect SSH logins
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!isCustom}
              checked={displayedCfg.auto_allowlist_lan}
              onChange={(e) => setCustomCfg({ ...displayedCfg, auto_allowlist_lan: e.target.checked })}
            />
            Auto-protect home LAN & your IP (prevent self-lockout)
          </label>

          <div>
            <label className="block text-xs font-medium mb-1">Failed Attempts Before Ban</label>
            <select
              disabled={!isCustom}
              value={displayedCfg.max_retry}
              onChange={(e) => setCustomCfg({ ...displayedCfg, max_retry: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm disabled:opacity-70"
            >
              {[3, 5, 6, 10].map((n) => <option key={n} value={n}>{n} attempts</option>)}
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium mb-1">Ban Duration</label>
            <select
              disabled={!isCustom}
              value={displayedCfg.ban_time_minutes}
              onChange={(e) => setCustomCfg({ ...displayedCfg, ban_time_minutes: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm disabled:opacity-70"
            >
              <option value={30}>30 minutes</option>
              <option value={60}>1 hour</option>
              <option value={360}>6 hours</option>
              <option value={1440}>24 hours</option>
            </select>
          </div>
        </div>

        {isAdmin && isInstalled('fail2ban') && (
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <button
              type="button"
              disabled={savingConfig}
              onClick={() => void handleSaveConfig(currentTab, displayedCfg)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium disabled:opacity-50"
            >
              {savingConfig && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {isCustom ? 'Save & Activate Custom Settings' : `Activate "${presetLabels[currentTab]?.title ?? currentTab}" Preset`}
            </button>
            {!isCustom && (
              <button
                type="button"
                onClick={() => {
                  setCustomCfg({ ...displayedCfg, preset: 'custom' });
                  setSelectedPreset('custom');
                }}
                className="px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium"
              >
                Customize from this Preset
              </button>
            )}
          </div>
        )}
      </div>

      {/* Live Bans & 1-Click Ban/Unban */}
      <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-semibold text-sm">Active Bans</h2>
          {canOperate && (
            <div className="flex items-center gap-2">
              <input
                placeholder="IP to ban (e.g. 203.0.113.10)"
                value={manualIP}
                onChange={(e) => setManualIP(e.target.value)}
                className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
              />
              <button
                onClick={() => void handleBan(manualIP)}
                disabled={!manualIP.trim() || banning}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium disabled:opacity-50"
              >
                {banning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Ban className="h-3.5 w-3.5" />} Ban IP
              </button>
            </div>
          )}
        </div>

        {(data.status.jails ?? []).length === 0 ? (
          <p className="text-sm text-stone-500">No active jails reported (start Fail2ban and activate a preset).</p>
        ) : (
          <div className="space-y-3">
            {data.status.jails.map((j) => (
              <div key={j.name} className="p-3 rounded-lg bg-stone-50 dark:bg-stone-950 border border-stone-200 dark:border-stone-800 space-y-2">
                <div className="flex items-center justify-between text-sm">
                  <span className="font-medium">{j.name}</span>
                  <span className="text-xs text-stone-500">
                    {j.currently_banned} currently banned · {j.total_banned} total
                  </span>
                </div>
                {(j.banned_ips ?? []).length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {j.banned_ips.map((ip) => (
                      <span key={ip} className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-red-50 dark:bg-red-950/50 text-red-800 dark:text-red-300 text-xs font-mono">
                        {ip}
                        {canOperate && (
                          <InlineConfirmButton
                            confirmLabel="Confirm Unban"
                            tone="warning"
                            compact
                            onConfirm={() => handleUnban(j.name, ip)}
                            className="underline hover:no-underline"
                          >
                            Unban
                          </InlineConfirmButton>
                        )}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Recent Logs */}
      {(data.status.recent_logs ?? []).length > 0 && (
        <div className="p-4 rounded-xl bg-stone-900 text-stone-100 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-medium text-stone-300">Fail2ban Daemon Log (startup, errors &amp; ban activity)</span>
            <span className="text-stone-400">
              {(data.status.jails ?? []).reduce((acc, j) => acc + (j.currently_banned || 0), 0) === 0
                ? '0 active bans — startup/status messages only'
                : `${(data.status.jails ?? []).reduce((acc, j) => acc + (j.currently_banned || 0), 0)} active ban(s)`}
            </span>
          </div>
          <pre className="text-xs font-mono max-h-48 overflow-y-auto whitespace-pre-wrap">{data.status.recent_logs.join('\n')}</pre>
        </div>
      )}
    </div>
  );
}
