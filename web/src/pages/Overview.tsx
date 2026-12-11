import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, AlertTriangle, Server, Cpu, HardDrive, Shield, Download, Loader2, Plus, RefreshCw, ChevronDown, ChevronRight } from 'lucide-react';
import { apiFetch, AuthEvent, HostInventory, nodeFetchHeaders, ToolStatus } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { ActiveScanBanner, useActiveJobs } from '../components/ActiveScanBanner';
import { formatRunTime, runStatusMeta, SCAN_MODULES, useLastRunsMap } from '../components/LastRunStatus';
import { HealthBar, StatusBadge } from '../components/StatusUI';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

function formatEventTime(ts: unknown): string {
  if (!ts) return '—';
  if (typeof ts === 'string' || typeof ts === 'number') {
    const d = new Date(ts);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
  }
  if (typeof ts === 'object' && ts !== null && 'seconds' in ts) {
    const sec = Number((ts as { seconds?: number | string }).seconds ?? 0);
    if (!Number.isNaN(sec) && sec > 0) {
      return new Date(sec * 1000).toLocaleString();
    }
  }
  return '—';
}

function formatBytes(b: number): string {
  if (!b) return '0 B';
  const gb = b / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  return `${Math.round(b / (1024 * 1024))} MB`;
}

function formatRAMProfile(p?: string): string {
  switch (p) {
    case 'light_2gb':
      return 'Light Hardware (≤ 2 GB RAM)';
    case 'standard_4gb':
      return 'Standard Hardware (4 GB RAM)';
    case 'high_8gb_plus':
      return 'High Memory (8+ GB RAM)';
    default:
      return '—';
  }
}

export function Overview() {
  const { user, setup } = useAuth();
  const { nodes, activeNodeId, setActiveNodeId, openAddNode, upgradingNodeIds, setNodeUpgrading, beginBlockingOperation, endBlockingOperation } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [restartingNodeId, setRestartingNodeId] = useState<string | null>(null);
  const upgradingAgent = Boolean(upgradingNodeIds[activeNodeId]);
  const restartingAfterUpgrade = restartingNodeId === activeNodeId;
  const agentBusy = upgradingAgent || restartingAfterUpgrade;

  const { data: inv, isLoading: invLoading, error: invError } = useQuery({
    queryKey: ['inventory', activeNodeId],
    queryFn: () => apiFetch<HostInventory>('/api/v1/agent/inventory'),
    refetchInterval: agentBusy ? 1500 : 30_000,
    retry: 1,
  });

  useEffect(() => {
    if (!restartingNodeId) return;
    if (restartingNodeId === activeNodeId && inv && !invError && (!setup?.version || inv.agent_version === setup.version)) {
      setRestartingNodeId(null);
      void qc.invalidateQueries({ queryKey: ['tools'] });
      void qc.invalidateQueries({ queryKey: ['nodes'] });
      return;
    }
    const timer = window.setTimeout(() => setRestartingNodeId(null), 25_000);
    return () => window.clearTimeout(timer);
  }, [restartingNodeId, activeNodeId, inv, invError, setup?.version, qc]);

  const { data: tools } = useQuery({
    queryKey: ['tools', activeNodeId],
    queryFn: () => apiFetch<{ tools: ToolStatus[] }>('/api/v1/agent/tools'),
    refetchInterval: 15_000,
    retry: 1,
  });

  const crowdsecInstalled = Boolean(tools?.tools?.some((t) => t.id === 'crowdsec' && t.installed));
  const { data: crowdsecStatus } = useQuery({
    queryKey: ['crowdsec', activeNodeId],
    queryFn: () => apiFetch<{ installed: boolean; service_active: boolean; bouncer_active: boolean }>('/api/v1/ids/crowdsec'),
    enabled: crowdsecInstalled,
    refetchInterval: 15_000,
  });

  const { data: timeline } = useQuery({
    queryKey: ['auth-timeline', activeNodeId],
    queryFn: () => apiFetch<{ events: AuthEvent[]; log_source: string }>('/api/v1/agent/auth-timeline?limit=30'),
    refetchInterval: 15_000,
  });

  const { latestByModule, latestSuccessByModule, jobsByModule } = useLastRunsMap();

  const { data: findingsData } = useQuery({
    queryKey: ['findings', activeNodeId, 'active'],
    queryFn: () => apiFetch<{ findings: Array<{ id: string; module: string; severity: string; target?: string; detail?: string }> }>('/api/v1/findings?status=active'),
    refetchInterval: 30_000,
  });

  const { data: fwCfg } = useQuery({
    queryKey: ['firewall-config', activeNodeId],
    queryFn: () => apiFetch<{ ufw_active: boolean; ownership_mode: string }>('/api/v1/firewall/config'),
  });

  const { data: portsAudit } = useQuery({
    queryKey: ['ports-audit', activeNodeId],
    queryFn: () =>
      apiFetch<{ unaccepted_bypass_count?: number; accepted_bypass_count?: number }>('/api/v1/ports/audit'),
  });

  const { data: hardeningData } = useQuery({
    queryKey: ['hardening', activeNodeId],
    queryFn: () =>
      apiFetch<{
        lynis_score: number;
        checks: Array<{ id: string; status: string; risk_accepted?: boolean }>;
      }>('/api/v1/hardening'),
  });

  const { data: scanConfigs } = useQuery({
    queryKey: ['scan-configs', activeNodeId],
    queryFn: () =>
      apiFetch<{
        rkhunter?: { last_baseline_at?: string; baseline_stale?: boolean; baseline_reason?: string };
        aide?: { last_baseline_at?: string; baseline_stale?: boolean; baseline_reason?: string };
      }>('/api/v1/scans/configs'),
    refetchInterval: 30_000,
  });

  const { data: activeData } = useActiveJobs();
  const activeProvJob = (activeData?.jobs ?? []).find(
    (j) =>
      j.module.startsWith('install:') ||
      j.module.startsWith('uninstall:') ||
      j.module.startsWith('remove:') ||
      j.module.startsWith('purge:'),
  );
  const provAction = activeProvJob ? activeProvJob.module.split(':')[0] : null;
  const provModule = activeProvJob ? activeProvJob.module.split(':')[1] : null;

  const prevProvRef = useRef<string | null>(null);
  useEffect(() => {
    const cur = activeProvJob?.module ?? null;
    if (prevProvRef.current && prevProvRef.current !== cur) {
      void qc.invalidateQueries({ queryKey: ['tools'] });
      void qc.invalidateQueries({ queryKey: ['firewall-config'] });
    }
    prevProvRef.current = cur;
  }, [activeProvJob?.module, qc]);

  const installedCount = tools?.tools.filter((t) => t.installed).length ?? 0;
  const failedLogins = timeline?.events.filter((e) => e.event_type === 'ssh_failed' || e.event_type === 'sudo_failed').length ?? 0;
  const cpuPct = Math.max(0, Math.min(100, inv?.cpu_percent ?? 0));
  const ramUsedPct = inv && inv.total_ram_bytes > 0 ? ((inv.total_ram_bytes - inv.available_ram_bytes) / inv.total_ram_bytes) * 100 : 0;
  const diskUsedPct = inv && inv.root_disk_total_bytes > 0 ? ((inv.root_disk_total_bytes - inv.root_disk_free_bytes) / inv.root_disk_total_bytes) * 100 : 0;
  const agentOutdated = Boolean(inv?.agent_version && setup?.version && inv.agent_version !== setup.version);

  type TileTone = 'green' | 'orange' | 'red' | 'black' | 'pending' | 'working';
  const openFindings = findingsData?.findings ?? [];
  const findingsCount = {
    critical: openFindings.filter((f) => f.severity === 'critical').length,
    high: openFindings.filter((f) => f.severity === 'high').length,
    medium: openFindings.filter((f) => f.severity === 'medium').length,
    low: openFindings.filter((f) => f.severity === 'low').length,
  };
  const critHighTotal = findingsCount.critical + findingsCount.high;
  const actionableMedLow = openFindings.filter(
    (f) => f.severity === 'medium' || (f.severity === 'low' && f.module !== 'lynis'),
  ).length;
  const findingsTileTone: 'red' | 'orange' | 'green' =
    critHighTotal > 0 ? 'red' : actionableMedLow > 0 ? 'orange' : 'green';

  const routeForModule = (id: string, installed: boolean) => {
    if (!installed) return '/modules';
    switch (id) {
      case 'fail2ban':
        return '/ids?tab=fail2ban';
      case 'crowdsec':
        return '/ids?tab=crowdsec';
      case 'ufw':
        return '/ports';
      case 'lynis':
        return '/hardening';
      case 'docker_audit':
      case 'trivy':
        return '/containers';
      default:
        return '/malware';
    }
  };

  const [tilesExpanded, setTilesExpanded] = useState<boolean>(() => {
    try {
      return localStorage.getItem('cairnwall_overview_tiles_expanded') === 'true';
    } catch {
      return false;
    }
  });
  const toggleTilesExpanded = () => {
    setTilesExpanded((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('cairnwall_overview_tiles_expanded', String(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const overviewToolsList = (() => {
    const base = tools?.tools ?? [];
    if (base.length === 0) return [];
    const dockerTile: ToolStatus = {
      id: 'docker_audit',
      display_name: 'Docker Posture',
      description: 'Built-in Docker runtime posture audit',
      installed: true,
      service_active: true,
      version: '',
      apt_packages: [],
      estimated_idle_ram_mb: 0,
      estimated_peak_ram_mb: 0,
      stage: 2,
      install_supported: false,
    };
    const out: ToolStatus[] = [];
    let inserted = false;
    for (const t of base) {
      if (t.id === 'trivy' && !inserted) {
        out.push(dockerTile);
        inserted = true;
      }
      out.push(t);
    }
    if (!inserted) {
      out.push(dockerTile);
    }
    return out;
  })();

  const moduleTiles = overviewToolsList.map((t) => {
    const runKey = t.id === 'ufw' ? 'port_audit' : t.id;
    const lastRun = latestByModule[runKey];
    const lastSuccess = latestSuccessByModule[runKey];
    const isScanModule = SCAN_MODULES.has(t.id);
    const modFindings = openFindings.filter(
      (f) =>
        f.module === t.id ||
        (t.id === 'ufw' && f.module === 'port_audit') ||
        (t.id === 'lynis' && f.module === 'hardening'),
    );
    const critHigh = modFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
    const medLow = modFindings.filter((f) => f.severity === 'medium' || f.severity === 'low').length;

    const isInstalling = provModule === t.id && provAction === 'install';
    const isUninstalling =
      provModule === t.id && (provAction === 'uninstall' || provAction === 'remove' || provAction === 'purge');
    const needsBaseline =
      t.installed &&
      ((t.id === 'aide' && !scanConfigs?.aide?.last_baseline_at) ||
        (t.id === 'rkhunter' && !scanConfigs?.rkhunter?.last_baseline_at));
    const job = jobsByModule[runKey];
    const notScheduled = t.installed && isScanModule && (job !== undefined ? !job.enabled : Object.keys(jobsByModule).length > 0);
    const retryAttempt = lastRun?.retry_attempt ?? 0;
    const maxRetries = lastRun?.max_retries ?? 0;
    const isWaitingRetry =
      lastRun?.status === 'failed' &&
      Boolean(lastRun?.next_retry_at) &&
      retryAttempt < maxRetries &&
      !notScheduled;
    const isActiveRetry =
      (lastRun?.status === 'running' || lastRun?.status === 'queued') && retryAttempt > 0;
    const isRetrying = isWaitingRetry || isActiveRetry;

    let tone: TileTone = 'pending';
    let subline = 'Pending first run';

    if (isInstalling) {
      tone = 'working';
      subline = 'Installing package & configuring...';
    } else if (isUninstalling) {
      tone = 'working';
      subline = provAction === 'purge' ? 'Purging package & config...' : 'Uninstalling package from host...';
    } else if (!t.installed) {
      tone = 'black';
      subline = 'Not installed';
    } else if (t.id === 'ufw') {
      const active = fwCfg?.ufw_active ?? t.service_active;
      const unacceptedBypass = portsAudit?.unaccepted_bypass_count ?? 0;
      const acceptedBypass = portsAudit?.accepted_bypass_count ?? 0;
      if (critHigh > 0 || unacceptedBypass > 0) {
        tone = 'red';
        subline =
          unacceptedBypass > 0
            ? `${unacceptedBypass} UFW bypass${unacceptedBypass > 1 ? 'es' : ''}`
            : `${critHigh} critical/high finding${critHigh > 1 ? 's' : ''}`;
        if (!active) subline = `Firewall Inactive · ${subline}`;
      } else if (lastRun?.status === 'failed' && !isRetrying) {
        tone = 'red';
        subline = 'Port audit failed';
        if (!active) subline = `Firewall Inactive · ${subline}`;
      } else if (!active) {
        tone = 'red';
        subline = 'Firewall Inactive';
      } else if (isRetrying) {
        tone = 'orange';
        subline = 'Retrying port audit...';
      } else if (medLow > 0) {
        tone = 'orange';
        subline = `${medLow} warning${medLow > 1 ? 's' : ''}`;
      } else {
        tone = 'green';
        subline =
          acceptedBypass > 0
            ? `Firewall Active · ${acceptedBypass} bypass${acceptedBypass > 1 ? 'es' : ''} accepted`
            : 'Firewall Active';
      }
    } else if (t.id === 'fail2ban') {
      if (critHigh > 0) {
        tone = 'red';
        subline = `${critHigh} critical/high finding${critHigh > 1 ? 's' : ''}`;
      } else if (!t.service_active) {
        tone = 'red';
        subline = 'Service Stopped';
      } else if (medLow > 0) {
        tone = 'orange';
        subline = `${medLow} warning${medLow > 1 ? 's' : ''}`;
      } else {
        tone = 'green';
        subline = 'Service Active';
      }
    } else if (t.id === 'crowdsec') {
      const csServiceActive = crowdsecStatus ? crowdsecStatus.service_active : t.service_active;
      const csBouncerActive = crowdsecStatus ? crowdsecStatus.bouncer_active : true;
      if (critHigh > 0) {
        tone = 'red';
        subline = `${critHigh} critical/high finding${critHigh > 1 ? 's' : ''}`;
      } else if (!csServiceActive && !csBouncerActive) {
        tone = 'red';
        subline = 'Service & Bouncer Stopped';
      } else if (!csServiceActive) {
        tone = 'red';
        subline = 'Service Stopped';
      } else if (!csBouncerActive) {
        tone = 'red';
        subline = 'Bouncer Inactive';
      } else if (medLow > 0) {
        tone = 'orange';
        subline = `${medLow} warning${medLow > 1 ? 's' : ''}`;
      } else {
        tone = 'green';
        subline = 'Service & Bouncer Active';
      }
    } else {
      if (critHigh > 0) {
        tone = 'red';
        subline = `${critHigh} critical/high finding${critHigh > 1 ? 's' : ''}`;
        if (notScheduled) subline += ' · Not scheduled';
      } else if (isRetrying) {
        tone = 'orange';
        subline = isActiveRetry
          ? `Retrying failed run (${retryAttempt}/${maxRetries})...`
          : `Run failed · Retrying (${retryAttempt + 1}/${maxRetries})...`;
      } else if (lastRun?.status === 'failed') {
        tone = 'red';
        subline =
          maxRetries > 0 && retryAttempt >= maxRetries
            ? `Failed after ${maxRetries} retries`
            : 'Last run failed';
        if (notScheduled) subline += ' · Not scheduled';
      } else if (t.id === 'lynis') {
        const checks = hardeningData?.checks ?? [];
        const unaccepted = checks.filter((c) => c.status !== 'pass' && !c.risk_accepted).length;
        const accepted = checks.filter((c) => c.risk_accepted).length;
        const lynisMed = modFindings.filter((f) => f.severity === 'medium').length;
        const scoreStr = (hardeningData?.lynis_score ?? 0) > 0 ? `Score ${hardeningData?.lynis_score}/100` : 'Hardening';
        if (unaccepted > 0 || lynisMed > 0 || notScheduled) {
          tone = 'orange';
          const parts = [scoreStr];
          if (unaccepted > 0) parts.push(`${unaccepted} check${unaccepted > 1 ? 's' : ''} pending`);
          if (lynisMed > 0) parts.push(`${lynisMed} warning${lynisMed > 1 ? 's' : ''}`);
          if (notScheduled) parts.push('Not scheduled');
          subline = parts.join(' · ');
        } else if (lastSuccess || checks.length > 0) {
          tone = 'green';
          subline = accepted > 0 ? `${scoreStr} · ${accepted} risk accepted` : `${scoreStr} · All checks OK`;
        }
      } else if (needsBaseline) {
        tone = 'orange';
        subline = notScheduled ? 'No baseline · Not scheduled' : 'No baseline taken yet';
      } else if (medLow > 0) {
        tone = 'orange';
        if (t.id === 'clamav' && modFindings.some((f) => f.target === 'clamav-db')) {
          subline = medLow === 1 ? 'DB outdated (>48h)' : `DB outdated · ${medLow} findings`;
        } else if (t.id === 'trivy' && modFindings.some((f) => f.target === 'trivy-db')) {
          subline = medLow === 1 ? 'CVE DB outdated (>48h)' : `CVE DB outdated · ${medLow} findings`;
        } else if (t.id === 'crowdsec' && modFindings.some((f) => f.target === 'crowdsec-hub')) {
          subline = medLow === 1 ? 'Hub update available' : `Hub update · ${medLow} warnings`;
        } else {
          subline = `${medLow} suspicious/warning${medLow > 1 ? 's' : ''}`;
        }
        if (notScheduled) subline += ' · Not scheduled';
      } else if (notScheduled) {
        tone = 'orange';
        subline = lastSuccess ? 'Schedule disabled · Clean' : 'Schedule disabled';
      } else if (lastSuccess) {
        tone = 'green';
        subline = 'Clean';
      } else if (lastRun?.status === 'cancelled') {
        subline = 'Last scan cancelled';
      }
    }

    const lastRunText =
      isScanModule && t.installed && !isInstalling && !isUninstalling
        ? lastRun
          ? `${formatRunTime(lastRun)} (${runStatusMeta(lastRun.status).label})`
          : 'Never run'
        : null;

    return {
      ...t,
      tone,
      subline,
      isInstalling,
      isUninstalling,
      needsBaseline,
      notScheduled,
      lastRunText,
      isRetrying,
      lastFailed: lastRun?.status === 'failed' && !isRetrying,
      to: isInstalling || isUninstalling ? '/modules' : routeForModule(t.id, t.installed),
    };
  });

  const installedTiles = moduleTiles.filter((m) => m.installed);
  const hostTone: 'green' | 'orange' | 'red' =
    invError || critHighTotal > 0 || installedTiles.some((m) => m.tone === 'red')
      ? 'red'
      : agentOutdated || actionableMedLow > 0 || installedTiles.some((m) => m.tone === 'orange')
        ? 'orange'
        : 'green';

  const hostTileClass =
    hostTone === 'red'
      ? 'bg-red-50 border-red-300 text-red-950 dark:bg-red-950/35 dark:border-red-800 dark:text-red-100'
      : hostTone === 'orange'
        ? 'bg-amber-50 border-amber-300 text-amber-950 dark:bg-amber-950/35 dark:border-amber-800 dark:text-amber-100'
        : 'bg-emerald-50 border-emerald-300 text-emerald-950 dark:bg-emerald-950/35 dark:border-emerald-800 dark:text-emerald-100';

  const tileStyle = (tone: TileTone) => {
    switch (tone) {
      case 'green':
        return 'bg-emerald-50 border-emerald-300 text-emerald-950 hover:border-emerald-400 dark:bg-emerald-950/35 dark:border-emerald-800 dark:text-emerald-100';
      case 'orange':
        return 'bg-amber-50 border-amber-300 text-amber-950 hover:border-amber-400 dark:bg-amber-950/35 dark:border-amber-800 dark:text-amber-100';
      case 'red':
        return 'bg-red-50 border-red-300 text-red-950 hover:border-red-400 dark:bg-red-950/40 dark:border-red-800 dark:text-red-100';
      case 'black':
        return 'bg-stone-900 border-stone-800 text-stone-300 hover:border-stone-600 dark:bg-black dark:border-stone-800 dark:text-stone-400';
      case 'working':
        return 'bg-sky-50 border-sky-300 text-sky-950 hover:border-sky-400 dark:bg-sky-950/35 dark:border-sky-800 dark:text-sky-100';
      default:
        return 'bg-white border-stone-200 text-stone-800 hover:border-stone-300 dark:bg-stone-900 dark:border-stone-800 dark:text-stone-200';
    }
  };

  const upgradeAgent = async () => {
    const targetNodeId = activeNodeId;
    setNodeUpgrading(targetNodeId, true);
    void qc.invalidateQueries({ queryKey: ['nodes'] });
    try {
      await toast.runAction(
        `Updating host agent to v${setup?.version ?? ''}...`,
        `Host agent updated to v${setup?.version ?? ''}.`,
        async () => {
          const res = await fetch('/api/v1/agent/upgrade', { method: 'POST', credentials: 'include', headers: nodeFetchHeaders() });
          if (!res.ok) throw new Error(`Upgrade failed (${res.status})`);
          const bodyText = await res.text();
          if (bodyText.includes('ERROR:')) {
            throw new Error(bodyText.split('\n').find((l) => l.includes('ERROR:')) || 'Agent upgrade failed');
          }
          setRestartingNodeId(targetNodeId);
          await qc.invalidateQueries({ queryKey: ['inventory'] });
          await qc.invalidateQueries({ queryKey: ['tools'] });
          await qc.invalidateQueries({ queryKey: ['nodes'] });
        },
      );
    } finally {
      setNodeUpgrading(targetNodeId, false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Host Posture Overview</h1>
        <p className="text-sm text-stone-500 dark:text-stone-400">
          Real-time visibility over your host security posture and authentication activity.
        </p>
      </div>

      {nodes.length === 0 ? (
        <div className="p-6 rounded-xl border border-stone-200 dark:border-stone-800 bg-white dark:bg-stone-900 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="font-semibold text-base">Management Console Ready</div>
            <p className="text-sm text-stone-500 dark:text-stone-400">
              No host agents are enrolled yet. Add your first remote Linux node over SSH + mTLS or signed one-liner.
            </p>
          </div>
          {user?.role === 'admin' && (
            <button
              type="button"
              onClick={openAddNode}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium"
            >
              <Plus className="h-4 w-4" /> Add Remote Node
            </button>
          )}
        </div>
      ) : (
        <>
          {nodes.length > 1 && (
            <div className="p-3 rounded-xl border border-stone-200 dark:border-stone-800 bg-white dark:bg-stone-900 space-y-2">
              <div className="flex items-center justify-between text-xs font-semibold text-stone-500 uppercase tracking-wider">
                <span>Fleet ({nodes.length} nodes)</span>
                {user?.role === 'admin' && (
                  <button type="button" onClick={openAddNode} className="inline-flex items-center gap-1 normal-case text-slate-700 dark:text-slate-300 hover:underline">
                    <Plus className="h-3 w-3" /> Add Remote Node
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                {nodes.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    title={n.active_module ? `Running: ${n.active_module}` : undefined}
                    onClick={() => setActiveNodeId(n.id)}
                    className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                      n.id === activeNodeId
                        ? 'bg-slate-700 text-white border-slate-700 dark:bg-slate-600 dark:border-slate-500'
                        : 'border-stone-200 dark:border-stone-800 hover:bg-stone-50 dark:hover:bg-stone-800'
                    }`}
                  >
                    <span className={`h-2 w-2 rounded-full ${n.status === 'offline' || n.posture === 'red' ? 'bg-red-500' : n.posture === 'amber' ? 'bg-amber-500' : 'bg-emerald-500'}`} />
                    <span>{n.name || n.hostname || n.id}</span>
                    {(n.active_module || upgradingNodeIds[n.id]) && (
                      <RefreshCw
                        className={`h-3 w-3 animate-spin shrink-0 ${n.id === activeNodeId ? 'text-sky-300' : 'text-sky-500'}`}
                        aria-label={`Running ${n.active_module || 'upgrade'}`}
                      />
                    )}
                    <span className="opacity-70 font-mono text-[10px]">v{n.agent_version || '?'}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

      <ActiveScanBanner />

      {/* Top Row: Traffic-Light Posture Banner (50%) + Security Modules (25%) + Unresolved Findings (25%) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <div className="lg:col-span-6 flex">
          {agentBusy ? (
            <div className="w-full p-4 rounded-xl border border-blue-300 bg-blue-50 dark:bg-blue-950/30 dark:border-blue-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <Loader2 className="h-5 w-5 text-blue-600 animate-spin shrink-0" />
                <div>
                  <div className="font-medium text-blue-900 dark:text-blue-200">
                    Updating &amp; Restarting Host Agent...
                  </div>
                  <div className="text-xs text-blue-700 dark:text-blue-300">
                    {upgradingAgent
                      ? `Transferring v${setup?.version ?? ''} and restarting cairnwall-agent...`
                      : 'Waiting for restarted host agent to reconnect...'}
                  </div>
                </div>
              </div>
              <StatusBadge tone="running" dot>Updating</StatusBadge>
            </div>
          ) : invError ? (
            <div className="w-full p-4 rounded-xl border border-red-300 bg-red-50 dark:bg-red-950/30 dark:border-red-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-red-600 shrink-0" />
                <div>
                  <div className="font-medium text-red-900 dark:text-red-200">
                    Attention Needed — Host Agent Unreachable
                  </div>
                  <div className="text-xs text-red-700 dark:text-red-300">{(invError as Error).message}</div>
                </div>
              </div>
              <StatusBadge tone="error" dot>Agent Offline</StatusBadge>
            </div>
          ) : invLoading || !inv ? (
            <div className="w-full p-4 rounded-xl border border-stone-200 bg-white dark:bg-stone-900 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <Loader2 className="h-5 w-5 text-blue-600 animate-spin shrink-0" />
                <div>
                  <div className="font-medium text-stone-900 dark:text-stone-100">
                    Connecting to host agent...
                  </div>
                  <div className="text-xs text-stone-500 dark:text-stone-400">
                    Checking host posture and agent connectivity...
                  </div>
                </div>
              </div>
              <StatusBadge tone="running" dot>Connecting</StatusBadge>
            </div>
          ) : (
            <div
              className={`w-full p-4 rounded-xl border flex flex-wrap items-center justify-between gap-3 ${
                hostTone === 'red'
                  ? 'border-red-300 bg-red-50 dark:bg-red-950/30 dark:border-red-800'
                  : hostTone === 'orange'
                    ? 'border-amber-300 bg-amber-50 dark:bg-amber-950/30 dark:border-amber-800'
                    : 'border-emerald-200 bg-emerald-50 dark:bg-emerald-950/30 dark:border-emerald-900'
              }`}
            >
              <div className="flex items-center gap-3">
                {hostTone === 'green' ? (
                  <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-600" />
                ) : (
                  <AlertTriangle className={`h-5 w-5 shrink-0 ${hostTone === 'red' ? 'text-red-600' : 'text-amber-600'}`} />
                )}
                <div>
                  <div
                    className={`font-medium ${
                      hostTone === 'red'
                        ? 'text-red-900 dark:text-red-200'
                        : hostTone === 'orange'
                          ? 'text-amber-900 dark:text-amber-200'
                          : 'text-emerald-900 dark:text-emerald-200'
                    }`}
                  >
                    {invLoading
                      ? 'Checking host posture...'
                      : hostTone === 'red'
                        ? `Action Required on ${inv?.hostname ?? 'host'}`
                        : hostTone === 'orange'
                          ? `Attention Needed on ${inv?.hostname ?? 'host'}`
                          : `All Quiet on ${inv?.hostname ?? 'host'}`}
                  </div>
                  <div
                    className={`text-xs ${
                      hostTone === 'red'
                        ? 'text-red-700 dark:text-red-300'
                        : hostTone === 'orange'
                          ? 'text-amber-700 dark:text-amber-300'
                          : 'text-emerald-700 dark:text-emerald-300'
                    }`}
                  >
                    Host agent connected · {formatRAMProfile(inv?.ram_profile)}
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {inv?.agent_version && (
                  <StatusBadge tone="good" dot>
                    Agent Running · v{inv.agent_version}
                  </StatusBadge>
                )}
                {inv?.agent_version && (
                  agentOutdated ? (
                    <StatusBadge tone="warning">Update available (v{setup?.version})</StatusBadge>
                  ) : (
                    <StatusBadge tone="good">Up to date</StatusBadge>
                  )
                )}
                {agentOutdated && user?.role === 'admin' && (
                  <button
                    type="button"
                    disabled={upgradingAgent}
                    onClick={() => void upgradeAgent()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {upgradingAgent ? 'Updating Agent...' : `Update Host Agent to v${setup?.version}`}
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-3 p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-stone-500 mb-1">
            <span>Security Modules</span>
            <Shield className="h-4 w-4" />
          </div>
          <div className="text-lg font-semibold">{installedCount} / {tools?.tools.length ?? 0} installed</div>
          <div className="text-xs text-stone-500">{failedLogins} recent failed auth events</div>
        </div>

        <button
          type="button"
          onClick={() => navigate('/risks')}
          className={`lg:col-span-3 p-4 rounded-xl border text-left transition-colors flex flex-col justify-between ${
            findingsTileTone === 'red'
              ? 'bg-red-50 border-red-300 text-red-950 hover:border-red-400 dark:bg-red-950/35 dark:border-red-800 dark:text-red-100'
              : findingsTileTone === 'orange'
                ? 'bg-amber-50 border-amber-300 text-amber-950 hover:border-amber-400 dark:bg-amber-950/35 dark:border-amber-800 dark:text-amber-100'
                : 'bg-emerald-50 border-emerald-300 text-emerald-950 hover:border-emerald-400 dark:bg-emerald-950/35 dark:border-emerald-800 dark:text-emerald-100'
          }`}
        >
          <div className="flex items-center justify-between text-xs opacity-75 mb-1">
            <span>Unresolved Risks</span>
            {findingsTileTone === 'green' ? (
              <CheckCircle2 className="h-4 w-4 text-emerald-600" />
            ) : (
              <AlertTriangle className={`h-4 w-4 ${findingsTileTone === 'red' ? 'text-red-600' : 'text-amber-600'}`} />
            )}
          </div>
          <div className="flex flex-wrap items-baseline gap-2 text-base font-semibold">
            <span className={findingsCount.critical > 0 ? 'text-red-600 dark:text-red-400' : ''}>
              {findingsCount.critical} Critical
            </span>
            <span className="opacity-40">·</span>
            <span className={findingsCount.high > 0 ? 'text-red-600 dark:text-red-400' : ''}>
              {findingsCount.high} High
            </span>
          </div>
          <div className="text-xs opacity-75">
            <span className={findingsCount.medium > 0 ? 'font-medium text-amber-800 dark:text-amber-300' : ''}>
              {findingsCount.medium} Medium
            </span>{' '}
            · {findingsCount.low} Low · View all
          </div>
        </button>
      </div>

      {(() => {
        const staleTools: string[] = [];
        const rkInstalled = Boolean(tools?.tools?.some((t) => t.id === 'rkhunter' && t.installed));
        const aideInstalled = Boolean(tools?.tools?.some((t) => t.id === 'aide' && t.installed));
        if (rkInstalled && scanConfigs?.rkhunter?.baseline_stale) staleTools.push('rkhunter');
        if (aideInstalled && scanConfigs?.aide?.baseline_stale) staleTools.push('AIDE');
        if (staleTools.length === 0) return null;
        return (
          <div className="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/35 border border-amber-200 dark:border-amber-900 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
            <div>
              <strong>Post-Upgrade Baseline Recommended:</strong> System packages were updated since the last{' '}
              <strong>{staleTools.join(' & ')}</strong> baseline. Refreshing baselines prevents false-positive file/binary change alerts.
            </div>
            <button
              type="button"
              onClick={() => navigate('/malware')}
              className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium shrink-0"
            >
              Update Baselines →
            </button>
          </div>
        );
      })()}

      {(() => {
        const rebootFinding = openFindings.find((f) => f.module === 'hardening' && f.target === 'reboot-required');
        const certFinding = openFindings.find((f) => f.module === 'agent' && f.target === 'mtls-cert');
        if (!rebootFinding && !certFinding) return null;
        return (
          <div className="space-y-2">
            {rebootFinding && (
              <div className="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/35 border border-amber-200 dark:border-amber-900 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
                <div>
                  <strong>Host Reboot Required:</strong> {rebootFinding.detail || 'Kernel/system updates require a reboot.'}
                </div>
                <div className="flex items-center gap-2">
                  <button type="button" onClick={() => navigate('/risks?module=hardening')} className="px-2.5 py-1.5 rounded-lg border border-amber-300 dark:border-amber-800 hover:bg-amber-100 dark:hover:bg-amber-900/40 font-medium">
                    Snooze / Review
                  </button>
                  {user?.role === 'admin' && (
                    <InlineConfirmButton
                      confirmLabel="Confirm Reboot"
                      tone="warning"
                      compact
                      onConfirm={async () => {
                        beginBlockingOperation('Scheduling host reboot...');
                        try {
                          await toast.runAction('Scheduling host reboot...', 'Host rebooting...', () => apiFetch('/api/v1/agent/reboot', { method: 'POST' }));
                        } finally {
                          endBlockingOperation();
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium"
                    >
                      Reboot Host
                    </InlineConfirmButton>
                  )}
                </div>
              </div>
            )}
            {certFinding && (
              <div className="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/35 border border-amber-200 dark:border-amber-900 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
                <div>
                  <strong>Node mTLS Certificate Expiring:</strong> {certFinding.detail}
                </div>
                <div className="flex items-center gap-2">
                  <button type="button" onClick={() => navigate('/risks?module=agent')} className="px-2.5 py-1.5 rounded-lg border border-amber-300 dark:border-amber-800 hover:bg-amber-100 dark:hover:bg-amber-900/40 font-medium">
                    Snooze / Review
                  </button>
                  {user?.role === 'admin' && activeNodeId !== 'local' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await toast.runAction('Rotating node mTLS certificate...', 'Node mTLS certificate renewed.', () => apiFetch(`/api/v1/nodes/${encodeURIComponent(activeNodeId)}/renew-cert`, { method: 'POST' }));
                        await qc.invalidateQueries({ queryKey: ['nodes'] });
                        await qc.invalidateQueries({ queryKey: ['findings'] });
                      }}
                      className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium"
                    >
                      Renew Certificate
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        );
      })()}

      {/* 4 Compact KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
        <div className={`p-3 rounded-xl border transition-colors ${hostTileClass}`}>
          <div className="flex items-center justify-between text-xs opacity-75 mb-1">
            <span>Host OS &amp; Arch</span>
            <Server className="h-4 w-4" />
          </div>
          <div className="text-lg font-semibold truncate">{inv ? `${inv.os_name} ${inv.os_version}` : '—'}</div>
          <div className="text-xs opacity-80">{inv ? `${inv.arch} · Kernel ${inv.kernel_version}` : 'Loading...'}</div>
        </div>

        <div className="p-3 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800">
          <div className="flex items-center justify-between text-xs text-stone-500 mb-1">
            <span>Memory Available</span>
            <Cpu className="h-4 w-4" />
          </div>
          <div className="text-lg font-semibold">
            {inv ? `${formatBytes(inv.available_ram_bytes)} / ${formatBytes(inv.total_ram_bytes)}` : '—'}
          </div>
          <div className="text-xs text-stone-500">{inv ? `${Math.round(ramUsedPct)}% used` : 'Loading...'}</div>
          {inv && <HealthBar percent={ramUsedPct} />}
        </div>

        <div className="p-3 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800">
          <div className="flex items-center justify-between text-xs text-stone-500 mb-1">
            <span>Root Disk Free</span>
            <HardDrive className="h-4 w-4" />
          </div>
          <div className="text-lg font-semibold">
            {inv ? `${formatBytes(inv.root_disk_free_bytes)} free` : '—'}
          </div>
          <div className="text-xs text-stone-500">{inv ? `of ${formatBytes(inv.root_disk_total_bytes)} · ${Math.round(diskUsedPct)}% used` : 'Loading...'}</div>
          {inv && <HealthBar percent={diskUsedPct} />}
        </div>

        <div className="p-3 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800">
          <div className="flex items-center justify-between text-xs text-stone-500 mb-1">
            <span>Host CPU</span>
            <Cpu className="h-4 w-4" />
          </div>
          <div className="text-lg font-semibold">
            {inv ? `${Math.round(cpuPct)}% utilized` : '—'}
          </div>
          <div className="text-xs text-stone-500">{inv ? `${inv.cpu_cores} CPU core${inv.cpu_cores === 1 ? '' : 's'}` : 'Loading...'}</div>
          {inv && <HealthBar percent={cpuPct} />}
        </div>
      </div>

      {/* Per-Module Posture Tiles */}
      {moduleTiles.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Module Status Tiles</h2>
            <div className="flex items-center gap-3">
              <span className="text-xs text-stone-500 hidden sm:inline">Click any tile to configure or inspect</span>
              <button
                type="button"
                onClick={toggleTilesExpanded}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-stone-200 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs font-medium text-stone-700 dark:text-stone-300 hover:bg-stone-50 dark:hover:bg-stone-800"
              >
                {tilesExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                {tilesExpanded ? 'Compact (2-line)' : 'Detailed'}
              </button>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
            {moduleTiles.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => navigate(m.to)}
                className={`${tilesExpanded ? 'p-2.5 space-y-1' : 'px-2.5 py-2 space-y-0.5'} rounded-xl border text-left transition-colors ${tileStyle(m.tone)}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm truncate">{m.display_name}</span>
                  <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10 shrink-0">
                    {(m.isInstalling || m.isUninstalling) && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
                    {m.isInstalling
                      ? 'Installing'
                      : m.isUninstalling
                        ? 'Uninstalling'
                        : !m.installed
                          ? 'Not installed'
                          : m.isRetrying
                            ? 'Retrying'
                            : m.lastFailed
                              ? 'Failed'
                            : m.needsBaseline && m.tone !== 'red'
                              ? 'Needs Baseline'
                              : m.notScheduled && m.tone !== 'red'
                                ? 'Not Scheduled'
                                : m.tone === 'green'
                              ? 'Good'
                              : m.tone === 'orange'
                                ? 'Attention'
                                : m.tone === 'red'
                                  ? 'Alert'
                                  : 'Ready'}
                  </span>
                </div>
                <div className="text-xs opacity-85 truncate">{m.subline}</div>
                {tilesExpanded && m.lastRunText && (
                  <div className="text-[11px] opacity-75 truncate">Last run: {m.lastRunText}</div>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Live SSH / sudo Auth Timeline (compact scrollable 10-15 line grid) */}
      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-stone-200 dark:border-stone-800 flex items-center justify-between">
          <div>
            <h2 className="font-semibold text-sm">Recent SSH &amp; sudo Authentication Timeline</h2>
            <p className="text-xs text-stone-500">Source: {timeline?.log_source ?? 'journald / auth.log'}</p>
          </div>
        </div>
        <div className="max-h-72 overflow-y-auto divide-y divide-stone-100 dark:divide-stone-800">
          {(timeline?.events ?? []).length === 0 ? (
            <div className="p-4 text-xs text-stone-500 text-center">No recent authentication events recorded.</div>
          ) : (
            timeline?.events.map((ev, idx) => (
              <div key={idx} className="px-3 py-1.5 flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <StatusBadge tone={ev.event_type.includes('failed') ? 'error' : 'good'}>
                    {ev.event_type}
                  </StatusBadge>
                  <span className="font-medium truncate">{ev.username || 'unknown'}</span>
                  <span className="text-stone-500 truncate">{ev.summary}</span>
                </div>
                <div className="text-[11px] text-stone-400 shrink-0 font-mono">
                  {ev.source_ip ? `${ev.source_ip} · ` : ''}
                  {formatEventTime(ev.timestamp)}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
        </>
      )}
    </div>
  );
}
