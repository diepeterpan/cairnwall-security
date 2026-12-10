import { Fragment, useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Box, ChevronDown, ChevronRight, Globe, Play, RefreshCw, ShieldAlert, ShieldCheck, AlertTriangle, Loader2, Save } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { ActiveScanBanner, useActiveJobs } from '../components/ActiveScanBanner';
import { ModuleNotInstalledNotice } from '../components/ModuleNotInstalled';
import { StatusBadge, SemanticTone } from '../components/StatusUI';

interface ContainerFindingSummary {
  id: string;
  module: string;
  severity: string;
  title: string;
  target: string;
  detail: string;
  status: string;
}

interface ContainerPostureItem {
  id: string;
  name: string;
  image: string;
  image_id: string;
  created_at: string;
  custom_image: boolean;
  privileged: boolean;
  docker_sock_mount: boolean;
  host_network: boolean;
  host_pid: boolean;
  root_user: boolean;
  dangerous_caps: string[];
  risk_level: string;
  last_trivy_scan_at: string;
  in_next_batch: boolean;
  image_changed: boolean;
  restart_pending: boolean;
  remote_update_available: boolean;
  remote_update_checked_at: string;
  scan_skipped_unchanged: boolean;
  findings: ContainerFindingSummary[];
}

interface ContainerSecurityResponse {
  docker_installed: boolean;
  trivy_installed: boolean;
  trivy_db_updated_at: string;
  trivy_db_outdated: boolean;
  trivy_db_age: string;
  containers: ContainerPostureItem[];
}

interface TrivyConfig {
  preset: string;
  batch_size: number;
  severities: string[];
  prioritize_custom: boolean;
  ignore_unfixed: boolean;
}

interface ScanConfigsResponse {
  trivy?: {
    active_preset: string;
    active_config: TrivyConfig;
    presets: Record<string, TrivyConfig>;
  };
}

const riskTone: Record<string, SemanticTone> = {
  high: 'error',
  medium: 'warning',
  low: 'good',
};

const sevTone: Record<string, SemanticTone> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'info',
  info: 'neutral',
};

function formatDate(ts?: string): string {
  if (!ts) return 'Never';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString();
}

export function Containers() {
  const { user } = useAuth();
  const { activeNodeId } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const isAdmin = user?.role === 'admin';
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const { data: activeData } = useActiveJobs();
  const isRunning = (mod: string) => Boolean(activeData?.jobs?.some((j) => j.module === mod));

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['containers', activeNodeId],
    queryFn: () => apiFetch<ContainerSecurityResponse>('/api/v1/containers'),
  });

  const { data: configsData } = useQuery({
    queryKey: ['scan-configs', activeNodeId],
    queryFn: () => apiFetch<ScanConfigsResponse>('/api/v1/scans/configs'),
  });

  const [preset, setPreset] = useState('balanced');
  const [batchSize, setBatchSize] = useState(3);
  const [ignoreUnfixed, setIgnoreUnfixed] = useState(true);
  const [prioritizeCustom, setPrioritizeCustom] = useState(true);
  const [forceRescan, setForceRescan] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [updatingDB, setUpdatingDB] = useState(false);
  const [checkingRegistry, setCheckingRegistry] = useState(false);
  const [startingModule, setStartingModule] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [busyFindingId, setBusyFindingId] = useState<string | null>(null);

  useEffect(() => {
    const cfg = configsData?.trivy?.active_config;
    if (cfg) {
      setPreset(configsData.trivy?.active_preset || cfg.preset || 'balanced');
      setBatchSize(cfg.batch_size || 3);
      setIgnoreUnfixed(cfg.ignore_unfixed ?? true);
      setPrioritizeCustom(cfg.prioritize_custom ?? true);
    }
  }, [configsData]);

  const handlePresetChange = (nextPreset: string) => {
    setPreset(nextPreset);
    const p = configsData?.trivy?.presets?.[nextPreset];
    if (p) {
      setBatchSize(p.batch_size);
      setIgnoreUnfixed(p.ignore_unfixed);
      setPrioritizeCustom(p.prioritize_custom);
    }
  };

  const handleSaveConfig = async () => {
    setSavingConfig(true);
    try {
      const cfg: TrivyConfig = {
        preset,
        batch_size: Math.max(1, Math.min(50, batchSize)),
        severities: ['CRITICAL', 'HIGH'],
        prioritize_custom: prioritizeCustom,
        ignore_unfixed: ignoreUnfixed,
      };
      await apiFetch('/api/v1/scans/configs', {
        method: 'POST',
        body: JSON.stringify({
          module: 'trivy',
          preset,
          config_json: JSON.stringify(cfg),
        }),
      });
      toast.push('success', 'Trivy batch configuration saved.');
      qc.invalidateQueries({ queryKey: ['scan-configs', activeNodeId] });
      qc.invalidateQueries({ queryKey: ['containers', activeNodeId] });
    } catch (err) {
      toast.push('error', (err as Error).message);
    } finally {
      setSavingConfig(false);
    }
  };

  const handleUpdateDB = async () => {
    setUpdatingDB(true);
    try {
      const res = await apiFetch<{ success: boolean; message: string }>('/api/v1/scans/trivy/update-db', {
        method: 'POST',
      });
      if (res.success) {
        toast.push('info', res.message || 'Trivy CVE database update started.');
      } else {
        toast.push('error', res.message || 'Failed to start Trivy CVE database update.');
      }
      qc.invalidateQueries({ queryKey: ['active-jobs'] });
      qc.invalidateQueries({ queryKey: ['containers', activeNodeId] });
      qc.invalidateQueries({ queryKey: ['findings'] });
    } catch (err) {
      toast.push('error', (err as Error).message);
    } finally {
      setUpdatingDB(false);
    }
  };

  const handleCheckRegistry = async () => {
    setCheckingRegistry(true);
    try {
      const res = await apiFetch<{ success?: boolean; message?: string }>('/api/v1/containers/check-updates', {
        method: 'POST',
      });
      toast.push('info', res.message || 'Container registry update check started.');
      qc.invalidateQueries({ queryKey: ['active-jobs'] });
    } catch (err) {
      toast.push('error', (err as Error).message);
    } finally {
      setCheckingRegistry(false);
    }
  };

  const handleRunScan = async (module: 'docker_audit' | 'trivy') => {
    setStartingModule(module);
    try {
      await apiFetch('/api/v1/scans/run', {
        method: 'POST',
        body: JSON.stringify({
          module,
          force: module === 'trivy' ? forceRescan : false,
        }),
      });
      toast.push(
        'success',
        module === 'docker_audit'
          ? 'Docker posture audit started.'
          : forceRescan
            ? 'Forced Trivy batch scan started.'
            : 'Trivy batch scan started.',
      );
      qc.invalidateQueries({ queryKey: ['active-jobs'] });
    } catch (err) {
      toast.push('error', (err as Error).message);
    } finally {
      setStartingModule(null);
    }
  };

  const handleFindingStatus = async (
    findingId: string,
    status: 'acknowledged' | 'snoozed' | 'resolved',
  ) => {
    setBusyFindingId(findingId);
    try {
      await apiFetch(`/api/v1/findings/${findingId}/status`, {
        method: 'POST',
        body: JSON.stringify(status === 'snoozed' ? { status, snooze_hours: 24 } : { status }),
      });
      toast.push('success', `Finding marked as ${status}.`);
      qc.invalidateQueries({ queryKey: ['containers', activeNodeId] });
      qc.invalidateQueries({ queryKey: ['findings'] });
    } catch (err) {
      toast.push('error', (err as Error).message);
    } finally {
      setBusyFindingId(null);
    }
  };

  const containers = data?.containers ?? [];
  const riskyCount = containers.filter((c) => c.risk_level === 'high' || c.risk_level === 'medium').length;
  const queuedCount = containers.filter((c) => c.in_next_batch).length;
  const updatingTrivyDB = updatingDB || isRunning('trivy_update_db');
  const checkingContainerRegistry = checkingRegistry || isRunning('containers_check_updates');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-stone-900 dark:text-stone-100 flex items-center gap-2">
            <Box className="h-5 w-5 text-slate-600 dark:text-slate-400" />
            Container Security
          </h1>
          <p className="text-sm text-stone-500 dark:text-stone-400 mt-0.5">
            Runtime posture audit for running Docker containers and rotating batch Trivy image CVE scans.
          </p>
        </div>
        {canOperate && data?.docker_installed && (
          <button
            type="button"
            disabled={checkingContainerRegistry}
            onClick={handleCheckRegistry}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 hover:bg-stone-50 dark:hover:bg-stone-800 text-xs font-medium text-stone-700 dark:text-stone-200 disabled:opacity-50"
          >
            {checkingContainerRegistry ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Globe className="h-3.5 w-3.5" />}
            Check Registry Updates
          </button>
        )}
      </div>

      <ActiveScanBanner />

      {data?.trivy_installed && data?.trivy_db_outdated && (
        <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/60 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-sm text-amber-900 dark:text-amber-200">
            <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold">Trivy CVE Database Outdated</span>
              <span className="text-amber-800 dark:text-amber-300 ml-1.5">
                ({data.trivy_db_age || 'age unknown'}). Update the vulnerability database for accurate image scans.
              </span>
            </div>
          </div>
          {isAdmin && (
            <button
              type="button"
              disabled={updatingTrivyDB}
              onClick={handleUpdateDB}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 disabled:opacity-50 text-white text-xs font-medium"
            >
              {updatingTrivyDB ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              Update CVE DB
            </button>
          )}
        </div>
      )}

      {isError && (
        <div className="p-4 rounded-xl bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/60 text-sm text-red-700 dark:text-red-300">
          Failed to load container security state: {(error as Error).message}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Docker Runtime Posture Card */}
        <div className="bg-white dark:bg-stone-900 rounded-xl border border-stone-200 dark:border-stone-800 p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-stone-900 dark:text-stone-100 flex items-center gap-2">
                {riskyCount > 0 ? (
                  <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                )}
                Docker Runtime Posture
              </h2>
              <p className="text-xs text-stone-500 dark:text-stone-400 mt-0.5">
                Built-in inspection of running containers for privilege escalation risks.
              </p>
            </div>
            {data && (
              <StatusBadge tone={!data.docker_installed ? 'neutral' : riskyCount > 0 ? 'warning' : 'good'}>
                {!data.docker_installed
                  ? 'Docker Not Detected'
                  : riskyCount > 0
                    ? `${riskyCount} Risky`
                    : `${containers.length} Clean`}
              </StatusBadge>
            )}
          </div>

          <div className="text-xs text-stone-600 dark:text-stone-400 space-y-1">
            <div>
              Checks: <code className="text-[11px]">--privileged</code>, <code className="text-[11px]">docker.sock</code> mount,{' '}
              <code className="text-[11px]">host</code> network/PID, dangerous Linux capabilities, and <code className="text-[11px]">root</code> user.
            </div>
            <div>
              Running containers: <strong className="text-stone-900 dark:text-stone-100">{containers.length}</strong>
            </div>
          </div>

          {canOperate && (
            <div className="pt-1 flex items-center gap-2">
              <button
                type="button"
                disabled={!data?.docker_installed || startingModule === 'docker_audit' || isRunning('docker_audit')}
                onClick={() => handleRunScan('docker_audit')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 disabled:opacity-50 text-white text-xs font-medium"
              >
                {startingModule === 'docker_audit' || isRunning('docker_audit') ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                Run Posture Audit
              </button>
            </div>
          )}
        </div>

        {/* Trivy Batch Image CVE Card */}
        <div className="bg-white dark:bg-stone-900 rounded-xl border border-stone-200 dark:border-stone-800 p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-stone-900 dark:text-stone-100">Trivy Image CVE Scanner</h2>
              <p className="text-xs text-stone-500 dark:text-stone-400 mt-0.5">
                Low-priority rotating batch scan; skips unchanged images unless CVE DB or image changes.
              </p>
            </div>
            {data?.trivy_installed && (
              <StatusBadge tone={data.trivy_db_outdated ? 'warning' : 'good'}>
                {data.trivy_db_outdated ? `DB Stale (${data.trivy_db_age || 'unknown'})` : `DB Current (${data.trivy_db_age || 'recent'})`}
              </StatusBadge>
            )}
          </div>

          {data && !data.trivy_installed ? (
            <ModuleNotInstalledNotice name="Trivy" />
          ) : (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="block text-stone-600 dark:text-stone-400 font-medium">Preset</span>
                  <select
                    value={preset}
                    disabled={!isAdmin}
                    onChange={(e) => handlePresetChange(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-stone-900 dark:text-stone-100"
                  >
                    <option value="quiet">Quiet (2 / run)</option>
                    <option value="balanced">Balanced (3 / run)</option>
                    <option value="strict">Strict (5 / run)</option>
                  </select>
                </label>

                <label className="space-y-1">
                  <span className="block text-stone-600 dark:text-stone-400 font-medium">Batch Size</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    disabled={!isAdmin}
                    value={batchSize}
                    onChange={(e) => setBatchSize(Number(e.target.value) || 1)}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-stone-900 dark:text-stone-100"
                  />
                </label>

                <div className="space-y-1.5 pt-1">
                  <label className="flex items-center gap-2 text-stone-700 dark:text-stone-300">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={ignoreUnfixed}
                      onChange={(e) => setIgnoreUnfixed(e.target.checked)}
                    />
                    Ignore unfixed CVEs
                  </label>
                  <label className="flex items-center gap-2 text-stone-700 dark:text-stone-300">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={prioritizeCustom}
                      onChange={(e) => setPrioritizeCustom(e.target.checked)}
                    />
                    Custom images first
                  </label>
                </div>
              </div>

              <div className="text-xs text-stone-500 dark:text-stone-400 flex flex-wrap items-center gap-x-4 gap-y-1">
                <span>DB Updated: {formatDate(data?.trivy_db_updated_at)}</span>
                <span>Queued Next Batch: {queuedCount} container(s)</span>
              </div>

              {canOperate && (
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={savingConfig}
                      onClick={handleSaveConfig}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 text-xs font-medium text-stone-700 dark:text-stone-200"
                    >
                      {savingConfig ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                      Save Config
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={updatingTrivyDB}
                    onClick={handleUpdateDB}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50 text-xs font-medium text-stone-700 dark:text-stone-200"
                  >
                    {updatingTrivyDB ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                    Update CVE DB
                  </button>
                  <button
                    type="button"
                    disabled={!data?.docker_installed || startingModule === 'trivy' || isRunning('trivy')}
                    onClick={() => handleRunScan('trivy')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 disabled:opacity-50 text-white text-xs font-medium"
                  >
                    {startingModule === 'trivy' || isRunning('trivy') ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Play className="h-3.5 w-3.5" />
                    )}
                    Run Batch Scan Now
                  </button>
                  <label className="inline-flex items-center gap-1.5 text-xs text-stone-600 dark:text-stone-300 ml-1">
                    <input
                      type="checkbox"
                      checked={forceRescan}
                      onChange={(e) => setForceRescan(e.target.checked)}
                    />
                    Force rescan
                  </label>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Container Inventory & Next Batch Queue */}
      <div className="bg-white dark:bg-stone-900 rounded-xl border border-stone-200 dark:border-stone-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-stone-200 dark:border-stone-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-stone-900 dark:text-stone-100">
            Running Containers ({containers.length})
          </h2>
          <span className="text-xs text-stone-500 dark:text-stone-400">
            Click a row with findings to triage inline
          </span>
        </div>

        {isLoading ? (
          <div className="p-6 text-sm text-stone-500 dark:text-stone-400 flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading running containers…
          </div>
        ) : containers.length === 0 ? (
          <div className="p-6 text-sm text-stone-500 dark:text-stone-400">
            {data?.docker_installed === false
              ? 'Docker daemon is not installed or not running on this host.'
              : 'No running Docker containers found on this host.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-stone-200 dark:border-stone-800 bg-stone-50 dark:bg-stone-950/60 text-stone-500 dark:text-stone-400">
                  <th className="py-2.5 px-4 font-medium">Container &amp; Image</th>
                  <th className="py-2.5 px-4 font-medium">Posture Flags</th>
                  <th className="py-2.5 px-4 font-medium">Risk</th>
                  <th className="py-2.5 px-4 font-medium">Findings</th>
                  <th className="py-2.5 px-4 font-medium">Last Trivy Scan</th>
                  <th className="py-2.5 px-4 font-medium">Next Batch</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-100 dark:divide-stone-800/70">
                {containers.map((c) => {
                  const flags: string[] = [];
                  if (c.privileged) flags.push('privileged');
                  if (c.docker_sock_mount) flags.push('docker.sock');
                  if (c.host_network) flags.push('host net');
                  if (c.host_pid) flags.push('host pid');
                  if (c.dangerous_caps?.length) flags.push(`caps: ${c.dangerous_caps.join(',')}`);
                  if (c.root_user) flags.push('root');

                  const findings = c.findings ?? [];
                  const openFindings = findings.filter((f) => f.status === 'open');
                  const triagedFindings = findings.filter(
                    (f) => f.status === 'acknowledged' || f.status === 'snoozed' || f.status === 'allowlisted',
                  );
                  const resolvedFindings = findings.filter((f) => f.status === 'resolved');
                  const isExpanded = expandedId === c.id && findings.length > 0;

                  return (
                    <Fragment key={c.id}>
                      <tr
                        onClick={() => findings.length > 0 && setExpandedId(isExpanded ? null : c.id)}
                        className={`hover:bg-stone-50/70 dark:hover:bg-stone-800/30 ${findings.length > 0 ? 'cursor-pointer' : ''}`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-medium text-stone-900 dark:text-stone-100 flex flex-wrap items-center gap-1.5">
                            {findings.length > 0 &&
                              (isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5 text-stone-400" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 text-stone-400" />
                              ))}
                            <span>{c.name}</span>
                            {c.custom_image && <StatusBadge tone="info">Custom</StatusBadge>}
                            {c.image_changed && c.last_trivy_scan_at && <StatusBadge tone="info">Image Changed</StatusBadge>}
                            {c.restart_pending && <StatusBadge tone="warning">Restart Pending</StatusBadge>}
                            {c.remote_update_available && <StatusBadge tone="warning">Update Available</StatusBadge>}
                          </div>
                          <div className="text-[11px] text-stone-500 dark:text-stone-400 font-mono truncate max-w-xs" title={c.image}>
                            {c.image}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          {flags.length === 0 ? (
                            <span className="text-emerald-700 dark:text-emerald-400">Clean</span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {flags.map((f) => (
                                <span
                                  key={f}
                                  className="px-1.5 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300 text-[11px]"
                                >
                                  {f}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4">
                          <StatusBadge tone={riskTone[c.risk_level] || 'neutral'}>
                            {c.risk_level || 'low'}
                          </StatusBadge>
                        </td>
                        <td className="py-3 px-4">
                          {openFindings.length > 0 ? (
                            <StatusBadge tone={openFindings.some((f) => f.severity === 'critical' || f.severity === 'high') ? 'error' : 'warning'}>
                              {openFindings.length} Open
                            </StatusBadge>
                          ) : triagedFindings.length > 0 ? (
                            <StatusBadge tone="neutral">{triagedFindings.length} Accepted/Snoozed</StatusBadge>
                          ) : resolvedFindings.length > 0 ? (
                            <StatusBadge tone="good">{resolvedFindings.length} Resolved</StatusBadge>
                          ) : (
                            <span className="text-emerald-700 dark:text-emerald-400">None</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-stone-600 dark:text-stone-400">
                          {formatDate(c.last_trivy_scan_at)}
                        </td>
                        <td className="py-3 px-4">
                          {c.in_next_batch ? (
                            <StatusBadge tone="info">Queued</StatusBadge>
                          ) : c.scan_skipped_unchanged ? (
                            <StatusBadge tone="neutral">Unchanged</StatusBadge>
                          ) : (
                            <span className="text-stone-400 dark:text-stone-500">—</span>
                          )}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-stone-50/80 dark:bg-stone-950/60">
                          <td colSpan={6} className="px-6 py-3 space-y-2">
                            {findings.map((f) => (
                              <div
                                key={f.id}
                                className="p-3 rounded-lg bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-wrap items-start justify-between gap-3"
                              >
                                <div className="space-y-1 min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <StatusBadge tone={sevTone[f.severity] || 'neutral'}>{f.severity}</StatusBadge>
                                    <span className="font-semibold text-stone-900 dark:text-stone-100">{f.title}</span>
                                    <span className="text-[11px] text-stone-400">({f.module})</span>
                                    <StatusBadge tone={f.status === 'open' ? 'warning' : f.status === 'resolved' ? 'good' : 'neutral'}>
                                      {f.status}
                                    </StatusBadge>
                                    {f.module === 'trivy' && f.detail?.includes('Update Available Upstream:') && (
                                      <StatusBadge tone="good">Update Available</StatusBadge>
                                    )}
                                    {f.module === 'trivy' && f.detail?.includes('Awaiting Upstream Rebuild:') && (
                                      <StatusBadge tone="neutral">Awaiting Upstream Rebuild</StatusBadge>
                                    )}
                                  </div>
                                  {f.detail && (
                                    <div className="text-[11px] text-stone-600 dark:text-stone-400 whitespace-pre-wrap">
                                      {f.detail}
                                    </div>
                                  )}
                                </div>
                                {canOperate && f.status === 'open' && (
                                  <div className="flex items-center gap-1.5 shrink-0">
                                    <button
                                      type="button"
                                      disabled={busyFindingId === f.id}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void handleFindingStatus(f.id, 'acknowledged');
                                      }}
                                      className="px-2 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800 text-[11px] font-medium"
                                    >
                                      Acknowledge
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busyFindingId === f.id}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void handleFindingStatus(f.id, 'snoozed');
                                      }}
                                      className="px-2 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800 text-[11px] font-medium"
                                    >
                                      Snooze 24h
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busyFindingId === f.id}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void handleFindingStatus(f.id, 'resolved');
                                      }}
                                      className="px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-medium"
                                    >
                                      Resolve
                                    </button>
                                  </div>
                                )}
                              </div>
                            ))}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
