import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Download, Plus, RefreshCw, Server, ShieldCheck, Terminal, Trash2 } from 'lucide-react';
import { apiFetch, nodeFetchHeaders, ToolStatus } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { StatusBadge } from '../components/StatusUI';
import { ActiveScanBanner, useActiveJobs } from '../components/ActiveScanBanner';
import { LastRunSummary, SCAN_MODULES } from '../components/LastRunStatus';
import { describeCron } from '../lib/cronSchedule';
import { parseClamAVVersion } from '../lib/clamav';

const DAEMON_MODULES = new Set(['ufw', 'fail2ban', 'crowdsec']);

const TOOL_CATEGORY: Record<string, string> = {
  ufw: 'Firewall',
  fail2ban: 'Intrusion Prevention',
  crowdsec: 'Intrusion Prevention',
  yara: 'Malware',
  clamav: 'Antivirus',
  rkhunter: 'Rootkit Check',
  aide: 'File Integrity',
  lynis: 'Hardening',
  trivy: 'Container Security',
};

function routeForTool(id: string): string {
  switch (id) {
    case 'fail2ban':
      return '/ids?tab=fail2ban';
    case 'crowdsec':
      return '/ids?tab=crowdsec';
    case 'ufw':
      return '/ports';
    case 'lynis':
      return '/hardening';
    case 'trivy':
      return '/containers';
    default:
      return '/malware';
  }
}

export function Modules() {
  const { user } = useAuth();
  const { nodes, activeNodeId, activeNode, setActiveNodeId, openAddNode, upgradingNodeIds, setNodeUpgrading } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const [testingNodeId, setTestingNodeId] = useState<string | null>(null);
  const [unenrollId, setUnenrollId] = useState<string | null>(null);
  const [installingId, setInstallingId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [renewingCert, setRenewingCert] = useState(false);
  const [batchProgress, setBatchProgress] = useState<{ current: number; total: number; currentName: string } | null>(null);
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(null);
  const [purgeOnUninstall, setPurgeOnUninstall] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [installError, setInstallError] = useState('');

  const { data, isLoading } = useQuery({
    queryKey: ['tools', activeNodeId],
    queryFn: () =>
      apiFetch<{
        tools: ToolStatus[];
        cairnwall_installed?: string[];
        server_version?: string;
        agent_version?: string;
        agent_outdated?: boolean;
      }>('/api/v1/agent/tools'),
  });
  const upgradingAgent = Boolean(upgradingNodeIds[activeNodeId]);
  const { data: runsData } = useQuery({
    queryKey: ['scan-runs', activeNodeId],
    queryFn: () =>
      apiFetch<{ jobs: Array<{ module: string; cron_expr: string; enabled: number }> }>('/api/v1/scans/runs'),
  });
  const { data: scanConfigs } = useQuery({
    queryKey: ['scan-configs', activeNodeId],
    queryFn: () =>
      apiFetch<{
        rkhunter?: { last_baseline_at?: string };
        aide?: { last_baseline_at?: string };
      }>('/api/v1/scans/configs'),
  });
  const jobsByModule = Object.fromEntries((runsData?.jobs ?? []).map((j) => [j.module, j]));
  const { data: activeData } = useActiveJobs();
  const activeProvJob = (activeData?.jobs ?? []).find(
    (j) => j.module.startsWith('install:') || j.module.startsWith('remove:') || j.module.startsWith('purge:'),
  );
  const activeProvAction = activeProvJob ? activeProvJob.module.split(':')[0] : null;
  const activeProvMod = activeProvJob ? activeProvJob.module.split(':')[1] : null;
  const busyToolId = installingId ?? activeProvMod;
  const cairnwallInstalled = new Set(data?.cairnwall_installed ?? []);

  const streamProvisioning = async (url: string, body: unknown, initialLine: string) => {
    setLogs([initialLine]);
    setInstallError('');
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', ...nodeFetchHeaders() },
      body: JSON.stringify(body),
    });
    if (!res.ok || !res.body) {
      const txt = await res.text().catch(() => '');
      throw new Error(txt || `Operation failed (${res.status})`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const l of lines) {
        if (l.trim()) setLogs((prev) => [...prev, l]);
      }
    }
    await qc.invalidateQueries({ queryKey: ['tools'] });
    await qc.invalidateQueries({ queryKey: ['nodes'] });
    await qc.invalidateQueries({ queryKey: ['scan-runs'] });
    await qc.invalidateQueries({ queryKey: ['active-jobs'] });
  };

  const handleInstall = async (tool: ToolStatus) => {
    setInstallingId(tool.id);
    try {
      await toast.runAction(
        `Installing ${tool.display_name}...`,
        `Installed ${tool.display_name}.`,
        () =>
          streamProvisioning(
            '/api/v1/agent/tools/install',
            { module_id: tool.id, admin_approved: true },
            `Requesting Admin-approved install of ${tool.display_name} (${tool.apt_packages.join(', ')})...`,
          ),
      );
    } catch (err) {
      setInstallError((err as Error).message);
    } finally {
      setInstallingId(null);
    }
  };

  const missingTools = (data?.tools ?? []).filter((t) => !t.installed && t.install_supported);
  const isLightRam = activeNode?.ram_profile === 'light_2gb';
  const recommendedMissing = missingTools.filter((t) => !(isLightRam && t.id === 'clamav'));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleBatchInstall = async (targets: ToolStatus[]) => {
    if (targets.length === 0) return;
    setInstallError('');
    const failures: string[] = [];
    let succeeded = 0;
    for (let i = 0; i < targets.length; i++) {
      const tool = targets[i];
      setBatchProgress({ current: i + 1, total: targets.length, currentName: tool.display_name });
      setInstallingId(tool.id);
      try {
        await toast.runAction(
          `Installing ${i + 1}/${targets.length}: ${tool.display_name}...`,
          `Installed ${tool.display_name} (${i + 1}/${targets.length}).`,
          () =>
            streamProvisioning(
              '/api/v1/agent/tools/install',
              { module_id: tool.id, admin_approved: true },
              `[${i + 1}/${targets.length}] Requesting Admin-approved install of ${tool.display_name} (${tool.apt_packages.join(', ')})...`,
            ),
        );
        succeeded++;
        setSelectedIds((prev) => prev.filter((id) => id !== tool.id));
      } catch (err) {
        failures.push(`${tool.display_name}: ${(err as Error).message}`);
      } finally {
        setInstallingId(null);
      }
    }
    setBatchProgress(null);
    if (failures.length > 0) {
      setInstallError(`Some installs failed (${succeeded}/${targets.length} succeeded): ${failures.join(' · ')}`);
      toast.push('error', `Batch install finished: ${succeeded}/${targets.length} succeeded, ${failures.length} failed.`);
    } else {
      toast.push('success', `Batch install complete (${succeeded}/${targets.length} modules installed).`);
    }
  };

  const handleUninstall = async (tool: ToolStatus) => {
    setInstallingId(tool.id);
    setConfirmUninstallId(null);
    try {
      await toast.runAction(
        `Uninstalling ${tool.display_name}...`,
        `Uninstalled ${tool.display_name}.`,
        () =>
          streamProvisioning(
            '/api/v1/agent/tools/uninstall',
            { module_id: tool.id, admin_approved: true, purge: purgeOnUninstall },
            `Requesting Admin-approved ${purgeOnUninstall ? 'purge' : 'removal'} of ${tool.display_name} (${tool.apt_packages.join(', ')})...`,
          ),
      );
    } catch (err) {
      setInstallError((err as Error).message);
    } finally {
      setInstallingId(null);
    }
  };

  const handleUpgradeAgent = async () => {
    const targetNodeId = activeNodeId;
    setNodeUpgrading(targetNodeId, true);
    void qc.invalidateQueries({ queryKey: ['nodes'] });
    try {
      await toast.runAction(
        `Updating host agent to v${data?.server_version ?? ''}...`,
        `Host agent updated to v${data?.server_version ?? ''}.`,
        async () => {
          await streamProvisioning(
            '/api/v1/agent/upgrade',
            {},
            `Streaming verified agent binary v${data?.server_version ?? ''} over agent.sock...`,
          );
          await new Promise((r) => setTimeout(r, 2000));
          await qc.invalidateQueries({ queryKey: ['tools'] });
          await qc.invalidateQueries({ queryKey: ['inventory'] });
          await qc.invalidateQueries({ queryKey: ['nodes'] });
        },
      );
    } catch (err) {
      setInstallError((err as Error).message);
    } finally {
      setNodeUpgrading(targetNodeId, false);
    }
  };

  const consoleLines = logs.length > 0 ? logs : (activeProvJob?.log_peek ?? []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Security Modules & Host Agent</h1>
          <p className="text-sm text-stone-500 dark:text-stone-400">
            Cairnwall never installs packages silently. Review each tool&apos;s footprint and approve installation explicitly.
          </p>
        </div>
        {user?.role === 'admin' && (
          <button
            type="button"
            onClick={openAddNode}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium"
          >
            <Plus className="h-3.5 w-3.5" /> Add Remote Node
          </button>
        )}
      </div>

      {/* Paired Nodes Fleet Card */}
      <div className="p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-sm flex items-center gap-2">
            <Server className="h-4 w-4" /> Paired Nodes ({nodes.length})
          </h2>
        </div>
        {nodes.length === 0 ? (
          <p className="text-xs text-stone-500">No nodes paired yet. Click Add Remote Node to enroll a host.</p>
        ) : (
          <div className="divide-y divide-stone-100 dark:divide-stone-800">
            {nodes.map((n) => (
              <div key={n.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2.5">
                  <span className={`h-2.5 w-2.5 rounded-full ${n.status === 'offline' ? 'bg-red-500' : 'bg-emerald-500'}`} />
                  <div>
                    <button
                      type="button"
                      onClick={() => setActiveNodeId(n.id)}
                      className={`font-semibold hover:underline ${n.id === activeNodeId ? 'text-slate-900 dark:text-white' : 'text-stone-600 dark:text-stone-300'}`}
                    >
                      {n.name || n.hostname || n.id}
                    </button>
                    {n.id === activeNodeId && (
                      <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-medium">Active</span>
                    )}
                    <div className="text-[11px] text-stone-500 font-mono">
                      {n.kind === 'local' ? 'unix:///run/cairnwall/agent.sock' : `mtls://${n.address}`} · v{n.agent_version || '?'} · {n.os_name} {n.arch}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={testingNodeId === n.id}
                    onClick={async () => {
                      setTestingNodeId(n.id);
                      try {
                        await toast.runAction(
                          `Testing ${n.name}...`,
                          (r: { latency_ms: number }) => `${n.name} reachable (${r.latency_ms}ms).`,
                          () => apiFetch<{ latency_ms: number }>(`/api/v1/nodes/${n.id}/test`, { method: 'POST' }),
                        );
                        await qc.invalidateQueries({ queryKey: ['nodes'] });
                      } finally {
                        setTestingNodeId(null);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800"
                  >
                    <RefreshCw className={`h-3 w-3 ${testingNodeId === n.id ? 'animate-spin' : ''}`} /> Test
                  </button>
                  {user?.role === 'admin' && (
                    unenrollId === n.id ? (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              await toast.runAction(
                                `Un-enrolling ${n.name}...`,
                                `${n.name} un-enrolled and ready to pair with another console.`,
                                () => apiFetch(`/api/v1/nodes/${n.id}`, { method: 'DELETE' }),
                              );
                            } catch {
                              await toast.runAction(
                                `Force-removing offline node ${n.name}...`,
                                `${n.name} removed from management console.`,
                                () => apiFetch(`/api/v1/nodes/${n.id}?force=true`, { method: 'DELETE' }),
                              );
                            }
                            setUnenrollId(null);
                            await qc.invalidateQueries({ queryKey: ['nodes'] });
                          }}
                          className="px-2.5 py-1 rounded bg-red-600 text-white font-medium"
                        >
                          Confirm Un-enroll
                        </button>
                        <button type="button" onClick={() => setUnenrollId(null)} className="px-2 py-1 rounded border border-stone-300 dark:border-stone-700">
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setUnenrollId(n.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 dark:border-red-900 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/30"
                      >
                        <Trash2 className="h-3 w-3" /> Un-enroll
                      </button>
                    )
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <ActiveScanBanner hideProvisioning />

      {data && (
        <div className="p-4 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-sm">Host Agent (cairnwall-agent)</span>
              <StatusBadge tone={data.agent_version ? 'good' : 'error'} dot>
                {data.agent_version ? 'Running' : 'Unreachable'}
              </StatusBadge>
              {data.agent_version && (
                data.agent_outdated ? (
                  <StatusBadge tone="warning">Update available</StatusBadge>
                ) : (
                  <StatusBadge tone="good">Up to date</StatusBadge>
                )
              )}
            </div>
            <div className="text-xs text-stone-500">
              Agent: <span className="font-mono">v{data.agent_version || 'unknown'}</span> · Server:{' '}
              <span className="font-mono">v{data.server_version || '—'}</span>
              {activeNode?.kind !== 'local' && activeNode?.cert_expires_at && (
                <>
                  {' '}· Cert expires:{' '}
                  <span className="font-mono">{new Date(activeNode.cert_expires_at).toLocaleDateString()}</span>
                </>
              )}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {activeNode?.kind !== 'local' && user?.role === 'admin' && (
              <button
                type="button"
                disabled={renewingCert}
                onClick={async () => {
                  setRenewingCert(true);
                  try {
                    await toast.runAction(
                      'Renewing node mTLS certificate...',
                      'Node mTLS certificate renewed.',
                      () => apiFetch(`/api/v1/nodes/${encodeURIComponent(activeNodeId)}/renew-cert`, { method: 'POST' }),
                    );
                    await qc.invalidateQueries({ queryKey: ['nodes'] });
                    await qc.invalidateQueries({ queryKey: ['findings'] });
                  } finally {
                    setRenewingCert(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 hover:bg-stone-100 dark:hover:bg-stone-800 text-xs font-medium disabled:opacity-50"
              >
                {renewingCert ? 'Renewing Cert...' : 'Renew Cert'}
              </button>
            )}
            {data.agent_outdated && user?.role === 'admin' && (
              <button
                type="button"
                disabled={upgradingAgent || busyToolId !== null}
                onClick={() => void handleUpgradeAgent()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" />
                {upgradingAgent ? 'Updating Agent...' : `Update Host Agent to v${data.server_version}`}
              </button>
            )}
          </div>
        </div>
      )}

      {installError && (
        <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">
          {installError}
        </div>
      )}

      {consoleLines.length > 0 && (
        <div className="rounded-xl bg-stone-900 text-stone-100 p-4 space-y-2">
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-stone-300">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4" />
              Live Provisioning Output
            </div>
            {activeProvJob && (
              <span className="text-[11px] text-blue-300">
                {activeProvAction === 'install' ? 'Installing' : 'Removing'} {activeProvMod?.toUpperCase()} ({activeProvJob.elapsed_seconds ?? 0}s)
              </span>
            )}
          </div>
          <pre className="text-xs font-mono max-h-64 overflow-y-auto whitespace-pre-wrap">
            {consoleLines.join('\n')}
          </pre>
        </div>
      )}

      {user?.role === 'admin' && missingTools.length > 0 && (
        <div className="p-3.5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-stone-600 dark:text-stone-300">
            {batchProgress ? (
              <span className="font-medium text-blue-700 dark:text-blue-300">
                Installing {batchProgress.current}/{batchProgress.total}: {batchProgress.currentName}...
              </span>
            ) : (
              <span>
                <strong>{missingTools.length}</strong> uninstalled module{missingTools.length === 1 ? '' : 's'} available
                {isLightRam && missingTools.some((t) => t.id === 'clamav') && (
                  <span className="text-stone-500"> · ClamAV excluded from Recommended on ≤2 GB RAM</span>
                )}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busyToolId !== null || batchProgress !== null}
              onClick={() =>
                setSelectedIds(
                  selectedIds.length === missingTools.length ? [] : missingTools.map((t) => t.id),
                )
              }
              className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-50"
            >
              {selectedIds.length === missingTools.length ? 'Clear Selection' : `Select All (${missingTools.length})`}
            </button>
            <button
              type="button"
              disabled={busyToolId !== null || batchProgress !== null || recommendedMissing.length === 0}
              onClick={() => void handleBatchInstall(recommendedMissing)}
              className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              Install Recommended ({recommendedMissing.length})
            </button>
            <button
              type="button"
              disabled={busyToolId !== null || batchProgress !== null || selectedIds.length === 0}
              onClick={() =>
                void handleBatchInstall(missingTools.filter((t) => selectedIds.includes(t.id)))
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              Install Selected ({selectedIds.length})
            </button>
          </div>
        </div>
      )}

      {isLoading ? (
        <div className="text-sm text-stone-500">Detecting host security tools...</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {data?.tools.map((tool) => {
            const parsedVer = parseClamAVVersion(tool.id, tool.version);
            const isDaemon = DAEMON_MODULES.has(tool.id);
            const job = jobsByModule[tool.id];
            const needsBaseline =
              (tool.id === 'aide' && !scanConfigs?.aide?.last_baseline_at) ||
              (tool.id === 'rkhunter' && !scanConfigs?.rkhunter?.last_baseline_at);
            return (
            <div
              key={tool.id}
              className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 flex flex-col justify-between gap-4"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-stone-600 dark:text-stone-300" />
                    <h3 className="font-semibold">{tool.display_name}</h3>
                    <span className="text-xs px-2 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-stone-600 dark:text-stone-300">
                      {TOOL_CATEGORY[tool.id] ?? 'Security'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    {!tool.installed ? (
                      <StatusBadge tone="neutral">Not installed</StatusBadge>
                    ) : isDaemon ? (
                      <StatusBadge tone={tool.service_active ? 'good' : 'error'} dot>
                        {tool.service_active ? 'Active' : 'Stopped'}
                      </StatusBadge>
                    ) : needsBaseline ? (
                      <StatusBadge tone="warning" dot>Needs Baseline</StatusBadge>
                    ) : job?.enabled ? (
                      <StatusBadge tone="good" dot>Ready · Scheduled</StatusBadge>
                    ) : (
                      <StatusBadge tone="info" dot>Ready · Manual only</StatusBadge>
                    )}
                    {!tool.installed && tool.install_supported && user?.role === 'admin' && (
                      <input
                        type="checkbox"
                        aria-label={`Select ${tool.display_name}`}
                        checked={selectedIds.includes(tool.id)}
                        disabled={busyToolId !== null || batchProgress !== null}
                        onChange={() => toggleSelect(tool.id)}
                        className="h-4 w-4 rounded border-stone-300 dark:border-stone-700 accent-slate-700"
                      />
                    )}
                  </div>
                </div>

                {parsedVer.version && (
                  <div className="text-xs text-stone-500 dark:text-stone-400 space-y-0.5">
                    <div>Version: <span className="font-mono">{parsedVer.version}</span></div>
                    {parsedVer.dbDate && (
                      <div>
                        Signatures DB: <span className="font-mono">{parsedVer.dbDate}</span>
                        {parsedVer.isStale && (
                          <span className="ml-1.5 text-amber-600 dark:text-amber-400 font-medium">
                            (Outdated · {parsedVer.ageLabel})
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {tool.installed && SCAN_MODULES.has(tool.id) && <LastRunSummary module={tool.id} />}
                {tool.installed && job && (
                  <div className="text-xs text-stone-500 dark:text-stone-400">
                    Schedule:{' '}
                    <span className="font-medium text-stone-700 dark:text-stone-300">
                      {job.enabled ? describeCron(job.cron_expr) : 'Disabled'}
                    </span>
                  </div>
                )}

                <p className="text-sm text-stone-600 dark:text-stone-400">{tool.description}</p>

                <div className="text-xs text-stone-500 space-y-1 pt-1">
                  <div>
                    Packages: <code className="font-mono">{tool.apt_packages.join(', ')}</code>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>
                      Est. RAM: {tool.estimated_idle_ram_mb ?? 0} MB idle · {tool.estimated_peak_ram_mb ?? 0} MB peak scan
                    </span>
                    {tool.installed && (
                      <Link
                        to={routeForTool(tool.id)}
                        className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300 hover:underline"
                      >
                        Configure &amp; Run <ArrowRight className="h-3 w-3" />
                      </Link>
                    )}
                  </div>
                </div>
              </div>

              {!tool.installed && tool.install_supported && user?.role === 'admin' && (
                <button
                  onClick={() => void handleInstall(tool)}
                  disabled={busyToolId !== null}
                  className="inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium hover:opacity-90 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {busyToolId === tool.id && (!activeProvAction || activeProvAction === 'install')
                    ? 'Installing...'
                    : busyToolId !== null
                      ? `Busy (${busyToolId})`
                      : `Approve & Install ${tool.display_name}`}
                </button>
              )}

              {tool.installed && tool.install_supported && user?.role === 'admin' && confirmUninstallId !== tool.id && (
                <button
                  onClick={() => {
                    setConfirmUninstallId(tool.id);
                    setPurgeOnUninstall(false);
                  }}
                  disabled={busyToolId !== null}
                  className="inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-red-300 dark:border-red-800 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40 text-xs font-medium disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {busyToolId === tool.id && (activeProvAction === 'remove' || activeProvAction === 'purge')
                    ? 'Removing...'
                    : busyToolId !== null
                      ? `Busy (${busyToolId})`
                      : `Uninstall ${tool.display_name}`}
                </button>
              )}

              {tool.installed && user?.role === 'admin' && confirmUninstallId === tool.id && (
                <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 space-y-2 text-xs">
                  <div className="font-medium text-amber-900 dark:text-amber-200">
                    Uninstall packages: <code className="font-mono">{tool.apt_packages.join(', ')}</code>?
                  </div>
                  {!cairnwallInstalled.has(tool.id) && (
                    <div className="text-amber-800 dark:text-amber-300">
                      Note: {tool.display_name} was pre-installed on this host outside Cairnwall.
                    </div>
                  )}
                  <label className="flex items-center gap-2 text-amber-900 dark:text-amber-200">
                    <input
                      type="checkbox"
                      checked={purgeOnUninstall}
                      onChange={(e) => setPurgeOnUninstall(e.target.checked)}
                    />
                    Also purge configs &amp; databases (apt-get purge)
                  </label>
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      onClick={() => setConfirmUninstallId(null)}
                      className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700"
                    >
                      Cancel
                    </button>
                    <button
                      onClick={() => void handleUninstall(tool)}
                      className="px-3 py-1 rounded bg-red-600 hover:bg-red-700 text-white font-medium"
                    >
                      Confirm Uninstall
                    </button>
                  </div>
                </div>
              )}
            </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
