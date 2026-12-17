import { Fragment, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, HelpCircle, Layers, List, Loader2, X } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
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

const EXPIRY_OPTIONS = [
  { label: 'Permanent', value: 0 },
  { label: '30 days', value: 30 },
  { label: '90 days', value: 90 },
  { label: '365 days', value: 365 },
];

function classifyFindingGroup(f: Finding): { moduleLabel: string; subModuleLabel: string } {
  switch (f.module) {
    case 'hardening':
      if (f.target === 'reboot-required' || f.title.startsWith('OS Package Updates')) {
        return { moduleLabel: 'Host Hardening', subModuleLabel: 'OS Updates & Reboot' };
      }
      return { moduleLabel: 'Host Hardening', subModuleLabel: 'SSH & Kernel Checks' };
    case 'lynis':
      return { moduleLabel: 'Host Hardening', subModuleLabel: 'Lynis Warnings' };
    case 'port_audit':
      if (f.title.includes('Docker Container Bypasses')) {
        return { moduleLabel: 'Ports & Firewall', subModuleLabel: 'Docker UFW Bypass' };
      }
      return { moduleLabel: 'Ports & Firewall', subModuleLabel: 'Exposed Ports' };
    case 'docker_audit':
      return { moduleLabel: 'Container Security', subModuleLabel: 'Docker Posture' };
    case 'trivy':
      if (f.target === 'trivy-db') {
        return { moduleLabel: 'Container Security', subModuleLabel: 'Trivy CVE DB' };
      }
      return { moduleLabel: 'Container Security', subModuleLabel: 'Trivy Image CVEs' };
    case 'clamav':
      return {
        moduleLabel: 'Malware & Rootkits',
        subModuleLabel: f.target === 'clamav-db' ? 'ClamAV Signatures' : 'ClamAV Detections',
      };
    case 'yara':
      return { moduleLabel: 'Malware & Rootkits', subModuleLabel: 'YARA Detections' };
    case 'rkhunter':
      return { moduleLabel: 'Malware & Rootkits', subModuleLabel: 'rkhunter Checks' };
    case 'aide':
      return { moduleLabel: 'Malware & Rootkits', subModuleLabel: 'AIDE File Integrity' };
    case 'crowdsec':
      return {
        moduleLabel: 'IDS & Agent',
        subModuleLabel: f.target === 'crowdsec-hub' ? 'CrowdSec Hub' : 'CrowdSec Alerts',
      };
    case 'fail2ban':
      return { moduleLabel: 'IDS & Agent', subModuleLabel: 'Fail2ban' };
    case 'agent':
      return { moduleLabel: 'IDS & Agent', subModuleLabel: 'Agent & Certificates' };
    default:
      return { moduleLabel: f.module.toUpperCase(), subModuleLabel: 'General' };
  }
}

export function Findings() {
  const { user } = useAuth();
  const { activeNodeId } = useNodes();
  const toast = useToast();
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') ?? 'open');
  const [moduleFilter, setModuleFilter] = useState(searchParams.get('module') ?? 'all');
  const [severityFilter, setSeverityFilter] = useState(searchParams.get('severity') ?? 'all');
  const [hideLynisLow, setHideLynisLow] = useState((searchParams.get('severity') ?? 'all') !== 'low');
  const [viewMode, setViewMode] = useState<'grouped' | 'flat'>('grouped');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkAllowlisting, setBulkAllowlisting] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [bulkReason, setBulkReason] = useState('');
  const [bulkExpiryDays, setBulkExpiryDays] = useState(0);
  const [bulkBusy, setBulkBusy] = useState(false);

  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [allowlistingId, setAllowlistingId] = useState<string | null>(null);
  const [allowlistReason, setAllowlistReason] = useState('');
  const [allowlistExpiryDays, setAllowlistExpiryDays] = useState(0);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    setSelectedIds(new Set());
    setAllowlistingId(null);
    setAllowlistReason('');
    setAllowlistExpiryDays(0);
    setBulkAllowlisting(false);
    setBulkReason('');
    setBulkExpiryDays(0);
    setCollapsed({});
  }, [activeNodeId]);

  const { data, isLoading } = useQuery({
    queryKey: ['findings', activeNodeId, statusFilter],
    queryFn: () => apiFetch<{ findings: Finding[] }>(`/api/v1/findings?status=${encodeURIComponent(statusFilter)}`),
  });

  const invalidateRelated = async () => {
    await qc.invalidateQueries({ queryKey: ['findings'] });
    await qc.invalidateQueries({ queryKey: ['hardening'] });
    await qc.invalidateQueries({ queryKey: ['ports-audit'] });
    await qc.invalidateQueries({ queryKey: ['containers'] });
  };

  const updateStatus = async (
    id: string,
    status: string,
    extra?: { snooze_hours?: number; reason?: string; expires_days?: number },
  ) => {
    setBusyId(id);
    try {
      await toast.runAction(
        `Updating risk to ${status}...`,
        `Marked as ${status}.`,
        () =>
          apiFetch(`/api/v1/findings/${id}/status`, {
            method: 'POST',
            body: JSON.stringify({ status, ...extra }),
          }),
      );
      setSelectedIds((prev) => {
        if (!prev.has(id)) return prev;
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      await invalidateRelated();
    } finally {
      setBusyId(null);
    }
  };

  const runBulkStatus = async (
    status: string,
    extra?: { snooze_hours?: number; reason?: string; expires_days?: number },
  ) => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setBulkBusy(true);
    try {
      await toast.runAction(
        `Updating ${ids.length} item(s) to ${status}...`,
        `Updated ${ids.length} item(s) to ${status}.`,
        () =>
          apiFetch('/api/v1/findings/bulk-status', {
            method: 'POST',
            body: JSON.stringify({ ids, status, ...extra }),
          }),
      );
      setSelectedIds(new Set());
      setBulkAllowlisting(false);
      setBulkReason('');
      setBulkExpiryDays(0);
      await invalidateRelated();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBulkBusy(false);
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
      await invalidateRelated();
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

  const toggleOne = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleMany = (ids: string[]) => {
    const allSelected = ids.length > 0 && ids.every((id) => selectedIds.has(id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        for (const id of ids) next.delete(id);
      } else {
        for (const id of ids) next.add(id);
      }
      return next;
    });
  };

  // Build Module -> Sub-Module hierarchy
  const groupedTree = (() => {
    const modMap = new Map<string, Map<string, Finding[]>>();
    for (const f of filteredFindings) {
      const { moduleLabel, subModuleLabel } = classifyFindingGroup(f);
      if (!modMap.has(moduleLabel)) modMap.set(moduleLabel, new Map());
      const subMap = modMap.get(moduleLabel)!;
      if (!subMap.has(subModuleLabel)) subMap.set(subModuleLabel, []);
      subMap.get(subModuleLabel)!.push(f);
    }
    return Array.from(modMap.entries()).map(([moduleLabel, subMap]) => {
      const subModules = Array.from(subMap.entries()).map(([subLabel, items]) => ({
        subLabel,
        items,
        ids: items.map((x) => x.id),
      }));
      return {
        moduleLabel,
        subModules,
        ids: subModules.flatMap((s) => s.ids),
      };
    });
  })();

  const renderFindingRow = (f: Finding) => (
    <div key={f.id} className={`p-4 space-y-1.5 ${f.status === 'resolved' || f.status === 'allowlisted' ? 'opacity-75' : ''}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          {canOperate && (
            <input
              type="checkbox"
              aria-label={`Select ${f.title}`}
              checked={selectedIds.has(f.id)}
              onChange={() => toggleOne(f.id)}
              className="rounded border-stone-300 dark:border-stone-700"
            />
          )}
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
                    setAllowlistExpiryDays(0);
                  }
                }}
                className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50"
              >
                Accept / Allowlist
              </button>
            )}
            {f.status !== 'resolved' && (
              <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'resolved')} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white disabled:opacity-50">Resolve</button>
            )}
            {f.status !== 'open' && (
              <button disabled={busyId === f.id} onClick={() => void updateStatus(f.id, 'open')} className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 hover:bg-stone-50 dark:hover:bg-stone-800 disabled:opacity-50">Reopen</button>
            )}
            {busyId === f.id && <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-500" aria-label="Updating risk" />}
          </div>
        )}
      </div>
      <div className="text-xs font-mono text-stone-500 break-all pl-6">{f.target}</div>
      {f.detail && <div className="text-xs text-stone-600 dark:text-stone-400 break-words whitespace-pre-wrap pl-6">{f.detail}</div>}
      {canOperate && allowlistingId === f.id && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const reason = allowlistReason.trim();
            if (!reason) return;
            const days = allowlistExpiryDays;
            setAllowlistingId(null);
            setAllowlistReason('');
            setAllowlistExpiryDays(0);
            void updateStatus(f.id, 'allowlisted', { reason, expires_days: days });
          }}
          className="mt-2 ml-6 p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 space-y-2 text-xs"
        >
          <div className="font-medium">Reason &amp; Expiry for accepting/allowlisting this risk</div>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              autoFocus
              placeholder="Required reason (e.g. expected LAN service / accepted homelab config)..."
              value={allowlistReason}
              onChange={(e) => setAllowlistReason(e.target.value)}
              className="flex-1 min-w-60 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
            />
            <select
              value={allowlistExpiryDays}
              onChange={(e) => setAllowlistExpiryDays(Number(e.target.value))}
              className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950"
            >
              {EXPIRY_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>{o.label}</option>
              ))}
            </select>
          </div>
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
              Accept Risk
            </button>
          </div>
        </form>
      )}
    </div>
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Risk Management</h1>
          <p className="text-sm text-stone-500">Review, fix, snooze, or accept risks across scanners, hardening checks, ports, and containers.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => setShowHelp(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-stone-700 dark:text-stone-200 hover:bg-stone-50 dark:hover:bg-stone-800 font-medium"
          >
            <HelpCircle className="h-3.5 w-3.5" /> Action Guide
          </button>
          <div className="inline-flex rounded-lg border border-stone-300 dark:border-stone-700 overflow-hidden bg-white dark:bg-stone-900">
            <button
              type="button"
              onClick={() => setViewMode('grouped')}
              className={`inline-flex items-center gap-1 px-2.5 py-1.5 font-medium ${viewMode === 'grouped' ? 'bg-slate-700 text-white dark:bg-slate-600' : 'text-stone-600 dark:text-stone-300'}`}
            >
              <Layers className="h-3.5 w-3.5" /> Grouped
            </button>
            <button
              type="button"
              onClick={() => setViewMode('flat')}
              className={`inline-flex items-center gap-1 px-2.5 py-1.5 font-medium ${viewMode === 'flat' ? 'bg-slate-700 text-white dark:bg-slate-600' : 'text-stone-600 dark:text-stone-300'}`}
            >
              <List className="h-3.5 w-3.5" /> Flat
            </button>
          </div>
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => { setStatusFilter(e.target.value); setSelectedIds(new Set()); syncParams({ status: e.target.value }); }}
            className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
          >
            <option value="open">Status: Open</option>
            <option value="active">Status: Active (Open + Ack)</option>
            <option value="acknowledged">Status: Acknowledged</option>
            <option value="snoozed">Status: Snoozed</option>
            <option value="allowlisted">Status: Accepted / Allowlisted</option>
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
            <option value="hardening">Host Hardening</option>
            <option value="lynis">Lynis</option>
            <option value="port_audit">Ports &amp; Firewall</option>
            <option value="docker_audit">Docker Posture</option>
            <option value="trivy">Trivy CVEs</option>
            <option value="yara">YARA</option>
            <option value="rkhunter">rkhunter</option>
            <option value="clamav">ClamAV</option>
            <option value="aide">AIDE</option>
            <option value="crowdsec">CrowdSec</option>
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
          {lynisLowCount > 0 && (
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={hideLynisLow}
                onChange={(e) => setHideLynisLow(e.target.checked)}
              />
              Hide Lynis low ({lynisLowCount})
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

      {msg && <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 dark:bg-emerald-950/30 dark:border-emerald-900 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900 dark:bg-red-950/30 dark:border-red-900 dark:text-red-200">{err}</div>}

      {/* Sticky Bulk Action Bar */}
      {canOperate && selectedIds.size > 0 && (
        <div className="sticky top-2 z-20 p-3 rounded-xl bg-slate-800 text-white shadow-lg border border-slate-700 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold">{selectedIds.size} item{selectedIds.size === 1 ? '' : 's'} selected</span>
            <div className="flex flex-wrap items-center gap-2">
              <button disabled={bulkBusy} onClick={() => void runBulkStatus('acknowledged')} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50">Acknowledge</button>
              <button disabled={bulkBusy} onClick={() => void runBulkStatus('snoozed', { snooze_hours: 24 })} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50">Snooze 24h</button>
              <button disabled={bulkBusy} onClick={() => void runBulkStatus('snoozed', { snooze_hours: 168 })} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50">Snooze 7d</button>
              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => setBulkAllowlisting((v) => !v)}
                className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-500 font-medium disabled:opacity-50"
              >
                Accept / Allowlist ({selectedIds.size})
              </button>
              <button disabled={bulkBusy} onClick={() => void runBulkStatus('resolved')} className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 font-medium disabled:opacity-50">Resolve</button>
              {statusFilter !== 'open' && (
                <button disabled={bulkBusy} onClick={() => void runBulkStatus('open')} className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50">Reopen</button>
              )}
              <button type="button" onClick={() => { setSelectedIds(new Set()); setBulkAllowlisting(false); }} className="px-2 py-1 text-slate-300 hover:text-white">Clear</button>
            </div>
          </div>
          {bulkAllowlisting && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!bulkReason.trim()) return;
                void runBulkStatus('allowlisted', { reason: bulkReason.trim(), expires_days: bulkExpiryDays });
              }}
              className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-700 text-xs"
            >
              <input
                type="text"
                autoFocus
                placeholder="Shared reason for all selected items..."
                value={bulkReason}
                onChange={(e) => setBulkReason(e.target.value)}
                className="flex-1 min-w-60 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-600 text-white placeholder:text-slate-400"
              />
              <select
                value={bulkExpiryDays}
                onChange={(e) => setBulkExpiryDays(Number(e.target.value))}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-600 text-white"
              >
                {EXPIRY_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!bulkReason.trim() || bulkBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-medium disabled:opacity-50"
              >
                {bulkBusy && <Loader2 className="h-3 w-3 animate-spin" />}
                Apply to {selectedIds.size}
              </button>
            </form>
          )}
        </div>
      )}

      {isLoading ? (
        <div className="p-6 text-sm text-stone-500 text-center bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl">
          Loading risks...
        </div>
      ) : filteredFindings.length === 0 ? (
        <div className="p-6 text-sm text-stone-500 text-center bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl">
          No matching risks.
        </div>
      ) : viewMode === 'flat' ? (
        <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl divide-y divide-stone-100 dark:divide-stone-800">
          {canOperate && (
            <div className="px-4 py-2.5 bg-stone-50 dark:bg-stone-950/60 flex items-center gap-2 text-xs font-medium text-stone-600 dark:text-stone-300">
              <input
                type="checkbox"
                checked={filteredFindings.length > 0 && filteredFindings.every((f) => selectedIds.has(f.id))}
                onChange={() => toggleMany(filteredFindings.map((f) => f.id))}
              />
              <span>Select all ({filteredFindings.length})</span>
            </div>
          )}
          {filteredFindings.map(renderFindingRow)}
        </div>
      ) : (
        <div className="space-y-4">
          {groupedTree.map((mod) => {
            const modKey = `m:${mod.moduleLabel}`;
            const modCollapsed = Boolean(collapsed[modKey]);
            const modAllSelected = mod.ids.length > 0 && mod.ids.every((id) => selectedIds.has(id));
            return (
              <div key={mod.moduleLabel} className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl overflow-hidden">
                <div className="px-4 py-2.5 bg-stone-100/80 dark:bg-stone-950/80 border-b border-stone-200 dark:border-stone-800 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    {canOperate && (
                      <input
                        type="checkbox"
                        aria-label={`Select all in ${mod.moduleLabel}`}
                        checked={modAllSelected}
                        onChange={() => toggleMany(mod.ids)}
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => setCollapsed((p) => ({ ...p, [modKey]: !p[modKey] }))}
                      className="inline-flex items-center gap-1.5 font-semibold text-sm text-stone-900 dark:text-stone-100"
                    >
                      {modCollapsed ? <ChevronRight className="h-4 w-4 text-stone-500" /> : <ChevronDown className="h-4 w-4 text-stone-500" />}
                      {mod.moduleLabel}
                    </button>
                  </div>
                  <span className="text-xs text-stone-500">{mod.ids.length} item{mod.ids.length === 1 ? '' : 's'}</span>
                </div>

                {!modCollapsed && (
                  <div className="divide-y divide-stone-200 dark:divide-stone-800">
                    {mod.subModules.map((sub) => {
                      const subKey = `s:${mod.moduleLabel}:${sub.subLabel}`;
                      const subCollapsed = Boolean(collapsed[subKey]);
                      const subAllSelected = sub.ids.length > 0 && sub.ids.every((id) => selectedIds.has(id));
                      return (
                        <Fragment key={sub.subLabel}>
                          <div className="px-4 py-2 bg-stone-50/80 dark:bg-stone-900/60 flex items-center justify-between gap-2 text-xs">
                            <div className="flex items-center gap-2.5 pl-3">
                              {canOperate && (
                                <input
                                  type="checkbox"
                                  aria-label={`Select all in ${sub.subLabel}`}
                                  checked={subAllSelected}
                                  onChange={() => toggleMany(sub.ids)}
                                />
                              )}
                              <button
                                type="button"
                                onClick={() => setCollapsed((p) => ({ ...p, [subKey]: !p[subKey] }))}
                                className="inline-flex items-center gap-1 font-medium text-stone-700 dark:text-stone-300"
                              >
                                {subCollapsed ? <ChevronRight className="h-3.5 w-3.5 text-stone-400" /> : <ChevronDown className="h-3.5 w-3.5 text-stone-400" />}
                                {sub.subLabel}
                              </button>
                            </div>
                            <span className="text-stone-500">{sub.items.length}</span>
                          </div>
                          {!subCollapsed && (
                            <div className="pl-6 divide-y divide-stone-100 dark:divide-stone-800/70">
                              {sub.items.map(renderFindingRow)}
                            </div>
                          )}
                        </Fragment>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {showHelp && (
        <div
          className="fixed inset-0 z-50 bg-stone-950/50 backdrop-blur-[1px] flex items-center justify-center p-4"
          onClick={() => setShowHelp(false)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="risk-action-guide-title"
        >
          <div
            className="w-full max-w-4xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl shadow-xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-stone-200 dark:border-stone-800 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <HelpCircle className="h-4 w-4 text-slate-600 dark:text-slate-400" />
                <h2 id="risk-action-guide-title" className="text-sm font-semibold text-stone-900 dark:text-stone-100">
                  Risk Management Action Guide
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowHelp(false)}
                aria-label="Close action guide"
                className="p-1 rounded-lg text-stone-500 hover:bg-stone-100 dark:hover:bg-stone-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-5 overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-stone-200 dark:border-stone-800 text-stone-500 dark:text-stone-400">
                    <th className="py-2 pr-4 font-semibold">Action</th>
                    <th className="py-2 pr-4 font-semibold">Overview &amp; Fleet Effect</th>
                    <th className="py-2 pr-4 font-semibold">Future Scans</th>
                    <th className="py-2 font-semibold">When to Use</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-100 dark:divide-stone-800 text-stone-700 dark:text-stone-300">
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Acknowledge</td>
                    <td className="py-2.5 pr-4">Still counts as active (keeps Overview tile &amp; Fleet bullet amber/red)</td>
                    <td className="py-2.5 pr-4">Stays <code className="font-mono">acknowledged</code> until fixed or changed</td>
                    <td className="py-2.5">You&apos;ve reviewed it and are actively tracking a fix</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Snooze 24h / 7d</td>
                    <td className="py-2.5 pr-4">Muted while snoozed (clears amber/red alert temporarily)</td>
                    <td className="py-2.5 pr-4">Automatically returns to <code className="font-mono">open</code> after 24h or 7d</td>
                    <td className="py-2.5">Deferring maintenance (e.g., waiting for an upstream rebuild or maintenance window)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Accept / Allowlist</td>
                    <td className="py-2.5 pr-4">Muted (clears amber/red alert; syncs Hardening &amp; Port exceptions)</td>
                    <td className="py-2.5 pr-4">Stays <code className="font-mono">allowlisted</code> across rescans until optional Expiry (30d/90d/365d)</td>
                    <td className="py-2.5">Intentional configuration or accepted risk (e.g., intentional LAN ports or false positive)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Resolve</td>
                    <td className="py-2.5 pr-4">Cleared immediately</td>
                    <td className="py-2.5 pr-4"><strong>Reopens to <code className="font-mono">open</code></strong> on the next scan if still detected</td>
                    <td className="py-2.5">You fixed the issue now and want rescans to verify it stays gone</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Reopen</td>
                    <td className="py-2.5 pr-4">Restores item to active (<code className="font-mono">open</code>)</td>
                    <td className="py-2.5 pr-4">Revokes any synced Hardening/Port exception</td>
                    <td className="py-2.5">Re-evaluating a previously snoozed, allowlisted, or resolved item</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">Quarantine File</td>
                    <td className="py-2.5 pr-4">Moves detected file to <code className="font-mono">/var/lib/cairnwall/quarantine</code> (<code className="font-mono">0600</code>)</td>
                    <td className="py-2.5 pr-4">Next YARA/ClamAV/rkhunter scan will no longer find the file</td>
                    <td className="py-2.5">Confirmed suspicious file from YARA, ClamAV, or rkhunter</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
