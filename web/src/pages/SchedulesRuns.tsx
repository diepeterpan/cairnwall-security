import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CalendarClock, ChevronDown, ChevronRight, Download, Play, RotateCcw, Square, Terminal } from 'lucide-react';
import { apiFetch, nodeFetchHeaders } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { usePendingScan } from '../context/PendingScanContext';
import { ActiveScanBanner, useActiveJobs } from '../components/ActiveScanBanner';
import { InlineConfirmButton } from '../components/InlineConfirmButton';
import { PRIORITY_META, StatusBadge, SemanticTone } from '../components/StatusUI';
import { useToolsMap } from '../components/ModuleNotInstalled';
import {
  computeModuleRuntimes,
  describeCron,
  draftToCron,
  findScheduleConflicts,
  isValidCron,
  parseCronToDraft,
  ScheduleDraft,
  ScheduleMode,
} from '../lib/cronSchedule';

interface JobRun {
  id: string;
  module: string;
  trigger_type: string;
  status: string;
  started_at: string;
  finished_at: { String: string; Valid: boolean };
  error_message: string;
  log_archive_path: string;
  retry_attempt?: number;
  max_retries?: number;
  next_retry_at?: string;
}

interface JobSchedule {
  module: string;
  cron_expr: string;
  enabled: number;
  resource_priority: string;
}

const statusTone: Record<string, SemanticTone> = {
  done: 'good',
  running: 'running',
  queued: 'warning',
  cancelled: 'neutral',
  failed: 'error',
};

export function SchedulesRuns() {
  const { user } = useAuth();
  const { activeNodeId } = useNodes();
  const toast = useToast();
  const { pending, requestStart } = usePendingScan();
  const qc = useQueryClient();
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const [liveRunId, setLiveRunId] = useState<string | null>(null);
  const [liveLines, setLiveLines] = useState<string[]>([]);
  const [filterModule, setFilterModule] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');
  const [filterTrigger, setFilterTrigger] = useState<string>('all');
  const [editingMod, setEditingMod] = useState<string | null>(null);
  const [draft, setDraft] = useState<ScheduleDraft | null>(null);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [cardsExpanded, setCardsExpanded] = useState<boolean>(() => {
    try {
      return localStorage.getItem('cairnwall_schedules_expanded') === 'true';
    } catch {
      return false;
    }
  });
  const toggleCardsExpanded = () => {
    setCardsExpanded((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('cairnwall_schedules_expanded', String(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const { data } = useQuery({
    queryKey: ['scan-runs', activeNodeId],
    queryFn: () => apiFetch<{ runs: JobRun[]; jobs: JobSchedule[] }>('/api/v1/scans/runs'),
    refetchInterval: 5000,
  });
  const { data: activeData } = useActiveJobs();
  const activeJob = activeData?.jobs?.[0];
  const { isInstalled } = useToolsMap();

  const streamLogs = async (id: string) => {
    setLiveRunId(id);
    setLiveLines(['Connecting to live scan stream...']);
    const res = await fetch(`/api/v1/scans/runs/${id}/stream`, {
      credentials: 'include',
      headers: nodeFetchHeaders(),
    });
    if (!res.body) return;
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    let received = false;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const parts = buf.split('\n');
      buf = parts.pop() ?? '';
      const nonEmpty = parts.filter((l) => l.trim());
      if (nonEmpty.length > 0) {
        if (!received) {
          received = true;
          setLiveLines(nonEmpty);
        } else {
          setLiveLines((prev) => [...prev, ...nonEmpty]);
        }
      }
    }
    if (buf.trim()) {
      if (!received) {
        received = true;
        setLiveLines([buf]);
      } else {
        setLiveLines((prev) => [...prev, buf]);
      }
    }
    if (!received) {
      setLiveLines(['(No log output recorded for this run)']);
    }
    await qc.invalidateQueries({ queryKey: ['scan-runs'] });
  };

  const trigger = async (module: string) => {
    await requestStart(module, module === 'port_audit' ? undefined : activeJob, async () => {
      const res = await toast.runAction(
        `Starting ${module.toUpperCase()}...`,
        (r) => `Started ${module.toUpperCase()} (${r.job_id.slice(0, 8)}).`,
        () => apiFetch<{ job_id: string }>('/api/v1/scans/run', { method: 'POST', body: JSON.stringify({ module }) }),
      );
      await qc.invalidateQueries({ queryKey: ['scan-runs'] });
      if (module !== 'port_audit') void streamLogs(res.job_id);
    });
  };

  const cancelRun = async (id: string) => {
    await toast.runAction(
      'Cancelling scan...',
      'Scan cancelled.',
      () => apiFetch(`/api/v1/scans/runs/${id}/cancel`, { method: 'POST' }),
    );
    await qc.invalidateQueries({ queryKey: ['scan-runs'] });
  };

  const updatePriority = async (module: string, priority: string) => {
    await toast.runAction(
      `Updating ${module.toUpperCase()} priority...`,
      `${module.toUpperCase()} priority set to ${priority}.`,
      () =>
        apiFetch(`/api/v1/jobs/${module}/priority`, {
          method: 'POST',
          body: JSON.stringify({ priority }),
        }),
    );
    await qc.invalidateQueries({ queryKey: ['scan-runs'] });
  };

  const saveSchedule = async (module: string, d: ScheduleDraft) => {
    const expr = draftToCron(d);
    if (!isValidCron(expr)) return;
    setSavingSchedule(true);
    try {
      await toast.runAction(
        `Updating ${module.toUpperCase()} schedule...`,
        `${module.toUpperCase()} schedule saved.`,
        () =>
          apiFetch(`/api/v1/jobs/${module}`, {
            method: 'POST',
            body: JSON.stringify({ cron_expr: expr, enabled: d.enabled }),
          }),
      );
      setEditingMod(null);
      setDraft(null);
      await qc.invalidateQueries({ queryKey: ['scan-runs'] });
    } finally {
      setSavingSchedule(false);
    }
  };

  const allRuns = data?.runs ?? [];
  const runtimes = computeModuleRuntimes(allRuns);
  const effectiveSchedules = (data?.jobs ?? []).map((j) => {
    const installed = j.module === 'port_audit' || isInstalled(j.module);
    if (editingMod === j.module && draft) {
      return {
        module: j.module,
        cron_expr: draftToCron(draft),
        enabled: installed && draft.enabled,
      };
    }
    return {
      module: j.module,
      cron_expr: j.cron_expr,
      enabled: installed && Boolean(j.enabled),
    };
  });
  const conflicts = findScheduleConflicts(effectiveSchedules, runtimes);
  const moduleOptions = Array.from(new Set(allRuns.map((r) => r.module))).sort();
  const filteredRuns = allRuns.filter((r) => {
    if (filterModule !== 'all' && r.module !== filterModule) return false;
    if (filterStatus !== 'all' && r.status !== filterStatus) return false;
    if (filterTrigger !== 'all' && r.trigger_type !== filterTrigger) return false;
    return true;
  });
  const hasActiveFilter = filterModule !== 'all' || filterStatus !== 'all' || filterTrigger !== 'all';
  const resetFilters = () => {
    setFilterModule('all');
    setFilterStatus('all');
    setFilterTrigger('all');
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Schedules & Scan History</h1>
        <p className="text-sm text-stone-500">Scans run one at a time with low CPU/disk priority and keep the last 20 zipped logs per tool.</p>
      </div>

      <ActiveScanBanner onViewFullLog={(id) => void streamLogs(id)} />

      {conflicts.length > 0 && (
        <div className="p-4 rounded-xl border border-amber-300 bg-amber-50 dark:bg-amber-950/30 dark:border-amber-800 space-y-1.5">
          <div className="flex items-center gap-2 text-sm font-medium text-amber-900 dark:text-amber-200">
            <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0" />
            <span>Schedule Proximity Warning</span>
          </div>
          <ul className="text-xs text-amber-800 dark:text-amber-300 space-y-1 pl-6 list-disc">
            {conflicts.map((c) => (
              <li key={`${c.moduleA}-${c.moduleB}`}>
                <strong className="uppercase">{c.moduleA}</strong> and{' '}
                <strong className="uppercase">{c.moduleB}</strong> are scheduled{' '}
                <strong>{c.gapMinutes === 0 ? 'at the same time' : `${c.gapMinutes}m apart`}</strong>{' '}
                (recommended &ge; {c.bufferMinutes}m, {c.observedNote}). Only one heavy scan runs at a time, so overlapping runs will queue or delay.
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Schedules & Per-Tool Resource Priority */}
      {(() => {
        const allJobs = data?.jobs ?? [];

        const renderScheduleCard = (j: JobSchedule, compact = false) => {
          const installed = j.module === 'port_audit' || j.module === 'docker_audit' || isInstalled(j.module);
          const isEditing = editingMod === j.module && draft !== null;
          const draftExpr = isEditing && draft ? draftToCron(draft) : j.cron_expr;
          const draftValid = isValidCron(draftExpr);
          const cardConflicts = conflicts.filter((c) => c.moduleA === j.module || c.moduleB === j.module);
          const modRuntime = runtimes[j.module];
          return (
          <div key={j.module} className={`${compact ? 'p-3.5 space-y-2' : 'p-4 space-y-3'} rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 ${!installed ? 'opacity-70' : ''}`}>
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm uppercase">{j.module}</span>
              {!installed ? (
                <StatusBadge tone="neutral">Not installed</StatusBadge>
              ) : activeJob && activeJob.module === j.module ? (
                <StatusBadge tone="running" dot>Running ({activeJob.elapsed_seconds ?? 0}s)</StatusBadge>
              ) : (
                <StatusBadge tone={j.enabled ? 'good' : 'warning'} dot>
                  {j.enabled ? 'Active' : 'Paused'}
                </StatusBadge>
              )}
            </div>
            <div className="text-xs text-stone-600 dark:text-stone-400 space-y-0.5">
              <div className={compact ? 'truncate' : ''}>
                Schedule:{' '}
                {j.enabled ? (
                  <>
                    <span className="font-medium text-stone-800 dark:text-stone-200">{describeCron(j.cron_expr)}</span>{' '}
                    <span className="font-mono text-[11px] text-stone-400">({j.cron_expr})</span>
                  </>
                ) : (
                  <span className="font-medium text-stone-500">Disabled</span>
                )}
              </div>
              {!compact && modRuntime && (
                <div className="text-[11px] text-stone-500">
                  Avg runtime: ~{Math.max(1, Math.round(modRuntime.avgSeconds / 60))}m ({modRuntime.sampleCount} run{modRuntime.sampleCount > 1 ? 's' : ''})
                </div>
              )}
              {!compact && cardConflicts.length > 0 && (
                <div className="text-[11px] text-amber-700 dark:text-amber-300 flex items-center gap-1 pt-0.5">
                  <AlertTriangle className="h-3 w-3 shrink-0" />
                  Close to {cardConflicts.map((c) => (c.moduleA === j.module ? c.moduleB : c.moduleA).toUpperCase()).join(', ')}
                </div>
              )}
            </div>

            {isEditing && draft && (
              <div className="p-3 rounded-lg bg-stone-50 dark:bg-stone-950/60 border border-stone-200 dark:border-stone-800 space-y-2.5 text-xs">
                <label className="flex items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={draft.enabled}
                    onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
                  />
                  Schedule enabled
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] text-stone-500 mb-1">Frequency</label>
                    <select
                      value={draft.mode}
                      onChange={(e) => setDraft({ ...draft, mode: e.target.value as ScheduleMode })}
                      className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                    >
                      <option value="daily">Daily</option>
                      <option value="weekly">Weekly</option>
                      <option value="monthly">Monthly</option>
                      <option value="interval_hours">Every X hours</option>
                      <option value="custom">Custom cron</option>
                    </select>
                  </div>
                  {draft.mode === 'weekly' && (
                    <div>
                      <label className="block text-[11px] text-stone-500 mb-1">Day</label>
                      <select
                        value={draft.weekday}
                        onChange={(e) => setDraft({ ...draft, weekday: Number(e.target.value) })}
                        className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                      >
                        {['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'].map((d, idx) => (
                          <option key={d} value={idx}>{d}</option>
                        ))}
                      </select>
                    </div>
                  )}
                  {draft.mode === 'monthly' && (
                    <div>
                      <label className="block text-[11px] text-stone-500 mb-1">Day of month</label>
                      <input
                        type="number"
                        min={1}
                        max={28}
                        value={draft.dayOfMonth}
                        onChange={(e) => setDraft({ ...draft, dayOfMonth: Math.min(28, Math.max(1, Number(e.target.value) || 1)) })}
                        className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                      />
                    </div>
                  )}
                  {draft.mode === 'interval_hours' && (
                    <div>
                      <label className="block text-[11px] text-stone-500 mb-1">Interval</label>
                      <select
                        value={draft.intervalHours}
                        onChange={(e) => setDraft({ ...draft, intervalHours: Number(e.target.value) })}
                        className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                      >
                        {[1, 2, 4, 6, 12].map((h) => (
                          <option key={h} value={h}>Every {h}h</option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
                {(draft.mode === 'daily' || draft.mode === 'weekly' || draft.mode === 'monthly') && (
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[11px] text-stone-500 mb-1">Hour (UTC)</label>
                      <select
                        value={draft.hour}
                        onChange={(e) => setDraft({ ...draft, hour: Number(e.target.value) })}
                        className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                      >
                        {Array.from({ length: 24 }, (_, h) => (
                          <option key={h} value={h}>{String(h).padStart(2, '0')}:00</option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-stone-500 mb-1">Minute</label>
                      <select
                        value={draft.minute}
                        onChange={(e) => setDraft({ ...draft, minute: Number(e.target.value) })}
                        className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                      >
                        {[0, 15, 30, 45].map((m) => (
                          <option key={m} value={m}>:{String(m).padStart(2, '0')}</option>
                        ))}
                      </select>
                    </div>
                  </div>
                )}
                {draft.mode === 'custom' && (
                  <div>
                    <label className="block text-[11px] text-stone-500 mb-1">Cron expression (5 fields)</label>
                    <input
                      type="text"
                      value={draft.customExpr}
                      onChange={(e) => setDraft({ ...draft, customExpr: e.target.value })}
                      placeholder="0 3 * * 0"
                      className="w-full px-2 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 font-mono text-xs"
                    />
                  </div>
                )}
                {!draftValid && (
                  <div className="text-[11px] text-red-600 dark:text-red-400">Invalid 5-field cron expression.</div>
                )}
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!draftValid || savingSchedule}
                    onClick={() => void saveSchedule(j.module, draft)}
                    className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
                  >
                    {savingSchedule ? 'Saving...' : 'Save Schedule'}
                  </button>
                  <button
                    type="button"
                    onClick={() => { setEditingMod(null); setDraft(null); }}
                    className="px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}

            <div>
              <label className="block text-[11px] text-stone-500 mb-1">Resource Priority (CPU / Disk / Net)</label>
              <select
                disabled={user?.role !== 'admin' || !installed}
                value={j.resource_priority || 'medium'}
                onChange={(e) => void updatePriority(j.module, e.target.value)}
                className={`w-full px-2.5 py-1.5 rounded-lg border bg-white dark:bg-stone-950 text-xs font-medium ${PRIORITY_META[j.resource_priority || 'medium']?.selectClass ?? ''}`}
              >
                <option value="ultra_low">{PRIORITY_META.ultra_low.label}</option>
                <option value="low">{PRIORITY_META.low.label}</option>
                <option value="medium">{PRIORITY_META.medium.label}</option>
                <option value="normal">{PRIORITY_META.normal.label}</option>
                <option value="high">{PRIORITY_META.high.label}</option>
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {canOperate && (
                activeJob && activeJob.module === j.module ? (
                  <InlineConfirmButton
                    confirmLabel="Confirm Stop"
                    onConfirm={() => cancelRun(activeJob.job_id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 text-white text-xs font-medium hover:bg-red-700"
                  >
                    <Square className="h-3.5 w-3.5" /> Stop ({activeJob.elapsed_seconds ?? 0}s)
                  </InlineConfirmButton>
                ) : (
                  <button
                    disabled={!installed || (pending?.phase === 'stopping' && j.module !== 'port_audit')}
                    onClick={() => void trigger(j.module)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5" />
                    Run Now
                  </button>
                )
              )}
              {user?.role === 'admin' && installed && !isEditing && (
                <button
                  type="button"
                  onClick={() => { setEditingMod(j.module); setDraft(parseCronToDraft(j.cron_expr, Boolean(j.enabled))); }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800"
                >
                  <CalendarClock className="h-3.5 w-3.5" />
                  Edit Schedule
                </button>
              )}
            </div>
          </div>
          );
        };

        return (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Schedules &amp; Resource Priority</h2>
              <button
                type="button"
                onClick={toggleCardsExpanded}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-stone-200 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs font-medium text-stone-700 dark:text-stone-300 hover:bg-stone-50 dark:hover:bg-stone-800"
              >
                {cardsExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                {cardsExpanded ? 'Compact (3-line)' : 'Detailed'}
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {allJobs.map((j) => renderScheduleCard(j, !cardsExpanded))}
            </div>
          </div>
        );
      })()}

      {liveRunId && (
        <div className="p-4 rounded-xl bg-stone-900 text-stone-100 space-y-2">
          <div className="flex items-center gap-2 text-xs text-stone-300">
            <Terminal className="h-4 w-4" />
            Live Output ({liveRunId.slice(0, 8)})
          </div>
          <pre className="text-xs font-mono max-h-60 overflow-y-auto whitespace-pre-wrap">{liveLines.join('\n')}</pre>
        </div>
      )}

      {/* Run History */}
      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl overflow-x-auto">
        <div className="px-4 py-3 border-b border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by module"
              value={filterModule}
              onChange={(e) => setFilterModule(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
            >
              <option value="all">All Modules</option>
              {moduleOptions.map((m) => (
                <option key={m} value={m}>
                  {m.toUpperCase()}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by status"
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
            >
              <option value="all">All Statuses</option>
              <option value="done">Done</option>
              <option value="running">Running</option>
              <option value="queued">Queued</option>
              <option value="cancelled">Cancelled</option>
              <option value="failed">Failed</option>
            </select>
            <select
              aria-label="Filter by trigger"
              value={filterTrigger}
              onChange={(e) => setFilterTrigger(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
            >
              <option value="all">All Triggers</option>
              <option value="manual">Manual</option>
              <option value="scheduled">Scheduled</option>
            </select>
            <button
              type="button"
              onClick={resetFilters}
              disabled={!hasActiveFilter}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-40 disabled:pointer-events-none"
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </button>
          </div>
          <span className="text-xs text-stone-500">
            Showing {filteredRuns.length} of {allRuns.length} runs
          </span>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="border-b border-stone-200 dark:border-stone-800 text-xs text-stone-500 uppercase">
            <tr>
              <th className="px-4 py-3">Module</th>
              <th className="px-4 py-3">Trigger</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Started</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-stone-100 dark:divide-stone-800">
            {filteredRuns.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-xs text-stone-500">
                  {allRuns.length === 0 ? 'No scan runs recorded yet.' : 'No scan runs match the current filters.'}
                </td>
              </tr>
            ) : (
              filteredRuns.map((r) => (
              <tr key={r.id}>
                <td className="px-4 py-2.5 font-medium uppercase text-xs">{r.module}</td>
                <td className="px-4 py-2.5 text-xs text-stone-500">
                  <span>{r.trigger_type}</span>
                  {(r.retry_attempt ?? 0) > 0 && (
                    <span className="ml-1.5 inline-block px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300 text-[10px] font-medium">
                      Retry {r.retry_attempt}/{r.max_retries || 3}
                    </span>
                  )}
                </td>
                <td className="px-4 py-2.5 text-xs">
                  <StatusBadge tone={statusTone[r.status] ?? 'neutral'} dot={r.status === 'running'}>
                    {r.status}
                  </StatusBadge>
                  {r.error_message ? <span className="ml-2 text-red-600 dark:text-red-400">({r.error_message})</span> : null}
                  {r.status === 'failed' && r.next_retry_at && (r.retry_attempt ?? 0) < (r.max_retries ?? 0) ? (
                    <span className="ml-2 text-amber-600 dark:text-amber-400">
                      · Retrying at {new Date(r.next_retry_at).toLocaleTimeString()}
                    </span>
                  ) : null}
                </td>
                <td className="px-4 py-2.5 text-xs font-mono text-stone-500">{new Date(r.started_at).toLocaleString()}</td>
                <td className="px-4 py-2.5 flex items-center gap-2 text-xs">
                  {r.module !== 'port_audit' && (
                    <button onClick={() => void streamLogs(r.id)} className="underline">View Logs</button>
                  )}
                  {r.status === 'running' && canOperate && (
                    <InlineConfirmButton
                      confirmLabel="Confirm Stop"
                      compact
                      onConfirm={() => cancelRun(r.id)}
                      className="inline-flex items-center gap-1 text-red-600 underline"
                    >
                      <Square className="h-3 w-3" /> Cancel
                    </InlineConfirmButton>
                  )}
                  {r.log_archive_path && (
                    <a href={`/api/v1/scans/runs/${r.id}/download`} className="inline-flex items-center gap-1 underline">
                      <Download className="h-3 w-3" /> .zip
                    </a>
                  )}
                </td>
              </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
