import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Square, Loader2, Play, X } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { usePendingScan } from '../context/PendingScanContext';
import { useToast } from '../context/ToastContext';
import { InlineConfirmButton } from './InlineConfirmButton';

export interface ActiveJobInfo {
  job_id: string;
  module: string;
  status: string;
  elapsed_seconds: number;
  log_peek?: string[];
}

export function useActiveJobs() {
  const { user, setup } = useAuth();
  return useQuery({
    queryKey: ['active-jobs'],
    queryFn: () => apiFetch<{ jobs: ActiveJobInfo[] }>('/api/v1/scans/active'),
    enabled: Boolean(user && setup?.agent_paired),
    refetchInterval: (q) => ((q.state.data?.jobs?.length ?? 0) > 0 ? 2000 : 10000),
  });
}

export function ActiveScanBanner({
  onViewFullLog,
  hideProvisioning = false,
}: {
  onViewFullLog?: (jobId: string) => void;
  hideProvisioning?: boolean;
}) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();
  const { pending, confirmTerminate, dismiss } = usePendingScan();
  const { data } = useActiveJobs();
  const canOperate = user?.role === 'admin' || user?.role === 'operator';
  const jobs = (data?.jobs ?? []).filter(
    (j) =>
      !hideProvisioning ||
      (!j.module.startsWith('install:') && !j.module.startsWith('remove:') && !j.module.startsWith('purge:')),
  );
  if (jobs.length === 0 && !pending) return null;

  const stopJob = async (id: string) => {
    await toast.runAction(
      'Stopping active job...',
      'Stop requested.',
      () => apiFetch(`/api/v1/scans/runs/${id}/cancel`, { method: 'POST' }),
    );
    await qc.invalidateQueries({ queryKey: ['active-jobs'] });
    await qc.invalidateQueries({ queryKey: ['scan-runs'] });
    await qc.invalidateQueries({ queryKey: ['scan-configs'] });
  };

  const startPendingTarget = async () => {
    if (!pending) return;
    const mod = pending.targetModule;
    dismiss();
    await toast.runAction(
      `Starting ${mod.toUpperCase()}...`,
      `Started ${mod.toUpperCase()}.`,
      async () => {
        if (mod === 'rkhunter_propupd') {
          await apiFetch('/api/v1/scans/rkhunter/propupd', { method: 'POST' });
          await qc.invalidateQueries({ queryKey: ['scan-configs'] });
        } else {
          await apiFetch('/api/v1/scans/run', { method: 'POST', body: JSON.stringify({ module: mod }) });
        }
        await qc.invalidateQueries({ queryKey: ['active-jobs'] });
        await qc.invalidateQueries({ queryKey: ['scan-runs'] });
      },
    );
  };

  return (
    <div className="space-y-3">
      {pending && (
        <div
          className={`p-4 rounded-xl border flex flex-wrap items-center justify-between gap-3 ${
            pending.phase === 'ready'
              ? 'border-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 dark:border-emerald-800 text-emerald-900 dark:text-emerald-200'
              : 'border-amber-300 bg-amber-50 dark:bg-amber-950/30 dark:border-amber-800 text-amber-900 dark:text-amber-200'
          }`}
        >
          <div className="flex items-center gap-2 text-xs sm:text-sm font-medium">
            {pending.phase === 'stopping' && <Loader2 className="h-4 w-4 animate-spin shrink-0" />}
            {pending.phase === 'confirm' && (
              <span>
                <strong className="uppercase">{pending.blockingModule.replace('_', ' ')}</strong> is currently running. Stop it so you can start{' '}
                <strong className="uppercase">{pending.targetModule.replace('_', ' ')}</strong>?
              </span>
            )}
            {pending.phase === 'stopping' && (
              <span>
                Stopping <strong className="uppercase">{pending.blockingModule.replace('_', ' ')}</strong>... waiting for agent cleanup before starting{' '}
                <strong className="uppercase">{pending.targetModule.replace('_', ' ')}</strong>.
              </span>
            )}
            {pending.phase === 'ready' && (
              <span>
                <strong className="uppercase">{pending.blockingModule.replace('_', ' ')}</strong> stopped. Ready to start{' '}
                <strong className="uppercase">{pending.targetModule.replace('_', ' ')}</strong>!
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            {pending.phase === 'confirm' && canOperate && (
              <button
                type="button"
                onClick={() => void confirmTerminate()}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium"
              >
                <Square className="h-3 w-3" /> Yes, Stop &amp; Prepare
              </button>
            )}
            {pending.phase === 'ready' && canOperate && (
              <button
                type="button"
                onClick={() => void startPendingTarget()}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium"
              >
                <Play className="h-3 w-3" /> Start {pending.targetModule.replace('_', ' ').toUpperCase()} Now
              </button>
            )}
            <button
              type="button"
              onClick={dismiss}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-current/25 text-xs font-medium opacity-80 hover:opacity-100"
            >
              <X className="h-3 w-3" /> {pending.phase === 'confirm' ? 'Keep Running' : 'Dismiss'}
            </button>
          </div>
        </div>
      )}

      {jobs.map((j) => {
        const isProv =
          j.module.startsWith('install:') ||
          j.module.startsWith('remove:') ||
          j.module.startsWith('purge:');
        const isCancelling = j.status === 'cancelling';
        const [provVerb, provMod] = isProv ? j.module.split(':') : ['', ''];
        const label = isProv
          ? `${provVerb === 'install' ? 'Installing' : 'Removing'} ${provMod.toUpperCase()}`
          : `${isCancelling ? 'Stopping' : 'Running'} ${j.module.replace('_', ' ').toUpperCase()}`;

        return (
          <div
            key={j.job_id}
            className={`p-4 rounded-xl border space-y-2 ${
              isCancelling
                ? 'border-amber-300 bg-amber-50 dark:bg-amber-950/30 dark:border-amber-900'
                : 'border-blue-300 bg-blue-50 dark:bg-blue-950/30 dark:border-blue-900'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className={`flex items-center gap-2 text-sm font-medium ${isCancelling ? 'text-amber-900 dark:text-amber-200' : 'text-blue-900 dark:text-blue-200'}`}>
                <Loader2 className={`h-4 w-4 animate-spin ${isCancelling ? 'text-amber-600' : 'text-blue-600'}`} />
                <span>
                  <strong>{label}</strong> ({j.elapsed_seconds ?? 0}s)
                </span>
              </div>
              <div className="flex items-center gap-2">
                {!isProv && onViewFullLog && (
                  <button
                    type="button"
                    onClick={() => onViewFullLog(j.job_id)}
                    className="px-2.5 py-1 rounded border border-blue-300 dark:border-blue-800 text-xs font-medium text-blue-800 dark:text-blue-200"
                  >
                    View Full Log
                  </button>
                )}
                {!isProv && !isCancelling && canOperate && (
                  <InlineConfirmButton
                    confirmLabel="Confirm Stop"
                    compact
                    onConfirm={() => stopJob(j.job_id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-600 text-white text-xs font-medium hover:bg-red-700"
                  >
                    <Square className="h-3 w-3" /> Stop
                  </InlineConfirmButton>
                )}
              </div>
            </div>

            {(j.log_peek ?? []).length > 0 && (
              <pre className="p-2.5 rounded-lg bg-stone-900 text-stone-100 text-[11px] font-mono overflow-x-auto whitespace-pre-wrap">
                {j.log_peek!.join('\n')}
              </pre>
            )}
          </div>
        );
      })}
    </div>
  );
}
