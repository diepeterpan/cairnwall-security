import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiFetch } from '../lib/api';
import { SemanticTone, StatusBadge } from './StatusUI';

export interface ScanRunRecord {
  id: string;
  module: string;
  trigger_type?: string;
  status: string;
  started_at: string;
  finished_at?: { String: string; Valid: boolean } | string;
  error_message?: string;
  retry_attempt?: number;
  max_retries?: number;
  next_retry_at?: string;
}

export const SCAN_MODULES = new Set(['yara', 'rkhunter', 'clamav', 'aide', 'lynis', 'port_audit', 'docker_audit', 'trivy']);

export function extractRunTimestamp(run?: Pick<ScanRunRecord, 'started_at' | 'finished_at'>): string | null {
  if (!run) return null;
  const fin = run.finished_at;
  if (typeof fin === 'string' && fin) return fin;
  if (fin && typeof fin === 'object' && fin.Valid && fin.String) return fin.String;
  return run.started_at || null;
}

export function formatRunTime(run?: Pick<ScanRunRecord, 'started_at' | 'finished_at'>): string {
  const raw = extractRunTimestamp(run);
  if (!raw) return '—';
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

export function runStatusMeta(status?: string): { label: string; tone: SemanticTone } {
  switch (status) {
    case 'done':
      return { label: 'Completed', tone: 'good' };
    case 'running':
      return { label: 'Running', tone: 'running' };
    case 'queued':
      return { label: 'Queued', tone: 'warning' };
    case 'cancelled':
      return { label: 'Cancelled', tone: 'neutral' };
    case 'failed':
      return { label: 'Failed', tone: 'error' };
    default:
      return { label: 'Never run', tone: 'warning' };
  }
}

export interface ScanJobSchedule {
  module: string;
  cron_expr: string;
  enabled: number;
  resource_priority?: string;
}

export function useLastRunsMap() {
  const query = useQuery({
    queryKey: ['scan-runs'],
    queryFn: () => apiFetch<{ runs: ScanRunRecord[]; jobs?: ScanJobSchedule[] }>('/api/v1/scans/runs'),
    refetchInterval: 15_000,
  });

  const runs = query.data?.runs ?? [];
  const jobs = query.data?.jobs ?? [];
  const latestByModule: Record<string, ScanRunRecord> = {};
  const latestSuccessByModule: Record<string, ScanRunRecord> = {};
  const jobsByModule: Record<string, ScanJobSchedule> = {};

  for (const r of runs) {
    if (!latestByModule[r.module]) latestByModule[r.module] = r;
    if (r.status === 'done' && !latestSuccessByModule[r.module]) latestSuccessByModule[r.module] = r;
  }
  for (const j of jobs) {
    jobsByModule[j.module] = j;
  }

  return { ...query, runs, jobs, latestByModule, latestSuccessByModule, jobsByModule };
}

export function LastRunSummary({
  module,
  className = '',
}: {
  module: string;
  className?: string;
}) {
  const { latestByModule } = useLastRunsMap();
  const run = latestByModule[module];
  const meta = runStatusMeta(run?.status);

  return (
    <div className={`flex flex-wrap items-center gap-2 text-xs text-stone-500 dark:text-stone-400 ${className}`}>
      <span>Last run:</span>
      <StatusBadge tone={meta.tone} dot={run?.status === 'running'}>
        {meta.label}
      </StatusBadge>
      {run && <span className="font-mono">{formatRunTime(run)}</span>}
      <Link to="/schedules" className="underline hover:text-stone-700 dark:hover:text-stone-200">
        {run ? 'View in Schedules & Runs' : 'Schedules & Runs'}
      </Link>
    </div>
  );
}
