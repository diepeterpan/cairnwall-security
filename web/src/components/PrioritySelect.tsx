import { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { PRIORITY_META } from './StatusUI';

interface JobSchedule {
  module: string;
  cron_expr: string;
  enabled: number;
  resource_priority: string;
}

interface ScanRunsResponse {
  runs: unknown[];
  jobs: JobSchedule[];
}

export function PrioritySelect({ module, compact = false }: { module: string; compact?: boolean }) {
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [saving, setSaving] = useState(false);
  const [pendingPriority, setPendingPriority] = useState<string | null>(null);
  const { data } = useQuery({
    queryKey: ['scan-runs'],
    queryFn: () => apiFetch<ScanRunsResponse>('/api/v1/scans/runs'),
  });

  const current = pendingPriority ?? (data?.jobs?.find((j) => j.module === module)?.resource_priority || 'medium');

  const updatePriority = async (priority: string) => {
    const prevData = qc.getQueryData<ScanRunsResponse>(['scan-runs']);
    setSaving(true);
    setPendingPriority(priority);
    qc.setQueryData<ScanRunsResponse>(['scan-runs'], (old) => {
      if (!old?.jobs) return old;
      return {
        ...old,
        jobs: old.jobs.map((j) => (j.module === module ? { ...j, resource_priority: priority } : j)),
      };
    });
    try {
      await toast.runAction(
        `Updating ${module.toUpperCase()} resource priority...`,
        `${module.toUpperCase()} priority updated.`,
        () =>
          apiFetch(`/api/v1/jobs/${module}/priority`, {
            method: 'POST',
            body: JSON.stringify({ priority }),
          }),
      );
    } catch {
      if (prevData) {
        qc.setQueryData(['scan-runs'], prevData);
      }
    } finally {
      setSaving(false);
      setPendingPriority(null);
      await qc.invalidateQueries({ queryKey: ['scan-runs'] });
    }
  };

  return (
    <div className={`inline-flex items-center gap-1.5 ${compact ? '' : 'w-full'}`}>
      <select
        aria-label={`${module} resource priority`}
        disabled={user?.role !== 'admin' || saving}
        value={current}
        onChange={(e) => void updatePriority(e.target.value)}
        className={`${compact ? 'px-2 py-1.5' : 'w-full px-2.5 py-1.5'} rounded-lg border bg-white dark:bg-stone-950 text-xs font-medium disabled:opacity-60 ${PRIORITY_META[current]?.selectClass ?? ''}`}
      >
        <option value="ultra_low">{PRIORITY_META.ultra_low.label}</option>
        <option value="low">{PRIORITY_META.low.label}</option>
        <option value="medium">{PRIORITY_META.medium.label}</option>
        <option value="normal">{PRIORITY_META.normal.label}</option>
        <option value="high">{PRIORITY_META.high.label}</option>
      </select>
      {saving && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-500" aria-label="Saving priority" />}
    </div>
  );
}
