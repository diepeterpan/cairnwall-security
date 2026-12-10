import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../lib/api';
import { useToast } from './ToastContext';
import { ActiveJobInfo, useActiveJobs } from '../components/ActiveScanBanner';

export interface PendingScanIntent {
  targetModule: string;
  blockingJobId: string;
  blockingModule: string;
  phase: 'confirm' | 'stopping' | 'ready';
}

const STORAGE_KEY = 'cw_pending_scan';

function loadStored(): PendingScanIntent | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as PendingScanIntent) : null;
  } catch {
    return null;
  }
}

interface PendingScanContextValue {
  pending: PendingScanIntent | null;
  requestStart: (targetModule: string, activeJob: ActiveJobInfo | undefined, onStart: () => Promise<void> | void) => Promise<void>;
  confirmTerminate: () => Promise<void>;
  dismiss: () => void;
}

const PendingScanContext = createContext<PendingScanContextValue | null>(null);

export function PendingScanProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: activeData } = useActiveJobs();
  const [pending, setPending] = useState<PendingScanIntent | null>(() => loadStored());

  const savePending = useCallback((next: PendingScanIntent | null) => {
    setPending(next);
    try {
      if (next) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      else sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore storage errors
    }
  }, []);

  // Automatically transition from 'stopping' -> 'ready' as soon as the agent finishes terminating the blocking job.
  useEffect(() => {
    if (!pending || pending.phase !== 'stopping') return;
    const jobs = activeData?.jobs ?? [];
    const stillRunning = jobs.some((j) => j.job_id === pending.blockingJobId);
    if (!stillRunning && jobs.length === 0) {
      savePending({ ...pending, phase: 'ready' });
      toast.push('success', `Stopped ${pending.blockingModule.toUpperCase()} — ready to start ${pending.targetModule.toUpperCase()}.`);
      void qc.invalidateQueries({ queryKey: ['scan-runs'] });
      void qc.invalidateQueries({ queryKey: ['scan-configs'] });
    }
  }, [activeData, pending, qc, savePending, toast]);

  const requestStart = useCallback(
    async (targetModule: string, activeJob: ActiveJobInfo | undefined, onStart: () => Promise<void> | void) => {
      if (!activeJob) {
        savePending(null);
        await onStart();
        return;
      }
      if (
        activeJob.module.startsWith('install:') ||
        activeJob.module.startsWith('remove:') ||
        activeJob.module.startsWith('purge:')
      ) {
        toast.push('error', `Wait for package operation (${activeJob.module}) to finish before starting a scan.`);
        return;
      }
      savePending({
        targetModule,
        blockingJobId: activeJob.job_id,
        blockingModule: activeJob.module,
        phase: activeJob.status === 'cancelling' ? 'stopping' : 'confirm',
      });
    },
    [savePending, toast],
  );

  const confirmTerminate = useCallback(async () => {
    if (!pending) return;
    savePending({ ...pending, phase: 'stopping' });
    try {
      await toast.runAction(
        `Stopping ${pending.blockingModule.toUpperCase()}...`,
        `Stop signal sent to ${pending.blockingModule.toUpperCase()}. Waiting for cleanup...`,
        () => apiFetch(`/api/v1/scans/runs/${pending.blockingJobId}/cancel`, { method: 'POST' }),
      );
      await qc.invalidateQueries({ queryKey: ['active-jobs'] });
    } catch {
      savePending(null);
    }
  }, [pending, qc, savePending, toast]);

  const dismiss = useCallback(() => savePending(null), [savePending]);

  return (
    <PendingScanContext.Provider value={{ pending, requestStart, confirmTerminate, dismiss }}>
      {children}
    </PendingScanContext.Provider>
  );
}

export function usePendingScan() {
  const ctx = useContext(PendingScanContext);
  if (!ctx) throw new Error('usePendingScan must be used inside PendingScanProvider');
  return ctx;
}
