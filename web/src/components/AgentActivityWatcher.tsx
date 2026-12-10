import { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../lib/api';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';
import { ActiveJobInfo, useActiveJobs } from './ActiveScanBanner';

function describeActiveJob(j: ActiveJobInfo, nodeName?: string, extraCount = 0): { message: string; to: string } {
  const hostSuffix = nodeName ? ` on ${nodeName}` : '';
  const elapsed = j.elapsed_seconds ? ` (${j.elapsed_seconds}s)` : '';
  const extra = extraCount > 0 ? ` +${extraCount} more` : '';
  const mod = j.module;
  if (mod.startsWith('install:')) {
    const pkg = mod.slice('install:'.length).toUpperCase();
    return { message: `Installing ${pkg}${hostSuffix}...${elapsed}${extra}`, to: '/modules' };
  }
  if (mod.startsWith('uninstall:') || mod.startsWith('remove:')) {
    const pkg = mod.split(':')[1]?.toUpperCase() || 'MODULE';
    return { message: `Uninstalling ${pkg}${hostSuffix}...${elapsed}${extra}`, to: '/modules' };
  }
  if (mod.startsWith('purge:')) {
    const pkg = mod.slice('purge:'.length).toUpperCase();
    return { message: `Purging ${pkg}${hostSuffix}...${elapsed}${extra}`, to: '/modules' };
  }
  if (mod === 'rkhunter_propupd') {
    return { message: `Updating rkhunter baseline${hostSuffix}...${elapsed}${extra}`, to: '/malware' };
  }
  if (mod === 'trivy_update_db') {
    return { message: `Updating Trivy CVE DB${hostSuffix}...${elapsed}${extra}`, to: '/containers' };
  }
  if (mod === 'clamav_freshclam') {
    return { message: `Updating ClamAV signatures${hostSuffix}...${elapsed}${extra}`, to: '/malware' };
  }
  if (mod === 'crowdsec_hub_update') {
    return { message: `Updating CrowdSec Hub${hostSuffix}...${elapsed}${extra}`, to: '/ids?tab=crowdsec' };
  }
  if (mod === 'os_upgrade') {
    return { message: `Applying OS updates${hostSuffix}...${elapsed}${extra}`, to: '/hardening' };
  }
  if (mod === 'containers_check_updates') {
    return { message: `Checking container updates${hostSuffix}...${elapsed}${extra}`, to: '/containers' };
  }
  const label = mod.replace('_', ' ').toUpperCase();
  if (j.status === 'cancelling') {
    return { message: `Stopping ${label}${hostSuffix}...${elapsed}${extra}`, to: '/schedules' };
  }
  return { message: `Running ${label} scan${hostSuffix}...${elapsed}${extra}`, to: '/schedules' };
}

export function AgentActivityWatcher() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { activeNodeId, activeNode } = useNodes();
  const { setLiveActivity, push } = useToast();
  const { data } = useActiveJobs();

  const prevJobRef = useRef<{ nodeId: string; jobId: string; label: string } | null>(null);

  useEffect(() => {
    const jobs = data?.jobs ?? [];
    const current = jobs[0];
    if (current) {
      const desc = describeActiveJob(current, activeNode?.name, jobs.length - 1);
      setLiveActivity({
        message: desc.message,
        onClick: () => navigate(desc.to),
      });
      prevJobRef.current = { nodeId: activeNodeId, jobId: current.job_id, label: current.module };
      return;
    }

    setLiveActivity(null);
    if (prevJobRef.current && prevJobRef.current.nodeId === activeNodeId) {
      const finished = prevJobRef.current;
      const hostSuffix = activeNode?.name ? ` on ${activeNode.name}` : '';
      const finishedMod = finished.label
        .replace(/^(install|uninstall|remove|purge):/, '')
        .replace('_', ' ')
        .toUpperCase();
      const isProv =
        finished.label.startsWith('install:') ||
        finished.label.startsWith('uninstall:') ||
        finished.label.startsWith('remove:') ||
        finished.label.startsWith('purge:');

      if (isProv) {
        push('success', `${finishedMod} operation finished${hostSuffix}.`);
      } else {
        void (async () => {
          try {
            const res = await apiFetch<{ runs: Array<{ id: string; status: string; error_message?: string }> }>(
              '/api/v1/scans/runs',
            );
            const run = res.runs.find((r) => r.id === finished.jobId);
            if (run?.status === 'failed') {
              push('error', `${finishedMod} failed${hostSuffix}${run.error_message ? `: ${run.error_message}` : '.'}`);
            } else if (run?.status === 'cancelled') {
              push('info', `${finishedMod} cancelled${hostSuffix}.`);
            } else {
              push('success', `${finishedMod} completed${hostSuffix}.`);
            }
          } catch {
            push('success', `${finishedMod} finished${hostSuffix}.`);
          }
        })();
      }
      void qc.invalidateQueries({ queryKey: ['scan-runs'] });
      void qc.invalidateQueries({ queryKey: ['findings'] });
      void qc.invalidateQueries({ queryKey: ['tools'] });
      void qc.invalidateQueries({ queryKey: ['containers'] });
      void qc.invalidateQueries({ queryKey: ['hardening'] });
      void qc.invalidateQueries({ queryKey: ['crowdsec'] });
      void qc.invalidateQueries({ queryKey: ['scan-configs'] });
      void qc.invalidateQueries({ queryKey: ['nodes'] });
      void qc.invalidateQueries({ queryKey: ['hardening'] });
      void qc.invalidateQueries({ queryKey: ['scan-configs'] });
    }
    prevJobRef.current = null;
  }, [data?.jobs, activeNodeId, activeNode?.name, navigate, push, qc, setLiveActivity]);

  useEffect(() => () => setLiveActivity(null), [setLiveActivity]);

  return null;
}
