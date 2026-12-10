import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Download } from 'lucide-react';
import { apiFetch, ToolStatus } from '../lib/api';
import { StatusBadge } from './StatusUI';

export function useToolsMap() {
  const query = useQuery({
    queryKey: ['tools'],
    queryFn: () => apiFetch<{ tools: ToolStatus[] }>('/api/v1/agent/tools'),
  });
  const byId = new Map<string, ToolStatus>();
  for (const t of query.data?.tools ?? []) {
    byId.set(t.id, t);
  }
  const isInstalled = (id: string) => {
    if (id === 'port_audit') return true;
    const t = byId.get(id);
    // While tools are still loading, avoid flashing "not installed".
    return t ? t.installed : true;
  };
  return { ...query, byId, isInstalled };
}

export function ModuleNotInstalledNotice({ name }: { name: string }) {
  const navigate = useNavigate();
  return (
    <div className="p-3.5 rounded-lg bg-stone-50 dark:bg-stone-950/60 border border-stone-200 dark:border-stone-800 flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-2 text-xs text-stone-600 dark:text-stone-400">
        <StatusBadge tone="neutral">Not Installed</StatusBadge>
        <span>{name} is not installed on this host.</span>
      </div>
      <button
        type="button"
        onClick={() => navigate('/modules')}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-xs font-medium"
      >
        <Download className="h-3.5 w-3.5" /> Install in Modules &amp; Agent
      </button>
    </div>
  );
}
