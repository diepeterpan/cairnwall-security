import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, Search } from 'lucide-react';
import { apiFetch, AuditEntry } from '../lib/api';

export function AuditLog() {
  const [query, setQuery] = useState('');
  const { data, isLoading } = useQuery({
    queryKey: ['audit', query],
    queryFn: () =>
      apiFetch<{ entries: AuditEntry[]; total: number }>(
        `/api/v1/audit?q=${encodeURIComponent(query)}&limit=100`
      ),
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">90-Day Audit Log</h1>
          <p className="text-sm text-stone-500 dark:text-stone-400">
            Append-only record of logins, provisioning approvals, and configuration changes.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/api/v1/audit/export?format=csv"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </a>
          <a
            href="/api/v1/audit/export?format=json"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </a>
        </div>
      </div>

      <div className="relative">
        <Search className="h-4 w-4 absolute left-3 top-2.5 text-stone-400" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by action, actor, or target..."
          className="w-full pl-9 pr-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-sm"
        />
      </div>

      <div className="bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-stone-200 dark:border-stone-800 text-xs text-stone-500 uppercase">
            <tr>
              <th className="px-4 py-3">Time (UTC)</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Outcome</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-stone-100 dark:divide-stone-800">
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-stone-500">
                  Loading audit entries...
                </td>
              </tr>
            ) : (data?.entries ?? []).length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-stone-500">
                  No matching audit entries.
                </td>
              </tr>
            ) : (
              data?.entries.map((entry) => (
                <tr key={entry.id} className="hover:bg-stone-50 dark:hover:bg-stone-800/50">
                  <td className="px-4 py-2.5 text-xs font-mono text-stone-500 whitespace-nowrap">
                    {new Date(entry.created_at).toISOString()}
                  </td>
                  <td className="px-4 py-2.5 font-medium">{entry.actor}</td>
                  <td className="px-4 py-2.5 text-xs font-mono text-stone-500">{entry.source_ip}</td>
                  <td className="px-4 py-2.5 font-mono text-xs">{entry.action}</td>
                  <td className="px-4 py-2.5 text-xs text-stone-600 dark:text-stone-300">{entry.target}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`px-2 py-0.5 rounded text-xs font-medium ${
                        entry.outcome === 'success'
                          ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                          : 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300'
                      }`}
                    >
                      {entry.outcome}
                    </span>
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
