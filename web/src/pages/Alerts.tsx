import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, Eye, EyeOff, Pencil, Send, Trash2 } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { InlineConfirmButton } from '../components/InlineConfirmButton';

interface AlertChannel {
  id: string;
  name: string;
  channel_type: string;
  min_severity: string;
  enabled: boolean;
  quiet_hours_json?: string;
  cooldown_sec: number;
}

const channelHints: Record<string, string> = {
  ntfy: 'ntfy://ntfy.sh/my-cairnwall-topic',
  gotify: 'gotify://gotify.lan/Axxxxxxxxxx',
  discord: 'discord://token@id',
  telegram: 'telegram://token@telegram?chats=123456',
  smtp: 'smtp://user:pass@smtp.example.com:587/?from=cairnwall@lan&to=you@example.com',
  apprise: 'http://apprise:8000/notify/cairnwall',
};

export function Alerts() {
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const isAdmin = user?.role === 'admin';
  const canOperate = user?.role === 'admin' || user?.role === 'operator';

  const { data } = useQuery({
    queryKey: ['alert-channels'],
    queryFn: () => apiFetch<{ channels: AlertChannel[] }>('/api/v1/alerts/channels'),
  });

  const [name, setName] = useState('');
  const [presetKind, setPresetKind] = useState('ntfy');
  const [url, setUrl] = useState('');
  const [minSeverity, setMinSeverity] = useState('medium');
  const [cooldownMin, setCooldownMin] = useState(60);
  const [quietEnabled, setQuietEnabled] = useState(false);
  const [testingDraft, setTestingDraft] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editChannelType, setEditChannelType] = useState('shoutrrr');
  const [editUrl, setEditUrl] = useState('');
  const [showEditUrl, setShowEditUrl] = useState(false);
  const [loadingEditUrl, setLoadingEditUrl] = useState(false);
  const [editMinSeverity, setEditMinSeverity] = useState('medium');
  const [editQuietEnabled, setEditQuietEnabled] = useState(false);
  const [editCooldownMin, setEditCooldownMin] = useState(60);
  const [savingEdit, setSavingEdit] = useState(false);
  const [testingEditUrl, setTestingEditUrl] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        `Saving alert channel "${name.trim()}"...`,
        'Alert channel saved (credentials encrypted at rest).',
        () =>
          apiFetch('/api/v1/alerts/channels', {
            method: 'POST',
            body: JSON.stringify({
              name,
              channel_type: presetKind === 'apprise' ? 'apprise' : 'shoutrrr',
              url,
              min_severity: minSeverity,
              quiet_hours: { enabled: quietEnabled, start_hour: 22, end_hour: 7 },
              cooldown_sec: Math.max(60, Math.round(cooldownMin * 60)),
            }),
          }),
      );
      setName(''); setUrl(''); setCooldownMin(60);
      setMsg('Alert channel saved (credentials encrypted at rest).');
      await qc.invalidateQueries({ queryKey: ['alert-channels'] });
    } catch (e) { setErr((e as Error).message); }
  };

  const handleTest = async (id: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        'Sending test notification...',
        'Test notification sent!',
        () => apiFetch(`/api/v1/alerts/channels/${id}/test`, { method: 'POST' }),
      );
      setMsg('Test notification sent!');
    } catch (e) { setErr((e as Error).message); }
  };

  const handleTestDraft = async () => {
    if (!url.trim()) return;
    setMsg(''); setErr('');
    setTestingDraft(true);
    try {
      await toast.runAction(
        'Sending test notification...',
        'Test notification sent! You can now save this channel.',
        () =>
          apiFetch('/api/v1/alerts/test-url', {
            method: 'POST',
            body: JSON.stringify({
              channel_type: presetKind === 'apprise' ? 'apprise' : 'shoutrrr',
              url: url.trim(),
            }),
          }),
      );
      setMsg('Test notification sent! You can now save this channel.');
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setTestingDraft(false);
    }
  };

  const handleDelete = async (id: string) => {
    setMsg(''); setErr('');
    try {
      await toast.runAction(
        'Deleting alert channel...',
        'Alert channel deleted.',
        () => apiFetch(`/api/v1/alerts/channels/${id}`, { method: 'DELETE' }),
      );
      if (editingId === id) setEditingId(null);
      await qc.invalidateQueries({ queryKey: ['alert-channels'] });
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const startEdit = async (ch: AlertChannel) => {
    setMsg(''); setErr('');
    setEditingId(ch.id);
    setEditName(ch.name);
    setEditChannelType(ch.channel_type || 'shoutrrr');
    setEditUrl('');
    setShowEditUrl(false);
    setEditMinSeverity(ch.min_severity || 'medium');
    setEditCooldownMin(Math.max(1, Math.round((ch.cooldown_sec || 3600) / 60)));
    let qhEnabled = false;
    if (ch.quiet_hours_json) {
      try {
        qhEnabled = Boolean(JSON.parse(ch.quiet_hours_json)?.enabled);
      } catch {
        qhEnabled = false;
      }
    }
    setEditQuietEnabled(qhEnabled);
    setLoadingEditUrl(true);
    try {
      const detail = await apiFetch<{ id: string; url: string }>(`/api/v1/alerts/channels/${ch.id}`);
      setEditUrl(detail.url || '');
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoadingEditUrl(false);
    }
  };

  const handleTestEditUrl = async () => {
    if (!editUrl.trim()) return;
    setMsg(''); setErr('');
    setTestingEditUrl(true);
    try {
      await toast.runAction(
        'Testing updated notification URL...',
        'Test notification sent for updated URL!',
        () =>
          apiFetch('/api/v1/alerts/test-url', {
            method: 'POST',
            body: JSON.stringify({
              channel_type: editChannelType,
              url: editUrl.trim(),
            }),
          }),
      );
      setMsg('Test notification sent for updated URL!');
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setTestingEditUrl(false);
    }
  };

  const handleSaveEdit = async (e: React.FormEvent, id: string) => {
    e.preventDefault();
    setMsg(''); setErr('');
    setSavingEdit(true);
    try {
      await toast.runAction(
        `Updating alert channel "${editName.trim()}"...`,
        'Alert channel updated.',
        () =>
          apiFetch(`/api/v1/alerts/channels/${id}`, {
            method: 'PUT',
            body: JSON.stringify({
              name: editName.trim(),
              channel_type: editChannelType,
              url: editUrl.trim(),
              min_severity: editMinSeverity,
              quiet_hours: { enabled: editQuietEnabled, start_hour: 22, end_hour: 7 },
              cooldown_sec: Math.max(60, Math.round(editCooldownMin * 60)),
            }),
          }),
      );
      setEditingId(null);
      setEditUrl('');
      setMsg('Alert channel updated.');
      await qc.invalidateQueries({ queryKey: ['alert-channels'] });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSavingEdit(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Alerts & Notifications</h1>
        <p className="text-sm text-stone-500">Send quiet, deduplicated security alerts to Ntfy, Gotify, Telegram, Discord, Email, or Apprise.</p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 text-sm text-emerald-800 dark:text-emerald-200">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300">{err}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {isAdmin && (
          <form onSubmit={handleCreate} className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3">
            <h2 className="font-semibold text-sm flex items-center gap-2"><Bell className="h-4 w-4" /> Add Notification Channel</h2>
            <input placeholder="Channel Name (e.g. Home Ntfy)" value={name} onChange={(e) => setName(e.target.value)} required className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm" />
            <select value={presetKind} onChange={(e) => setPresetKind(e.target.value)} className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm">
              <option value="ntfy">Ntfy</option>
              <option value="gotify">Gotify</option>
              <option value="discord">Discord</option>
              <option value="telegram">Telegram</option>
              <option value="smtp">Email (SMTP)</option>
              <option value="apprise">Apprise API Bridge</option>
            </select>
            <input placeholder={channelHints[presetKind]} value={url} onChange={(e) => setUrl(e.target.value)} required className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs font-mono" />
            {presetKind === 'smtp' && (
              <p className="text-[11px] text-stone-500">
                Plain SMTP (no auth/TLS): <code className="font-mono">smtp://host:25/?from=cairnwall@lan&amp;to=you@example.com&amp;auth=None&amp;encryption=None</code>
              </p>
            )}
            <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm">
              <option value="low">Minimum Severity: Low (all alerts incl. Hardening tips)</option>
              <option value="medium">Minimum Severity: Medium (rkhunter, AIDE changes + High/Critical)</option>
              <option value="high">Minimum Severity: High (YARA, Hardening risks, failed jobs + Critical)</option>
              <option value="critical">Minimum Severity: Critical Only (ClamAV malware detections)</option>
            </select>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-stone-700 dark:text-stone-300">
                Cooldown (minutes) <span className="font-normal text-stone-500">— wait before repeating the same alert</span>
              </span>
              <input
                type="number"
                min={1}
                value={cooldownMin}
                onChange={(e) => setCooldownMin(Number(e.target.value) || 60)}
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
              />
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={quietEnabled} onChange={(e) => setQuietEnabled(e.target.checked)} />
              Enable Quiet Hours (22:00–07:00, Critical alerts still break through)
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <button type="submit" className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium">Save Channel</button>
              <button
                type="button"
                disabled={!url.trim() || testingDraft}
                onClick={() => void handleTestDraft()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                {testingDraft ? 'Sending...' : 'Test'}
              </button>
            </div>
          </form>
        )}

        <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3">
          <h2 className="font-semibold text-sm">Configured Channels</h2>
          {(data?.channels ?? []).length === 0 ? (
            <p className="text-sm text-stone-500">No alert channels configured yet.</p>
          ) : (
            <div className="divide-y divide-stone-100 dark:divide-stone-800">
              {data?.channels.map((ch) => (
                <div key={ch.id} className="py-3 space-y-3 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="font-medium">{ch.name}</div>
                      <div className="text-xs text-stone-500">Min: {ch.min_severity} · Cooldown: {Math.round(ch.cooldown_sec / 60)}m</div>
                    </div>
                    <div className="flex items-center gap-2">
                      {canOperate && (
                        <button onClick={() => void handleTest(ch.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs">
                          <Send className="h-3 w-3" /> Test
                        </button>
                      )}
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => (editingId === ch.id ? setEditingId(null) : void startEdit(ch))}
                          title="Edit channel"
                          className="p-1.5 text-stone-600 dark:text-stone-300 hover:bg-stone-100 dark:hover:bg-stone-800 rounded"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {isAdmin && (
                        <InlineConfirmButton
                          confirmLabel="Confirm Delete"
                          compact
                          title="Delete channel"
                          onConfirm={() => handleDelete(ch.id)}
                          className="p-1.5 text-red-600 hover:bg-red-50 dark:hover:bg-red-950/40 rounded"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </InlineConfirmButton>
                      )}
                    </div>
                  </div>
                  {isAdmin && editingId === ch.id && (
                    <form onSubmit={(e) => void handleSaveEdit(e, ch.id)} className="p-3 rounded-lg bg-stone-50 dark:bg-stone-950 border border-stone-200 dark:border-stone-800 space-y-2.5">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <input
                          placeholder="Channel Name"
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          required
                          className="w-full px-2.5 py-1.5 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                        />
                        <select
                          value={editChannelType}
                          onChange={(e) => setEditChannelType(e.target.value)}
                          className="w-full px-2.5 py-1.5 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                        >
                          <option value="shoutrrr">Shoutrrr (Ntfy / Gotify / Discord / Telegram / SMTP)</option>
                          <option value="apprise">Apprise API Bridge</option>
                        </select>
                      </div>
                      <div className="relative flex items-center">
                        <input
                          type={showEditUrl ? 'text' : 'password'}
                          placeholder={loadingEditUrl ? 'Decrypting URL...' : 'Notification URL (leave blank to keep existing)'}
                          value={editUrl}
                          onChange={(e) => setEditUrl(e.target.value)}
                          className="w-full pr-9 pl-2.5 py-1.5 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs font-mono"
                        />
                        <button
                          type="button"
                          onClick={() => setShowEditUrl((v) => !v)}
                          title={showEditUrl ? 'Hide URL' : 'Show URL'}
                          className="absolute right-2 p-1 text-stone-500 hover:text-stone-700 dark:hover:text-stone-200"
                        >
                          {showEditUrl ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                        </button>
                      </div>
                      <div className="space-y-2">
                        <select
                          value={editMinSeverity}
                          onChange={(e) => setEditMinSeverity(e.target.value)}
                          className="w-full px-2.5 py-1.5 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                        >
                          <option value="low">Minimum Severity: Low (all alerts incl. Hardening tips)</option>
                          <option value="medium">Minimum Severity: Medium (rkhunter, AIDE changes + High/Critical)</option>
                          <option value="high">Minimum Severity: High (YARA, Hardening risks, failed jobs + Critical)</option>
                          <option value="critical">Minimum Severity: Critical Only (ClamAV malware detections)</option>
                        </select>
                        <label className="block space-y-1">
                          <span className="text-[11px] font-medium text-stone-700 dark:text-stone-300">
                            Cooldown (minutes) <span className="font-normal text-stone-500">— wait before repeating the same alert</span>
                          </span>
                          <input
                            type="number"
                            min={1}
                            value={editCooldownMin}
                            onChange={(e) => setEditCooldownMin(Number(e.target.value) || 60)}
                            className="w-full px-2.5 py-1.5 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 text-xs"
                          />
                        </label>
                      </div>
                      <label className="flex items-center gap-2 text-xs">
                        <input type="checkbox" checked={editQuietEnabled} onChange={(e) => setEditQuietEnabled(e.target.checked)} />
                        Enable Quiet Hours (22:00–07:00, Critical alerts still break through)
                      </label>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="submit"
                          disabled={savingEdit}
                          className="px-3 py-1.5 rounded bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
                        >
                          {savingEdit ? 'Saving...' : 'Save Changes'}
                        </button>
                        {editUrl.trim() && (
                          <button
                            type="button"
                            disabled={testingEditUrl}
                            onClick={() => void handleTestEditUrl()}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-stone-300 dark:border-stone-700 text-xs hover:bg-stone-100 dark:hover:bg-stone-800 disabled:opacity-50"
                          >
                            <Send className="h-3 w-3" />
                            {testingEditUrl ? 'Sending...' : 'Test New URL'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="px-3 py-1.5 rounded border border-stone-300 dark:border-stone-700 text-xs hover:bg-stone-100 dark:hover:bg-stone-800"
                        >
                          Cancel
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
