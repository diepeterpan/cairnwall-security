import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { UserPlus } from 'lucide-react';
import { apiFetch, Role, SetupStatus, UserInfo } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export function Settings() {
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [authType, setAuthType] = useState<'local' | 'oidc'>('local');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const { data: users } = useQuery({
    queryKey: ['users'],
    queryFn: () => apiFetch<{ users: UserInfo[] }>('/api/v1/users'),
    enabled: user?.role === 'admin',
  });
  const { data: setup } = useQuery({
    queryKey: ['setup-status'],
    queryFn: () => apiFetch<SetupStatus>('/api/v1/setup/status'),
  });

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErr('');
    if (authType === 'local' && password !== confirmPassword) {
      setErr('Passwords do not match.');
      return;
    }
    try {
      await toast.runAction(
        `Creating user "${username}"...`,
        'User created and logged in audit trail.',
        () =>
          apiFetch('/api/v1/users', {
            method: 'POST',
            body: JSON.stringify({
              username,
              password: authType === 'local' ? password : '',
              role,
              auth_type: authType,
            }),
          }),
      );
      setUsername('');
      setPassword('');
      setConfirmPassword('');
      setAuthType('local');
      setMsg('User created and logged in audit trail.');
      await qc.invalidateQueries({ queryKey: ['users'] });
    } catch (error) {
      setErr((error as Error).message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Settings & Access Control</h1>
        <p className="text-sm text-stone-500 dark:text-stone-400">
          Manage users, two-factor authentication, and emergency account recovery.
        </p>
      </div>

      {user?.role === 'admin' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-4">
            <h2 className="font-semibold text-sm flex items-center gap-2">
              <UserPlus className="h-4 w-4" />
              Create User
            </h2>
            {msg && <div className="text-xs text-emerald-700 dark:text-emerald-300">{msg}</div>}
            {err && <div className="text-xs text-red-700 dark:text-red-300">{err}</div>}
            <form onSubmit={handleCreateUser} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-stone-600 dark:text-stone-400 mb-1">Auth Type</label>
                <select
                  value={authType}
                  onChange={(e) => setAuthType(e.target.value as 'local' | 'oidc')}
                  className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                >
                  <option value="local">Local (Password / 2FA)</option>
                  <option value="oidc">OIDC / SSO (Authelia)</option>
                </select>
              </div>
              <input
                placeholder={authType === 'oidc' ? 'Username (must match OIDC preferred_username)' : 'Username'}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
              />
              {authType === 'local' ? (
                <>
                  <input
                    type="password"
                    autoComplete="new-password"
                    placeholder="Password (min 8 chars)"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    minLength={8}
                    required
                    className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                  />
                  <input
                    type="password"
                    autoComplete="new-password"
                    placeholder="Confirm Password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    minLength={8}
                    required
                    className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                  />
                </>
              ) : (
                <p className="text-xs text-stone-500 dark:text-stone-400">
                  OIDC users authenticate via your configured SSO provider (e.g., Authelia). No local password or 2FA is stored.
                </p>
              )}
              <select
                value={role}
                onChange={(e) => setRole(e.target.value as Role)}
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
              >
                <option value="viewer">Viewer (Read-only)</option>
                <option value="operator">Operator (Scans & Bans)</option>
                <option value="admin">Admin (Full Control)</option>
              </select>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-xs font-medium"
              >
                Create User
              </button>
            </form>
          </div>

          <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 space-y-3">
            <h2 className="font-semibold text-sm">Users</h2>
            <div className="divide-y divide-stone-100 dark:divide-stone-800">
              {users?.users.map((u) => {
                const isOIDC = u.auth_type === 'oidc';
                return (
                  <div key={u.id} className="py-2.5 flex items-center justify-between text-sm">
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{u.username}</span>
                      <span className="text-xs uppercase text-stone-500">({u.role})</span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-medium uppercase ${
                          isOIDC
                            ? 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300'
                            : 'bg-stone-100 text-stone-700 dark:bg-stone-800 dark:text-stone-300'
                        }`}
                      >
                        {isOIDC ? 'OIDC' : 'Local'}
                      </span>
                    </div>
                    {!setup?.disable_totp && !isOIDC && (
                      <span className="text-xs text-stone-500">
                        {u.totp_enabled ? '2FA On' : '2FA Off'}
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
            {!setup?.disable_totp && (
              <div className="pt-3 border-t border-stone-200 dark:border-stone-800 text-xs text-stone-500">
                Emergency recovery (run on the Docker host): <code>docker exec cairnwall cairnwall-ctl reset-mfa --user admin</code>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="p-5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 text-sm text-stone-500">
          Signed in as <strong>{user?.username}</strong> ({user?.role}). Admin privileges are required to manage users.
        </div>
      )}
    </div>
  );
}
