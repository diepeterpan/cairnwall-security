import React, { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { CairnLogo } from '../components/CairnLogo';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';

export function Login() {
  const { setup, refresh } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [oidcConfig, setOidcConfig] = useState<{ enabled: boolean; display_name: string }>({
    enabled: false,
    display_name: 'SSO / OIDC',
  });

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oidcErr = params.get('oidc_error');
    if (oidcErr) {
      setError(oidcErr);
      params.delete('oidc_error');
      const qs = params.toString();
      window.history.replaceState({}, '', `${window.location.pathname}${qs ? `?${qs}` : ''}`);
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/v1/auth/oidc/config', { credentials: 'include' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data && typeof data.enabled === 'boolean') {
          setOidcConfig({
            enabled: data.enabled,
            display_name: data.display_name || 'SSO / OIDC',
          });
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      await apiFetch('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password, totp_code: totpCode }),
      });
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-stone-50 dark:bg-stone-950 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl shadow-sm p-6 md:p-8 space-y-6">
        <div className="flex items-center gap-3">
          <CairnLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold">Sign in to Cairnwall</h1>
              <span className="px-1.5 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-[10px] font-mono text-stone-600 dark:text-stone-300">
                v{setup?.version ?? '0.3.0'}
              </span>
            </div>
            <p className="text-xs text-stone-500 dark:text-stone-400">Durable, quiet, dependable host protection</p>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium mb-1">Username</label>
            <input
              className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div>
            <label className="block text-sm font-medium mb-1">Password</label>
            <input
              type="password"
              className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {!setup?.disable_totp && (
            <div>
              <label className="block text-sm font-medium mb-1">Authenticator Code or Recovery Code</label>
              <input
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm font-mono"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="123456 or XXXX-XXXX"
                required
              />
            </div>
          )}
          <button
            type="submit"
            disabled={busy}
            className="w-full px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-sm font-medium disabled:opacity-50"
          >
            {busy ? 'Signing in...' : 'Sign in'}
          </button>
        </form>

        {oidcConfig.enabled && (
          <>
            <div className="flex items-center gap-3 text-xs text-stone-400">
              <span className="flex-1 h-px bg-stone-200 dark:bg-stone-800" />
              <span>or</span>
              <span className="flex-1 h-px bg-stone-200 dark:bg-stone-800" />
            </div>
            <button
              type="button"
              onClick={() => {
                window.location.href = '/api/v1/auth/oidc/login';
              }}
              className="w-full px-4 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-stone-50 hover:bg-stone-100 dark:bg-stone-950 dark:hover:bg-stone-800 text-stone-800 dark:text-stone-100 text-sm font-medium"
            >
              Sign in with {oidcConfig.display_name}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
