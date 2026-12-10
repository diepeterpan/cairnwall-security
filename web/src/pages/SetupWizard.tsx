import React, { useState } from 'react';
import { ShieldAlert, KeyRound, Terminal, CheckCircle2, Copy, Download, Check } from 'lucide-react';
import { CairnLogo } from '../components/CairnLogo';
import { QRCodeSVG } from 'qrcode.react';
import { apiFetch } from '../lib/api';
import { useAuth } from '../context/AuthContext';

export function SetupWizard() {
  const { setup, refresh } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [totpSetup, setTotpSetup] = useState<{
    secret: string;
    otpauth_url: string;
    recovery_codes: string[];
  } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [showManualSecret, setShowManualSecret] = useState(false);
  const [savedRecoveryCodes, setSavedRecoveryCodes] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [copiedManual, setCopiedManual] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  // Step 2: Agent Bootstrap
  const [mode, setMode] = useState<'ssh' | 'manual' | 'hub_only'>('ssh');
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key'>('password');
  const [sshHost, setSshHost] = useState('host.docker.internal');
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState('root');
  const [sshPassword, setSshPassword] = useState('');
  const [sshPrivateKey, setSshPrivateKey] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [awaitingTrust, setAwaitingTrust] = useState(false);
  const [manualCmd, setManualCmd] = useState('');
  const [bootstrapMsg, setBootstrapMsg] = useState('');

  const handleCreateAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch<{
        secret: string;
        otpauth_url: string;
        recovery_codes: string[];
        disable_totp?: boolean;
      }>('/api/v1/setup/admin', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if (res.disable_totp || setup?.disable_totp) {
        await refresh();
        return;
      }
      setTotpSetup(res);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmTOTP = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      await apiFetch('/api/v1/setup/admin/verify-totp', {
        method: 'POST',
        body: JSON.stringify({ username, code: totpCode }),
      });
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const runSSHInstall = async (trustedFingerprint: string) => {
    setError('');
    setBusy(true);
    try {
      const res = await apiFetch<{ message: string }>('/api/v1/setup/bootstrap/ssh', {
        method: 'POST',
        body: JSON.stringify({
          host: sshHost,
          port: sshPort,
          username: sshUser,
          password: sshAuthType === 'password' ? sshPassword : '',
          private_key: sshAuthType === 'key' ? sshPrivateKey : '',
          expected_fingerprint: trustedFingerprint,
        }),
      });
      setSshPassword('');
      setSshPrivateKey('');
      setAwaitingTrust(false);
      setBootstrapMsg(res.message);
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSSHBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await apiFetch<{ fingerprint: string }>('/api/v1/setup/bootstrap/fingerprint', {
        method: 'POST',
        body: JSON.stringify({ host: sshHost, port: sshPort }),
      });
      setFingerprint(res.fingerprint);
      setAwaitingTrust(true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLoadManual = async () => {
    setMode('manual');
    setError('');
    try {
      const res = await apiFetch<{ command: string }>('/api/v1/setup/bootstrap/manual-command');
      setManualCmd(res.command);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleCopyCodes = async () => {
    if (!totpSetup) return;
    await navigator.clipboard.writeText(totpSetup.recovery_codes.join('\n'));
    setCopiedCodes(true);
    setSavedRecoveryCodes(true);
    setTimeout(() => setCopiedCodes(false), 2000);
  };

  const handleDownloadCodes = () => {
    if (!totpSetup) return;
    const content = [
      'Cairnwall One-Time Recovery Codes',
      `Account: ${username}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      ...totpSetup.recovery_codes,
      '',
      'Keep this file in a safe place. Each code can be used once if you lose your authenticator app.',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cairnwall-recovery-codes-${username}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    setSavedRecoveryCodes(true);
  };

  const handleCopyManual = async () => {
    if (!manualCmd) return;
    await navigator.clipboard.writeText(manualCmd);
    setCopiedManual(true);
    setTimeout(() => setCopiedManual(false), 2000);
  };

  const needsAdmin = setup?.needs_admin ?? true;

  return (
    <div className="min-h-screen bg-stone-50 dark:bg-stone-950 flex items-center justify-center p-6">
      <div className="w-full max-w-2xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl shadow-sm p-6 md:p-8 space-y-6">
        <div className="flex items-center gap-3">
          <CairnLogo className="h-10 w-10 shrink-0" />
          <div>
            <h1 className="text-xl font-semibold">Cairnwall Setup Wizard</h1>
            <p className="text-sm text-stone-500 dark:text-stone-400">
              {needsAdmin
                ? 'Step 1 of 2: Create your Admin account & Two-Factor Authentication'
                : 'Step 2 of 2: Install and Connect the thin cairnwall-agent on your Linux host'}
            </p>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 text-sm text-red-700 dark:text-red-300 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            {error}
          </div>
        )}

        {needsAdmin && !totpSetup && (
          <form onSubmit={handleCreateAdmin} className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-1">Admin Username</label>
              <input
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="block text-sm font-medium mb-1">Password (min 8 characters)</label>
              <input
                type="password"
                autoComplete="new-password"
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={8}
                required
              />
            </div>
            <div>
              <label className="block text-sm font-medium mb-1">Confirm Password</label>
              <input
                type="password"
                autoComplete="new-password"
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                minLength={8}
                required
              />
              {confirmPassword.length > 0 && password !== confirmPassword && (
                <p className="mt-1 text-xs text-red-600 dark:text-red-400">Passwords do not match.</p>
              )}
            </div>
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-sm font-medium hover:opacity-90 disabled:opacity-50"
            >
              {busy ? 'Creating...' : 'Create Admin & Continue'}
            </button>
          </form>
        )}

        {needsAdmin && totpSetup && (
          <form onSubmit={handleConfirmTOTP} className="space-y-4">
            <div className="p-4 rounded-lg bg-stone-50 dark:bg-stone-950 border border-stone-200 dark:border-stone-800 space-y-3">
              <div className="flex items-center gap-2 text-sm font-medium">
                <KeyRound className="h-4 w-4" />
                Scan this QR code with your authenticator app
              </div>
              <div className="flex justify-center py-2">
                <div className="p-3 bg-white rounded-lg border border-stone-200">
                  <QRCodeSVG value={totpSetup.otpauth_url} size={168} level="M" />
                </div>
              </div>
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => setShowManualSecret((s) => !s)}
                  className="text-xs text-stone-500 hover:text-stone-800 dark:hover:text-stone-200 underline"
                >
                  {showManualSecret ? 'Hide manual key' : "Can't scan? Enter setup key manually"}
                </button>
              </div>
              {showManualSecret && (
                <code className="block p-2 rounded bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 text-xs font-mono break-all select-all text-center">
                  {totpSetup.secret}
                </code>
              )}
            </div>

            <div className="p-4 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-medium text-amber-900 dark:text-amber-200">
                  Save your one-time Recovery Codes (shown once)
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopyCodes()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white dark:bg-stone-900 border border-amber-300 dark:border-amber-800 text-xs font-medium text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-stone-800"
                  >
                    {copiedCodes ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedCodes ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadCodes}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white dark:bg-stone-900 border border-amber-300 dark:border-amber-800 text-xs font-medium text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-stone-800"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download .txt
                  </button>
                </div>
              </div>
              <p className="text-xs text-amber-800 dark:text-amber-300">
                Store these somewhere safe. You will need them if you ever lose your authenticator app.
              </p>
              <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                {totpSetup.recovery_codes.map((c) => (
                  <div key={c} className="px-2 py-1 rounded bg-white dark:bg-stone-900 border border-amber-200 dark:border-amber-800 select-all">
                    {c}
                  </div>
                ))}
              </div>
              <label className="flex items-center gap-2 text-xs font-medium text-amber-900 dark:text-amber-200 pt-1">
                <input
                  type="checkbox"
                  checked={savedRecoveryCodes}
                  onChange={(e) => setSavedRecoveryCodes(e.target.checked)}
                />
                I have saved these recovery codes in a safe place
              </label>
            </div>

            <div>
              <label className="block text-sm font-medium mb-1">Enter the 6-digit code from your app to verify</label>
              <input
                className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm font-mono"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="123456"
                required
              />
            </div>
            <button
              type="submit"
              disabled={busy || !savedRecoveryCodes}
              className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-sm font-medium disabled:opacity-50"
            >
              Verify & Continue
            </button>
          </form>
        )}

        {!needsAdmin && !setup?.agent_paired && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2 border-b border-stone-200 dark:border-stone-800 pb-3">
              <button
                type="button"
                onClick={() => setMode('ssh')}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium ${
                  mode === 'ssh'
                    ? 'bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white'
                    : 'bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300'
                }`}
              >
                Guided SSH Bootstrap
              </button>
              <button
                type="button"
                onClick={() => void handleLoadManual()}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium ${
                  mode === 'manual'
                    ? 'bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white'
                    : 'bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300'
                }`}
              >
                Manual Signed One-Liner
              </button>
              <button
                type="button"
                onClick={() => setMode('hub_only')}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium ${
                  mode === 'hub_only'
                    ? 'bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white'
                    : 'bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300'
                }`}
              >
                Management Console Only
              </button>
            </div>

            {mode === 'hub_only' ? (
              <div className="space-y-4">
                <p className="text-sm text-stone-600 dark:text-stone-300">
                  Run this Cairnwall instance purely as a central management console without installing a local agent on this machine. You can enroll remote servers over SSH + mTLS anytime from the sidebar or <strong>Modules &amp; Agent</strong>.
                </p>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setError('');
                    setBusy(true);
                    try {
                      await apiFetch('/api/v1/setup/hub-only', { method: 'POST' });
                      await refresh();
                    } catch (err) {
                      setError((err as Error).message);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 text-sm font-medium disabled:opacity-50"
                >
                  {busy ? 'Saving...' : 'Finish as Management Console Only'}
                </button>
              </div>
            ) : mode === 'ssh' ? (
              <form onSubmit={handleSSHBootstrap} className="space-y-4">
                <p className="text-xs text-stone-500 dark:text-stone-400">
                  Your SSH login is used once to install the Cairnwall host agent and is never saved.
                </p>
                <div className="grid grid-cols-3 gap-3">
                  <div className="col-span-2">
                    <label className="block text-xs font-medium mb-1">Host / IP</label>
                    <input
                      className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                      value={sshHost}
                      onChange={(e) => setSshHost(e.target.value)}
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">SSH Port</label>
                    <input
                      type="number"
                      className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                      value={sshPort}
                      onChange={(e) => setSshPort(Number(e.target.value))}
                      required
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium mb-1">Host Username (with sudo access)</label>
                  <input
                    className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                    value={sshUser}
                    onChange={(e) => setSshUser(e.target.value)}
                    required
                  />
                </div>

                <div className="space-y-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-stone-600 dark:text-stone-400">Authentication:</span>
                    <button
                      type="button"
                      onClick={() => setSshAuthType('password')}
                      className={`px-2.5 py-1 rounded text-xs font-medium ${
                        sshAuthType === 'password'
                          ? 'bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white'
                          : 'bg-stone-100 dark:bg-stone-800 text-stone-600 dark:text-stone-300'
                      }`}
                    >
                      Password
                    </button>
                    <button
                      type="button"
                      onClick={() => setSshAuthType('key')}
                      className={`px-2.5 py-1 rounded text-xs font-medium ${
                        sshAuthType === 'key'
                          ? 'bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white'
                          : 'bg-stone-100 dark:bg-stone-800 text-stone-600 dark:text-stone-300'
                      }`}
                    >
                      SSH Key
                    </button>
                  </div>

                  {sshAuthType === 'password' ? (
                    <input
                      type="password"
                      placeholder="Enter host SSH password"
                      className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-sm"
                      value={sshPassword}
                      onChange={(e) => setSshPassword(e.target.value)}
                      required
                    />
                  ) : (
                    <textarea
                      rows={3}
                      placeholder="Paste your SSH private key"
                      className="w-full px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs font-mono"
                      value={sshPrivateKey}
                      onChange={(e) => setSshPrivateKey(e.target.value)}
                      required
                    />
                  )}
                </div>

                {awaitingTrust && fingerprint ? (
                  <div className="p-4 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 space-y-3">
                    <div className="text-sm font-medium text-amber-900 dark:text-amber-200">
                      Confirm Host Security Fingerprint
                    </div>
                    <p className="text-xs text-amber-800 dark:text-amber-300">
                      This confirms you are connecting to your real server and not an imposter:
                    </p>
                    <code className="block p-2 rounded bg-white dark:bg-stone-900 border border-amber-200 dark:border-amber-800 text-xs font-mono break-all">
                      {fingerprint}
                    </code>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void runSSHInstall(fingerprint)}
                        className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-sm font-medium hover:opacity-90 disabled:opacity-50"
                      >
                        {busy ? 'Installing Agent...' : 'Trust Host & Install Agent'}
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          setAwaitingTrust(false);
                          setFingerprint('');
                        }}
                        className="px-3 py-2 rounded-lg border border-stone-300 dark:border-stone-700 text-sm text-stone-600 dark:text-stone-300 hover:bg-stone-100 dark:hover:bg-stone-800"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-sm font-medium hover:opacity-90 disabled:opacity-50"
                  >
                    {busy ? 'Connecting...' : 'Install & Connect Agent'}
                  </button>
                )}
              </form>
            ) : (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <Terminal className="h-4 w-4" />
                    Run this on your Linux host as root/sudo:
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopyManual()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 text-xs font-medium hover:bg-stone-100 dark:hover:bg-stone-800"
                  >
                    {copiedManual ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedManual ? 'Copied' : 'Copy command'}
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-stone-900 text-stone-100 text-xs overflow-x-auto">
                  {manualCmd || 'Loading command...'}
                </pre>
                <button
                  type="button"
                  onClick={async () => {
                    setError('');
                    setBusy(true);
                    try {
                      const res = await apiFetch<{ message: string }>('/api/v1/setup/bootstrap/verify-socket', {
                        method: 'POST',
                      });
                      setBootstrapMsg(res.message);
                      await refresh();
                    } catch (err) {
                      setError((err as Error).message);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white dark:bg-slate-600 dark:hover:bg-slate-500 dark:text-white text-sm font-medium disabled:opacity-50"
                >
                  {busy ? 'Checking...' : 'Verify Connection'}
                </button>
              </div>
            )}

            {bootstrapMsg && (
              <div className="p-3 rounded-lg bg-emerald-50 text-emerald-800 text-sm flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4" />
                {bootstrapMsg}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
