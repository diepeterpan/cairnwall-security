import React, { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Fingerprint, Server, Terminal, X } from 'lucide-react';
import { apiFetch, NodeInfo } from '../lib/api';
import { useNodes } from '../context/NodeContext';
import { useToast } from '../context/ToastContext';

export function AddRemoteNodeModal() {
  const { isAddNodeOpen, closeAddNode, setActiveNodeId } = useNodes();
  const qc = useQueryClient();
  const toast = useToast();

  const [tab, setTab] = useState<'ssh' | 'manual'>('ssh');
  const [name, setName] = useState('');
  const [host, setHost] = useState('');
  const [sshPort, setSshPort] = useState(22);
  const [agentPort, setAgentPort] = useState(9443);
  const [username, setUsername] = useState('ubuntu');
  const [authType, setAuthType] = useState<'password' | 'key'>('password');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [keyPassphrase, setKeyPassphrase] = useState('');
  const [sudoPassword, setSudoPassword] = useState('');
  const [openUFW, setOpenUFW] = useState(true);
  const [hubAllowFrom, setHubAllowFrom] = useState('');
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [enrollCmd, setEnrollCmd] = useState('');
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  if (!isAddNodeOpen) return null;

  const resetAndClose = () => {
    setErr('');
    setFingerprint(null);
    setPassword('');
    setPrivateKey('');
    setKeyPassphrase('');
    setSudoPassword('');
    setEnrollCmd('');
    closeAddNode();
  };

  const handleFetchFingerprint = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const res = await toast.runAction(
        `Checking SSH host fingerprint for ${host}...`,
        'SSH fingerprint retrieved.',
        () =>
          apiFetch<{ fingerprint: string }>('/api/v1/nodes/ssh/fingerprint', {
            method: 'POST',
            body: JSON.stringify({ host, port: sshPort }),
          }),
      );
      setFingerprint(res.fingerprint);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSSHDeploy = async () => {
    if (!fingerprint) return;
    setErr('');
    setBusy(true);
    try {
      const res = await toast.runAction(
        `Deploying agent to ${host} over SSH + mTLS...`,
        (r) => r.message || `Paired remote node ${host}.`,
        () =>
          apiFetch<{ node: NodeInfo; message: string }>('/api/v1/nodes/ssh', {
            method: 'POST',
            body: JSON.stringify({
              name,
              host,
              ssh_port: sshPort,
              agent_port: agentPort,
              username,
              password: authType === 'password' ? password : '',
              private_key: authType === 'key' ? privateKey : '',
              key_passphrase: authType === 'key' ? keyPassphrase : '',
              sudo_password: sudoPassword,
              expected_fingerprint: fingerprint,
              open_ufw: openUFW,
              hub_allow_from: hubAllowFrom,
            }),
          }),
      );
      await qc.invalidateQueries({ queryKey: ['nodes'] });
      if (res.node?.id) setActiveNodeId(res.node.id);
      resetAndClose();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateOneLiner = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const res = await toast.runAction(
        `Generating 15-minute enrollment command for ${name || host}...`,
        'Enrollment command generated.',
        () =>
          apiFetch<{ command: string }>('/api/v1/nodes/enroll', {
            method: 'POST',
            body: JSON.stringify({
              name,
              host,
              agent_port: agentPort,
              open_ufw: openUFW,
              hub_allow_from: hubAllowFrom,
            }),
          }),
      );
      setEnrollCmd(res.command);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
      <div className="w-full max-w-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-800 rounded-xl shadow-xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Server className="h-5 w-5 text-slate-600 dark:text-slate-300" />
            <h2 className="font-semibold text-lg">Add or Adopt Remote Node</h2>
          </div>
          <button type="button" onClick={resetAndClose} className="p-1 rounded hover:bg-stone-100 dark:hover:bg-stone-800">
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs text-stone-500 dark:text-stone-400">
          Cairnwall automatically issues internal mTLS certificates, adopts any existing <code className="font-mono">cairnwall-agent</code>, and connects securely over gRPC + mTLS.
        </p>

        <div className="flex gap-2 border-b border-stone-200 dark:border-stone-800 pb-3">
          <button
            type="button"
            onClick={() => { setTab('ssh'); setErr(''); }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium ${
              tab === 'ssh'
                ? 'bg-slate-700 text-white dark:bg-slate-600'
                : 'bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300'
            }`}
          >
            Guided SSH (Password or Key)
          </button>
          <button
            type="button"
            onClick={() => { setTab('manual'); setErr(''); }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium ${
              tab === 'manual'
                ? 'bg-slate-700 text-white dark:bg-slate-600'
                : 'bg-stone-100 dark:bg-stone-800 text-stone-700 dark:text-stone-300'
            }`}
          >
            Manual Signed One-Liner
          </button>
        </div>

        {err && (
          <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-xs text-red-700 dark:text-red-300">
            {err}
          </div>
        )}

        {tab === 'ssh' ? (
          <form onSubmit={handleFetchFingerprint} className="space-y-3 text-sm">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">Display Name (optional)</label>
                <input
                  placeholder="e.g. pi-nas"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Host / IP (reachable from Hub)</label>
                <input
                  placeholder="e.g. 192.168.1.50"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  required
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">SSH Username</label>
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">SSH Port</label>
                <input
                  type="number"
                  value={sshPort}
                  onChange={(e) => setSshPort(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Agent mTLS Port</label>
                <input
                  type="number"
                  value={agentPort}
                  onChange={(e) => setAgentPort(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setAuthType('password')}
                className={`px-3 py-1 rounded text-xs font-medium border ${
                  authType === 'password' ? 'border-slate-700 bg-slate-700 text-white' : 'border-stone-300 dark:border-stone-700'
                }`}
              >
                Password
              </button>
              <button
                type="button"
                onClick={() => setAuthType('key')}
                className={`px-3 py-1 rounded text-xs font-medium border ${
                  authType === 'key' ? 'border-slate-700 bg-slate-700 text-white' : 'border-stone-300 dark:border-stone-700'
                }`}
              >
                SSH Private Key
              </button>
            </div>

            {authType === 'password' ? (
              <div>
                <label className="block text-xs font-medium mb-1">SSH Password (used once, never stored)</label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
            ) : (
              <div className="space-y-2">
                <div>
                  <label className="block text-xs font-medium mb-1">Private Key (PEM / OpenSSH)</label>
                  <textarea
                    rows={3}
                    value={privateKey}
                    onChange={(e) => setPrivateKey(e.target.value)}
                    required
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 font-mono text-[11px]"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium mb-1">Key Passphrase (optional)</label>
                    <input
                      type="password"
                      value={keyPassphrase}
                      onChange={(e) => setKeyPassphrase(e.target.value)}
                      className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">Sudo Password (if required)</label>
                    <input
                      type="password"
                      value={sudoPassword}
                      onChange={(e) => setSudoPassword(e.target.value)}
                      className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                    />
                  </div>
                </div>
              </div>
            )}

            <div className="p-3 rounded-lg bg-stone-50 dark:bg-stone-950/60 border border-stone-200 dark:border-stone-800 space-y-2 text-xs">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={openUFW} onChange={(e) => setOpenUFW(e.target.checked)} />
                If UFW is active on remote host, automatically allow port {agentPort}/tcp
              </label>
              {openUFW && (
                <input
                  placeholder="Optional Hub IP/CIDR for UFW allow rule (blank = any)"
                  value={hubAllowFrom}
                  onChange={(e) => setHubAllowFrom(e.target.value)}
                  className="w-full px-2.5 py-1 rounded border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-900 font-mono text-[11px]"
                />
              )}
            </div>

            {!fingerprint ? (
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
              >
                {busy ? 'Probing SSH...' : 'Verify Host Fingerprint & Continue'}
              </button>
            ) : (
              <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 space-y-2 text-xs">
                <div className="flex items-center gap-1.5 font-medium text-amber-900 dark:text-amber-200">
                  <Fingerprint className="h-4 w-4" />
                  Confirm SSH Host Key Fingerprint
                </div>
                <code className="block font-mono break-all text-amber-900 dark:text-amber-100">{fingerprint}</code>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleSSHDeploy()}
                    className="px-3 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
                  >
                    {busy ? 'Deploying...' : 'Trust Host & Deploy Agent'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setFingerprint(null)}
                    className="px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 text-xs"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </form>
        ) : (
          <form onSubmit={handleGenerateOneLiner} className="space-y-3 text-sm">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">Display Name</label>
                <input
                  placeholder="e.g. backup-vps"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Remote Host / IP</label>
                <input
                  placeholder="192.168.1.50"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  required
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Agent mTLS Port</label>
                <input
                  type="number"
                  value={agentPort}
                  onChange={(e) => setAgentPort(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs"
                />
              </div>
            </div>
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={openUFW} onChange={(e) => setOpenUFW(e.target.checked)} />
              If UFW is active on remote host, automatically allow port {agentPort}/tcp
            </label>
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 rounded-lg bg-slate-700 hover:bg-slate-800 text-white text-xs font-medium disabled:opacity-50"
            >
              {busy ? 'Generating...' : 'Generate 15-Minute Enrollment Command'}
            </button>

            {enrollCmd && (
              <div className="p-3 rounded-lg bg-stone-900 text-stone-100 space-y-2 text-xs">
                <div className="flex items-center justify-between text-stone-300">
                  <span className="inline-flex items-center gap-1.5"><Terminal className="h-3.5 w-3.5" /> Run on the target host:</span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(enrollCmd);
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-stone-800 hover:bg-stone-700"
                  >
                    {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="font-mono text-[11px] whitespace-pre-wrap break-all">{enrollCmd}</pre>
              </div>
            )}
          </form>
        )}
      </div>
    </div>
  );
}
