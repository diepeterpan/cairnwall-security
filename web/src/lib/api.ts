export type Role = 'viewer' | 'operator' | 'admin';

export interface UserInfo {
  id: string;
  username: string;
  role: Role;
  auth_type?: 'local' | 'oidc';
  totp_enabled: boolean;
}

export interface SetupStatus {
  needs_admin: boolean;
  agent_paired: boolean;
  hub_only?: boolean;
  version?: string;
  disable_totp?: boolean;
}

export interface NodeInfo {
  id: string;
  name: string;
  kind: 'local' | 'remote';
  address: string;
  hostname: string;
  os_name: string;
  arch: string;
  agent_version: string;
  ram_profile: string;
  status: string;
  posture?: 'green' | 'amber' | 'red';
  active_module?: string;
  cert_expires_at?: string;
  paired_at: string;
  last_seen_at: string;
}

export interface HostInventory {
  hostname: string;
  os_name: string;
  os_version: string;
  kernel_version: string;
  arch: string;
  cpu_cores: number;
  cpu_percent?: number;
  total_ram_bytes: number;
  available_ram_bytes: number;
  root_disk_total_bytes: number;
  root_disk_free_bytes: number;
  uptime_seconds: number;
  agent_version: string;
  ram_profile: string;
  upgrade_recommended?: boolean;
}

export interface ToolStatus {
  id: string;
  display_name: string;
  description: string;
  installed: boolean;
  service_active: boolean;
  version: string;
  apt_packages: string[];
  estimated_idle_ram_mb: number;
  estimated_peak_ram_mb: number;
  stage: number;
  install_supported: boolean;
}

export interface AuthEvent {
  timestamp: string;
  source: string;
  event_type: string;
  username: string;
  source_ip: string;
  summary: string;
}

export interface AuditEntry {
  id: number;
  created_at: string;
  actor: string;
  source_ip: string;
  action: string;
  target: string;
  diff_json: string;
  outcome: 'success' | 'fail' | 'rolled_back';
}

export function getActiveNodeId(): string {
  return localStorage.getItem('cw_node_id') || 'local';
}

export function setActiveNodeIdStorage(id: string): void {
  localStorage.setItem('cw_node_id', id || 'local');
}

export function nodeFetchHeaders(): Record<string, string> {
  return { 'X-Cairnwall-Node': getActiveNodeId() };
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      'X-Cairnwall-Node': getActiveNodeId(),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.error) msg = data.error;
    } catch {
      // ignore parse error
    }
    throw new Error(msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}
