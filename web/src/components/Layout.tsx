import { useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import {
  ChevronDown,
  LayoutDashboard,
  ShieldAlert,
  Ban,
  Bug,
  Network,
  CalendarClock,
  Bell,
  ShieldCheck,
  ShieldPlus,
  ScrollText,
  Settings,
  RefreshCw,
  LogOut,
  Box,
  Moon,
  Plus,
  Server,
  Sun,
} from 'lucide-react';
import { CairnLogo } from './CairnLogo';
import { AgentActivityWatcher } from './AgentActivityWatcher';
import { useAuth } from '../context/AuthContext';
import { useNodes } from '../context/NodeContext';

const navItems = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/risks', label: 'Risk Management', icon: ShieldAlert },
  { to: '/ids', label: 'IDS & Bans', icon: Ban },
  { to: '/malware', label: 'Malware & Scans', icon: Bug },
  { to: '/hardening', label: 'Hardening', icon: ShieldPlus },
  { to: '/ports', label: 'Ports & Firewall', icon: Network },
  { to: '/containers', label: 'Containers', icon: Box },
  { to: '/schedules', label: 'Schedules & Runs', icon: CalendarClock },
  { to: '/alerts', label: 'Alerts', icon: Bell },
  { to: '/modules', label: 'Modules & Agent', icon: ShieldCheck },
  { to: '/audit', label: 'Audit Log', icon: ScrollText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Layout() {
  const { user, setup, logout } = useAuth();
  const { nodes, activeNodeId, activeNode, setActiveNodeId, openAddNode, switchingNode, switchingToName, blockingLabel, upgradingNodeIds } = useNodes();
  const location = useLocation();
  const [nodeMenuOpen, setNodeMenuOpen] = useState(false);
  const nodeMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (nodeMenuRef.current && !nodeMenuRef.current.contains(e.target as Node)) {
        setNodeMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const postureDot = (posture?: string, status?: string) => {
    if (status === 'offline' || posture === 'red') return 'bg-red-500';
    if (posture === 'amber') return 'bg-amber-500';
    return 'bg-emerald-500';
  };
  // Light mode default (ADR-20)
  const [dark, setDark] = useState(() => localStorage.getItem('cw_theme') === 'dark');

  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add('dark');
      localStorage.setItem('cw_theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('cw_theme', 'light');
    }
  }, [dark]);

  return (
    <div className="min-h-screen flex bg-stone-50 text-stone-900 dark:bg-stone-950 dark:text-stone-100">
      <AgentActivityWatcher />
      <aside className="w-64 shrink-0 border-r border-stone-200 dark:border-stone-800 bg-white dark:bg-stone-900 flex flex-col">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-stone-200 dark:border-stone-800">
          <CairnLogo className="h-9 w-9 shrink-0" />
          <div>
            <div className="flex items-center gap-2">
              <span className="font-semibold tracking-tight text-stone-900 dark:text-stone-100">Cairnwall</span>
              <span className="px-1.5 py-0.5 rounded bg-stone-100 dark:bg-stone-800 text-[10px] font-mono text-stone-600 dark:text-stone-300">
                v{setup?.version ?? '0.3.0'}
              </span>
            </div>
            <div className="text-xs text-stone-500 dark:text-stone-400">Host Security</div>
          </div>
        </div>

        {/* Node Switcher */}
        <div className="p-3 border-b border-stone-200 dark:border-stone-800 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-medium text-stone-500 uppercase tracking-wider">
            <span className="inline-flex items-center gap-1"><Server className="h-3 w-3" /> Active Node</span>
            {user?.role === 'admin' && (
              <button
                type="button"
                onClick={openAddNode}
                title="Add Remote Node"
                className="inline-flex items-center gap-0.5 text-[11px] font-medium normal-case text-slate-700 dark:text-slate-300 hover:underline"
              >
                <Plus className="h-3 w-3" /> Add
              </button>
            )}
          </div>
          {nodes.length === 0 ? (
            <div className="text-xs text-stone-500">No nodes paired (Hub-only)</div>
          ) : (
            <div className="relative" ref={nodeMenuRef}>
              <button
                type="button"
                aria-label="Select active node"
                onClick={() => setNodeMenuOpen((o) => !o)}
                className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border border-stone-300 dark:border-stone-700 bg-white dark:bg-stone-950 text-xs font-medium hover:bg-stone-50 dark:hover:bg-stone-900"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <span className={`h-2 w-2 rounded-full shrink-0 ${postureDot(activeNode?.posture, activeNode?.status)}`} />
                  <span className="truncate">
                    {activeNode?.name || activeNode?.hostname || activeNodeId}
                  </span>
                  {(activeNode?.active_module || upgradingNodeIds[activeNodeId]) && (
                    <span title={`Running: ${activeNode?.active_module || 'upgrade'}`} className="inline-flex shrink-0">
                      <RefreshCw className="h-3 w-3 animate-spin text-sky-500" />
                    </span>
                  )}
                </span>
                <ChevronDown className="h-3.5 w-3.5 text-stone-400 shrink-0" />
              </button>
              {nodeMenuOpen && (
                <div className="absolute left-0 right-0 mt-1 z-40 rounded-lg border border-stone-200 dark:border-stone-700 bg-white dark:bg-stone-900 shadow-lg py-1 max-h-60 overflow-y-auto">
                  {nodes.map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => {
                        setActiveNodeId(n.id);
                        setNodeMenuOpen(false);
                      }}
                      className={`w-full px-2.5 py-1.5 text-left text-xs flex items-center gap-2 hover:bg-stone-100 dark:hover:bg-stone-800 ${
                        n.id === activeNodeId ? 'bg-stone-100/80 dark:bg-stone-800/80 font-semibold' : ''
                      }`}
                    >
                      <span className={`h-2 w-2 rounded-full shrink-0 ${postureDot(n.posture, n.status)}`} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate">{n.name || n.hostname || n.id}</div>
                        <div className="text-[10px] text-stone-500 font-mono truncate">
                          {n.kind === 'local' ? 'Local' : n.address}
                        </div>
                      </div>
                      {(n.active_module || upgradingNodeIds[n.id]) && (
                        <span title={`Running: ${n.active_module || 'upgrade'}`} className="inline-flex shrink-0">
                          <RefreshCw className="h-3 w-3 animate-spin text-sky-500" />
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = location.pathname === item.to;
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? 'bg-slate-700 text-white dark:bg-slate-600 dark:text-white'
                    : 'text-stone-600 hover:bg-slate-100 dark:text-stone-300 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-stone-200 dark:border-stone-800 space-y-2">
          <div className="flex items-center justify-between px-3 py-1.5 text-xs text-stone-500 dark:text-stone-400">
            <span>
              {user?.username} · <span className="uppercase font-medium">{user?.role}</span>
            </span>
            <button
              onClick={() => setDark((d) => !d)}
              title="Toggle theme"
              className="p-1.5 rounded-md hover:bg-stone-100 dark:hover:bg-stone-800 text-stone-600 dark:text-stone-300"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
          <button
            onClick={() => void logout()}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm text-stone-600 hover:bg-stone-100 dark:text-stone-300 dark:hover:bg-stone-800"
          >
            <LogOut className="h-4 w-4" />
            Sign out
          </button>
        </div>
      </aside>

      <main className="relative flex-1 min-w-0 p-6 md:p-8 max-w-[1600px]">
        <Outlet />
        {(switchingNode || blockingLabel || upgradingNodeIds[activeNodeId]) && (
          <div className="fixed inset-0 md:left-64 z-30 bg-stone-50/75 dark:bg-stone-950/75 backdrop-blur-[2px] flex items-center justify-center p-4">
            <div className="px-5 py-3.5 rounded-xl bg-white dark:bg-stone-900 border border-stone-200 dark:border-stone-700 shadow-lg flex items-center gap-3 text-sm font-medium text-stone-800 dark:text-stone-100">
              <RefreshCw className="h-4 w-4 animate-spin text-sky-500 shrink-0" />
              <span>
                {switchingNode
                  ? `Switching to ${switchingToName || 'node'}...`
                  : blockingLabel || `Updating host agent on ${activeNode?.name || activeNode?.hostname || activeNodeId}...`}
              </span>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
