import React, { createContext, useContext, useEffect, useState } from 'react';
import { useIsFetching, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch, getActiveNodeId, NodeInfo, setActiveNodeIdStorage } from '../lib/api';
import { useAuth } from './AuthContext';

interface NodeContextValue {
  nodes: NodeInfo[];
  hubOnly: boolean;
  activeNodeId: string;
  activeNode: NodeInfo | undefined;
  setActiveNodeId: (id: string) => void;
  switchingNode: boolean;
  switchingToName: string;
  blockingLabel: string | null;
  beginBlockingOperation: (label: string) => void;
  endBlockingOperation: () => void;
  upgradingNodeIds: Record<string, boolean>;
  setNodeUpgrading: (nodeId: string, active: boolean) => void;
  isAddNodeOpen: boolean;
  openAddNode: () => void;
  closeAddNode: () => void;
}

const NodeContext = createContext<NodeContextValue | undefined>(undefined);

export function NodeProvider({ children }: { children: React.ReactNode }) {
  const { user, setup } = useAuth();
  const qc = useQueryClient();
  const isFetching = useIsFetching({
    predicate: (q) => q.queryKey[0] !== 'nodes' && q.queryKey[0] !== 'auth' && q.queryKey[0] !== 'setup-status',
  });
  const [activeNodeId, setActiveId] = useState<string>(() => getActiveNodeId());
  const [isAddNodeOpen, setAddNodeOpen] = useState(false);
  const [switchingNode, setSwitchingNode] = useState(false);
  const [switchingToName, setSwitchingToName] = useState('');
  const [blockingLabel, setBlockingLabel] = useState<string | null>(null);
  const [upgradingNodeIds, setUpgradingNodeIds] = useState<Record<string, boolean>>({});

  const enabled = Boolean(user && setup?.agent_paired);
  const { data } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => apiFetch<{ nodes: NodeInfo[]; hub_only: boolean }>('/api/v1/nodes'),
    enabled,
    refetchInterval: (q) =>
      q.state.data?.nodes?.some((n) => Boolean(n.active_module)) || Object.values(upgradingNodeIds).some(Boolean)
        ? 3000
        : 30_000,
  });

  const nodes = data?.nodes ?? [];
  const hubOnly = Boolean(data?.hub_only);

  useEffect(() => {
    if (nodes.length > 0 && !nodes.some((n) => n.id === activeNodeId)) {
      const next = nodes[0].id;
      setActiveId(next);
      setActiveNodeIdStorage(next);
    }
  }, [nodes, activeNodeId]);

  useEffect(() => {
    if (!switchingNode) return;
    if (isFetching === 0) {
      const t = window.setTimeout(() => setSwitchingNode(false), 120);
      return () => window.clearTimeout(t);
    }
    const maxTimer = window.setTimeout(() => setSwitchingNode(false), 4000);
    return () => window.clearTimeout(maxTimer);
  }, [switchingNode, isFetching]);

  const setActiveNodeId = (id: string) => {
    if (id === activeNodeId) return;
    const target = nodes.find((n) => n.id === id);
    setSwitchingToName(target?.name || target?.hostname || id);
    setSwitchingNode(true);
    setActiveId(id);
    setActiveNodeIdStorage(id);
    const pred = (q: { queryKey: readonly unknown[] }) =>
      q.queryKey[0] !== 'nodes' && q.queryKey[0] !== 'auth' && q.queryKey[0] !== 'setup-status';
    void qc.invalidateQueries({ predicate: pred });
    void qc.refetchQueries({ predicate: pred, type: 'active' });
  };

  const setNodeUpgrading = (nodeId: string, active: boolean) => {
    setUpgradingNodeIds((prev) => {
      if (active) return { ...prev, [nodeId]: true };
      if (!prev[nodeId]) return prev;
      const next = { ...prev };
      delete next[nodeId];
      return next;
    });
  };

  const activeNode = nodes.find((n) => n.id === activeNodeId);

  return (
    <NodeContext.Provider
      value={{
        nodes,
        hubOnly,
        activeNodeId,
        activeNode,
        setActiveNodeId,
        switchingNode,
        switchingToName,
        blockingLabel,
        beginBlockingOperation: (label: string) => setBlockingLabel(label),
        endBlockingOperation: () => setBlockingLabel(null),
        upgradingNodeIds,
        setNodeUpgrading,
        isAddNodeOpen,
        openAddNode: () => setAddNodeOpen(true),
        closeAddNode: () => setAddNodeOpen(false),
      }}
    >
      {children}
    </NodeContext.Provider>
  );
}

export function useNodes() {
  const ctx = useContext(NodeContext);
  if (!ctx) throw new Error('useNodes must be used within NodeProvider');
  return ctx;
}
