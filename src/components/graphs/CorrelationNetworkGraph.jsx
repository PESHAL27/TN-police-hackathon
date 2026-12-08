import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import { Network, RefreshCw, ShieldAlert } from 'lucide-react';
import { Panel } from '../ui/Panel';
import { PillBadge } from '../ui/StatusBadge';
import { cyberPatrolApi } from '../../services/apiClient';

const ENTITY_COLORS = {
  Complaint: { bg: '#EAF3FF', border: '#1765C5', text: '#17365D' },
  Case: { bg: '#EDF5FD', border: '#102B52', text: '#17365D' },
  'Phone Number': { bg: '#FFFBEB', border: '#F59E0B', text: '#17365D' },
  Domain: { bg: '#FEF2F2', border: '#DC3545', text: '#17365D' },
  URL: { bg: '#FEF2F2', border: '#DC3545', text: '#17365D' },
  'UPI ID': { bg: '#FEF2F2', border: '#DC3545', text: '#17365D' },
  'Bank Account': { bg: '#FFFBEB', border: '#F59E0B', text: '#17365D' },
  'Email Address': { bg: '#EAF3FF', border: '#3478D5', text: '#17365D' },
  'IP Address': { bg: '#FEF2F2', border: '#DC3545', text: '#17365D' },
  'Transaction ID': { bg: '#FFFBEB', border: '#F59E0B', text: '#17365D' },
};

function layoutFlowNodes(apiNodes) {
  const leftGroup = [];
  const rightGroup = [];
  for (const n of apiNodes) {
    if (n.node_type === 'Complaint' || n.node_type === 'Case') {
      leftGroup.push(n);
    } else {
      rightGroup.push(n);
    }
  }

  const makeStyledNode = (n, x, y) => {
    const palette = ENTITY_COLORS[n.node_type] || {
      bg: '#FFFFFF',
      border: '#3478D5',
      text: '#17365D',
    };
    return {
      id: n.node_id,
      position: { x, y },
      data: {
        label: n.label,
        entityType: n.node_type,
        metadata: n.metadata || {},
      },
      style: {
        background: palette.bg,
        color: palette.text,
        border: `1.5px solid ${palette.border}`,
        borderRadius: '10px',
        padding: '8px 12px',
        fontSize: '12px',
        fontWeight: 600,
        width: 210,
        boxShadow: '0 2px 8px rgba(16, 43, 82, 0.08)',
      },
    };
  };

  const laidOut = [];
  leftGroup.forEach((n, idx) => {
    laidOut.push(makeStyledNode(n, 60, 40 + idx * 105));
  });
  rightGroup.forEach((n, idx) => {
    laidOut.push(makeStyledNode(n, 390, 40 + idx * 105));
  });
  return laidOut;
}

export function CorrelationNetworkGraph() {
  const [entityFilter, setEntityFilter] = useState('All');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [analysisCode, setAnalysisCode] = useState(null);
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNode, setSelectedNode] = useState(null);
  const [selectedEdgeCount, setSelectedEdgeCount] = useState(0);

  const loadNetwork = useCallback(() => {
    let active = true;
    setLoading(true);
    setError('');
    cyberPatrolApi
      .getThreatNetwork('?limit=100')
      .then((res) => {
        if (!active) return;
        const apiNodes = res?.nodes || [];
        const apiEdges = res?.edges || [];
        const flowNodes = layoutFlowNodes(apiNodes);
        const flowEdges = apiEdges.map((e) => ({
          id: e.edge_id,
          source: e.source,
          target: e.target,
          label: e.relationship_type,
          data: e,
          animated: false,
          style: { stroke: '#3478D5', strokeWidth: 1.6 },
          labelStyle: { fill: '#17365D', fontSize: 10, fontWeight: 500 },
          labelBgStyle: { fill: '#FFFFFF', fillOpacity: 0.9 },
          markerEnd: { type: MarkerType.ArrowClosed, color: '#1765C5' },
        }));

        setAnalysisCode(res?.analysis_code || null);
        setNodes(flowNodes);
        setEdges(flowEdges);
        setSelectedEdgeCount(apiEdges.length);
        setSelectedNode(flowNodes[0] || null);
      })
      .catch((err) => {
        if (!active) return;
        setError(err?.message || 'Unable to load threat correlation network.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [setEdges, setNodes]);

  useEffect(() => {
    const cleanup = loadNetwork();
    return cleanup;
  }, [loadNetwork]);

  const entityTypes = useMemo(() => {
    const types = new Set(['All']);
    for (const n of nodes) {
      if (n.data?.entityType) types.add(n.data.entityType);
    }
    return Array.from(types);
  }, [nodes]);

  const visibleNodes = useMemo(() => {
    if (entityFilter === 'All') return nodes;
    return nodes.map((n) => ({
      ...n,
      style: {
        ...n.style,
        opacity: n.data.entityType === entityFilter ? 1 : 0.3,
      },
    }));
  }, [nodes, entityFilter]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <Panel
        title="Complaint Correlation Network"
        subtitle={
          analysisCode
            ? `Persisted Threat Intelligence graph (${analysisCode}) · Unverified canonical matches only`
            : 'Entity relationship graph from Threat Intelligence backend'
        }
        icon={Network}
        className="xl:col-span-8"
        headerRight={
          <div className="flex items-center gap-2">
            <select
              aria-label="Highlight entity type"
              value={entityFilter}
              onChange={(e) => setEntityFilter(e.target.value)}
              className="cp-input h-8 px-2.5 text-xs cursor-pointer"
            >
              {entityTypes.map((t) => (
                <option key={t} value={t}>
                  {t === 'All' ? 'All Entity Types' : `Highlight: ${t}`}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={loadNetwork}
              className="cp-input h-8 px-2.5 text-xs inline-flex items-center gap-1 cursor-pointer"
              title="Refresh network"
            >
              <RefreshCw className="w-3.5 h-3.5 text-[#1765C5]" />
            </button>
          </div>
        }
      >
        {loading ? (
          <div className="h-[440px] w-full rounded-[10px] border border-[#3478D5] bg-[#F8FBFF] flex items-center justify-center text-xs text-[#64748B]">
            Loading persisted correlation network...
          </div>
        ) : error ? (
          <div className="h-[440px] w-full rounded-[10px] border border-[#DC3545]/40 bg-[#FEF2F2] flex flex-col items-center justify-center p-4 text-center text-xs text-[#991B1B]">
            <p>{error}</p>
            <button
              type="button"
              onClick={loadNetwork}
              className="mt-3 cp-btn-outline text-xs"
            >
              Retry
            </button>
          </div>
        ) : nodes.length === 0 ? (
          <div className="h-[440px] w-full rounded-[10px] border border-[#B7D0EC] bg-[#F8FBFF] flex items-center justify-center p-6 text-center text-xs text-[#64748B]">
            No exact cross-complaint indicator correlations persisted yet. When multiple complaints share an unmasked canonical indicator and Threat Intelligence / Orchestrator completes, links appear here.
          </div>
        ) : (
          <div className="h-[440px] w-full rounded-[10px] border border-[#3478D5] bg-[#F8FBFF] overflow-hidden">
            <ReactFlow
              nodes={visibleNodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={(_, node) => setSelectedNode(node)}
              fitView
              proOptions={{ hideAttribution: true }}
            >
              <Background color="#CBDDF7" gap={20} size={1} />
              <Controls />
            </ReactFlow>
          </div>
        )}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#64748B]">
          <span>Click any node to inspect metadata and correlation provenance.</span>
          <span className="text-[#1765C5] font-semibold">
            {nodes.length} Node(s) • {selectedEdgeCount} Edge(s)
          </span>
        </div>
      </Panel>

      {/* Entity Details Panel */}
      <Panel
        title="Entity Details & Provenance Inspector"
        subtitle="Selected correlation node metadata"
        icon={ShieldAlert}
        className="xl:col-span-4"
      >
        {selectedNode ? (
          <div className="space-y-3 text-xs">
            <div className="cp-panel-compact p-3.5">
              <div className="flex items-center justify-between gap-2">
                <PillBadge variant="blue">{selectedNode.data.entityType}</PillBadge>
                <PillBadge variant="amber">Unverified Canonical Match</PillBadge>
              </div>
              <div className="text-sm font-bold text-[#17365D] font-mono mt-2.5 break-all">
                {selectedNode.data.label}
              </div>
            </div>

            <div className="cp-panel-compact p-3.5">
              <div className="font-semibold text-[#17365D] mb-1.5">Persisted Node Metadata</div>
              {Object.keys(selectedNode.data.metadata || {}).length === 0 ? (
                <p className="text-[#64748B]">No additional metadata stored.</p>
              ) : (
                <dl className="space-y-1 text-[11.5px]">
                  {Object.entries(selectedNode.data.metadata).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <dt className="text-[#64748B] font-medium">{k}:</dt>
                      <dd className="text-[#17365D] font-mono text-right break-all">
                        {Array.isArray(v) ? v.join(', ') : String(v ?? '—')}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>

            <div className="cp-panel-compact p-3.5 bg-white border-[#3478D5]">
              <div className="font-semibold text-[#1765C5] mb-1">
                Verification Guidance
              </div>
              <p className="text-[#17365D] leading-relaxed">
                Exact canonical indicator overlaps link complaints for investigative review only; external blacklist, WHOIS, and subscriber KYC confirmation remain required.
              </p>
            </div>
          </div>
        ) : (
          <div className="text-xs text-[#64748B]">
            {nodes.length > 0
              ? 'Select a node from the correlation graph.'
              : 'No correlated nodes available to inspect.'}
          </div>
        )}
      </Panel>
    </div>
  );
}
