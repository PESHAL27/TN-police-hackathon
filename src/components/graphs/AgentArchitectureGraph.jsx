import React, { useMemo } from 'react';
import { Background, Controls, MarkerType, ReactFlow } from '@xyflow/react';
import { Cpu } from 'lucide-react';
import { Panel } from '../ui/Panel';

const POSITIONS = {
  'agent-1': { x: 350, y: 20 },
  'agent-2': { x: 30, y: 155 },
  'agent-3': { x: 255, y: 155 },
  'agent-4': { x: 480, y: 155 },
  'agent-5': { x: 705, y: 155 },
  'agent-6': { x: 350, y: 290 },
};

const DEFAULT_TOPOLOGY_AGENTS = [
  { agent_id: 'agent-1', number: 1, name: 'Chief Intelligence Orchestrator', status: 'Idle' },
  { agent_id: 'agent-2', number: 2, name: 'Complaint Intelligence', status: 'Idle' },
  { agent_id: 'agent-3', number: 3, name: 'Threat Intelligence', status: 'Idle' },
  { agent_id: 'agent-4', number: 4, name: 'Website Investigation', status: 'Idle' },
  { agent_id: 'agent-5', number: 5, name: 'Payment Intelligence & Risk', status: 'Idle' },
  { agent_id: 'agent-6', number: 6, name: 'Classification & Reporting', status: 'Idle' },
];

export function AgentArchitectureGraph({ agents = [], onSelectAgent }) {
  const effectiveAgents = agents.length > 0 ? agents : DEFAULT_TOPOLOGY_AGENTS;

  const nodes = useMemo(() => {
    return effectiveAgents.map((agent, idx) => {
      const id = agent.agent_id || `agent-${idx + 1}`;
      const status = agent.status || 'Idle';
      const borderColor =
        status === 'Running'
          ? '#198754'
          : status === 'Completed'
          ? '#1765C5'
          : status === 'Failed'
          ? '#DC3545'
          : '#94A3B8';
      return {
        id,
        position: POSITIONS[id] || { x: 40 + idx * 140, y: 155 },
        data: {
          label: `${agent.number || idx + 1}. ${agent.name || agent.agent_name} (${status})`,
        },
        style: {
          background: '#FFFFFF',
          color: '#17365D',
          border: `1.5px solid ${borderColor}`,
          borderRadius: '10px',
          padding: '9px 12px',
          fontSize: '11.5px',
          fontWeight: 600,
          width: 215,
          textAlign: 'center',
          boxShadow: '0 2px 8px rgba(16, 43, 82, 0.08)',
        },
      };
    });
  }, [effectiveAgents]);

  const edges = useMemo(() => {
    const links = [
      { id: 'a1-a2', source: 'agent-1', target: 'agent-2', label: 'Intake & Parse' },
      { id: 'a1-a3', source: 'agent-1', target: 'agent-3', label: 'Correlate IOCs' },
      { id: 'a1-a4', source: 'agent-1', target: 'agent-4', label: 'Passive URLs' },
      { id: 'a1-a5', source: 'agent-1', target: 'agent-5', label: 'Payment Risk' },
      { id: 'a2-a6', source: 'agent-2', target: 'agent-6', label: 'Entities' },
      { id: 'a3-a6', source: 'agent-3', target: 'agent-6', label: 'Correlations' },
      { id: 'a4-a6', source: 'agent-4', target: 'agent-6', label: 'Heuristics' },
      { id: 'a5-a6', source: 'agent-5', target: 'agent-6', label: 'Risk Synthesis' },
    ];
    return links.map((e) => ({
      ...e,
      style: { stroke: '#3478D5', strokeWidth: 1.6 },
      labelStyle: { fill: '#17365D', fontSize: 10, fontWeight: 500 },
      labelBgStyle: { fill: '#FFFFFF', fillOpacity: 0.9 },
      markerEnd: { type: MarkerType.ArrowClosed, color: '#1765C5' },
    }));
  }, []);

  return (
    <Panel
      title="Six-Agent Collaboration Architecture"
      subtitle="Orchestration topology and live deterministic execution states (click an agent node to inspect)"
      icon={Cpu}
    >
      <div className="h-[360px] w-full rounded-[10px] border border-[#3478D5] bg-[#F8FBFF] overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={(_, node) => {
            const found = effectiveAgents.find((a) => a.agent_id === node.id);
            if (found && onSelectAgent) onSelectAgent(found);
          }}
          fitView
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#CBDDF7" gap={20} size={1} />
          <Controls />
        </ReactFlow>
      </div>
    </Panel>
  );
}
