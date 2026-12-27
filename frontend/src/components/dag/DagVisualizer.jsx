import { useEffect } from 'react';
import {
  ReactFlow,
  Controls,
  Background,
  BackgroundVariant,
  useNodesState,
  useEdgesState,
  MarkerType,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import CustomNode from './CustomNode';
import { GitBranch, Search, Database, Scale, Box, RefreshCw, ShieldAlert, CheckCircle2 } from 'lucide-react';

const nodeTypes = {
  customNode: CustomNode,
};

const initialNodes = [
  {
    id: 'node_github_ingest',
    type: 'customNode',
    position: { x: 20, y: 80 },
    data: { stepIndex: '01', label: 'GitHub Ingest', subtitle: 'Diff & full context', state: 'idle', icon: <GitBranch size={14} /> },
  },
  {
    id: 'node_discovery',
    type: 'customNode',
    position: { x: 225, y: 80 },
    data: { stepIndex: '02', label: 'Discovery Agent', subtitle: 'Agent 1 · Taint scan', state: 'idle', icon: <Search size={14} /> },
  },
  {
    id: 'node_rag',
    type: 'customNode',
    position: { x: 430, y: 80 },
    data: { stepIndex: '03', label: 'Threat Intel RAG', subtitle: 'ChromaDB · MITRE CWE', state: 'idle', icon: <Database size={14} /> },
  },
  {
    id: 'node_critic',
    type: 'customNode',
    position: { x: 635, y: 80 },
    data: { stepIndex: '04', label: 'Critic Agent', subtitle: 'Triage & harness gen', state: 'idle', icon: <Scale size={14} /> },
  },
  {
    id: 'node_sandbox',
    type: 'customNode',
    position: { x: 840, y: 80 },
    data: { stepIndex: '05', label: 'Docker Sandbox', subtitle: 'Python · Node.js', state: 'idle', icon: <Box size={14} /> },
  },
  {
    id: 'node_remediation',
    type: 'customNode',
    position: { x: 1045, y: 80 },
    data: { stepIndex: '06', label: 'Remediation', subtitle: 'Agent 4 · Patch diff', state: 'idle', icon: <ShieldAlert size={14} /> },
  },
  {
    id: 'node_complete',
    type: 'customNode',
    position: { x: 1250, y: 80 },
    data: { stepIndex: '07', label: 'Verified Report', subtitle: 'Persist & .docx export', state: 'idle', icon: <CheckCircle2 size={14} /> },
  },
  {
    id: 'node_retry',
    type: 'customNode',
    position: { x: 737, y: 222 },
    data: {
      label: 'Self-Healing Retry',
      subtitle: 'Selective failed keys',
      state: 'idle',
      isCycleNode: true,
      icon: <RefreshCw size={14} />,
    },
  },
];

const initialEdges = [
  { id: 'e1-2', source: 'node_github_ingest', sourceHandle: 'right', target: 'node_discovery', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  { id: 'e2-3', source: 'node_discovery', sourceHandle: 'right', target: 'node_rag', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  { id: 'e3-4', source: 'node_rag', sourceHandle: 'right', target: 'node_critic', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  { id: 'e4-5', source: 'node_critic', sourceHandle: 'right', target: 'node_sandbox', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  { id: 'e5-6', source: 'node_sandbox', sourceHandle: 'right', target: 'node_remediation', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  { id: 'e6-7', source: 'node_remediation', sourceHandle: 'right', target: 'node_complete', targetHandle: 'left', markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' } },
  {
    id: 'e-retry-in',
    source: 'node_sandbox',
    sourceHandle: 'bottom-src',
    target: 'node_retry',
    targetHandle: 'right-tgt',
    type: 'smoothstep',
    markerEnd: { type: MarkerType.ArrowClosed, color: '#b45309' },
    style: { stroke: '#78350f', strokeDasharray: '4 4', strokeWidth: 1.5 },
  },
  {
    id: 'e-retry-out',
    source: 'node_retry',
    sourceHandle: 'left-src',
    target: 'node_critic',
    targetHandle: 'bottom-tgt',
    type: 'smoothstep',
    markerEnd: { type: MarkerType.ArrowClosed, color: '#b45309' },
    style: { stroke: '#78350f', strokeDasharray: '4 4', strokeWidth: 1.5 },
  },
];

export default function DagVisualizer({ nodeStates, retryCount = 0 }) {
  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  useEffect(() => {
    setNodes((nds) =>
      nds.map((n) => ({
        ...n,
        data: {
          ...n.data,
          state: nodeStates[n.id] || 'idle',
          retryCount: n.id === 'node_retry' ? retryCount : undefined,
        },
      }))
    );
  }, [nodeStates, retryCount, setNodes]);

  useEffect(() => {
    setEdges((eds) =>
      eds.map((e) => {
        const isRetry = e.id.includes('retry');
        const isActive = nodeStates[e.target] === 'running';
        const isDone = nodeStates[e.source] === 'completed' && nodeStates[e.target] === 'completed';

        if (isRetry) {
          const retryActive = nodeStates['node_retry'] === 'running';
          return {
            ...e,
            animated: retryActive,
            style: {
              stroke: retryActive ? '#f59e0b' : '#78350f',
              strokeDasharray: '4 4',
              strokeWidth: retryActive ? 2 : 1.5,
            },
            markerEnd: { type: MarkerType.ArrowClosed, color: retryActive ? '#f59e0b' : '#b45309' },
          };
        }

        const stroke = isActive ? '#38bdf8' : isDone ? '#10b981' : '#2a3444';
        return {
          ...e,
          animated: isActive,
          style: { stroke, strokeWidth: isActive ? 2 : 1.5 },
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
        };
      })
    );
  }, [nodeStates, setEdges]);

  return (
    <div className="w-full h-full bg-[#090B0E] relative rounded-xl border border-[#1F2633] overflow-hidden">
      <div className="absolute top-3 left-3 z-10 flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#0F1218]/90 backdrop-blur border border-[#1F2633] text-[10.5px] font-mono text-[#8B95A7] pointer-events-none">
        <span className="w-1.5 h-1.5 rounded-full bg-blue-500" />
        <span className="text-[#E6EAF2] font-medium">Execution Graph</span>
        <span className="text-[#2E3748]">|</span>
        <span>LangGraph Cyclic StateGraph</span>
        {retryCount > 0 && (
          <>
            <span className="text-[#2E3748]">|</span>
            <span className="text-amber-400">Retry {retryCount}/5</span>
          </>
        )}
      </div>

      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.16 }}
        minZoom={0.4}
        maxZoom={1.5}
        className="dark"
        proOptions={{ hideAttribution: true }}
      >
        <Background variant={BackgroundVariant.Dots} color="#1f2633" gap={20} size={1} />
        <Controls position="bottom-right" showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
