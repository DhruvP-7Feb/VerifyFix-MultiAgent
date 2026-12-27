import { Handle, Position } from '@xyflow/react';
import { cn } from '@/lib/utils';
import { Loader2, Check, AlertTriangle, Bug } from 'lucide-react';

const STYLES = {
  idle: {
    border: 'border-[#1F2633]',
    bg: 'bg-[#0F1218]',
    dot: 'bg-slate-600',
    iconColor: 'text-slate-400',
    badge: 'text-slate-500 bg-slate-800/50',
    badgeText: 'Queued',
  },
  running: {
    border: 'border-sky-500/70 ring-1 ring-sky-500/25',
    bg: 'bg-[#121A26]',
    dot: 'bg-sky-400 animate-pulse',
    iconColor: 'text-sky-400',
    badge: 'text-sky-300 bg-sky-500/15',
    badgeText: 'Active',
  },
  completed: {
    border: 'border-emerald-500/35',
    bg: 'bg-[#0F1516]',
    dot: 'bg-emerald-400',
    iconColor: 'text-emerald-400',
    badge: 'text-emerald-300 bg-emerald-500/10',
    badgeText: 'Done',
  },
  secure: {
    border: 'border-emerald-500/60',
    bg: 'bg-[#0F1616]',
    dot: 'bg-emerald-400',
    iconColor: 'text-emerald-400',
    badge: 'text-emerald-300 bg-emerald-500/15',
    badgeText: 'Secure',
  },
  confirmed: {
    border: 'border-rose-500/60',
    bg: 'bg-[#191116]',
    dot: 'bg-rose-400',
    iconColor: 'text-rose-400',
    badge: 'text-rose-300 bg-rose-500/15',
    badgeText: 'Confirmed',
  },
  error: {
    border: 'border-amber-500/60',
    bg: 'bg-[#191610]',
    dot: 'bg-amber-400',
    iconColor: 'text-amber-400',
    badge: 'text-amber-300 bg-amber-500/15',
    badgeText: 'Retry',
  },
};

export default function CustomNode({ data }) {
  const { stepIndex, label, subtitle, state, retryCount, icon, isCycleNode } = data;
  const s = STYLES[state] || STYLES.idle;

  return (
    <div
      className={cn(
        'relative rounded-lg border transition-all duration-200 shadow-[0_6px_20px_rgba(0,0,0,0.35)]',
        isCycleNode ? 'px-3.5 py-2.5 min-w-[172px]' : 'px-3.5 py-3 min-w-[168px]',
        s.border,
        s.bg,
        isCycleNode && state === 'idle' && 'border-dashed border-amber-500/30 bg-[#12110E]'
      )}
    >
      <Handle id="left" type="target" position={Position.Left} className="!w-1.5 !h-1.5 !bg-slate-600 !border-none" />
      <Handle id="right" type="source" position={Position.Right} className="!w-1.5 !h-1.5 !bg-slate-600 !border-none" />
      <Handle id="bottom-src" type="source" position={Position.Bottom} className="!w-1.5 !h-1.5 !bg-amber-500/60 !border-none" />
      <Handle id="bottom-tgt" type="target" position={Position.Bottom} className="!w-1.5 !h-1.5 !bg-amber-500/60 !border-none" />
      <Handle id="right-tgt" type="target" position={Position.Right} className="!w-1.5 !h-1.5 !bg-amber-500/60 !border-none" />
      <Handle id="left-src" type="source" position={Position.Left} className="!w-1.5 !h-1.5 !bg-amber-500/60 !border-none" />

      <div className="flex items-center justify-between gap-2 mb-2">
        <div className="flex items-center gap-1.5">
          <span className={cn('w-1.5 h-1.5 rounded-full', s.dot)} />
          <span className="text-[10px] font-mono tracking-wider text-slate-500 uppercase">
            {isCycleNode ? 'Cycle' : stepIndex || 'Node'}
          </span>
        </div>
        <span className={cn('text-[9px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded flex items-center gap-1', s.badge)}>
          {state === 'running' && <Loader2 className="w-2.5 h-2.5 animate-spin" />}
          {state === 'completed' && <Check className="w-2.5 h-2.5" />}
          {state === 'error' && <AlertTriangle className="w-2.5 h-2.5" />}
          {state === 'confirmed' && <Bug className="w-2.5 h-2.5" />}
          {isCycleNode && retryCount !== undefined && retryCount > 0
            ? `${retryCount}/5`
            : s.badgeText}
        </span>
      </div>

      <div className="flex items-center gap-2.5">
        <div className={cn('w-7 h-7 rounded-md bg-slate-900/80 border border-[#1F2633] flex items-center justify-center shrink-0', s.iconColor)}>
          {icon}
        </div>
        <div className="flex flex-col min-w-0">
          <span className="text-[12.5px] font-semibold text-[#E6EAF2] leading-tight truncate">{label}</span>
          {subtitle && (
            <span className="text-[10.5px] text-[#6B768B] leading-tight mt-0.5 truncate">{subtitle}</span>
          )}
        </div>
      </div>
    </div>
  );
}
