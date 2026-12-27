import { useEffect, useMemo, useRef, useState } from 'react';
import { Copy, Check, Search } from 'lucide-react';

function classifyLog(msg) {
  if (msg.includes('[ERROR]') || msg.includes('Fatal') || msg.includes('FAILED')) {
    return { tag: 'ERR', color: 'text-rose-300', badge: 'bg-rose-500/15 text-rose-400 border-rose-500/25', category: 'error' };
  }
  if (msg.includes('VULNERABILITY_CONFIRMED')) {
    return { tag: 'HIT', color: 'text-rose-200', badge: 'bg-rose-500/20 text-rose-300 border-rose-500/35', category: 'sandbox' };
  }
  if (msg.includes('[Graph]') || msg.includes('[DAG]') || msg.toLowerCase().includes('retry')) {
    return { tag: 'CYC', color: 'text-amber-300', badge: 'bg-amber-500/15 text-amber-400 border-amber-500/25', category: 'retry' };
  }
  if (msg.includes('[Sandbox]')) {
    return { tag: 'SBX', color: 'text-cyan-200', badge: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/25', category: 'sandbox' };
  }
  if (msg.includes('[Discovery')) {
    return { tag: 'DSC', color: 'text-emerald-200', badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25', category: 'agent' };
  }
  if (msg.includes('[Critic')) {
    return { tag: 'CRT', color: 'text-violet-200', badge: 'bg-violet-500/15 text-violet-300 border-violet-500/25', category: 'agent' };
  }
  if (msg.includes('[Senior Analyst]')) {
    return { tag: 'REM', color: 'text-sky-200', badge: 'bg-sky-500/15 text-sky-300 border-sky-500/25', category: 'agent' };
  }
  if (msg.includes('[RAG')) {
    return { tag: 'RAG', color: 'text-indigo-200', badge: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/25', category: 'agent' };
  }
  if (msg.includes('[GitHub Ingest]') || msg.includes('[Context Builder]')) {
    return { tag: 'GIT', color: 'text-slate-300', badge: 'bg-slate-700/40 text-slate-300 border-slate-600/40', category: 'agent' };
  }
  if (msg.includes('[Complete]')) {
    return { tag: 'END', color: 'text-emerald-300', badge: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30', category: 'all' };
  }
  return { tag: 'SYS', color: 'text-[#B8C1D1]', badge: 'bg-slate-800 text-slate-400 border-slate-700/50', category: 'all' };
}

const PILLS = [
  { id: 'all', label: 'All' },
  { id: 'agent', label: 'Agents' },
  { id: 'sandbox', label: 'Sandbox' },
  { id: 'retry', label: 'Retries' },
  { id: 'error', label: 'Errors' },
];

export default function TerminalView({ logs }) {
  const scrollRef = useRef(null);
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [copied, setCopied] = useState(false);

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((log) => {
      if (filter !== 'all' && classifyLog(log.message).category !== filter) return false;
      if (q && !log.message.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, filter, query]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filteredLogs]);

  const handleCopy = async () => {
    const text = filteredLogs.map((l) => `[${l.timestamp}] ${l.message}`).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="w-full h-full flex flex-col bg-[#090B0E]">
      <div className="flex items-center justify-between gap-3 px-4 py-2 bg-[#0F1218] border-b border-[#1F2633] shrink-0">
        <div className="flex items-center gap-1">
          {PILLS.map((p) => (
            <button
              key={p.id}
              onClick={() => setFilter(p.id)}
              className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${
                filter === p.id
                  ? 'bg-[#1A202C] text-[#E6EAF2] border border-[#2E3748]'
                  : 'text-[#8B95A7] hover:text-[#E6EAF2] border border-transparent'
              }`}
            >
              {p.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative">
            <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#586377]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter logs..."
              className="bg-[#090B0E] border border-[#1F2633] rounded-md pl-7 pr-2.5 py-1 text-[11px] text-[#E6EAF2] placeholder:text-[#586377] w-44 focus:outline-none focus:border-blue-500/60"
            />
          </div>
          <button
            onClick={handleCopy}
            disabled={filteredLogs.length === 0}
            className="flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] text-[#8B95A7] hover:text-[#E6EAF2] border border-[#1F2633] hover:border-[#2E3748] disabled:opacity-40 transition-colors"
          >
            {copied ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <div ref={scrollRef} className="flex-1 px-4 py-3 overflow-y-auto font-mono text-[12px] leading-[1.65]">
        {filteredLogs.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-[#586377] gap-1">
            <span className="text-xs font-sans">
              {logs.length === 0 ? 'Waiting for audit execution stream.' : 'No log lines match the current filter.'}
            </span>
          </div>
        ) : (
          filteredLogs.map((log, i) => {
            const meta = classifyLog(log.message);
            let timeStr = '';
            try {
              timeStr = new Date(log.timestamp).toLocaleTimeString([], {
                hour12: false,
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
              });
            } catch {
              timeStr = '--:--:--';
            }
            return (
              <div key={i} className="flex items-start gap-2.5 py-0.5 hover:bg-white/[0.02] rounded px-1 -mx-1">
                <span className="text-[#586377] tabular-nums shrink-0 select-none">{timeStr}</span>
                <span className={`text-[9px] px-1.5 py-px mt-0.5 rounded border font-semibold tracking-wider shrink-0 ${meta.badge}`}>
                  {meta.tag}
                </span>
                <span className={`${meta.color} break-words min-w-0`}>{log.message}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
