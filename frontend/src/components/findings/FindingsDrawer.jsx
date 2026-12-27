import { useMemo, useState } from 'react';
import { apiFetch } from '@/lib/api';
import { Download, FileCode, CheckCircle2, AlertCircle, ShieldCheck } from 'lucide-react';

function severityStyle(severity) {
  const s = (severity || '').toUpperCase();
  if (s.includes('CRITICAL')) return 'bg-rose-500/15 border-rose-500/35 text-rose-300';
  if (s.includes('HIGH')) return 'bg-orange-500/15 border-orange-500/35 text-orange-300';
  if (s.includes('MEDIUM')) return 'bg-amber-500/15 border-amber-500/35 text-amber-300';
  if (s.includes('LOW')) return 'bg-sky-500/15 border-sky-500/35 text-sky-300';
  return 'bg-slate-800 border-slate-700 text-slate-300';
}

function DiffBlock({ diff }) {
  const lines = diff.split('\n');
  return (
    <div className="bg-[#090B0E] rounded-lg border border-[#1F2633] overflow-x-auto">
      <div className="px-3 py-1.5 border-b border-[#1F2633] text-[10px] font-mono uppercase tracking-wider text-[#586377]">
        Recommended Patch (Unified Diff)
      </div>
      <pre className="text-[11.5px] font-mono leading-[1.6] py-2 m-0">
        {lines.map((line, i) => {
          let cls = 'text-[#9AA5B8] px-3';
          if (line.startsWith('+') && !line.startsWith('+++')) {
            cls = 'text-emerald-300 bg-emerald-500/10 border-l-2 border-emerald-500/70 px-2.5';
          } else if (line.startsWith('-') && !line.startsWith('---')) {
            cls = 'text-rose-300 bg-rose-500/10 border-l-2 border-rose-500/70 px-2.5';
          } else if (line.startsWith('@@')) {
            cls = 'text-sky-400 bg-sky-500/5 px-3';
          } else if (line.startsWith('---') || line.startsWith('+++')) {
            cls = 'text-[#586377] px-3';
          }
          return (
            <div key={i} className={`${cls} whitespace-pre`}>
              {line || ' '}
            </div>
          );
        })}
      </pre>
    </div>
  );
}

export default function FindingsDrawer({ findings, scanId, isComplete, onViewInCode }) {
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState(null);
  const [sevFilter, setSevFilter] = useState('all');

  const filteredFindings = useMemo(() => {
    if (sevFilter === 'all') return findings;
    return findings.filter((f) => (f.severity || '').toLowerCase().includes(sevFilter));
  }, [findings, sevFilter]);

  const handleDownload = async () => {
    if (!scanId || downloading) return;
    setDownloadError(null);
    setDownloading(true);
    try {
      const res = await apiFetch(`/api/report/download?scan_id=${encodeURIComponent(scanId)}`);
      if (!res.ok) {
        let msg = `Download failed (${res.status})`;
        try {
          const errData = await res.json();
          if (errData?.error) msg = errData.error;
        } catch {
          // ignore non-JSON body
        }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `VerifyFix_Audit_Report_${scanId}.docx`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Report download failed');
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="w-full h-full flex flex-col bg-[#090B0E]">
      <div className="flex items-center justify-between px-4 py-2 bg-[#0F1218] border-b border-[#1F2633] shrink-0">
        <div className="flex items-center gap-1.5">
          {['all', 'critical', 'high'].map((lvl) => (
            <button
              key={lvl}
              onClick={() => setSevFilter(lvl)}
              className={`px-2.5 py-1 rounded text-[11px] font-medium capitalize transition-colors ${
                sevFilter === lvl
                  ? 'bg-[#1A202C] text-[#E6EAF2] border border-[#2E3748]'
                  : 'text-[#8B95A7] hover:text-[#E6EAF2] border border-transparent'
              }`}
            >
              {lvl === 'all' ? `All (${findings.length})` : lvl}
            </button>
          ))}
        </div>

        <button
          onClick={handleDownload}
          disabled={!isComplete || !scanId || downloading}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
            isComplete && !downloading
              ? 'bg-blue-600 hover:bg-blue-500 text-white'
              : 'bg-[#141821] text-[#586377] border border-[#1F2633] cursor-not-allowed'
          }`}
        >
          <Download size={13} />
          {downloading ? 'Exporting...' : 'Export .docx Report'}
        </button>
      </div>

      {downloadError && (
        <div className="flex items-center gap-2 px-4 py-2 bg-rose-500/10 border-b border-rose-500/20 text-xs text-rose-400">
          <AlertCircle size={13} />
          <span>{downloadError}</span>
        </div>
      )}

      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {filteredFindings.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-[#586377] gap-2">
            <ShieldCheck className="w-8 h-8 opacity-40" />
            <p className="text-xs">
              {findings.length === 0
                ? 'No confirmed vulnerabilities recorded for this run.'
                : 'No findings match the selected severity filter.'}
            </p>
          </div>
        ) : (
          filteredFindings.map((finding, idx) => (
            <article key={idx} className="bg-[#0F1218] rounded-xl border border-[#1F2633] hover:border-[#2E3748] transition-colors p-4 space-y-3">
              <div className="flex items-start justify-between gap-3 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-2 py-0.5 rounded bg-[#141821] border border-[#2E3748] text-rose-300 text-[11px] font-mono">
                    {finding.cwe_id}
                  </span>
                  {finding.language && (
                    <span className="px-1.5 py-0.5 rounded bg-sky-500/10 border border-sky-500/25 text-sky-300 text-[10px] font-mono uppercase">
                      {finding.language}
                    </span>
                  )}
                  {finding.severity && (
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase tracking-wide ${severityStyle(finding.severity)}`}>
                      {finding.severity}
                    </span>
                  )}
                  {Array.isArray(finding.mocked_modules) && finding.mocked_modules.length > 0 && (
                    <span
                      title={`Executed with targeted non-security stubs: ${finding.mocked_modules.join(', ')}`}
                      className="px-1.5 py-0.5 rounded border bg-amber-500/10 border-amber-500/25 text-amber-300 text-[10px] font-mono"
                    >
                      Mocked: {finding.mocked_modules.join(', ')}
                    </span>
                  )}
                  <h3 className="text-[13.5px] text-[#E6EAF2] font-semibold">{finding.vulnerability_name}</h3>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-[11px] text-[#8B95A7] font-mono">
                    {finding.file_path}
                    {finding.line_range ? `:${finding.line_range}` : ''}
                  </span>
                  {onViewInCode && finding.file_path && (
                    <button
                      onClick={() => onViewInCode(finding)}
                      className="flex items-center gap-1 px-2 py-1 rounded text-[11px] text-[#8B95A7] hover:text-[#E6EAF2] bg-[#141821] border border-[#1F2633] hover:border-[#2E3748] transition-colors"
                    >
                      <FileCode size={12} />
                      Inspect
                    </button>
                  )}
                </div>
              </div>

              <p className="text-[12.5px] text-[#9AA5B8] leading-relaxed">
                <span className="font-medium text-[#E6EAF2]">Root cause:</span> {finding.root_cause}
              </p>

              {finding.execution_proof && (
                <div className="bg-rose-500/[0.06] rounded-lg border border-rose-500/20 p-3 overflow-x-auto">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-rose-400 font-semibold mb-1">
                    Sandbox Exploit Proof
                  </div>
                  <pre className="text-[11.5px] font-mono text-rose-200/90 whitespace-pre-wrap m-0">
                    <code>{finding.execution_proof}</code>
                  </pre>
                </div>
              )}

              {finding.patch_diff && <DiffBlock diff={finding.patch_diff} />}

              {finding.defense_in_depth && finding.defense_in_depth.length > 0 && (
                <div className="pt-1 border-t border-[#1F2633]">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-[#586377] font-semibold mt-2 mb-1.5">
                    Defense in Depth
                  </div>
                  <ul className="space-y-1">
                    {finding.defense_in_depth.map((tip, tipIdx) => (
                      <li key={tipIdx} className="flex items-start gap-2 text-[12px] text-[#8B95A7]">
                        <CheckCircle2 size={13} className="text-emerald-500 mt-0.5 shrink-0" />
                        <span>{tip}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </article>
          ))
        )}
      </div>
    </div>
  );
}
