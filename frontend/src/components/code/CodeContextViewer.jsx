import { useState, useMemo, useRef } from 'react';
import { FileCode, FolderTree, GitBranch, ChevronRight, ChevronDown, AlertTriangle, Eye } from 'lucide-react';

export default function CodeContextViewer({
  fullFiles,
  dependencyFiles,
  fileTree,
  contextSummary,
  findings,
  isScanning,
  selectedFilePath,
  onSelectFile,
}) {
  const [internalSelectedFile, setInternalSelectedFile] = useState(null);
  const [showTree, setShowTree] = useState(true);
  const [showRepoTree, setShowRepoTree] = useState(false);
  const codeRef = useRef(null);

  const selectedFile = selectedFilePath ?? internalSelectedFile;
  const setSelectedFile = (path) => {
    setInternalSelectedFile(path);
    onSelectFile?.(path);
  };

  const allFiles = useMemo(() => {
    const files = [];
    for (const [path, content] of Object.entries(fullFiles || {})) {
      files.push({ path, type: 'changed', content });
    }
    for (const [path, content] of Object.entries(dependencyFiles || {})) {
      files.push({ path, type: 'dependency', content });
    }
    return files.sort((a, b) => a.path.localeCompare(b.path));
  }, [fullFiles, dependencyFiles]);

  const activeFilePath = selectedFile ?? (allFiles.length > 0 ? allFiles[0].path : null);
  const activeFile = useMemo(
    () => allFiles.find((f) => f.path === activeFilePath),
    [allFiles, activeFilePath]
  );

  const activeFindings = useMemo(
    () => findings.filter((f) => f.file_path && activeFile?.path.endsWith(f.file_path)),
    [findings, activeFile]
  );

  const vulnLines = useMemo(() => {
    const lines = new Set();
    for (const f of activeFindings) {
      if (f.line_range) {
        const parts = f.line_range.split('-');
        const start = parseInt(parts[0], 10);
        const end = parseInt(parts[1] || parts[0], 10);
        if (!isNaN(start) && !isNaN(end)) {
          for (let i = start; i <= end; i++) lines.add(i);
        }
      }
    }
    return lines;
  }, [activeFindings]);

  if (allFiles.length === 0) {
    return (
      <div className="w-full h-full flex flex-col items-center justify-center bg-[#090B0E] text-[#586377] gap-2 p-8">
        <FileCode className="w-9 h-9 opacity-35" />
        <p className="text-xs font-medium text-[#8B95A7]">
          {isScanning ? 'Waiting for GitHub Ingest to stage source context...' : 'No repository source context loaded'}
        </p>
        {!isScanning && (
          <p className="text-[11px] text-[#586377]">
            Link a GitHub PAT in Settings to inspect full changed files and resolved imports.
          </p>
        )}
      </div>
    );
  }

  const changedFiles = allFiles.filter((f) => f.type === 'changed');
  const depFiles = allFiles.filter((f) => f.type === 'dependency');
  const lineCount = activeFile ? activeFile.content.split('\n').length : 0;

  return (
    <div className="w-full h-full flex bg-[#090B0E] overflow-hidden">
      <aside className="w-60 shrink-0 border-r border-[#1F2633] flex flex-col bg-[#0C0F14]">
        {contextSummary && (
          <div className="px-3 py-2 border-b border-[#1F2633] text-[10.5px] text-[#8B95A7] leading-relaxed">
            {contextSummary.split('\n')[0]}
          </div>
        )}

        <button
          onClick={() => setShowTree(!showTree)}
          className="flex items-center gap-1.5 px-3 py-2 text-[11px] font-medium text-[#8B95A7] hover:text-[#E6EAF2] border-b border-[#1F2633] transition-colors"
        >
          {showTree ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
          <FolderTree size={12} />
          <span>Context Files ({allFiles.length})</span>
        </button>

        {showTree && (
          <div className="flex-1 overflow-y-auto">
            {changedFiles.length > 0 && (
              <div>
                <div className="px-3 py-1.5 text-[9.5px] font-mono uppercase tracking-wider text-amber-400/80 flex items-center gap-1.5 bg-amber-500/[0.04]">
                  <GitBranch size={10} />
                  Changed ({changedFiles.length})
                </div>
                {changedFiles.map((file) => (
                  <FileListItem
                    key={file.path}
                    file={file}
                    isActive={activeFilePath === file.path}
                    hasVuln={findings.some((f) => f.file_path && file.path.endsWith(f.file_path))}
                    onClick={() => setSelectedFile(file.path)}
                  />
                ))}
              </div>
            )}

            {depFiles.length > 0 && (
              <div>
                <div className="px-3 py-1.5 text-[9.5px] font-mono uppercase tracking-wider text-sky-400/80 flex items-center gap-1.5 bg-sky-500/[0.04]">
                  <Eye size={10} />
                  Dependencies ({depFiles.length})
                </div>
                {depFiles.map((file) => (
                  <FileListItem
                    key={file.path}
                    file={file}
                    isActive={activeFilePath === file.path}
                    hasVuln={false}
                    onClick={() => setSelectedFile(file.path)}
                  />
                ))}
              </div>
            )}

            {fileTree && (
              <div className="border-t border-[#1F2633] mt-1">
                <button
                  onClick={() => setShowRepoTree(!showRepoTree)}
                  className="w-full flex items-center gap-1.5 px-3 py-2 text-[10px] font-mono uppercase tracking-wider text-[#586377] hover:text-[#8B95A7]"
                >
                  {showRepoTree ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                  <span>Repository Tree</span>
                </button>
                {showRepoTree && (
                  <pre className="px-3 pb-3 text-[10px] font-mono text-[#6B768B] overflow-x-auto whitespace-pre">
                    {fileTree}
                  </pre>
                )}
              </div>
            )}
          </div>
        )}
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        {activeFile && (
          <div className="flex items-center justify-between px-4 py-2 border-b border-[#1F2633] bg-[#0F1218] shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <FileCode size={13} className="text-[#586377] shrink-0" />
              <span className="text-xs font-mono text-[#E6EAF2] truncate">{activeFile.path}</span>
              <span
                className={`px-1.5 py-px rounded text-[9.5px] font-mono uppercase tracking-wide border ${
                  activeFile.type === 'changed'
                    ? 'bg-amber-500/10 text-amber-300 border-amber-500/25'
                    : 'bg-sky-500/10 text-sky-300 border-sky-500/25'
                }`}
              >
                {activeFile.type}
              </span>
              <span className="text-[10.5px] font-mono text-[#586377] tabular-nums">{lineCount} lines</span>
            </div>

            {activeFindings.length > 0 && (
              <div className="flex items-center gap-1.5 text-rose-400 text-[11px] font-medium shrink-0">
                <AlertTriangle size={12} />
                <span>
                  {activeFindings.length} {activeFindings.length === 1 ? 'vulnerability' : 'vulnerabilities'} found
                </span>
              </div>
            )}
          </div>
        )}

        {activeFindings.length > 0 && (
          <div className="px-4 py-1.5 border-b border-[#1F2633] bg-rose-500/[0.04] flex gap-2 flex-wrap shrink-0">
            {activeFindings.map((finding, idx) => (
              <div key={idx} className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-rose-500/10 border border-rose-500/25 text-[10.5px]">
                <span className="font-mono text-rose-300">{finding.cwe_id}</span>
                <span className="text-rose-200/80">{finding.vulnerability_name}</span>
                {finding.line_range && <span className="font-mono text-rose-400/70">L{finding.line_range}</span>}
              </div>
            ))}
          </div>
        )}

        <div className="flex-1 overflow-auto">
          {activeFile ? (
            <pre ref={codeRef} className="text-[12px] font-mono leading-[1.6] py-2 m-0">
              {activeFile.content.split('\n').map((line, idx) => {
                const lineNum = idx + 1;
                const isVuln = vulnLines.has(lineNum);
                return (
                  <div
                    key={lineNum}
                    className={`flex ${
                      isVuln
                        ? 'bg-rose-500/10 border-l-2 border-rose-500'
                        : 'border-l-2 border-transparent hover:bg-white/[0.02]'
                    }`}
                  >
                    <span
                      className={`inline-block w-12 text-right pr-4 select-none shrink-0 tabular-nums ${
                        isVuln ? 'text-rose-400' : 'text-[#485266]'
                      }`}
                    >
                      {lineNum}
                    </span>
                    <span className={`flex-1 px-2 whitespace-pre ${isVuln ? 'text-rose-100' : 'text-[#C6CEDC]'}`}>
                      {line || ' '}
                    </span>
                  </div>
                );
              })}
            </pre>
          ) : (
            <div className="h-full flex items-center justify-center text-[#586377] text-xs">
              Select a file from the explorer to inspect source code.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function FileListItem({ file, isActive, hasVuln, onClick }) {
  const basename = file.path.split('/').pop() || file.path;
  const dirname = file.path.split('/').slice(0, -1).join('/');

  return (
    <button
      onClick={onClick}
      className={`w-full text-left px-3 py-1.5 flex items-center gap-2 text-[11.5px] transition-colors border-l-2 ${
        isActive
          ? 'bg-[#141821] border-blue-500 text-[#E6EAF2]'
          : 'border-transparent text-[#8B95A7] hover:bg-white/[0.03] hover:text-[#E6EAF2]'
      }`}
    >
      <FileCode size={12} className="shrink-0 opacity-55" />
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5">
          <span className="font-medium truncate">{basename}</span>
          {hasVuln && <span className="w-1.5 h-1.5 rounded-full bg-rose-400 shrink-0" />}
        </div>
        {dirname && <div className="text-[9.5px] text-[#586377] font-mono truncate">{dirname}/</div>}
      </div>
    </button>
  );
}
