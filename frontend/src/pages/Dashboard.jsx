import { useCallback, useEffect, useState } from 'react';
import DagVisualizer from '@/components/dag/DagVisualizer';
import TerminalView from '@/components/terminal/TerminalView';
import FindingsDrawer from '@/components/findings/FindingsDrawer';
import CodeContextViewer from '@/components/code/CodeContextViewer';
import AuthModal from '@/components/auth/AuthModal';
import SettingsModal from '@/components/auth/SettingsModal';
import { useScanStream } from '@/hooks/useScanStream';
import { useAuth } from '@/hooks/useAuth';
import { apiFetch } from '@/lib/api';
import {
  ShieldCheck,
  Play,
  TerminalSquare,
  AlertCircle,
  FileCode,
  KeyRound,
  LogOut,
  Plus,
  History,
  GitBranch,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
} from 'lucide-react';

export default function Dashboard() {
  const {
    user,
    github,
    isLoading: authLoading,
    authError,
    login,
    register,
    demoLogin,
    logout,
    linkGithubPat,
    unlinkGithubPat,
  } = useAuth();

  const {
    isScanning,
    isLoadingSaved,
    nodeStates,
    logs,
    metrics,
    findings,
    error,
    startScan,
    loadScan,
    resetScan,
    scanId,
    activeRepo,
    activeBranch,
    fullFiles,
    dependencyFiles,
    fileTree,
    contextSummary,
  } = useScanStream();

  const [activeTab, setActiveTab] = useState('terminal');
  const [repoUrl, setRepoUrl] = useState('');
  const [branchName, setBranchName] = useState('main');
  const [githubPat, setGithubPat] = useState('');
  const [isDemo, setIsDemo] = useState(true);
  const [showSettings, setShowSettings] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [selectedCodeFile, setSelectedCodeFile] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const fetchScanHistory = useCallback(async () => {
    if (!user) return;
    setLoadingHistory(true);
    try {
      const res = await apiFetch('/api/scan/list');
      if (res.ok) {
        const data = await res.json();
        const items = Object.entries(data.scans || {}).map(([id, meta]) => ({ id, ...meta }));
        items.sort((a, b) => (b.started_at || '').localeCompare(a.started_at || ''));
        setRecentScans(items);
      }
    } catch {
      // silent background refresh
    } finally {
      setLoadingHistory(false);
    }
  }, [user]);

  useEffect(() => {
    if (!user) return;
    let cancelled = false;
    (async () => {
      try {
        const res = await apiFetch('/api/scan/list');
        if (!cancelled && res.ok) {
          const data = await res.json();
          const items = Object.entries(data.scans || {}).map(([id, meta]) => ({ id, ...meta }));
          items.sort((a, b) => (b.started_at || '').localeCompare(a.started_at || ''));
          setRecentScans(items);
        }
      } catch {
        // silent background refresh
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [user, scanId, isScanning]);

  const handleStartScan = () => {
    setSelectedCodeFile(null);
    setActiveTab('terminal');
    if (isDemo || !repoUrl.trim()) {
      startScan('', '', '', true);
    } else {
      startScan(repoUrl, branchName || 'main', githubPat, false);
    }
  };

  const handleViewInCode = (finding) => {
    const allPaths = [...Object.keys(fullFiles), ...Object.keys(dependencyFiles)];
    const matched = allPaths.find((p) => p === finding.file_path || p.endsWith(finding.file_path));
    if (matched) setSelectedCodeFile(matched);
    setActiveTab('code');
  };

  const handleSelectSavedScan = async (id) => {
    setSelectedCodeFile(null);
    await loadScan(id);
    setActiveTab('findings');
  };

  const isComplete = nodeStates['node_complete'] === 'completed';
  const contextFileCount = Object.keys(fullFiles).length + Object.keys(dependencyFiles).length;
  const userInitial = (user?.name || user?.email || 'U').charAt(0).toUpperCase();

  return (
    <div className="w-screen h-screen flex bg-[#090B0E] text-[#E6EAF2] overflow-hidden font-sans">
      {sidebarOpen && (
        <aside className="w-64 shrink-0 border-r border-[#1F2633] bg-[#0C0F14] flex flex-col">
          <div className="h-14 px-4 border-b border-[#1F2633] flex items-center justify-between shrink-0">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-md bg-blue-500/10 border border-blue-500/30 flex items-center justify-center">
                <ShieldCheck className="w-4 h-4 text-blue-400" />
              </div>
              <div className="leading-none">
                <div className="text-[14px] font-semibold tracking-tight text-[#E6EAF2]">VerifyFix</div>
                <div className="text-[9px] font-mono tracking-[0.15em] text-[#586377] uppercase mt-0.5">
                  Security Engine
                </div>
              </div>
            </div>
            <button
              onClick={() => setSidebarOpen(false)}
              title="Collapse sidebar"
              className="text-[#586377] hover:text-[#E6EAF2] transition-colors"
            >
              <PanelLeftClose size={15} />
            </button>
          </div>

          <div className="p-3 border-b border-[#1F2633] shrink-0">
            <button
              onClick={() => { resetScan(); setSelectedCodeFile(null); setActiveTab('terminal'); }}
              disabled={isScanning}
              className="w-full py-2 px-3 rounded-lg bg-[#141821] hover:bg-[#1A202C] border border-[#1F2633] hover:border-[#2E3748] text-xs font-medium text-[#E6EAF2] flex items-center justify-center gap-1.5 transition-colors disabled:opacity-40"
            >
              <Plus size={13} />
              <span>New Verification</span>
            </button>
          </div>

          <div className="flex-1 overflow-y-auto px-2 py-3">
            <div className="flex items-center justify-between px-2 mb-2">
              <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-[#586377]">
                <History size={11} />
                <span>Recent Audits</span>
              </div>
              <button
                onClick={fetchScanHistory}
                title="Refresh history"
                className="text-[#586377] hover:text-[#8B95A7] transition-colors"
              >
                <RefreshCw size={11} className={loadingHistory ? 'animate-spin' : ''} />
              </button>
            </div>

            {recentScans.length === 0 ? (
              <div className="px-2 py-6 text-center text-[11px] text-[#586377]">
                No saved scans yet.
              </div>
            ) : (
              <div className="space-y-1">
                {recentScans.map((item) => {
                  const isActive = scanId === item.id;
                  const statusDot = item.status === 'failed'
                    ? 'bg-rose-400'
                    : item.completed
                    ? 'bg-emerald-400'
                    : 'bg-sky-400 animate-pulse';
                  return (
                    <button
                      key={item.id}
                      onClick={() => handleSelectSavedScan(item.id)}
                      className={`w-full text-left px-2.5 py-2 rounded-lg transition-colors border ${
                        isActive
                          ? 'bg-[#141821] border-[#2E3748] text-[#E6EAF2]'
                          : 'border-transparent hover:bg-white/[0.03] text-[#8B95A7]'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${statusDot}`} />
                        <span className="text-[11.5px] font-medium truncate">{item.repo}</span>
                      </div>
                      <div className="flex items-center justify-between mt-1 pl-3.5 text-[10px] font-mono text-[#586377]">
                        <span className="flex items-center gap-1 truncate">
                          <GitBranch size={9} />
                          {item.branch || 'main'}
                        </span>
                        <span>{item.completed ? 'Done' : item.execution_step}</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {user && (
            <div className="p-3 border-t border-[#1F2633] space-y-2 shrink-0">
              <button
                onClick={() => setShowSettings(true)}
                className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-md border text-[11px] transition-colors ${
                  github.connected
                    ? 'bg-emerald-500/[0.08] border-emerald-500/25 text-emerald-300 hover:bg-emerald-500/15'
                    : 'bg-[#141821] border-[#1F2633] text-[#8B95A7] hover:text-[#E6EAF2] hover:border-[#2E3748]'
                }`}
              >
                <span className="flex items-center gap-1.5">
                  <KeyRound size={12} />
                  {github.connected ? 'GitHub Linked' : 'Link GitHub PAT'}
                </span>
                {github.connected && (
                  <code className="font-mono text-[9.5px] text-emerald-200/80">{github.masked_token}</code>
                )}
              </button>

              <div className="flex items-center justify-between gap-2 px-1">
                <div className="flex items-center gap-2 min-w-0">
                  <div className="w-7 h-7 rounded-full bg-blue-500/15 border border-blue-500/30 text-blue-300 text-xs font-semibold flex items-center justify-center shrink-0">
                    {userInitial}
                  </div>
                  <div className="min-w-0 leading-tight">
                    <div className="text-[11.5px] font-medium text-[#E6EAF2] truncate">{user.name}</div>
                    <div className="text-[10px] text-[#586377] truncate">{user.email || 'Workspace'}</div>
                  </div>
                </div>
                <button
                  onClick={logout}
                  title="Sign out"
                  className="p-1.5 rounded-md text-[#586377] hover:text-rose-400 hover:bg-rose-500/10 transition-colors shrink-0"
                >
                  <LogOut size={14} />
                </button>
              </div>
            </div>
          )}
        </aside>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-[#1F2633] bg-[#0F1218] flex items-center justify-between gap-3 px-4 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            {!sidebarOpen && (
              <button
                onClick={() => setSidebarOpen(true)}
                title="Expand sidebar"
                className="p-1.5 rounded-md text-[#8B95A7] hover:text-[#E6EAF2] hover:bg-[#1A202C] transition-colors"
              >
                <PanelLeftOpen size={15} />
              </button>
            )}

            <div className="flex p-0.5 rounded-lg bg-[#090B0E] border border-[#1F2633] shrink-0">
              <button
                type="button"
                disabled={isScanning}
                onClick={() => setIsDemo(true)}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors ${
                  isDemo ? 'bg-[#1A202C] text-[#E6EAF2]' : 'text-[#8B95A7] hover:text-[#E6EAF2]'
                }`}
              >
                Demo
              </button>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => setIsDemo(false)}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors ${
                  !isDemo ? 'bg-[#1A202C] text-[#E6EAF2]' : 'text-[#8B95A7] hover:text-[#E6EAF2]'
                }`}
              >
                GitHub
              </button>
            </div>

            {!isDemo ? (
              <div className="flex items-center gap-2 min-w-0">
                <input
                  type="text"
                  placeholder="owner/repo or GitHub URL"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  disabled={isScanning}
                  className="bg-[#090B0E] border border-[#1F2633] rounded-lg px-3 py-1.5 text-xs text-[#E6EAF2] placeholder:text-[#586377] w-60 focus:outline-none focus:border-blue-500/70 disabled:opacity-50"
                />
                <input
                  type="text"
                  placeholder="branch"
                  value={branchName}
                  onChange={(e) => setBranchName(e.target.value)}
                  disabled={isScanning}
                  className="bg-[#090B0E] border border-[#1F2633] rounded-lg px-2.5 py-1.5 text-xs font-mono text-[#E6EAF2] placeholder:text-[#586377] w-28 focus:outline-none focus:border-blue-500/70 disabled:opacity-50"
                />
                <input
                  type="password"
                  placeholder={github.connected ? `PAT (${github.masked_token})` : 'PAT (optional)'}
                  value={githubPat}
                  onChange={(e) => setGithubPat(e.target.value)}
                  disabled={isScanning}
                  className="bg-[#090B0E] border border-[#1F2633] rounded-lg px-2.5 py-1.5 text-xs font-mono text-[#E6EAF2] placeholder:text-[#586377] w-36 focus:outline-none focus:border-blue-500/70 disabled:opacity-50"
                />
              </div>
            ) : (
              <div className="flex items-center gap-2 text-xs text-[#8B95A7] font-mono truncate">
                <span className="px-2 py-1 rounded-md bg-[#090B0E] border border-[#1F2633] text-[#C6CEDC]">
                  verifyfix-demo/vulnerable-flask-auth
                </span>
                <span className="text-[#586377]">@main</span>
              </div>
            )}
          </div>

          <button
            onClick={handleStartScan}
            disabled={isScanning || !user}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold shrink-0 transition-colors ${
              isScanning || !user
                ? 'bg-[#141821] text-[#586377] border border-[#1F2633] cursor-not-allowed'
                : 'bg-blue-600 hover:bg-blue-500 text-white'
            }`}
          >
            <Play size={13} fill={isScanning ? 'none' : 'currentColor'} />
            <span>{isScanning ? 'Verifying...' : 'Run Audit'}</span>
          </button>
        </header>

        <div className="grid grid-cols-4 gap-3 px-4 py-2.5 border-b border-[#1F2633] bg-[#0B0E13] shrink-0">
          <KpiCard label="Candidates" value={metrics.candidates} dot="bg-slate-400" />
          <KpiCard label="Pruned (Safe)" value={metrics.pruned} dot="bg-emerald-400" valueClass="text-emerald-300" />
          <KpiCard label="Confirmed Exploits" value={metrics.confirmed} dot="bg-rose-400" valueClass="text-rose-300" />
          <KpiCard
            label="Self-Healing Retries"
            value={`${metrics.retries}/5`}
            dot="bg-amber-400"
            valueClass={metrics.retries > 0 ? 'text-amber-300' : 'text-[#E6EAF2]'}
            meta={activeRepo ? `${activeRepo}@${activeBranch || 'main'}` : undefined}
          />
        </div>

        {error && (
          <div className="bg-rose-500/10 border-b border-rose-500/25 text-rose-300 px-4 py-2 text-xs flex items-center gap-2 shrink-0">
            <AlertCircle size={14} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex-1 flex flex-col min-h-0">
          <div className="h-[48%] w-full p-3 shrink-0 border-b border-[#1F2633] bg-[#090B0E]">
            <DagVisualizer nodeStates={nodeStates} retryCount={metrics.retries} />
          </div>

          <div className="h-[52%] w-full flex flex-col bg-[#090B0E] min-h-0">
            <div className="flex items-center justify-between px-4 border-b border-[#1F2633] bg-[#0F1218] shrink-0">
              <div className="flex">
                <TabButton
                  active={activeTab === 'terminal'}
                  onClick={() => setActiveTab('terminal')}
                  icon={<TerminalSquare size={14} />}
                  label="Execution Log"
                  count={logs.length > 0 ? logs.length : undefined}
                />
                <TabButton
                  active={activeTab === 'code'}
                  onClick={() => setActiveTab('code')}
                  icon={<FileCode size={14} />}
                  label="Code Context"
                  count={contextFileCount > 0 ? contextFileCount : undefined}
                />
                <TabButton
                  active={activeTab === 'findings'}
                  onClick={() => setActiveTab('findings')}
                  icon={<ShieldCheck size={14} />}
                  label="Findings & Report"
                  count={findings.length > 0 ? findings.length : undefined}
                  countTone={findings.length > 0 ? 'danger' : 'neutral'}
                />
              </div>

              {isLoadingSaved && (
                <span className="text-[11px] font-mono text-sky-400">Loading saved audit...</span>
              )}
            </div>

            <div className="flex-1 min-h-0 relative">
              <div className={`absolute inset-0 ${activeTab === 'terminal' ? 'block' : 'hidden'}`}>
                <TerminalView logs={logs} />
              </div>
              <div className={`absolute inset-0 ${activeTab === 'code' ? 'block' : 'hidden'}`}>
                <CodeContextViewer
                  fullFiles={fullFiles}
                  dependencyFiles={dependencyFiles}
                  fileTree={fileTree}
                  contextSummary={contextSummary}
                  findings={findings}
                  isScanning={isScanning}
                  selectedFilePath={selectedCodeFile}
                  onSelectFile={setSelectedCodeFile}
                />
              </div>
              <div className={`absolute inset-0 ${activeTab === 'findings' ? 'block' : 'hidden'}`}>
                <FindingsDrawer
                  findings={findings}
                  metrics={metrics}
                  scanId={scanId}
                  isComplete={isComplete}
                  onViewInCode={handleViewInCode}
                />
              </div>
            </div>
          </div>
        </div>
      </div>

      {!authLoading && !user && (
        <AuthModal
          onLogin={login}
          onRegister={register}
          onDemoLogin={demoLogin}
          externalError={authError}
        />
      )}

      {showSettings && user && (
        <SettingsModal
          github={github}
          onClose={() => setShowSettings(false)}
          onLinkPat={linkGithubPat}
          onUnlinkPat={unlinkGithubPat}
        />
      )}
    </div>
  );
}

function KpiCard({ label, value, dot, valueClass = 'text-[#E6EAF2]', meta }) {
  return (
    <div className="rounded-lg bg-[#0F1218] border border-[#1F2633] px-3.5 py-2 flex items-center justify-between gap-2 min-w-0">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dot}`} />
          <span className="text-[10.5px] font-medium uppercase tracking-wider text-[#586377] truncate">
            {label}
          </span>
        </div>
        {meta && (
          <div className="text-[10px] font-mono text-[#6B768B] truncate mt-0.5 pl-3">{meta}</div>
        )}
      </div>
      <span className={`text-lg font-mono font-semibold tabular-nums shrink-0 ${valueClass}`}>
        {value}
      </span>
    </div>
  );
}

function TabButton({ active, onClick, icon, label, count, countTone = 'neutral' }) {
  return (
    <button
      onClick={onClick}
      className={`flex items-center gap-1.5 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors ${
        active
          ? 'border-blue-500 text-[#E6EAF2]'
          : 'border-transparent text-[#8B95A7] hover:text-[#E6EAF2]'
      }`}
    >
      {icon}
      <span>{label}</span>
      {count !== undefined && (
        <span
          className={`ml-0.5 px-1.5 py-px rounded text-[10px] font-mono tabular-nums ${
            countTone === 'danger'
              ? 'bg-rose-500/15 text-rose-300 border border-rose-500/25'
              : 'bg-[#1A202C] text-[#8B95A7]'
          }`}
        >
          {count}
        </span>
      )}
    </button>
  );
}
