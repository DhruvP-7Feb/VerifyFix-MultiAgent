import { useState } from 'react';
import { X, KeyRound, CheckCircle2, Trash2, AlertCircle, Lock } from 'lucide-react';

export default function SettingsModal({ github, onClose, onLinkPat, onUnlinkPat }) {
  const [token, setToken] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);

  const handleSave = async (e) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setSaving(true);
    try {
      const result = await onLinkPat(token.trim());
      setToken('');
      setSuccess(
        result.github_login
          ? `Linked @${result.github_login} (${result.masked_token}).`
          : `Saved encrypted PAT (${result.masked_token}).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save PAT');
    } finally {
      setSaving(false);
    }
  };

  const handleUnlink = async () => {
    setError(null);
    setSuccess(null);
    setSaving(true);
    try {
      await onUnlinkPat();
      setSuccess('Saved GitHub token removed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unlink PAT');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[#0F1218] border border-[#1F2633] rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.65)] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-[#1F2633]">
          <div className="flex items-center gap-2.5 text-[#E6EAF2] font-semibold text-sm">
            <KeyRound size={15} className="text-blue-400" />
            <span>GitHub Credentials</span>
          </div>
          <button onClick={onClose} className="text-[#586377] hover:text-[#E6EAF2] transition-colors">
            <X size={16} />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="flex items-start gap-2.5 p-3 rounded-lg bg-[#090B0E] border border-[#1F2633] text-[11.5px] text-[#8B95A7] leading-relaxed">
            <Lock size={14} className="text-emerald-400 shrink-0 mt-0.5" />
            <span>
              Tokens are encrypted with Fernet before storage in PostgreSQL and are never returned
              in API payloads or written to LangGraph checkpoints.
            </span>
          </div>

          {github.connected ? (
            <div className="flex items-center justify-between bg-emerald-500/[0.08] border border-emerald-500/25 rounded-lg px-3.5 py-2.5">
              <div className="flex items-center gap-2 text-xs text-emerald-300">
                <CheckCircle2 size={14} />
                <span>
                  Active ({github.auth_method?.toUpperCase() || 'PAT'}):{' '}
                  <code className="font-mono text-emerald-200">{github.masked_token}</code>
                </span>
              </div>
              <button
                type="button"
                disabled={saving}
                onClick={handleUnlink}
                className="text-[11px] text-rose-400 hover:text-rose-300 flex items-center gap-1"
              >
                <Trash2 size={12} />
                Remove
              </button>
            </div>
          ) : (
            <div className="text-xs text-[#586377] bg-[#090B0E] border border-[#1F2633] rounded-lg px-3.5 py-2.5">
              No saved GitHub token linked.
            </div>
          )}

          {error && (
            <div className="flex items-center gap-2 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-lg px-3 py-2">
              <AlertCircle size={14} className="shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="flex items-center gap-2 text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg px-3 py-2">
              <CheckCircle2 size={14} className="shrink-0" />
              <span>{success}</span>
            </div>
          )}

          <form onSubmit={handleSave} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-[#8B95A7]">
                {github.connected ? 'Replace Personal Access Token' : 'Link Personal Access Token'}
              </label>
              <input
                type="password"
                required
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="ghp_... or github_pat_..."
                className="w-full bg-[#090B0E] border border-[#1F2633] rounded-lg px-3 py-2 text-xs font-mono text-[#E6EAF2] placeholder:text-[#485266] focus:outline-none focus:border-blue-500/70 focus:ring-1 focus:ring-blue-500/25"
              />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-1.5 rounded-lg text-xs text-[#8B95A7] hover:text-[#E6EAF2] border border-[#1F2633] hover:border-[#2E3748] transition-colors"
              >
                Close
              </button>
              <button
                type="submit"
                disabled={saving || token.trim().length < 10}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50 transition-colors"
              >
                {saving ? 'Saving...' : 'Save Encrypted PAT'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
