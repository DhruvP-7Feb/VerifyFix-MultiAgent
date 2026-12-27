import { useState } from 'react';
import { ShieldCheck, Lock, Mail, User, AlertCircle, ArrowRight, Sparkles } from 'lucide-react';

function GitHubIcon({ size = 13 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
    </svg>
  );
}

export default function AuthModal({ onLogin, onRegister, onDemoLogin, externalError }) {
  const [mode, setMode] = useState('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const displayedError = error || externalError;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await onLogin(email, password);
      } else {
        await onRegister(name, email, password);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDemo = async () => {
    setError(null);
    setSubmitting(true);
    try {
      await onDemoLogin();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo login failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-[#090B0E] bg-grid-subtle flex items-center justify-center p-4">
      <div className="w-full max-w-[400px] bg-[#0F1218] border border-[#1F2633] rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.65)] overflow-hidden">
        <div className="px-7 pt-7 pb-5 border-b border-[#1F2633]">
          <div className="flex items-center gap-2.5 mb-3">
            <div className="w-9 h-9 rounded-lg bg-blue-500/10 border border-blue-500/30 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <div className="text-[15px] font-semibold tracking-tight text-[#E6EAF2] leading-none">
                VerifyFix
              </div>
              <div className="text-[9.5px] font-mono tracking-[0.16em] text-[#586377] uppercase mt-1">
                Security Engine
              </div>
            </div>
          </div>
          <h2 className="text-lg font-semibold text-[#E6EAF2] tracking-tight">
            {mode === 'login' ? 'Sign in to your workspace' : 'Create your workspace account'}
          </h2>
          <p className="text-xs text-[#8B95A7] mt-1">
            Automated exploit verification with isolated Python &amp; Node.js sandboxes.
          </p>
        </div>

        <div className="px-7 pt-4">
          <div className="grid grid-cols-2 p-1 rounded-lg bg-[#090B0E] border border-[#1F2633]">
            <button
              type="button"
              onClick={() => { setMode('login'); setError(null); }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'login' ? 'bg-[#1A202C] text-[#E6EAF2]' : 'text-[#8B95A7] hover:text-[#E6EAF2]'
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError(null); }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'register' ? 'bg-[#1A202C] text-[#E6EAF2]' : 'text-[#8B95A7] hover:text-[#E6EAF2]'
              }`}
            >
              Create account
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="px-7 pt-4 pb-7 space-y-3.5">
          {displayedError && (
            <div className="flex items-center gap-2 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-lg px-3 py-2">
              <AlertCircle size={14} className="shrink-0" />
              <span>{displayedError}</span>
            </div>
          )}

          {mode === 'register' && (
            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-[#8B95A7]">Full name</label>
              <div className="relative">
                <User size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#586377]" />
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Mercer"
                  className="w-full bg-[#090B0E] border border-[#1F2633] rounded-lg pl-9 pr-3 py-2 text-xs text-[#E6EAF2] placeholder:text-[#485266] focus:outline-none focus:border-blue-500/70 focus:ring-1 focus:ring-blue-500/25"
                />
              </div>
            </div>
          )}

          <div className="space-y-1">
            <label className="block text-[11px] font-medium text-[#8B95A7]">Email address</label>
            <div className="relative">
              <Mail size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#586377]" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full bg-[#090B0E] border border-[#1F2633] rounded-lg pl-9 pr-3 py-2 text-xs text-[#E6EAF2] placeholder:text-[#485266] focus:outline-none focus:border-blue-500/70 focus:ring-1 focus:ring-blue-500/25"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="block text-[11px] font-medium text-[#8B95A7]">Password</label>
            <div className="relative">
              <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#586377]" />
              <input
                type="password"
                required
                minLength={mode === 'register' ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter password'}
                className="w-full bg-[#090B0E] border border-[#1F2633] rounded-lg pl-9 pr-3 py-2 text-xs text-[#E6EAF2] placeholder:text-[#485266] focus:outline-none focus:border-blue-500/70 focus:ring-1 focus:ring-blue-500/25"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <span>{submitting ? 'Authenticating...' : mode === 'login' ? 'Sign in' : 'Create account'}</span>
            {!submitting && <ArrowRight size={13} />}
          </button>

          <div className="relative py-1">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-[#1F2633]" />
            </div>
            <div className="relative flex justify-center">
              <span className="bg-[#0F1218] px-2 text-[10px] font-mono uppercase tracking-wider text-[#586377]">
                or
              </span>
            </div>
          </div>

          <button
            type="button"
            disabled={submitting}
            onClick={handleDemo}
            className="w-full py-2 rounded-lg bg-[#141821] hover:bg-[#1A202C] border border-[#1F2633] hover:border-[#2E3748] text-[#E6EAF2] text-xs font-medium flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
          >
            <Sparkles size={13} className="text-amber-400" />
            <span>Continue with Demo Workspace</span>
          </button>

          <button
            type="button"
            disabled
            title="GitHub OAuth 2.0 arrives in Phase B2"
            className="w-full py-2 rounded-lg bg-[#090B0E] border border-[#1F2633] text-[#586377] text-[11px] flex items-center justify-center gap-2 cursor-not-allowed"
          >
            <GitHubIcon size={13} />
            <span>GitHub OAuth 2.0 (Phase B2)</span>
          </button>
        </form>
      </div>
    </div>
  );
}
