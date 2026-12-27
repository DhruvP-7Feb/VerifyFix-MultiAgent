import { useState, useEffect, useCallback } from 'react';
import { apiFetch } from '@/lib/api';

export function useAuth() {
  const [user, setUser] = useState(null);
  const [github, setGithub] = useState({ connected: false, provider: 'github' });
  const [isLoading, setIsLoading] = useState(true);
  const [authError, setAuthError] = useState(null);

  const refreshUser = useCallback(async () => {
    try {
      const res = await apiFetch('/api/auth/me');
      if (res.ok) {
        const data = await res.json();
        setUser(data.user || null);
        setGithub(data.github || { connected: false, provider: 'github' });
      } else {
        setUser(null);
        setGithub({ connected: false, provider: 'github' });
      }
    } catch {
      setUser(null);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await apiFetch('/api/auth/me');
        if (cancelled) return;
        if (res.ok) {
          const data = await res.json();
          setUser(data.user || null);
          setGithub(data.github || { connected: false, provider: 'github' });
        } else {
          setUser(null);
          setGithub({ connected: false, provider: 'github' });
        }
      } catch {
        if (!cancelled) setUser(null);
      } finally {
        if (!cancelled) setIsLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (email, password) => {
    setAuthError(null);
    const res = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      const msg = data.error || 'Sign in failed';
      setAuthError(msg);
      throw new Error(msg);
    }
    setUser(data.user);
    setGithub(data.github || { connected: false, provider: 'github' });
  }, []);

  const register = useCallback(async (name, email, password) => {
    setAuthError(null);
    const res = await apiFetch('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      const msg = data.error || 'Registration failed';
      setAuthError(msg);
      throw new Error(msg);
    }
    setUser(data.user);
    setGithub(data.github || { connected: false, provider: 'github' });
  }, []);

  const demoLogin = useCallback(async () => {
    setAuthError(null);
    const res = await apiFetch('/api/auth/demo-login', { method: 'POST' });
    const data = await res.json();
    if (!res.ok || !data.success) {
      const msg = data.error || 'Demo login failed';
      setAuthError(msg);
      throw new Error(msg);
    }
    setUser(data.user);
    setGithub(data.github || { connected: false, provider: 'github' });
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
      setGithub({ connected: false, provider: 'github' });
      setAuthError(null);
    }
  }, []);

  const linkGithubPat = useCallback(async (token) => {
    const res = await apiFetch('/api/integrations/github/pat', {
      method: 'POST',
      body: JSON.stringify({ token, verify: true }),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.error || 'Failed to save GitHub PAT');
    }
    setGithub(data.github);
    return data.github;
  }, []);

  const unlinkGithubPat = useCallback(async () => {
    const res = await apiFetch('/api/integrations/github/pat', {
      method: 'DELETE',
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.error || 'Failed to unlink GitHub PAT');
    }
    setGithub({ connected: false, provider: 'github' });
  }, []);

  return {
    user,
    github,
    isLoading,
    authError,
    setAuthError,
    login,
    register,
    demoLogin,
    logout,
    linkGithubPat,
    unlinkGithubPat,
    refreshUser,
  };
}
