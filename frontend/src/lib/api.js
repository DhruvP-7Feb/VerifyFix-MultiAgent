// Empty string uses Vite's dev proxy (/api -> http://localhost:5000) and
// same-origin Flask serving in production. Set VITE_API_URL to override.
export const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';

/**
 * Fetch wrapper that sends HttpOnly JWT cookies and automatically attempts
 * one silent token refresh on 401 responses.
 */
export async function apiFetch(path, init = {}, retry = true) {
  const url = path.startsWith('http') ? path : `${API_BASE_URL}${path}`;
  const res = await fetch(url, {
    ...init,
    credentials: 'include',
    headers: {
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers || {}),
    },
  });

  if (
    res.status === 401 &&
    retry &&
    !path.includes('/api/auth/login') &&
    !path.includes('/api/auth/register') &&
    !path.includes('/api/auth/refresh') &&
    !path.includes('/api/auth/demo-login')
  ) {
    const refreshRes = await fetch(`${API_BASE_URL}/api/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
    });
    if (refreshRes.ok) {
      return apiFetch(path, init, false);
    }
  }

  return res;
}
