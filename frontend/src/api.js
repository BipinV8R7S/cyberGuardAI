export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

// The signed-in session token lives in localStorage so a refresh keeps you signed in.
const TOKEN_KEY = 'cg_session';
const listeners = new Set();

export const getToken = () => {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
};

export function setToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* storage unavailable */ }
  listeners.forEach((fn) => fn(token));
}

/** Subscribe to sign-in / sign-out; returns an unsubscribe function. */
export function onTokenChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export async function api(method, url, body) {
  const headers = body ? { 'Content-Type': 'application/json' } : {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let res;
  try {
    res = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  } catch {
    throw new ApiError('Backend unreachable', 0, {});
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // The session expired or was revoked elsewhere: drop it so the UI asks to sign in again.
    if (res.status === 401 && data.signInRequired && token) setToken(null);
    throw new ApiError(data.error || `Request failed (${res.status})`, res.status, data);
  }
  return data;
}

export const get = (url) => api('GET', url);
export const post = (url, body = {}) => api('POST', url, body);
