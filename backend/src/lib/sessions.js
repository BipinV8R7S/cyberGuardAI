import { hashToken, randomToken } from './passwords.js';
import { HttpError, asyncRoute, normalizeEmail } from './validation.js';

export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 10;

/**
 * Session tokens look like `<base64url email>.<random secret>`. The email part
 * only says which account row to load; the secret is checked against a SHA-256
 * hash stored on that account, so tokens survive restarts, work across
 * instances, need no server-wide secret, and can be revoked one by one.
 */
export async function issueSession(store, email, { ip = null, userAgent = null, now = Date.now() } = {}) {
  const secret = randomToken(32);
  const session = {
    id: randomToken(9),
    hash: hashToken(secret),
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    ip,
    userAgent: userAgent ? String(userAgent).slice(0, 160) : null
  };
  await store.updateUser(email, (u) => {
    const live = (u.sessions || []).filter((s) => s.expiresAt > now);
    u.sessions = [session, ...live].slice(0, MAX_SESSIONS);
  });
  return { token: `${Buffer.from(email).toString('base64url')}.${secret}`, session };
}

function parseToken(token) {
  if (typeof token !== 'string' || token.length > 600) return null;
  const dot = token.indexOf('.');
  if (dot < 1) return null;
  let email;
  try {
    email = normalizeEmail(Buffer.from(token.slice(0, dot), 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  const secret = token.slice(dot + 1);
  return email && secret ? { email, hash: hashToken(secret) } : null;
}

export function bearerToken(req) {
  const h = req.get('authorization') || '';
  return h.toLowerCase().startsWith('bearer ') ? h.slice(7).trim() : null;
}

/** Returns { user, session } for a valid, unexpired token, or null. */
export async function authenticate(store, token, now = Date.now()) {
  const parsed = parseToken(token);
  if (!parsed) return null;
  const user = await store.getUser(parsed.email);
  const session = user?.sessions?.find((s) => s.hash === parsed.hash && s.expiresAt > now);
  return session ? { user, session } : null;
}

export async function revokeSession(store, email, sessionId) {
  await store.updateUser(email, (u) => {
    u.sessions = (u.sessions || []).filter((s) => s.id !== sessionId);
  });
}

/** Express middleware: requires a signed-in user and sets req.user / req.session. */
export function requireAuth(store) {
  return asyncRoute(async (req, res, next) => {
    const auth = await authenticate(store, bearerToken(req));
    if (!auth) throw new HttpError(401, 'Sign in to continue', { signInRequired: true });
    req.user = auth.user;
    req.authSession = auth.session;
    next();
  });
}

export const publicSession = (s, currentId) => ({
  id: s.id, createdAt: s.createdAt, expiresAt: s.expiresAt, ip: s.ip, userAgent: s.userAgent, current: s.id === currentId
});
