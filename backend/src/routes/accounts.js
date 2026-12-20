import { Router } from 'express';
import QRCode from 'qrcode';
import { hashPassword, verifyPassword, hashToken, randomToken, passwordProblem } from '../lib/passwords.js';
import { generateSecret, verifyTotp, otpauthUrl } from '../lib/totp.js';
import { normalizeEmail, HttpError, asyncRoute } from '../lib/validation.js';
import { issueSession, requireAuth, revokeSession, publicSession } from '../lib/sessions.js';

const RESET_TTL_MS = 15 * 60 * 1000;
const MAX_FAILED_LOGINS = 5;
const AUTO_LOCK_MINUTES = 15;
const DEFAULT_LOCK_MINUTES = 30;
const MAX_LOCK_MINUTES = 7 * 24 * 60;

export function isLocked(user, now = Date.now()) {
  return Boolean(user.lockedUntil && Date.parse(user.lockedUntil) > now);
}

function publicStatus(user) {
  return {
    email: user.email,
    mfaEnabled: user.mfa.enabled,
    mfaPending: Boolean(user.mfa.pendingSecret),
    locked: isLocked(user),
    lockedUntil: isLocked(user) ? user.lockedUntil : null,
    failedLogins: user.failedLogins,
    createdAt: user.createdAt
  };
}

export function createAccountsRouter({ store, mailer, exposeDevTokens = false }) {
  const router = Router();

  const requireEmail = (value) => {
    const email = normalizeEmail(value);
    if (!email) throw new HttpError(400, 'A valid email is required');
    return email;
  };

  const auth = requireAuth(store);

  // Account actions act on the signed-in user. An email in the request, if sent,
  // must be that user's: one account can no longer lock or change another.
  const selfOnly = (req) => {
    const asked = req.body?.email ?? req.query?.email;
    if (asked !== undefined && normalizeEmail(asked) !== req.user.email) {
      throw new HttpError(403, 'You can only manage your own account');
    }
    return req.user;
  };

  // Create an account.
  router.post('/', asyncRoute(async (req, res) => {
    const email = requireEmail(req.body?.email);
    const problem = passwordProblem(req.body?.password);
    if (problem) throw new HttpError(400, problem);
    if (await store.getUser(email)) throw new HttpError(409, 'An account with that email already exists');

    const user = await store.createUser(email, await hashPassword(req.body.password));
    await store.addActivity(email, 'account_created', req.ip);
    res.status(201).json({ status: 'ok', account: publicStatus(user) });
  }));

  // Account status for the console.
  router.get('/status', auth, asyncRoute(async (req, res) => {
    res.json({ account: publicStatus(selfOnly(req)) });
  }));

  // The signed-in user, with their active sessions.
  router.get('/me', auth, asyncRoute(async (req, res) => {
    const now = Date.now();
    res.json({
      account: publicStatus(req.user),
      sessions: (req.user.sessions || []).filter((s) => s.expiresAt > now).map((s) => publicSession(s, req.authSession.id))
    });
  }));

  router.post('/logout', auth, asyncRoute(async (req, res) => {
    await revokeSession(store, req.user.email, req.authSession.id);
    await store.addActivity(req.user.email, 'logout', req.ip);
    res.json({ status: 'ok' });
  }));

  // Sign out everywhere except this device.
  router.post('/logout-others', auth, asyncRoute(async (req, res) => {
    await store.updateUser(req.user.email, (u) => {
      u.sessions = (u.sessions || []).filter((s) => s.id === req.authSession.id);
    });
    await store.addActivity(req.user.email, 'signed_out_other_sessions', req.ip);
    res.json({ status: 'ok' });
  }));

  // Sign in: checks lock, password and (if enabled) a TOTP code.
  router.post('/login', asyncRoute(async (req, res) => {
    const email = requireEmail(req.body?.email);
    const user = await store.getUser(email);
    if (!user) throw new HttpError(401, 'Invalid email or password');

    if (isLocked(user)) {
      await store.addActivity(email, 'login_blocked_locked', req.ip);
      throw new HttpError(423, 'Account is locked', { lockedUntil: user.lockedUntil });
    }

    if (!(await verifyPassword(req.body?.password, user.passwordHash))) {
      let autoLocked = false;
      await store.updateUser(email, (u) => {
        u.failedLogins += 1;
        if (u.failedLogins >= MAX_FAILED_LOGINS) {
          u.lockedUntil = new Date(Date.now() + AUTO_LOCK_MINUTES * 60 * 1000).toISOString();
          u.failedLogins = 0;
          autoLocked = true;
        }
      });
      await store.addActivity(email, autoLocked ? 'account_auto_locked' : 'login_failed', req.ip);
      if (autoLocked) {
        throw new HttpError(423, `Too many failed attempts. Account locked for ${AUTO_LOCK_MINUTES} minutes`, {
          lockedUntil: (await store.getUser(email)).lockedUntil
        });
      }
      throw new HttpError(401, 'Invalid email or password');
    }

    if (user.mfa.enabled) {
      const code = req.body?.code;
      if (!code) throw new HttpError(401, 'MFA code required', { mfaRequired: true });
      if (!verifyTotp(user.mfa.secret, code)) {
        await store.addActivity(email, 'mfa_failed', req.ip);
        throw new HttpError(401, 'Invalid MFA code', { mfaRequired: true });
      }
    }

    await store.updateUser(email, (u) => { u.failedLogins = 0; });
    const { token, session } = await issueSession(store, email, { ip: req.ip, userAgent: req.get('user-agent') });
    await store.addActivity(email, 'login', req.ip);
    res.json({
      status: 'ok',
      message: `Signed in as ${email}`,
      token,
      expiresAt: new Date(session.expiresAt).toISOString(),
      account: publicStatus(await store.getUser(email))
    });
  }));

  // Step 1 of reset: always answers the same way so it can't be used to discover accounts.
  router.post('/reset-password', asyncRoute(async (req, res) => {
    const email = requireEmail(req.body?.email);
    const response = { status: 'ok', message: `If an account exists for ${email}, a reset code has been sent.` };
    const user = await store.getUser(email);

    if (user) {
      const token = randomToken();
      await store.updateUser(email, (u) => {
        u.reset = { tokenHash: hashToken(token), expiresAt: Date.now() + RESET_TTL_MS };
      });
      await store.addActivity(email, 'requested_password_reset', req.ip);
      await mailer.send({
        to: email,
        subject: 'CyberGuard AI password reset',
        text: `Your password reset code is:\n\n${token}\n\nIt expires in 15 minutes. If you did not request this, ignore this email.`
      });
      if (exposeDevTokens) response.devToken = token;
    }
    res.json(response);
  }));

  // Step 2 of reset: exchange the code for a new password.
  router.post('/reset-password/confirm', asyncRoute(async (req, res) => {
    const email = requireEmail(req.body?.email);
    const problem = passwordProblem(req.body?.newPassword);
    if (problem) throw new HttpError(400, problem);

    const user = await store.getUser(email);
    const reset = user?.reset;
    if (!reset || reset.expiresAt < Date.now() || reset.tokenHash !== hashToken(req.body?.token ?? '')) {
      throw new HttpError(400, 'Reset code is invalid or has expired');
    }

    const passwordHash = await hashPassword(req.body.newPassword);
    await store.updateUser(email, (u) => {
      u.passwordHash = passwordHash;
      u.reset = null;
      u.failedLogins = 0;
      u.sessions = []; // a password reset signs out every device
    });
    await store.addActivity(email, 'password_reset', req.ip);
    res.json({ status: 'ok', message: 'Password updated' });
  }));

  // MFA step 1: create a secret and QR code for an authenticator app.
  router.post('/mfa/setup', auth, asyncRoute(async (req, res) => {
    const user = selfOnly(req);
    if (user.mfa.enabled) throw new HttpError(409, 'MFA is already enabled');

    const secret = generateSecret();
    await store.updateUser(user.email, (u) => { u.mfa.pendingSecret = secret; });
    const url = otpauthUrl(secret, user.email);
    res.json({ status: 'ok', secret, otpauthUrl: url, qrDataUrl: await QRCode.toDataURL(url, { margin: 1, width: 220 }) });
  }));

  // MFA step 2: confirm a code from the app, which turns MFA on.
  router.post('/mfa/verify', auth, asyncRoute(async (req, res) => {
    const user = selfOnly(req);
    if (!user.mfa.pendingSecret) throw new HttpError(400, 'Start MFA setup first');
    if (!verifyTotp(user.mfa.pendingSecret, req.body?.code)) throw new HttpError(400, 'Invalid code');

    await store.updateUser(user.email, (u) => {
      u.mfa = { enabled: true, secret: u.mfa.pendingSecret, pendingSecret: null };
    });
    await store.addActivity(user.email, 'mfa_enabled', req.ip);
    res.json({ status: 'ok', mfaEnabled: true });
  }));

  // Turning MFA off needs a valid current code.
  router.post('/mfa/disable', auth, asyncRoute(async (req, res) => {
    const user = selfOnly(req);
    if (!user.mfa.enabled) throw new HttpError(400, 'MFA is not enabled');
    if (!verifyTotp(user.mfa.secret, req.body?.code)) throw new HttpError(400, 'Invalid code');

    await store.updateUser(user.email, (u) => {
      u.mfa = { enabled: false, secret: null, pendingSecret: null };
    });
    await store.addActivity(user.email, 'mfa_disabled', req.ip);
    res.json({ status: 'ok', mfaEnabled: false });
  }));

  router.get('/recent-activity', auth, asyncRoute(async (req, res) => {
    const user = selfOnly(req);
    res.json({ recentActivity: user.activity.slice(0, 20) });
  }));

  // Temporary lock: expires on its own after `minutes`.
  router.post('/lock', auth, asyncRoute(async (req, res) => {
    const user = selfOnly(req);
    const lock = req.body?.lock === true;
    let lockedUntil = null;

    if (lock) {
      const minutes = req.body?.minutes ?? DEFAULT_LOCK_MINUTES;
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_LOCK_MINUTES) {
        throw new HttpError(400, `minutes must be a whole number from 1 to ${MAX_LOCK_MINUTES}`);
      }
      lockedUntil = new Date(Date.now() + minutes * 60 * 1000).toISOString();
    }

    await store.updateUser(user.email, (u) => {
      u.lockedUntil = lockedUntil;
      if (!lock) u.failedLogins = 0;
    });
    await store.addActivity(user.email, lock ? 'account_locked' : 'account_unlocked', req.ip);
    res.json({ status: 'ok', locked: lock, lockedUntil });
  }));

  return router;
}
