import { useCallback, useEffect, useState } from 'react';
import { get, post } from '../api';

const ACTION_LABELS = {
  account_created: 'ACCOUNT CREATED',
  login: 'SIGNED IN',
  login_failed: 'SIGN-IN FAILED',
  login_blocked_locked: 'SIGN-IN BLOCKED (LOCKED)',
  account_auto_locked: 'AUTO-LOCKED (FAILED SIGN-INS)',
  mfa_failed: 'MFA CODE REJECTED',
  change_password: 'PASSWORD CHANGED',
  password_reset: 'PASSWORD RESET',
  requested_password_reset: 'PASSWORD RESET REQUESTED',
  mfa_enabled: 'MFA ENABLED',
  mfa_disabled: 'MFA DISABLED',
  account_locked: 'ACCOUNT LOCKED',
  account_unlocked: 'ACCOUNT UNLOCKED'
};

const LOCK_OPTIONS = [15, 30, 60, 240];

const formatTime = (ts) => new Date(ts).toLocaleTimeString([], { hour12: false });

export default function SecurityConsole({ onStatusChange }) {
  const [email, setEmail] = useState('user@example.com');
  const [account, setAccount] = useState(null);
  const [notFound, setNotFound] = useState(false);
  const [activity, setActivity] = useState([]);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [panel, setPanel] = useState(null);

  // form fields
  const [password, setPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [code, setCode] = useState('');
  const [mfaSetup, setMfaSetup] = useState(null);
  const [lockMinutes, setLockMinutes] = useState(30);

  const loadStatus = useCallback(async (target = email) => {
    try {
      const data = await get(`/api/accounts/status?email=${encodeURIComponent(target)}`);
      setAccount(data.account);
      setNotFound(false);
      return data.account;
    } catch (e) {
      setAccount(null);
      setNotFound(e.status === 404);
      return null;
    }
  }, [email]);

  useEffect(() => {
    onStatusChange?.(account);
  }, [account, onStatusChange]);

  // Look the account up as the email is typed.
  useEffect(() => {
    setActivity([]);
    setPanel(null);
    const id = setTimeout(() => loadStatus(email), 350);
    return () => clearTimeout(id);
  }, [email, loadStatus]);

  // Refresh when a temporary lock runs out.
  useEffect(() => {
    if (!account?.lockedUntil) return undefined;
    const ms = Date.parse(account.lockedUntil) - Date.now();
    const id = setTimeout(() => loadStatus(), Math.max(ms + 500, 500));
    return () => clearTimeout(id);
  }, [account?.lockedUntil, loadStatus]);

  const run = async (fn) => {
    setBusy(true);
    try {
      const text = await fn();
      if (text) setMsg({ tone: 'ok', text });
    } catch (e) {
      setMsg({ tone: 'error', text: e.message });
    } finally {
      setBusy(false);
      await loadStatus();
    }
  };

  const openPanel = (name) => {
    setPanel((p) => (p === name ? null : name));
    setCode('');
    setPassword('');
    setNewPassword('');
  };

  const refreshActivity = async () => {
    const data = await get(`/api/accounts/recent-activity?email=${encodeURIComponent(email)}`);
    setActivity(data.recentActivity || []);
  };

  // ---- actions ----

  const createAccount = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts', { email, password });
      setPassword('');
      return `Account created for ${email}`;
    });
  };

  const requestReset = () => run(async () => {
    const data = await post('/api/accounts/reset-password', { email });
    setResetToken(data.devToken || '');
    setNewPassword('');
    setPanel('reset');
    return data.devToken ? `${data.message} (dev mode: code filled in below)` : data.message;
  });

  const confirmReset = (e) => {
    e.preventDefault();
    run(async () => {
      const data = await post('/api/accounts/reset-password/confirm', { email, token: resetToken.trim(), newPassword });
      setPanel(null);
      setResetToken('');
      setNewPassword('');
      if (activity.length) await refreshActivity();
      return data.message;
    });
  };

  const startMfa = () => run(async () => {
    const data = await post('/api/accounts/mfa/setup', { email });
    setMfaSetup(data);
    setCode('');
    setPanel('mfa-setup');
    return 'Scan the QR code with an authenticator app, then enter the 6-digit code';
  });

  const verifyMfa = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts/mfa/verify', { email, code });
      setPanel(null);
      setMfaSetup(null);
      if (activity.length) await refreshActivity();
      return 'MFA enabled';
    });
  };

  const disableMfa = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts/mfa/disable', { email, code });
      setPanel(null);
      if (activity.length) await refreshActivity();
      return 'MFA disabled';
    });
  };

  const loadActivity = () => run(async () => {
    await refreshActivity();
    return 'Fetched recent activity';
  });

  const toggleLock = () => run(async () => {
    const lock = !account?.locked;
    const data = await post('/api/accounts/lock', { email, lock, minutes: lock ? lockMinutes : undefined });
    if (activity.length) await refreshActivity();
    return lock ? `Account locked until ${formatTime(data.lockedUntil)}` : 'Account unlocked';
  });

  const testLogin = (e) => {
    e.preventDefault();
    run(async () => {
      try {
        const data = await post('/api/accounts/login', { email, password, code: code || undefined });
        setPassword('');
        setCode('');
        return data.message;
      } finally {
        if (activity.length) await refreshActivity();
      }
    });
  };

  const disabled = busy || !account;

  return (
    <>
      <label className="field">
        <span className="field-label">TARGET ACCOUNT // EMAIL</span>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" spellCheck="false" />
      </label>

      <div className="account-state">
        {account ? (
          <>
            <span className={`state-chip ${account.mfaEnabled ? 'on' : 'warn'}`}>MFA {account.mfaEnabled ? 'ON' : 'OFF'}</span>
            <span className={`state-chip ${account.locked ? 'danger' : 'on'}`}>
              {account.locked ? `LOCKED → ${formatTime(account.lockedUntil)}` : 'ACTIVE'}
            </span>
            <span className="state-chip">FAILED SIGN-INS {account.failedLogins}</span>
          </>
        ) : notFound ? (
          <span className="state-chip warn">NO ACCOUNT FOR THIS EMAIL</span>
        ) : (
          <span className="state-chip">LOOKING UP…</span>
        )}
      </div>

      {notFound && (
        <form className="subpanel" onSubmit={createAccount}>
          <span className="subpanel-title">CREATE ACCOUNT</span>
          <label className="field compact">
            <span className="field-label">PASSWORD (8+ CHARACTERS)</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={8} required autoComplete="new-password" />
          </label>
          <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">+</span> Create account</button>
        </form>
      )}

      <div className="action-grid">
        <button className="hud-btn" onClick={requestReset} disabled={disabled}>
          <span className="btn-code">A1</span> Reset password
        </button>
        {account?.mfaEnabled ? (
          <button className="hud-btn is-on" onClick={() => openPanel('mfa-disable')} disabled={disabled}>
            <span className="btn-code">A2</span> Disable MFA
          </button>
        ) : (
          <button className="hud-btn" onClick={startMfa} disabled={disabled}>
            <span className="btn-code">A2</span> Enable MFA
          </button>
        )}
        <button className="hud-btn" onClick={loadActivity} disabled={disabled}>
          <span className="btn-code">A3</span> Review recent activity
        </button>
        <div className="lock-group">
          <button className={`hud-btn warn ${account?.locked ? 'is-on' : ''}`} onClick={toggleLock} disabled={disabled}>
            <span className="btn-code">A4</span> {account?.locked ? 'Unlock account' : 'Lock account temporarily'}
          </button>
          {!account?.locked && (
            <select aria-label="Lock duration" value={lockMinutes} onChange={(e) => setLockMinutes(Number(e.target.value))} disabled={disabled}>
              {LOCK_OPTIONS.map((m) => <option key={m} value={m}>{m < 60 ? `${m} MIN` : `${m / 60} H`}</option>)}
            </select>
          )}
        </div>
        <button className="hud-btn span-2" onClick={() => openPanel('login')} disabled={disabled}>
          <span className="btn-code">A5</span> Test sign-in
        </button>
      </div>

      {panel === 'reset' && (
        <form className="subpanel" onSubmit={confirmReset}>
          <span className="subpanel-title">SET NEW PASSWORD</span>
          <label className="field compact">
            <span className="field-label">RESET CODE (FROM EMAIL)</span>
            <input value={resetToken} onChange={(e) => setResetToken(e.target.value)} required autoComplete="one-time-code" />
          </label>
          <label className="field compact">
            <span className="field-label">NEW PASSWORD (8+ CHARACTERS)</span>
            <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} minLength={8} required autoComplete="new-password" />
          </label>
          <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">OK</span> Confirm new password</button>
        </form>
      )}

      {panel === 'mfa-setup' && mfaSetup && (
        <form className="subpanel mfa-setup" onSubmit={verifyMfa}>
          <span className="subpanel-title">LINK AUTHENTICATOR</span>
          <div className="mfa-grid">
            <img src={mfaSetup.qrDataUrl} alt="QR code for your authenticator app" width="160" height="160" />
            <div>
              <span className="field-label">OR ENTER THIS KEY</span>
              <code className="secret">{mfaSetup.secret.match(/.{1,4}/g).join(' ')}</code>
              <label className="field compact">
                <span className="field-label">6-DIGIT CODE</span>
                <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" maxLength={6} required autoComplete="one-time-code" />
              </label>
              <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">OK</span> Verify &amp; enable</button>
            </div>
          </div>
        </form>
      )}

      {panel === 'mfa-disable' && (
        <form className="subpanel" onSubmit={disableMfa}>
          <span className="subpanel-title">CONFIRM WITH CURRENT CODE</span>
          <label className="field compact">
            <span className="field-label">6-DIGIT CODE</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" maxLength={6} required autoComplete="one-time-code" />
          </label>
          <button className="hud-btn warn" type="submit" disabled={busy}><span className="btn-code">OK</span> Disable MFA</button>
        </form>
      )}

      {panel === 'login' && (
        <form className="subpanel" onSubmit={testLogin}>
          <span className="subpanel-title">SIGN-IN CHECK</span>
          <label className="field compact">
            <span className="field-label">PASSWORD</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete="current-password" />
          </label>
          {account?.mfaEnabled && (
            <label className="field compact">
              <span className="field-label">MFA CODE</span>
              <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoComplete="one-time-code" />
            </label>
          )}
          <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">GO</span> Sign in</button>
        </form>
      )}

      <div className={`console-msg ${msg ? `tone-${msg.tone}` : ''}`} role="status" aria-live="polite">
        <span className="prompt">&gt;</span>
        {busy ? 'Executing…' : msg ? msg.text : 'Awaiting command'}
        <span className="blink">_</span>
      </div>

      {activity.length > 0 && (
        <div className="activity-log">
          <div className="activity-head">
            <span className="rec"><span className="rec-dot" aria-hidden="true" />REC</span>
            <span>RECENT ACTIVITY</span>
            <span className="activity-count">{activity.length} EVENTS</span>
          </div>
          <ol>
            {activity.map((a, idx) => (
              <li key={`${a.ts}-${idx}`}>
                <time>{formatTime(a.ts)}</time>
                <span className="activity-action">{ACTION_LABELS[a.action] || a.action.toUpperCase()}</span>
                <span className="activity-source">{a.source}</span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </>
  );
}
