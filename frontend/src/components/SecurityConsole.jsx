import { useEffect, useState } from 'react';
import { get, post, setToken } from '../api';

const ACTION_LABELS = {
  account_created: 'ACCOUNT CREATED',
  login: 'SIGNED IN',
  logout: 'SIGNED OUT',
  signed_out_other_sessions: 'SIGNED OUT OTHER DEVICES',
  login_failed: 'SIGN-IN FAILED',
  login_blocked_locked: 'SIGN-IN BLOCKED (LOCKED)',
  account_auto_locked: 'AUTO-LOCKED (FAILED SIGN-INS)',
  mfa_failed: 'MFA CODE REJECTED',
  password_reset: 'PASSWORD RESET',
  requested_password_reset: 'PASSWORD RESET REQUESTED',
  mfa_enabled: 'MFA ENABLED',
  mfa_disabled: 'MFA DISABLED',
  account_locked: 'SIGN-INS FROZEN',
  account_unlocked: 'SIGN-INS UNFROZEN',
  'check_email-breach': 'EMAIL BREACH CHECK',
  'check_phishing-email': 'PHISHING EMAIL CHECK',
  check_url: 'LINK CHECK',
  check_file: 'FILE CHECK',
  check_device: 'DEVICE SCAN',
  check_phone: 'PHONE SELF-CHECK'
};

const LOCK_OPTIONS = [15, 30, 60, 240, 1440];
const formatTime = (ts) => new Date(ts).toLocaleString([], { hour12: false, month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const deviceName = (ua) => {
  if (!ua) return 'Unknown device';
  const os = /iphone|ipad/i.test(ua) ? 'iOS' : /android/i.test(ua) ? 'Android' : /mac os/i.test(ua) ? 'Mac' : /windows/i.test(ua) ? 'Windows' : /linux/i.test(ua) ? 'Linux' : 'Device';
  const br = /edg\//i.test(ua) ? 'Edge' : /chrome\//i.test(ua) ? 'Chrome' : /firefox\//i.test(ua) ? 'Firefox' : /safari\//i.test(ua) ? 'Safari' : 'browser';
  return `${br} on ${os}`;
};

/**
 * Sign-in and account security for the signed-in user.
 *   session: { account, sessions } | null     onChange(): reload the session after an action
 */
export default function SecurityConsole({ session, onChange }) {
  const account = session?.account;
  const [mode, setMode] = useState('signin'); // signin | create | reset
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needCode, setNeedCode] = useState(false);
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetSent, setResetSent] = useState(false);
  const [mfaSetup, setMfaSetup] = useState(null);
  const [panel, setPanel] = useState(null);
  const [lockMinutes, setLockMinutes] = useState(30);
  const [activity, setActivity] = useState([]);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setActivity([]);
    setPanel(null);
    setMfaSetup(null);
  }, [account?.email]);

  const run = async (fn) => {
    setBusy(true);
    try {
      const text = await fn();
      if (text) setMsg({ tone: 'ok', text });
    } catch (e) {
      setMsg({ tone: 'error', text: e.message });
    } finally {
      setBusy(false);
    }
  };

  // ---- signed out ----
  const signIn = (e) => {
    e.preventDefault();
    run(async () => {
      try {
        const data = await post('/api/accounts/login', { email, password, code: code || undefined });
        setToken(data.token);
        setPassword('');
        setCode('');
        setNeedCode(false);
        await onChange?.();
        return data.message;
      } catch (err) {
        if (err.data?.mfaRequired) setNeedCode(true);
        throw err;
      }
    });
  };

  const createAccount = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts', { email, password });
      const data = await post('/api/accounts/login', { email, password });
      setToken(data.token);
      setPassword('');
      await onChange?.();
      return `Account created. Signed in as ${data.account.email}`;
    });
  };

  const requestReset = (e) => {
    e.preventDefault();
    run(async () => {
      const data = await post('/api/accounts/reset-password', { email });
      setResetToken(data.devToken || '');
      setResetSent(true);
      return data.devToken ? `${data.message} (dev mode: code filled in)` : data.message;
    });
  };

  const confirmReset = (e) => {
    e.preventDefault();
    run(async () => {
      const data = await post('/api/accounts/reset-password/confirm', { email, token: resetToken.trim(), newPassword });
      setResetSent(false);
      setResetToken('');
      setNewPassword('');
      setMode('signin');
      return `${data.message}. Sign in with your new password.`;
    });
  };

  if (!account) {
    return (
      <>
        <div className="tab-row" role="tablist">
          {[['signin', 'Sign in'], ['create', 'Create account'], ['reset', 'Forgot password']].map(([k, l]) => (
            <button key={k} type="button" role="tab" aria-selected={mode === k} className={mode === k ? 'active' : ''} onClick={() => { setMode(k); setMsg(null); }}>{l}</button>
          ))}
        </div>
        <form className="subpanel" onSubmit={mode === 'signin' ? signIn : mode === 'create' ? createAccount : resetSent ? confirmReset : requestReset}>
          <label className="field compact">
            <span className="field-label">EMAIL</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" spellCheck="false" />
          </label>
          {mode !== 'reset' && (
            <label className="field compact">
              <span className="field-label">PASSWORD{mode === 'create' ? ' (8+ CHARACTERS)' : ''}</span>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={mode === 'create' ? 8 : undefined} required
                autoComplete={mode === 'create' ? 'new-password' : 'current-password'} />
            </label>
          )}
          {mode === 'signin' && needCode && (
            <label className="field compact">
              <span className="field-label">AUTHENTICATOR CODE</span>
              <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" maxLength={6} required autoComplete="one-time-code" />
            </label>
          )}
          {mode === 'reset' && resetSent && (
            <>
              <label className="field compact">
                <span className="field-label">RESET CODE (FROM EMAIL)</span>
                <input value={resetToken} onChange={(e) => setResetToken(e.target.value)} required autoComplete="one-time-code" />
              </label>
              <label className="field compact">
                <span className="field-label">NEW PASSWORD (8+ CHARACTERS)</span>
                <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} minLength={8} required autoComplete="new-password" />
              </label>
            </>
          )}
          <button className="hud-btn" type="submit" disabled={busy}>
            <span className="btn-code">GO</span>
            {mode === 'signin' ? 'Sign in' : mode === 'create' ? 'Create account & sign in' : resetSent ? 'Set new password' : 'Email me a reset code'}
          </button>
        </form>
        <p className="console-note">Sign in to run personal checks. Your findings are saved to your account only.</p>
        <Msg busy={busy} msg={msg} />
      </>
    );
  }

  // ---- signed in ----
  const refreshActivity = async () => {
    const data = await get('/api/accounts/recent-activity');
    setActivity(data.recentActivity || []);
  };

  const startMfa = () => run(async () => {
    const data = await post('/api/accounts/mfa/setup');
    setMfaSetup(data);
    setCode('');
    setPanel('mfa-setup');
    return 'Scan the QR code with an authenticator app, then enter the 6-digit code';
  });

  const verifyMfa = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts/mfa/verify', { code });
      setPanel(null);
      setMfaSetup(null);
      setCode('');
      await onChange?.();
      return 'Two-factor sign-in is on';
    });
  };

  const disableMfa = (e) => {
    e.preventDefault();
    run(async () => {
      await post('/api/accounts/mfa/disable', { code });
      setPanel(null);
      setCode('');
      await onChange?.();
      return 'Two-factor sign-in is off';
    });
  };

  const toggleLock = () => run(async () => {
    const lock = !account.locked;
    const data = await post('/api/accounts/lock', { lock, minutes: lock ? lockMinutes : undefined });
    await onChange?.();
    return lock ? `New sign-ins are blocked until ${formatTime(data.lockedUntil)}. This device stays signed in.` : 'Sign-ins are allowed again';
  });

  const signOutOthers = () => run(async () => {
    await post('/api/accounts/logout-others');
    await onChange?.();
    return 'Signed out of every other device';
  });

  const signOut = () => run(async () => {
    try { await post('/api/accounts/logout'); } finally { setToken(null); await onChange?.(); }
    return 'Signed out';
  });

  const others = (session.sessions || []).filter((s) => !s.current);

  return (
    <>
      <div className="signed-in">
        <span className="field-label">SIGNED IN AS</span>
        <strong>{account.email}</strong>
      </div>
      <div className="account-state">
        <span className={`state-chip ${account.mfaEnabled ? 'on' : 'warn'}`}>2FA {account.mfaEnabled ? 'ON' : 'OFF'}</span>
        <span className={`state-chip ${account.locked ? 'danger' : 'on'}`}>{account.locked ? `SIGN-INS FROZEN → ${formatTime(account.lockedUntil)}` : 'SIGN-INS ALLOWED'}</span>
        <span className={`state-chip ${others.length ? 'warn' : ''}`}>{others.length} OTHER DEVICE{others.length === 1 ? '' : 'S'}</span>
      </div>
      {!account.mfaEnabled && <p className="console-note warn">Two-factor sign-in is off. Turn it on so a leaked password alone can't open your account.</p>}

      <div className="action-grid">
        {account.mfaEnabled ? (
          <button className="hud-btn is-on" onClick={() => setPanel((p) => (p === 'mfa-disable' ? null : 'mfa-disable'))} disabled={busy}>
            <span className="btn-code">A1</span> Turn off 2FA
          </button>
        ) : (
          <button className="hud-btn" onClick={startMfa} disabled={busy}><span className="btn-code">A1</span> Turn on 2FA</button>
        )}
        <button className="hud-btn" onClick={() => run(async () => { await refreshActivity(); return 'Loaded recent activity'; })} disabled={busy}>
          <span className="btn-code">A2</span> Review recent activity
        </button>
        <div className="lock-group">
          <button className={`hud-btn warn ${account.locked ? 'is-on' : ''}`} onClick={toggleLock} disabled={busy}>
            <span className="btn-code">A3</span> {account.locked ? 'Allow sign-ins again' : 'Freeze new sign-ins'}
          </button>
          {!account.locked && (
            <select aria-label="Freeze duration" value={lockMinutes} onChange={(e) => setLockMinutes(Number(e.target.value))} disabled={busy}>
              {LOCK_OPTIONS.map((m) => <option key={m} value={m}>{m < 60 ? `${m} MIN` : `${m / 60} H`}</option>)}
            </select>
          )}
        </div>
        <button className="hud-btn" onClick={() => setPanel((p) => (p === 'devices' ? null : 'devices'))} disabled={busy}>
          <span className="btn-code">A4</span> Signed-in devices ({(session.sessions || []).length})
        </button>
        <button className="hud-btn span-2" onClick={signOut} disabled={busy}><span className="btn-code">⏻</span> Sign out</button>
      </div>

      {panel === 'devices' && (
        <div className="subpanel">
          <span className="subpanel-title">SIGNED-IN DEVICES</span>
          <ul className="device-list">
            {(session.sessions || []).map((s) => (
              <li key={s.id}>
                <span>{deviceName(s.userAgent)}{s.current && <b> · this device</b>}</span>
                <span className="activity-source">{s.ip || 'unknown IP'} · since {formatTime(s.createdAt)}</span>
              </li>
            ))}
          </ul>
          {others.length > 0 && <button className="hud-btn warn" onClick={signOutOthers} disabled={busy}><span className="btn-code">!</span> Sign out all other devices</button>}
          <p className="console-note">Don't recognise a device? Sign it out, change your password and turn on 2FA.</p>
        </div>
      )}

      {panel === 'mfa-setup' && mfaSetup && (
        <form className="subpanel mfa-setup" onSubmit={verifyMfa}>
          <span className="subpanel-title">LINK AUTHENTICATOR APP</span>
          <div className="mfa-grid">
            <img src={mfaSetup.qrDataUrl} alt="QR code for your authenticator app" width="160" height="160" />
            <div>
              <span className="field-label">OR ENTER THIS KEY</span>
              <code className="secret">{mfaSetup.secret.match(/.{1,4}/g).join(' ')}</code>
              <label className="field compact">
                <span className="field-label">6-DIGIT CODE</span>
                <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" maxLength={6} required autoComplete="one-time-code" />
              </label>
              <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">OK</span> Verify &amp; turn on</button>
            </div>
          </div>
        </form>
      )}

      {panel === 'mfa-disable' && (
        <form className="subpanel" onSubmit={disableMfa}>
          <span className="subpanel-title">CONFIRM WITH A CURRENT CODE</span>
          <label className="field compact">
            <span className="field-label">6-DIGIT CODE</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" maxLength={6} required autoComplete="one-time-code" />
          </label>
          <button className="hud-btn warn" type="submit" disabled={busy}><span className="btn-code">OK</span> Turn off 2FA</button>
        </form>
      )}

      <Msg busy={busy} msg={msg} />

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

function Msg({ busy, msg }) {
  return (
    <div className={`console-msg ${msg ? `tone-${msg.tone}` : ''}`} role="status" aria-live="polite">
      <span className="prompt">&gt;</span>
      {busy ? 'Working…' : msg ? msg.text : 'Ready'}
      <span className="blink">_</span>
    </div>
  );
}
