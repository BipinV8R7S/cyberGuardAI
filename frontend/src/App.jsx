import { useEffect, useState } from 'react';
import HudPanel from './components/HudPanel';
import RingGauge, { riskLevel } from './components/RingGauge';
import Clock from './components/Clock';
import SignalBars from './components/SignalBars';
import WarnIcon from './components/WarnIcon';

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

const ACTION_LABELS = {
  login: 'LOGIN',
  change_password: 'PASSWORD CHANGED',
  requested_password_reset: 'PASSWORD RESET REQUESTED',
  mfa_enabled: 'MFA ENABLED',
  mfa_disabled: 'MFA DISABLED',
  account_locked: 'ACCOUNT LOCKED',
  account_unlocked: 'ACCOUNT UNLOCKED'
};

const formatTime = (ts) => new Date(ts).toLocaleTimeString([], { hour12: false });

function App() {
  const [threats, setThreats] = useState([]);
  const [riskSummary, setRiskSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [linkDown, setLinkDown] = useState(false);
  const [accountEmail, setAccountEmail] = useState('user@example.com');
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [locked, setLocked] = useState(false);
  const [activity, setActivity] = useState([]);
  const [actionMsg, setActionMsg] = useState(null);
  const [busy, setBusy] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [threatRes, scoreRes] = await Promise.all([
          fetch('/api/threat-intel'),
          fetch('/api/threat-intel/risk-score')
        ]);
        const threatData = await threatRes.json();
        const scoreData = await scoreRes.json();
        setThreats(threatData.data);
        setRiskSummary(scoreData);
      } catch (error) {
        console.error(error);
        setLinkDown(true);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, []);

  const run = (key, fn) => async () => {
    setBusy(key);
    try {
      const msg = await fn();
      setActionMsg({ tone: 'ok', text: msg });
    } catch (e) {
      setActionMsg({ tone: 'error', text: e.message || 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const resetPassword = run('reset', async () => {
    const data = await postJSON('/api/accounts/reset-password', { email: accountEmail });
    return data.message || 'Reset requested';
  });

  const toggleMfa = run('mfa', async () => {
    const data = await postJSON('/api/accounts/enable-mfa', { enable: !mfaEnabled });
    setMfaEnabled(data.mfaEnabled);
    return data.mfaEnabled ? 'MFA enabled' : 'MFA disabled';
  });

  const loadActivity = run('activity', async () => {
    const res = await fetch('/api/accounts/recent-activity');
    const data = await res.json();
    setActivity(data.recentActivity || []);
    return 'Fetched recent activity';
  });

  const toggleLock = run('lock', async () => {
    const data = await postJSON('/api/accounts/lock', { lock: !locked });
    setLocked(!!data.locked);
    return data.locked ? 'Account locked' : 'Account unlocked';
  });

  const overall = riskSummary?.overallRiskScore;
  const overallLevel = overall != null ? riskLevel(overall) : null;
  const critical = threats.filter((t) => t.riskScore >= 90).length;
  const peak = threats.reduce((m, t) => Math.max(m, t.riskScore), 0);

  return (
    <div className="app-shell">
      <div className="bg-grid" aria-hidden="true" />
      <div className="scanlines" aria-hidden="true" />

      <header className="app-header">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <span />
          </div>
          <div>
            <p className="eyebrow">
              <span className="eyebrow-code">CG/AI</span> Threat &amp; fraud intelligence
            </p>
            <h1 className="glitch" data-text="CYBERGUARD AI">CYBERGUARD AI</h1>
            <p className="subtitle">Monitor, analyze, and respond to emerging threats in real time.</p>
          </div>
        </div>
        <div className="header-status">
          <div className={`link-status ${linkDown ? 'down' : loading ? 'syncing' : 'up'}`}>
            <span className="pulse-dot" aria-hidden="true" />
            {linkDown ? 'LINK DOWN' : loading ? 'SYNCING' : 'SYSTEM ONLINE'}
          </div>
          <Clock />
        </div>
      </header>

      {linkDown && (
        <div className="alert-banner" role="alert">
          <WarnIcon size={26} />
          Backend unreachable. Start it with <code>npm --prefix backend run dev</code> on port 4000.
        </div>
      )}

      <main className="dashboard-grid">
        <HudPanel code="01" title="Overall Risk Score" variant="bright" className="summary-card">
          {loading ? (
            <p className="loading-text">Calibrating sensors<span className="blink">_</span></p>
          ) : (
            <div className="summary-body">
              <RingGauge value={overall} label="RISK INDEX" size={260} stroke={12} radar />
              {overallLevel && (
                <div className={`level-badge tone-${overallLevel.tone}`}>
                  {overallLevel.tone !== 'cyan' && <WarnIcon />}
                  THREAT LEVEL // {overallLevel.label}
                </div>
              )}
              <p className="summary-text">{riskSummary?.summary}</p>
            </div>
          )}
        </HudPanel>

        <HudPanel code="04" title="Threat Signal" className="signal-card">
          {loading ? (
            <p className="loading-text">Acquiring signal<span className="blink">_</span></p>
          ) : (
            <SignalBars items={threats} />
          )}
        </HudPanel>

        <div className="stat-strip">
          <div className="stat-tile tone-cyan">
            <span className="stat-label">ACTIVE THREATS</span>
            <span className="stat-value">{loading ? '--' : String(threats.length).padStart(2, '0')}</span>
          </div>
          <div className="stat-tile tone-red">
            <span className="stat-label">CRITICAL (90+)</span>
            <span className="stat-value">{loading ? '--' : String(critical).padStart(2, '0')}</span>
          </div>
          <div className="stat-tile tone-orange">
            <span className="stat-label">PEAK SCORE</span>
            <span className="stat-value">{loading ? '--' : peak}</span>
          </div>
          <div className={`stat-tile ${mfaEnabled ? 'tone-cyan' : 'tone-orange'}`}>
            <span className="stat-label">MFA</span>
            <span className="stat-value">{mfaEnabled ? 'ON' : 'OFF'}</span>
          </div>
          <div className={`stat-tile ${locked ? 'tone-red' : 'tone-cyan'}`}>
            <span className="stat-label">ACCOUNT</span>
            <span className="stat-value">{locked ? 'LOCKED' : 'OPEN'}</span>
          </div>
        </div>

        <HudPanel code="02" title="Security Console" variant="bright" className="account-card"
          aside={<span className={`lock-chip ${locked ? 'is-locked' : ''}`}>{locked ? '🔒 LOCKED' : '🔓 UNLOCKED'}</span>}>
          <label className="field">
            <span className="field-label">TARGET ACCOUNT // EMAIL</span>
            <input type="email" value={accountEmail} onChange={(e) => setAccountEmail(e.target.value)} />
          </label>

          <div className="action-grid">
            <button className="hud-btn" onClick={resetPassword} disabled={busy !== null}>
              <span className="btn-code">A1</span> Reset password
            </button>
            <button className={`hud-btn ${mfaEnabled ? 'is-on' : ''}`} onClick={toggleMfa} disabled={busy !== null}>
              <span className="btn-code">A2</span> {mfaEnabled ? 'Disable MFA' : 'Enable MFA'}
            </button>
            <button className="hud-btn" onClick={loadActivity} disabled={busy !== null}>
              <span className="btn-code">A3</span> Review recent activity
            </button>
            <button className={`hud-btn warn ${locked ? 'is-on' : ''}`} onClick={toggleLock} disabled={busy !== null}>
              <span className="btn-code">A4</span> {locked ? 'Unlock account' : 'Lock account temporarily'}
            </button>
          </div>

          <div className={`console-msg ${actionMsg ? `tone-${actionMsg.tone}` : ''}`} role="status" aria-live="polite">
            <span className="prompt">&gt;</span>
            {busy ? 'Executing…' : actionMsg ? actionMsg.text : 'Awaiting command'}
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
                    <span className="activity-action">{ACTION_LABELS[a.action] || a.action}</span>
                    <span className="activity-source">{a.source}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </HudPanel>

        <HudPanel code="03" title="Active Threat Intelligence" className="threats-card"
          aside={<span className="hud-meta">{loading ? 'SCANNING' : `${threats.length} SIGNALS`}</span>}>
          {loading ? (
            <p className="loading-text">Scanning threat feeds<span className="blink">_</span></p>
          ) : (
            <div className="threat-list">
              {threats.map((item) => {
                const level = riskLevel(item.riskScore);
                return (
                  <article key={item.id} className={`threat-item tone-${level.tone}`}>
                    <div className="threat-top">
                      <div>
                        <span className="threat-id">{item.id.toUpperCase()}</span>
                        <span className="threat-category">{item.category}</span>
                      </div>
                      <RingGauge value={item.riskScore} size={78} stroke={5} />
                    </div>
                    <h3>{item.title}</h3>
                    <div className="threat-level">
                      {level.tone === 'red' && <WarnIcon size={14} />}
                      {level.label}
                    </div>
                    <ul className="indicator-list" aria-label="Indicators">
                      {item.indicators.map((ind) => (
                        <li key={ind}>{ind}</li>
                      ))}
                    </ul>
                    <p className="guidance">
                      <span className="guidance-label">RESPONSE</span>
                      {item.guidance}
                    </p>
                  </article>
                );
              })}
            </div>
          )}
        </HudPanel>
      </main>

      <footer className="app-footer">
        <span>CYBERGUARD AI // HACKTRON BUILD</span>
        <span className="footer-bars" aria-hidden="true">
          {Array.from({ length: 24 }, (_, i) => <i key={i} />)}
        </span>
        <span>SECURE CHANNEL</span>
      </footer>
    </div>
  );
}

export default App;
