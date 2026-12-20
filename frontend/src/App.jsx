import { useCallback, useEffect, useState } from 'react';
import HudPanel from './components/HudPanel';
import RingGauge from './components/RingGauge';
import Clock from './components/Clock';
import WarnIcon from './components/WarnIcon';
import SecurityConsole from './components/SecurityConsole';
import PersonalChecks from './components/PersonalChecks';
import ThreatReport from './components/ThreatReport';
import FraudScanner from './components/FraudScanner';
import ForensicsScanner from './components/ForensicsScanner';
import { get, getToken, onTokenChange } from './api';

const LEVEL_TONE = { LOW: 'cyan', ELEVATED: 'amber', HIGH: 'orange', CRITICAL: 'red' };
const ago = (iso) => {
  const s = Math.round((Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};

function App() {
  const [session, setSession] = useState(null); // { account, sessions }
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(Boolean(getToken()));
  const [linkDown, setLinkDown] = useState(false);
  const [checkTab, setCheckTab] = useState('email-breach');

  const loadSession = useCallback(async () => {
    if (!getToken()) {
      setSession(null);
      setReport(null);
      setLoading(false);
      return;
    }
    try {
      const [me, rep] = await Promise.all([get('/api/accounts/me'), get('/api/me/report')]);
      setSession(me);
      setReport(rep);
      setLinkDown(false);
    } catch (e) {
      if (e.status === 0) setLinkDown(true);
      if (e.status === 401) { setSession(null); setReport(null); }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSession();
    return onTokenChange(() => loadSession());
  }, [loadSession]);

  const refreshReport = useCallback(async () => {
    try { setReport(await get('/api/me/report')); } catch { /* keep the last report */ }
  }, []);

  const account = session?.account;
  const openCount = report?.open ?? 0;
  const ran = report?.checks.filter((c) => c.lastRun).length ?? 0;
  const levelTone = report ? LEVEL_TONE[report.level] : 'cyan';
  const openChecks = (kind) => {
    setCheckTab(kind);
    document.querySelector('.checks-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="app-shell">
      <div className="bg-grid" aria-hidden="true" />
      <div className="scanlines" aria-hidden="true" />

      <header className="app-header">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true"><span /></div>
          <div>
            <p className="eyebrow"><span className="eyebrow-code">CG/AI</span> Personal threat &amp; fraud defence</p>
            <h1 className="glitch" data-text="CYBERGUARD AI">CYBERGUARD AI</h1>
            <p className="subtitle">Check whether your email, links, files and devices are compromised, and get step-by-step fixes.</p>
          </div>
        </div>
        <div className="header-status">
          <div className={`link-status ${linkDown ? 'down' : loading ? 'syncing' : 'up'}`}>
            <span className="pulse-dot" aria-hidden="true" />
            {linkDown ? 'LINK DOWN' : loading ? 'SYNCING' : account ? 'PROTECTED SESSION' : 'SIGNED OUT'}
          </div>
          <Clock />
        </div>
      </header>

      {linkDown && (
        <div className="alert-banner" role="alert">
          <WarnIcon size={26} />
          Backend unreachable. Retrying when you take your next action.
        </div>
      )}

      <main className="dashboard-grid">
        <HudPanel code="01" title="Your Risk Score" variant="bright" className="summary-card">
          {loading ? (
            <p className="loading-text">Loading your report<span className="blink">_</span></p>
          ) : !report ? (
            <div className="summary-body">
              <RingGauge value={0} label="NOT CHECKED" size={240} stroke={12} radar />
              <p className="summary-text">Sign in and run the checks. Your score is built only from what the checks find for <b>you</b>: no sample data, no random numbers.</p>
            </div>
          ) : (
            <div className="summary-body">
              <RingGauge value={report.score} label="RISK INDEX" size={260} stroke={12} radar />
              <div className={`level-badge tone-${levelTone}`}>
                {levelTone !== 'cyan' && <WarnIcon />}
                THREAT LEVEL // {report.level}
              </div>
              <p className="summary-text">{report.summary}</p>
              {ran < report.checks.length && <p className="summary-text dim">Based on {ran} of {report.checks.length} checks. Run the rest for a complete picture.</p>}
            </div>
          )}
        </HudPanel>

        <HudPanel code="04" title="Check Coverage" className="signal-card">
          <ul className="coverage">
            {(report?.checks || [
              { kind: 'email-breach', label: 'Email breach check' }, { kind: 'phishing-email', label: 'Phishing email check' },
              { kind: 'url', label: 'Link check' }, { kind: 'file', label: 'File check' },
              { kind: 'device', label: 'Device spyware scan' }, { kind: 'phone', label: 'Phone self-check' }
            ]).map((c) => (
              <li key={c.kind} className={c.lastRun ? 'done' : ''}>
                <button type="button" onClick={() => openChecks(c.kind)} disabled={!account}>
                  <span className="cov-dot" aria-hidden="true" />
                  <span className="cov-label">{c.label}</span>
                  <span className="cov-meta">{c.lastRun ? `${ago(c.lastRun.at)} · ${c.lastRun.summary}` : 'not run yet'}</span>
                </button>
              </li>
            ))}
          </ul>
        </HudPanel>

        <div className="stat-strip">
          <div className={`stat-tile ${openCount ? 'tone-red' : 'tone-cyan'}`}>
            <span className="stat-label">OPEN PROBLEMS</span>
            <span className="stat-value">{report ? String(openCount).padStart(2, '0') : '--'}</span>
          </div>
          <div className={`stat-tile ${report?.counts.critical ? 'tone-red' : 'tone-cyan'}`}>
            <span className="stat-label">CRITICAL</span>
            <span className="stat-value">{report ? String(report.counts.critical).padStart(2, '0') : '--'}</span>
          </div>
          <div className="stat-tile tone-orange">
            <span className="stat-label">CHECKS RUN</span>
            <span className="stat-value">{report ? `${ran}/${report.checks.length}` : '--'}</span>
          </div>
          <div className={`stat-tile ${account?.mfaEnabled ? 'tone-cyan' : 'tone-orange'}`}>
            <span className="stat-label">2FA</span>
            <span className="stat-value">{account ? (account.mfaEnabled ? 'ON' : 'OFF') : '--'}</span>
          </div>
          <div className={`stat-tile ${account?.locked ? 'tone-red' : 'tone-cyan'}`}>
            <span className="stat-label">SIGN-INS</span>
            <span className="stat-value">{account ? (account.locked ? 'FROZEN' : 'OPEN') : '--'}</span>
          </div>
        </div>

        <HudPanel code="02" title={account ? 'Account Security' : 'Sign In'} variant="bright" className="account-card"
          aside={account && <span className={`lock-chip ${account.locked ? 'is-locked' : ''}`}>{account.locked ? '🔒 FROZEN' : '🔓 OPEN'}</span>}>
          <SecurityConsole session={session} onChange={loadSession} />
        </HudPanel>

        <HudPanel code="03" title="Run a Security Check" variant="bright" accent="orange" className="checks-card"
          aside={<span className="hud-meta">LIVE SOURCES</span>}>
          {account
            ? <PersonalChecks email={account.email} onDone={refreshReport} initialTab={checkTab} />
            : <p className="report-empty">Sign in (or create a free account) to check your email for breaches, analyse a suspicious email, link or file, scan device logs for spyware, and run a phone self-check.</p>}
        </HudPanel>

        <HudPanel code="05" title="Your Threat Report" className="threats-card"
          aside={<span className="hud-meta">{report ? `${openCount} OPEN` : 'SIGNED OUT'}</span>}>
          {report ? <ThreatReport report={report} onChange={setReport} /> : (
            <p className="report-empty">
              Your personal findings and fix-it steps appear here after you sign in and run checks. For what is happening worldwide right now,
              open the <a href="/global">Global Threat Map</a>.
            </p>
          )}
        </HudPanel>

        <HudPanel code="06" title="Fraud Transaction Scanner" className="fraud-card" aside={<span className="hud-meta">ML SCORING</span>}>
          <FraudScanner />
        </HudPanel>

        <HudPanel code="07" title="Spyware IOC Incident Report" accent="orange" className="forensics-card" aside={<span className="hud-meta">FORENSICS</span>}>
          <ForensicsScanner />
        </HudPanel>
      </main>

      <footer className="app-footer">
        <span>CYBERGUARD AI // HACKTRON BUILD</span>
        <span className="footer-bars" aria-hidden="true">{Array.from({ length: 24 }, (_, i) => <i key={i} />)}</span>
        <span>SECURE CHANNEL</span>
      </footer>
    </div>
  );
}

export default App;
