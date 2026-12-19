import { useCallback, useEffect, useState } from 'react';
import HudPanel from './components/HudPanel';
import RingGauge, { riskLevel } from './components/RingGauge';
import Clock from './components/Clock';
import SignalBars from './components/SignalBars';
import WarnIcon from './components/WarnIcon';
import SecurityConsole from './components/SecurityConsole';
import FraudScanner from './components/FraudScanner';
import ForensicsScanner from './components/ForensicsScanner';
import { get } from './api';

function App() {
  const [threats, setThreats] = useState([]);
  const [riskSummary, setRiskSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [linkDown, setLinkDown] = useState(false);
  const [account, setAccount] = useState(null);

  const loadThreats = useCallback(async () => {
    try {
      const [threatData, scoreData] = await Promise.all([
        get('/api/threat-intel'),
        get('/api/threat-intel/risk-score')
      ]);
      setThreats(threatData.data);
      setRiskSummary(scoreData);
      setLinkDown(false);
    } catch (error) {
      console.error(error);
      setLinkDown(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadThreats(); }, [loadThreats]);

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
          <div className={`stat-tile ${account?.mfaEnabled ? 'tone-cyan' : 'tone-orange'}`}>
            <span className="stat-label">MFA</span>
            <span className="stat-value">{account ? (account.mfaEnabled ? 'ON' : 'OFF') : '--'}</span>
          </div>
          <div className={`stat-tile ${account?.locked ? 'tone-red' : 'tone-cyan'}`}>
            <span className="stat-label">ACCOUNT</span>
            <span className="stat-value">{account ? (account.locked ? 'LOCKED' : 'OPEN') : '--'}</span>
          </div>
        </div>

        <HudPanel code="02" title="Security Console" variant="bright" className="account-card"
          aside={<span className={`lock-chip ${account?.locked ? 'is-locked' : ''}`}>{account?.locked ? '🔒 LOCKED' : '🔓 UNLOCKED'}</span>}>
          <SecurityConsole onStatusChange={setAccount} />
        </HudPanel>

        <HudPanel code="05" title="Fraud Transaction Scanner" className="fraud-card"
          aside={<span className="hud-meta">ML SCORING</span>}>
          <FraudScanner />
        </HudPanel>

        <HudPanel code="06" title="Cyber Forensics — Spyware IOC Scan" accent="orange" className="forensics-card"
          aside={<span className="hud-meta">DETECTION</span>}>
          <ForensicsScanner />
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
