import { useEffect, useState } from 'react';

function App() {
  const [threats, setThreats] = useState([]);
  const [riskSummary, setRiskSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [accountEmail, setAccountEmail] = useState('user@example.com');
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [locked, setLocked] = useState(false);
  const [activity, setActivity] = useState([]);
  const [actionMsg, setActionMsg] = useState('');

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
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, []);

  return (
    <div className="app-shell">
      <header className="app-header">
        <div>
          <p className="eyebrow">CyberGuard AI</p>
          <h1>Cybersecurity & Fraud Risk Intelligence</h1>
          <p className="subtitle">Monitor, analyze, and respond to emerging threats in real time.</p>
        </div>
      </header>

      <main className="dashboard-grid">
        <section className="card summary-card">
          <h2>Overall Risk Score</h2>
          {loading ? (
            <p>Loading risk data…</p>
          ) : (
            <>
              <div className="score-pill">{riskSummary?.overallRiskScore || '—'}</div>
              <p>{riskSummary?.summary}</p>
            </>
          )}
        </section>
        <section className="card account-card">
          <h2>Account Actions</h2>

          <div style={{ marginBottom: 12 }}>
            <label style={{ display: 'block', marginBottom: 6 }}>Email</label>
            <input value={accountEmail} onChange={(e) => setAccountEmail(e.target.value)} style={{ padding: 8, width: '100%', borderRadius: 8 }} />
          </div>

          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <button onClick={async () => {
              setActionMsg('');
              try {
                const res = await fetch('/api/accounts/reset-password', {
                  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: accountEmail })
                });
                const data = await res.json();
                setActionMsg(data.message || 'Reset requested');
              } catch (e) { setActionMsg('Request failed'); }
            }}>Reset password</button>

            <button onClick={async () => {
              try {
                const res = await fetch('/api/accounts/enable-mfa', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enable: !mfaEnabled }) });
                const data = await res.json();
                setMfaEnabled(data.mfaEnabled);
                setActionMsg(data.mfaEnabled ? 'MFA enabled' : 'MFA disabled');
              } catch (e) { setActionMsg('Request failed'); }
            }}>{mfaEnabled ? 'Disable MFA' : 'Enable MFA'}</button>

            <button onClick={async () => {
              try {
                const res = await fetch('/api/accounts/recent-activity');
                const data = await res.json();
                setActivity(data.recentActivity || []);
                setActionMsg('Fetched recent activity');
              } catch (e) { setActionMsg('Request failed'); }
            }}>Review recent activity</button>

            <button onClick={async () => {
              try {
                const res = await fetch('/api/accounts/lock', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ lock: !locked }) });
                const data = await res.json();
                setLocked(!!data.locked);
                setActionMsg(data.locked ? 'Account locked' : 'Account unlocked');
              } catch (e) { setActionMsg('Request failed'); }
            }}>{locked ? 'Unlock account' : 'Lock account temporarily'}</button>
          </div>

          {actionMsg && <p style={{ marginTop: 12 }}>{actionMsg}</p>}

          {activity.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <h3>Recent Activity</h3>
              <ul>
                {activity.map((a, idx) => (
                  <li key={idx}>{new Date(a.ts).toLocaleString()} — {a.action} ({a.source})</li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section className="card threats-card">
          <h2>Active Threat Intelligence</h2>
          {loading ? (
            <p>Loading threats…</p>
          ) : (
            <div className="threat-list">
              {threats.map((item) => (
                <article key={item.id} className="threat-item">
                  <div className="threat-header">
                    <span className="threat-category">{item.category}</span>
                    <span className="threat-score">{item.riskScore}</span>
                  </div>
                  <h3>{item.title}</h3>
                  <p>Indicators: {item.indicators.join(', ')}</p>
                  <p className="guidance">{item.guidance}</p>
                </article>
              ))}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

export default App;
