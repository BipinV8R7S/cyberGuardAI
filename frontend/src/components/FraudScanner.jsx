import { useState } from 'react';
import { post } from '../api';
import RingGauge from './RingGauge';

const PRESETS = {
  typical: { label: 'Typical purchase', amount: 42, deviceScore: 0.55, velocity: 1, merchantRisk: 1 },
  suspicious: { label: 'Suspicious', amount: 4800, deviceScore: 0.06, velocity: 7, merchantRisk: 4 }
};

const VERDICT_TONE = { approve: 'cyan', review: 'amber', block: 'red' };

export default function FraudScanner() {
  const [form, setForm] = useState(PRESETS.typical);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));
  const preset = (name) => () => { setForm(PRESETS[name]); setResult(null); setError(null); };

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const data = await post('/api/fraud/score', {
        amount: Number(form.amount),
        deviceScore: Number(form.deviceScore),
        velocity: Number(form.velocity),
        merchantRisk: Number(form.merchantRisk)
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fraud-scanner">
      <p className="panel-intro">Score a transaction with the trained ML models (Random Forest, XGBoost and Isolation Forest).</p>
      <div className="preset-row">
        <button type="button" className="chip-btn" onClick={preset('typical')}>Load typical</button>
        <button type="button" className="chip-btn" onClick={preset('suspicious')}>Load suspicious</button>
      </div>

      <form className="fraud-form" onSubmit={submit}>
        <label className="field compact">
          <span className="field-label">AMOUNT ($)</span>
          <input type="number" min="0" step="0.01" value={form.amount} onChange={set('amount')} required />
        </label>
        <label className="field compact">
          <span className="field-label">DEVICE TRUST (0–1)</span>
          <input type="number" min="0" max="1" step="0.01" value={form.deviceScore} onChange={set('deviceScore')} required />
        </label>
        <label className="field compact">
          <span className="field-label">VELOCITY (TX/HR)</span>
          <input type="number" min="0" max="1000" step="1" value={form.velocity} onChange={set('velocity')} required />
        </label>
        <label className="field compact">
          <span className="field-label">MERCHANT RISK (0–4)</span>
          <input type="number" min="0" max="4" step="1" value={form.merchantRisk} onChange={set('merchantRisk')} required />
        </label>
        <button className="hud-btn span-2" type="submit" disabled={busy}>
          <span className="btn-code">▸</span> {busy ? 'Scoring…' : 'Score transaction'}
        </button>
      </form>

      {error && <div className="console-msg tone-error"><span className="prompt">&gt;</span>{error}</div>}

      {result && (
        <div className={`fraud-result tone-${VERDICT_TONE[result.verdict]}`}>
          <RingGauge value={result.riskScore} size={120} stroke={8} label="FRAUD RISK" />
          <div className="fraud-readout">
            <div className={`verdict-badge tone-${VERDICT_TONE[result.verdict]}`}>{result.verdict.toUpperCase()}</div>
            <dl>
              <div><dt>Fraud probability</dt><dd>{(result.fraudProbability * 100).toFixed(1)}%</dd></div>
              {Object.entries(result.modelProbabilities).map(([model, p]) => (
                <div key={model}><dt>{model.replace('_', ' ')}</dt><dd>{(p * 100).toFixed(1)}%</dd></div>
              ))}
              <div><dt>Anomaly (isolation forest)</dt><dd>{result.anomaly ? 'YES' : 'no'}</dd></div>
            </dl>
          </div>
        </div>
      )}
    </div>
  );
}
