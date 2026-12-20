import { useState } from 'react';
import { post } from '../api';
import WarnIcon from './WarnIcon';

const SEV_TONE = { critical: 'red', high: 'red', medium: 'orange', low: 'cyan', info: 'cyan' };
const KIND_LABEL = { 'email-breach': 'EMAIL BREACH', 'phishing-email': 'PHISHING EMAIL', url: 'LINK', file: 'FILE', device: 'DEVICE', phone: 'PHONE' };
const when = (iso) => new Date(iso).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });

/** The signed-in user's findings, each with fix steps they can tick off. */
export default function ThreatReport({ report, onChange }) {
  const [showResolved, setShowResolved] = useState(false);
  const [done, setDone] = useState({}); // finding id -> set of ticked step indexes (this device only)
  const [busy, setBusy] = useState(null);
  const open = report.findings.filter((f) => f.status === 'open');
  const resolved = report.findings.filter((f) => f.status !== 'open');
  const list = showResolved ? [...open, ...resolved] : open;

  const act = async (f, action) => {
    setBusy(f.id);
    try {
      const data = await post(`/api/me/findings/${f.id}/${action}`);
      onChange?.(data);
    } finally {
      setBusy(null);
    }
  };
  const tick = (id, i) => setDone((d) => {
    const s = new Set(d[id] || []);
    if (s.has(i)) s.delete(i); else s.add(i);
    return { ...d, [id]: s };
  });

  if (!report.findings.length) {
    return (
      <div className="report-empty">
        <p><b>No problems found yet.</b> Run the checks above. Anything that needs attention appears here with step-by-step fixes, and your risk score updates.</p>
        <p className="check-meta">Checks run: {report.checks.filter((c) => c.lastRun).length} of {report.checks.length}.</p>
      </div>
    );
  }

  return (
    <>
      <div className="report-bar">
        <span>{open.length} open · {resolved.length} resolved</span>
        {resolved.length > 0 && <button type="button" className="link-btn" onClick={() => setShowResolved((v) => !v)}>{showResolved ? 'Hide resolved' : 'Show resolved'}</button>}
      </div>
      {!open.length && <p className="report-empty">Everything is resolved. Re-run the checks every few months, or whenever something feels off.</p>}
      <div className="threat-list">
        {list.map((f) => {
          const tone = f.status === 'open' ? SEV_TONE[f.severity] : 'cyan';
          const ticked = done[f.id] || new Set();
          return (
            <article key={f.id} className={`threat-item finding tone-${tone} ${f.status !== 'open' ? 'is-resolved' : ''}`}>
              <div className="threat-top">
                <div>
                  <span className="threat-id">{KIND_LABEL[f.kind] || f.kind.toUpperCase()}</span>
                  <span className="threat-category">{f.status === 'open' ? f.severity : `resolved ${f.resolvedAt ? when(f.resolvedAt) : ''}`}</span>
                </div>
                <span className="finding-date">{when(f.updatedAt || f.createdAt)}</span>
              </div>
              <h3>{f.status === 'open' && ['critical', 'high'].includes(f.severity) && <WarnIcon size={14} />} {f.title}</h3>
              <p className="finding-summary">{f.summary}</p>
              {f.details?.length > 0 && (
                <details className="finding-details">
                  <summary>Details ({f.details.length})</summary>
                  <ul>{f.details.map((d) => <li key={d}>{d}</li>)}</ul>
                </details>
              )}
              <div className="guidance">
                <span className="guidance-label">FIX IT · {ticked.size}/{f.steps.length}</span>
                <ol className="fix-steps">
                  {f.steps.map((s, i) => (
                    <li key={s} className={ticked.has(i) ? 'done' : ''}>
                      <label><input type="checkbox" checked={ticked.has(i)} onChange={() => tick(f.id, i)} disabled={f.status !== 'open'} /> {s}</label>
                    </li>
                  ))}
                </ol>
              </div>
              <div className="finding-foot">
                <span className="check-meta">Source: {f.source}</span>
                {f.status === 'open'
                  ? <button type="button" className="hud-btn" disabled={busy === f.id} onClick={() => act(f, 'resolve')}><span className="btn-code">✓</span> Mark as fixed</button>
                  : <button type="button" className="link-btn" disabled={busy === f.id} onClick={() => act(f, 'reopen')}>Reopen</button>}
              </div>
            </article>
          );
        })}
      </div>
    </>
  );
}
