import { useEffect, useState } from 'react';
import { get, post } from '../api';

const TABS = [
  { id: 'email-breach', label: 'Email', code: 'C1' },
  { id: 'phishing-email', label: 'Phishing email', code: 'C2' },
  { id: 'url', label: 'Link', code: 'C3' },
  { id: 'file', label: 'File', code: 'C4' },
  { id: 'device', label: 'Computer / device', code: 'C5' },
  { id: 'phone', label: 'Phone', code: 'C6' }
];

const MAX_FILE_BYTES = 300 * 1024 * 1024;
const TONE = { dangerous: 'red', phishing: 'red', malicious: 'red', 'compromise-likely': 'red', 'possible-compromise': 'red',
  suspicious: 'orange', 'weak-signs': 'orange', 'unverified-program': 'orange',
  'no-known-threat': 'cyan', 'no-strong-signs': 'cyan', 'known-legitimate': 'cyan', unknown: 'cyan', clean: 'cyan', 'no-signs-reported': 'cyan' };

async function sha256Hex(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Personal security checks. Each run is saved to the signed-in user's report. */
export default function PersonalChecks({ email, onDone, initialTab = 'email-breach' }) {
  const [tab, setTab] = useState(initialTab);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [results, setResults] = useState({});
  const [url, setUrl] = useState('');
  const [raw, setRaw] = useState('');
  const [logs, setLogs] = useState('');
  const [fileInfo, setFileInfo] = useState(null);
  const [questions, setQuestions] = useState([]);
  const [answers, setAnswers] = useState({});

  useEffect(() => { setTab(initialTab); }, [initialTab]);
  useEffect(() => {
    if (tab === 'phone' && !questions.length) get('/api/me/checks/phone/questions').then((d) => setQuestions(d.questions)).catch(() => {});
  }, [tab, questions.length]);

  const run = async (kind, body) => {
    setBusy(true);
    setError(null);
    try {
      const data = await post(`/api/me/checks/${kind}`, body);
      setResults((r) => ({ ...r, [kind]: data }));
      onDone?.(data.finding);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const pickFile = async (file) => {
    if (!file) return;
    setError(null);
    if (file.size > MAX_FILE_BYTES) { setError('That file is over 300 MB; check a smaller file.'); return; }
    setBusy(true);
    try {
      const sha256 = await sha256Hex(file);
      setFileInfo({ name: file.name, size: file.size, sha256 });
      setBusy(false);
      await run('file', { sha256, fileName: file.name, size: file.size });
    } catch (e) {
      setError(`Could not read the file: ${e.message}`);
      setBusy(false);
    }
  };

  const res = results[tab]?.result;

  return (
    <div className="checks">
      <div className="tab-row" role="tablist" aria-label="Checks">
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} className={tab === t.id ? 'active' : ''} onClick={() => { setTab(t.id); setError(null); }}>
            <span className="btn-code">{t.code}</span> {t.label}
          </button>
        ))}
      </div>

      <div className="check-body">
        {tab === 'email-breach' && (
          <form onSubmit={(e) => { e.preventDefault(); run('email-breach'); }}>
            <p className="check-intro">Checks <b>{email}</b> against XposedOrNot's database of publicly known data breaches. Only your own signed-in address can be checked.</p>
            <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">GO</span> Check my email</button>
          </form>
        )}

        {tab === 'phishing-email' && (
          <form onSubmit={(e) => { e.preventDefault(); run('phishing-email', { raw }); }}>
            <p className="check-intro">
              Paste the <b>full original</b> email, headers included, for the strongest check. Gmail: open the email → ⋮ → <i>Show original</i> → <i>Copy to clipboard</i>.
              Outlook: ⋯ → <i>View</i> → <i>View message source</i>. Checks the sender (SPF, DKIM, DMARC, look-alike domains), links (live OpenPhish feed) and content.
            </p>
            <textarea className="check-text" value={raw} onChange={(e) => setRaw(e.target.value)} rows={7} placeholder="Paste the raw email here…" spellCheck="false" required />
            <button className="hud-btn" type="submit" disabled={busy || raw.trim().length < 20}><span className="btn-code">GO</span> Analyse email</button>
          </form>
        )}

        {tab === 'url' && (
          <form onSubmit={(e) => { e.preventDefault(); run('url', { url }); }}>
            <p className="check-intro">Checks a link without opening it: the live OpenPhish phishing feed, live botnet servers, and look-alike / disguise rules. Copy the link (right-click → Copy link) rather than clicking it.</p>
            <div className="check-inline">
              <input className="check-input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" spellCheck="false" required />
              <button className="hud-btn" type="submit" disabled={busy}><span className="btn-code">GO</span> Check link</button>
            </div>
          </form>
        )}

        {tab === 'file' && (
          <div>
            <p className="check-intro">Pick a file you are unsure about (an email attachment or download). Your browser computes its SHA-256 fingerprint; <b>the file itself is never uploaded</b>. The fingerprint is looked up in malware and known-software databases.</p>
            <label className="file-drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); pickFile(e.dataTransfer.files?.[0]); }}>
              <input type="file" onChange={(e) => pickFile(e.target.files?.[0])} disabled={busy} />
              <span>{busy ? 'Fingerprinting…' : 'Drop a file here or click to choose'}</span>
            </label>
            {fileInfo && <p className="check-meta">{fileInfo.name} · {(fileInfo.size / 1024).toFixed(1)} KB · SHA-256 {fileInfo.sha256.slice(0, 16)}…</p>}
          </div>
        )}

        {tab === 'device' && (
          <form onSubmit={(e) => { e.preventDefault(); run('device', { logs }); }}>
            <p className="check-intro">
              Scans device logs for published spyware indicators (Pegasus, Predator and others). For an iPhone or Android, run Amnesty's free
              {' '}<a href="https://docs.mvt.re/" target="_blank" rel="noopener noreferrer">Mobile Verification Toolkit</a> and paste its output, or paste a sysdiagnose / system log excerpt.
            </p>
            <textarea className="check-text" value={logs} onChange={(e) => setLogs(e.target.value)} rows={6} placeholder="Paste device logs here…" spellCheck="false" required />
            <button className="hud-btn" type="submit" disabled={busy || !logs.trim()}><span className="btn-code">GO</span> Scan logs</button>
          </form>
        )}

        {tab === 'phone' && (
          <form onSubmit={(e) => { e.preventDefault(); run('phone', { answers }); }}>
            <p className="check-intro">A website can't scan your phone, so this is a guided self-check. Answer what you can; each "yes" comes with the fix.</p>
            <ol className="phone-q">
              {questions.map((q) => (
                <li key={q.id}>
                  <span>{q.q}</span>
                  <span className="yn">
                    {[['Yes', true], ['No', false]].map(([l, v]) => (
                      <button key={l} type="button" className={answers[q.id] === v ? (v ? 'active yes' : 'active') : ''} onClick={() => setAnswers((a) => ({ ...a, [q.id]: v }))}>{l}</button>
                    ))}
                  </span>
                </li>
              ))}
            </ol>
            <button className="hud-btn" type="submit" disabled={busy || !Object.keys(answers).length}><span className="btn-code">GO</span> Get my phone report</button>
          </form>
        )}

        {error && <p className="check-error" role="alert">{error}</p>}
        {busy && <p className="loading-text">Checking<span className="blink">_</span></p>}
        {res && !busy && <Result kind={tab} res={res} finding={results[tab]?.finding} />}
      </div>
    </div>
  );
}

function Verdict({ verdict, label, score }) {
  return (
    <div className={`verdict tone-${TONE[verdict] || 'cyan'}`}>
      <span className="verdict-label">{label}</span>
      {score != null && <span className="verdict-score">risk {score}/100</span>}
    </div>
  );
}

function Result({ kind, res, finding }) {
  return (
    <div className="check-result" aria-live="polite">
      {kind === 'email-breach' && (
        <>
          <Verdict verdict={res.breachCount ? (res.passwordBreaches ? 'dangerous' : 'suspicious') : 'no-known-threat'}
            label={res.breachCount ? `Found in ${res.breachCount} breach${res.breachCount === 1 ? '' : 'es'}` : 'Not found in any known breach'} />
          {res.breaches.length > 0 && (
            <ul className="result-list">
              {res.breaches.slice(0, 15).map((b) => (
                <li key={b.name}><b>{b.name}</b>{b.breachedAt ? ` · ${b.breachedAt.slice(0, 4)}` : ''}{b.exposedData.length ? ` · ${b.exposedData.slice(0, 5).join(', ')}` : ''}</li>
              ))}
              {res.breaches.length > 15 && <li>…and {res.breaches.length - 15} more</li>}
            </ul>
          )}
          {!res.breachCount && <p className="check-meta">Good news. Not being in a known breach doesn't guarantee a password is safe, so still use unique passwords and 2FA.</p>}
        </>
      )}

      {(kind === 'url' || kind === 'phishing-email') && (
        <>
          <Verdict verdict={res.verdict} label={res.label} score={res.score} />
          {kind === 'phishing-email' && (
            <p className="check-meta">
              From {res.from || 'unknown'}{res.replyTo ? ` · replies to ${res.replyTo}` : ''} · SPF {res.authentication.spf || '—'} · DKIM {res.authentication.dkim || '—'} · DMARC {res.authentication.dmarc || '—'}
            </p>
          )}
          <ul className="result-list">
            {res.signals.map((s) => <li key={s.id + s.text}>{s.text}</li>)}
            {!res.signals.length && <li>No warning signs found by the rules and feeds checked.</li>}
          </ul>
          {kind === 'phishing-email' && res.links?.length > 0 && (
            <details className="result-links">
              <summary>{res.links.length} link{res.links.length === 1 ? '' : 's'} checked</summary>
              <ul className="result-list">
                {res.links.map((l, i) => <li key={i} className={`tone-${TONE[l.verdict]}`}><code>{l.href.slice(0, 90)}</code> · {l.verdict}{l.mismatch ? ' · shows a different address' : ''}</li>)}
              </ul>
            </details>
          )}
          {res.note && <p className="check-meta">{res.note}</p>}
        </>
      )}

      {kind === 'file' && (
        <>
          <Verdict verdict={res.verdict} label={res.label} />
          {res.malware && <p className="check-meta">MalwareBazaar: {res.malware.family || 'unclassified'}{res.malware.firstSeen ? `, first seen ${res.malware.firstSeen.slice(0, 10)}` : ''} · <a href={res.malware.url} target="_blank" rel="noopener noreferrer">details</a></p>}
          {res.known && <p className="check-meta">Known file{res.known.fileName ? ` "${res.known.fileName}"` : ''} from {res.known.source}.</p>}
          {res.note && <p className="check-meta">{res.note}</p>}
        </>
      )}

      {kind === 'device' && (
        <>
          <Verdict verdict={res.verdict} label={res.verdict === 'clean' ? 'No known spyware indicators' : res.verdict === 'compromise-likely' ? 'Spyware indicators found' : 'Suspicious indicators'} />
          <p className="check-meta">{res.summary} ({res.scannedLines} lines scanned)</p>
        </>
      )}

      {kind === 'phone' && (
        <>
          <Verdict verdict={res.verdict} label={res.flagged.length ? `${res.flagged.length} warning sign${res.flagged.length === 1 ? '' : 's'}` : 'No warning signs reported'} />
          <p className="check-meta">{res.note}</p>
        </>
      )}

      {finding ? (
        <div className="result-fix">
          <span className="guidance-label">WHAT TO DO</span>
          <ol>{finding.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          <p className="check-meta">Added to your threat report below.</p>
        </div>
      ) : <p className="check-meta">Nothing was added to your threat report.</p>}
    </div>
  );
}
