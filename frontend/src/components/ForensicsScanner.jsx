import { useEffect, useState } from 'react';
import { get, post } from '../api';
import WarnIcon from './WarnIcon';

const SAMPLE = `2024-05-01 09:58:10 assistantd outbound request to free247downloads.com
2024-05-01 09:58:12 launchd started process "bh" (pid 914)
2024-05-01 09:58:13 file created: /private/var/tmp/bh
2024-05-01 09:58:14 roleaccountd staging in com.apple.xpc.roleaccountd.staging
2024-05-01 10:02:55 mobilesafari loaded https://news.example.com
2024-05-01 10:03:01 backupd routine backup completed`;

const VERDICT = {
  clean: { tone: 'cyan', label: 'NO INDICATORS FOUND' },
  suspicious: { tone: 'amber', label: 'SUSPICIOUS — REVIEW' },
  'compromise-likely': { tone: 'red', label: 'COMPROMISE LIKELY' }
};

const SEVERITY_TONE = { critical: 'red', high: 'orange', medium: 'amber' };

export default function ForensicsScanner() {
  const [logs, setLogs] = useState('');
  const [feed, setFeed] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    get('/api/forensics/iocs').then(setFeed).catch(() => setFeed(null));
  }, []);

  const scan = async () => {
    setBusy(true);
    setError(null);
    try {
      // /report = detection + attack trace-back (timeline, vector) + remediation plan.
      setResult(await post('/api/forensics/report', { logs }));
    } catch (err) {
      setError(err.message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  };

  const fmt = (iso) => (iso ? new Date(iso).toLocaleString([], { hour12: false }) : '—');

  const onFile = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setLogs(String(reader.result).slice(0, 200000));
    reader.readAsText(file);
  };

  const verdict = result ? VERDICT[result.verdict] : null;

  return (
    <div className="forensics">
      <p className="panel-intro">
        Scan mobile device logs for known mercenary-spyware indicators of compromise (Pegasus, Predator).
        Detection only — public IOCs from Amnesty International &amp; Citizen Lab research, as used by the open-source MVT toolkit.
        {feed && <span className="feed-note"> {feed.total} indicators · feed {feed.updated}</span>}
      </p>

      <div className="forensics-controls">
        <button type="button" className="chip-btn" onClick={() => setLogs(SAMPLE)}>Load sample log</button>
        <label className="chip-btn file-btn">
          Upload log file
          <input type="file" accept=".txt,.log,.json,text/plain" onChange={onFile} hidden />
        </label>
        <button type="button" className="chip-btn" onClick={() => { setLogs(''); setResult(null); }}>Clear</button>
      </div>

      <label className="field">
        <span className="field-label">DEVICE LOG TEXT</span>
        <textarea rows={7} value={logs} onChange={(e) => setLogs(e.target.value)}
          placeholder="Paste sysdiagnose / unified-log / process output here…" spellCheck="false" />
      </label>

      <button className="hud-btn span-2 scan-btn" onClick={scan} disabled={busy || !logs.trim()}>
        <span className="btn-code">⌕</span> {busy ? 'Scanning…' : 'Run forensic scan'}
      </button>

      {error && <div className="console-msg tone-error"><span className="prompt">&gt;</span>{error}</div>}

      {result && (
        <div className="forensics-result">
          <div className={`verdict-banner tone-${verdict.tone}`}>
            {verdict.tone !== 'cyan' && <WarnIcon size={20} />}
            <strong>{verdict.label}</strong>
            <span>{result.matchCount} match{result.matchCount === 1 ? '' : 'es'} · {result.scannedLines} lines</span>
          </div>
          <p className="result-summary">{result.summary}</p>

          {result.matches.length > 0 && (
            <ul className="ioc-matches">
              {result.matches.map((m) => (
                <li key={m.indicator} className={`tone-${SEVERITY_TONE[m.severity]}`}>
                  <div className="ioc-head">
                    <code>{m.indicator}</code>
                    <span className="ioc-tags">
                      <span className="ioc-type">{m.type}</span>
                      <span className="ioc-family">{m.family}</span>
                      <span className="ioc-sev">{m.severity}</span>
                    </span>
                  </div>
                  <p className="ioc-note">{m.note}</p>
                  {m.occurrences[0]?.line && (
                    <p className="ioc-line">line {m.occurrences[0].line}: <span>{m.occurrences[0].text}</span></p>
                  )}
                </li>
              ))}
            </ul>
          )}

          {result.timeline?.length > 0 && (
            <section className="report-block">
              <h4 className="report-head">ATTACK TRACE-BACK</h4>
              <div className="trace-meta">
                <span>CONFIDENCE <strong>{result.confidence}</strong></span>
                <span>FIRST SEEN <strong>{fmt(result.firstSeen)}</strong></span>
                <span>LAST SEEN <strong>{fmt(result.lastSeen)}</strong></span>
              </div>

              {result.likelyVectors?.length > 0 && (
                <div className="vectors">
                  <span className="field-label">LIKELY DELIVERY VECTOR</span>
                  {result.likelyVectors.map((v) => (
                    <div key={v.vector} className="vector-row">
                      <strong>{v.vector}</strong>
                      <span>{v.note}</span>
                    </div>
                  ))}
                </div>
              )}

              <ol className="timeline">
                {result.timeline.map((e, i) => (
                  <li key={`${e.line}-${i}`} className={`tone-${SEVERITY_TONE[e.severity]}`}>
                    <time>{e.ts ? fmt(e.ts) : `line ${e.line}`}</time>
                    <code>{e.indicator}</code>
                    <span className="tl-text">{e.text}</span>
                  </li>
                ))}
              </ol>
            </section>
          )}

          {result.remediation?.length > 0 && (
            <section className="report-block">
              <h4 className="report-head">
                {result.verdict === 'clean' ? 'HARDENING RECOMMENDATIONS' : 'RESPONSE PLAN — TRACE · REMOVE · DEFEND'}
              </h4>
              <div className="remediation">
                {result.remediation.map((phase) => (
                  <div key={phase.key} className={`phase phase-${phase.key}`}>
                    <div className="phase-head">
                      <span className="phase-label">{phase.label}</span>
                      <span className="phase-note">{phase.note}</span>
                    </div>
                    <ol>
                      {phase.steps.map((s) => (
                        <li key={s.title}>
                          <strong>{s.title}</strong>
                          <p>{s.detail}</p>
                        </li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
