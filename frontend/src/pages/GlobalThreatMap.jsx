import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import useCommandTheme from './useCommandTheme';
import HudPanel from '../components/HudPanel';
import ThreatGlobe from '../components/ThreatGlobe';
import Clock from '../components/Clock';
import { get } from '../api';
import './global.css';

const REFRESH_MS = 30_000;
const NEW_FOR_MS = 5 * 60_000;

const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });
const full = new Intl.NumberFormat('en-US');
const fmt = (n, big = false) => (n == null ? '—' : big && n >= 10_000 ? compact.format(n) : full.format(n));

export function timeAgo(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

const EVENT_META = {
  ransomware: { label: 'RANSOMWARE', tone: 'red', advice: 'Leak-site claim. If you work with this organisation, expect phishing that uses the stolen data; verify requests out of band.' },
  attack: { label: 'ATTACK', tone: 'orange', advice: 'Reported in the press. Watch for official notices before acting on emails about it.' },
  exploit: { label: 'EXPLOITED', tone: 'amber', advice: null }, // uses CISA's required action
  breach: { label: 'BREACH', tone: 'violet', advice: 'If you have an account there, change that password (and anywhere you reused it) and turn on two-factor sign-in.' },
  botnet: { label: 'BOTNET C2', tone: 'red', advice: 'Live malware command server. Network teams should block this address at the firewall.' },
  malware: { label: 'MALWARE', tone: 'orange', advice: 'New sample seen in the wild. Keep antivirus definitions current and do not open unexpected attachments.' }
};

function StatTile({ label, value, tone = 'cyan', hint }) {
  return (
    <div className={`gtm-stat tone-${tone}`} title={hint}>
      <span className="gtm-stat-value">{value}</span>
      <span className="gtm-stat-label">{label}</span>
    </div>
  );
}

function BarList({ items, valueKey, labelKey = 'name', sub }) {
  const max = items.reduce((m, x) => Math.max(m, x[valueKey]), 0) || 1;
  return (
    <ol className="gtm-bars">
      {items.map((x) => (
        <li key={x[labelKey]}>
          <div className="gtm-bar-row">
            <span className="gtm-bar-name">{x[labelKey]}</span>
            <span className="gtm-bar-value">{x[valueKey]}</span>
          </div>
          <div className="gtm-bar-track"><i style={{ width: `${(100 * x[valueKey]) / max}%` }} /></div>
          {sub && <div className="gtm-bar-sub">{sub(x)}</div>}
        </li>
      ))}
    </ol>
  );
}

export default function GlobalThreatMap() {
  useCommandTheme();
  const [snap, setSnap] = useState(null);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [pulses, setPulses] = useState([]);
  const [now, setNow] = useState(Date.now());
  const [filter, setFilter] = useState('all');
  const firstSeen = useRef(new Map()); // event id -> first time this page saw it
  const loadedOnce = useRef(false);

  const load = useCallback(async () => {
    try {
      const data = await get('/api/global/snapshot');
      const t = Date.now();
      const fresh = [];
      for (const e of data.events) {
        if (!firstSeen.current.has(e.id)) {
          // Events present on the first load are not "new" to this viewer.
          firstSeen.current.set(e.id, loadedOnce.current ? t : 0);
          if (loadedOnce.current) fresh.push(e);
        }
      }
      loadedOnce.current = true;
      if (fresh.length) {
        const where = new Map(data.countries.map((c) => [c.code, c]));
        setPulses(fresh.map((e) => where.get(e.country)).filter(Boolean).map((c, i) => ({ lat: c.lat, lng: c.lng, id: `${c.code}-${t}-${i}` })));
      }
      setSnap(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    load();
    const poll = setInterval(load, REFRESH_MS);
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => { clearInterval(poll); clearInterval(tick); };
  }, [load]);

  // Keep a steady pulse on the five most-hit countries, plus bursts for new events.
  const ambientPulses = useMemo(() => (snap?.countries || []).slice(0, 5).map((c) => ({ lat: c.lat, lng: c.lng, id: `hot-${c.code}` })), [snap]);
  const allPulses = useMemo(() => [...ambientPulses, ...pulses], [ambientPulses, pulses]);
  useEffect(() => {
    if (!pulses.length) return undefined;
    const t = setTimeout(() => setPulses([]), 9000);
    return () => clearTimeout(t);
  }, [pulses]);

  const t = snap?.totals;
  const country = snap?.countries.find((c) => c.code === selected);
  const liveSources = snap?.sources.filter((s) => s.ok).length ?? 0;
  const events = (snap?.events || []).filter((e) => filter === 'all' || e.type === filter);
  const isNew = (id) => {
    const seen = firstSeen.current.get(id);
    return seen > 0 && now - seen < NEW_FOR_MS;
  };

  return (
    <div className="app-shell gtm-page">
      <div className="bg-grid" aria-hidden="true" />
      <div className="scanlines" aria-hidden="true" />

      <header className="gtm-header">
        <div>
          <p className="eyebrow"><span className="eyebrow-code">CG/AI</span> Worldwide threat surveillance</p>
          <h1 className="gtm-title">GLOBAL THREAT MAP</h1>
          <p className="subtitle">Live ransomware claims, exploited vulnerabilities, breaches and botnet activity from public threat-intelligence feeds.</p>
        </div>
        <div className="gtm-header-status">
          <div className={`link-status ${error ? 'down' : snap ? 'up' : 'syncing'}`}>
            <span className="pulse-dot" aria-hidden="true" />
            {error ? 'FEED LINK DOWN' : snap ? 'LIVE' : 'CONNECTING'}
          </div>
          <span className="gtm-updated">
            {snap ? <>Updated {timeAgo(snap.generatedAt, now)} · {liveSources}/{snap.sources.length} feeds live</> : 'Contacting feeds…'}
          </span>
          <Clock />
        </div>
      </header>

      {error && <div className="alert-banner" role="alert">Could not refresh live data ({error}). Showing the last data received; retrying every 30 seconds.</div>}

      <main className="gtm-grid">
        <section className="gtm-left">
          <HudPanel code="A1" title="Live Totals" variant="bright">
            {!t ? <p className="loading-text">Aggregating feeds<span className="blink">_</span></p> : (
              <div className="gtm-stats">
                <StatTile tone="red" label="Ransomware victims · 24h" value={fmt(t.ransomwareVictims24h)} hint="Organisations newly claimed on ransomware leak sites" />
                <StatTile tone="red" label="Victims · 7 days" value={fmt(t.ransomwareVictims7d)} />
                <StatTile tone="orange" label="Victims · 30 days" value={fmt(t.ransomwareVictims30d)} />
                <StatTile tone="orange" label="Active ransomware groups" value={fmt(t.activeGroups30d)} hint="Groups that posted a victim in the last 30 days" />
                <StatTile label="Countries hit · 30d" value={fmt(t.countriesHit30d)} />
                <StatTile label="Leak-site victims · all time" value={fmt(t.allTimeVictims, true)} hint={`${fmt(t.trackedGroups)} groups tracked by ransomware.live`} />
                <StatTile tone="amber" label="New exploited CVEs · 30d" value={fmt(t.kevAdded30d)} hint={`${fmt(t.kevTotal)} in CISA's catalogue, ${fmt(t.kevRansomware)} used by ransomware`} />
                <StatTile tone="violet" label="Records exposed · 30d" value={fmt(t.recordsExposed30d, true)} hint={`${fmt(t.breachesAdded30d)} breaches disclosed in the last 30 days`} />
                <StatTile tone="red" label="Botnet C2 online" value={fmt(t.c2Online)} hint={`${fmt(t.c2Tracked)} servers on abuse.ch's Feodo blocklist`} />
                <StatTile tone="orange" label="Malware IOCs · 24h" value={snap.abuseKeyConfigured ? fmt(t.iocs24h) : 'KEY'} hint={snap.abuseKeyConfigured ? `${fmt(t.malwareFamilies24h)} malware families` : 'Needs an abuse.ch key'} />
              </div>
            )}
          </HudPanel>

          <HudPanel code="A2" title="Most Active Ransomware Groups" accent="orange" aside={<span className="hud-meta">30 DAYS</span>}>
            {snap ? (
              <BarList items={snap.ransomware.topGroups.slice(0, 8)} valueKey="victims30d"
                sub={(g) => `${g.victims7d} this week · ${g.countries} countr${g.countries === 1 ? 'y' : 'ies'} · last ${timeAgo(g.lastSeen, now)}`} />
            ) : <p className="loading-text">Loading<span className="blink">_</span></p>}
          </HudPanel>

          <HudPanel code="A3" title="Targeted Sectors" aside={<span className="hud-meta">30 DAYS</span>}>
            {snap ? <BarList items={snap.ransomware.topSectors} valueKey="count" /> : <p className="loading-text">Loading<span className="blink">_</span></p>}
          </HudPanel>
        </section>

        <section className="gtm-center">
          <div className="gtm-globe-frame">
            <span className="gtm-corner tl" /><span className="gtm-corner tr" /><span className="gtm-corner bl" /><span className="gtm-corner br" />
            {snap ? (
              <ThreatGlobe countries={snap.countries} arcs={snap.arcs} pulses={allPulses} selected={selected} onSelect={setSelected} />
            ) : (
              <p className="loading-text gtm-globe-loading">Initialising orbital view<span className="blink">_</span></p>
            )}
            <div className="gtm-legend">
              <span><i className="lg-mesh" /> No claims</span>
              <span><i className="lg-hot" /> Ransomware victims (30d)</span>
              <span><i className="lg-arc" /> Same group, consecutive victims</span>
              <span><i className="lg-ring" /> New event</span>
            </div>
            <div className="gtm-hint">Drag to rotate · scroll to zoom · click a country</div>
          </div>

          {country ? (
            <HudPanel code="C1" title={`Country Report — ${country.name}`} variant="bright"
              aside={<button type="button" className="gtm-close" onClick={() => setSelected(null)}>CLOSE ✕</button>}>
              <div className="gtm-country">
                <div className="gtm-stats compact">
                  <StatTile tone="red" label="Victims · 24h" value={country.victims24h} />
                  <StatTile tone="red" label="Victims · 7d" value={country.victims7d} />
                  <StatTile tone="orange" label="Victims · 30d" value={country.victims30d} />
                  <StatTile tone="amber" label="Press-reported · 30d" value={country.attacks30d} />
                  <StatTile label="Botnet C2 online" value={country.c2Online} />
                </div>
                <div className="gtm-country-lists">
                  <div><h4>Groups active here</h4><p>{country.groups.length ? country.groups.join(' · ') : 'None in the last 30 days'}</p></div>
                  <div><h4>Most targeted sectors</h4><p>{country.topSectors.length ? country.topSectors.map((s) => `${s.name} (${s.count})`).join(' · ') : 'Not reported'}</p></div>
                </div>
              </div>
            </HudPanel>
          ) : (
            <p className="gtm-select-hint">Select a country on the globe for its threat report.</p>
          )}
        </section>

        <section className="gtm-right">
          <HudPanel code="B1" title="Live Event Stream" variant="bright" accent="orange"
            aside={<span className="hud-meta">{events.length} EVENTS</span>}>
            <div className="gtm-filters" role="group" aria-label="Filter events">
              {['all', 'ransomware', 'attack', 'exploit', 'breach', 'botnet', 'malware'].map((f) => (
                <button key={f} type="button" className={filter === f ? 'active' : ''} onClick={() => setFilter(f)}>
                  {f === 'all' ? 'ALL' : EVENT_META[f].label}
                </button>
              ))}
            </div>
            <ol className="gtm-events">
              {!snap && <li className="loading-text">Listening<span className="blink">_</span></li>}
              {snap && events.length === 0 && <li className="gtm-empty">No events of this type right now.</li>}
              {events.map((e) => {
                const meta = EVENT_META[e.type];
                const where = e.country && snap.countries.find((c) => c.code === e.country);
                return (
                  <li key={e.id} className={`gtm-event tone-${meta.tone} ${isNew(e.id) ? 'is-new' : ''}`}>
                    <div className="gtm-event-top">
                      <span className="gtm-chip">{meta.label}</span>
                      {isNew(e.id) && <span className="gtm-new">NEW</span>}
                      <span className="gtm-event-time">{timeAgo(e.time, now)}</span>
                    </div>
                    <div className="gtm-event-title">
                      {e.url ? <a href={e.url} target="_blank" rel="noopener noreferrer">{e.title}</a> : e.title}
                    </div>
                    <div className="gtm-event-detail">
                      {e.detail}
                      {where && <button type="button" className="gtm-where" onClick={() => setSelected(where.code)}>{where.name}</button>}
                    </div>
                    <div className="gtm-event-advice">{e.action || meta.advice}</div>
                  </li>
                );
              })}
            </ol>
          </HudPanel>
        </section>

        <section className="gtm-bottom">
          <HudPanel code="D1" title="Newly Exploited Vulnerabilities" accent="orange" aside={<span className="hud-meta">CISA KEV</span>}>
            <ol className="gtm-list">
              {(snap?.exploits || []).slice(0, 6).map((k) => (
                <li key={k.cve}>
                  <div className="gtm-list-top">
                    <a href={k.url} target="_blank" rel="noopener noreferrer">{k.cve}</a>
                    {k.ransomware && <span className="gtm-chip tone-red">USED BY RANSOMWARE</span>}
                    <span className="gtm-event-time">{timeAgo(k.time, now)}</span>
                  </div>
                  <div className="gtm-list-title">{k.vendor} {k.product} — {k.name}</div>
                  <div className="gtm-list-desc">{k.description}</div>
                  <div className="gtm-event-advice"><b>Fix:</b> {k.action} <a href={k.url} target="_blank" rel="noopener noreferrer">Details</a>{k.dueDate ? ` · US federal deadline ${k.dueDate}` : ''}</div>
                </li>
              ))}
            </ol>
          </HudPanel>

          <HudPanel code="D2" title="Breaches Disclosed" accent="orange" aside={<span className="hud-meta">XPOSEDORNOT</span>}>
            <ol className="gtm-list">
              {(snap?.breaches || []).slice(0, 6).map((b) => (
                <li key={b.name}>
                  <div className="gtm-list-top">
                    <span className="gtm-list-name">{b.name}</span>
                    {b.domain && <span className="gtm-muted">{b.domain}</span>}
                    <span className="gtm-event-time">added {timeAgo(b.time, now)}</span>
                  </div>
                  <div className="gtm-list-title">{fmt(b.records)} records · {b.exposedData.slice(0, 5).join(', ')}</div>
                  {b.exposedData.some((d) => /password/i.test(d)) && (
                    <div className="gtm-event-advice"><b>Passwords leaked:</b> change yours there and anywhere you reused it.</div>
                  )}
                </li>
              ))}
            </ol>
          </HudPanel>

          <HudPanel code="D3" title="New Malware in the Wild" accent="orange" aside={<span className="hud-meta">ABUSE.CH</span>}>
            {snap && !snap.abuseKeyConfigured ? (
              <p className="gtm-empty">
                The live malware-sample and IOC feeds (MalwareBazaar, ThreatFox, URLhaus) need a free abuse.ch key.
                Once it's configured on the server, new malware families and samples appear here.
              </p>
            ) : (
              <>
                <BarList items={snap?.malware.families.slice(0, 5) || []} valueKey="iocs" sub={(f) => f.threatType || ''} />
                <ol className="gtm-list">
                  {(snap?.malware.samples || []).slice(0, 4).map((s) => (
                    <li key={s.sha256}>
                      <div className="gtm-list-top">
                        <a href={s.url} target="_blank" rel="noopener noreferrer">{s.family || 'Unclassified'}</a>
                        <span className="gtm-muted">{s.fileType}</span>
                        <span className="gtm-event-time">{timeAgo(s.time, now)}</span>
                      </div>
                      <div className="gtm-hash">{s.sha256}</div>
                    </li>
                  ))}
                </ol>
              </>
            )}
          </HudPanel>

          <HudPanel code="D4" title="Feed Health" aside={<span className="hud-meta">{liveSources}/{snap?.sources.length ?? 0} LIVE</span>}>
            <ul className="gtm-sources">
              {(snap?.sources || []).map((s) => (
                <li key={s.id} className={s.ok ? 'ok' : s.stale ? 'stale' : 'down'}>
                  <span className="gtm-source-dot" aria-hidden="true" />
                  <a href={s.home} target="_blank" rel="noopener noreferrer">{s.name}</a>
                  <span className="gtm-event-time">
                    {s.ok ? `updated ${timeAgo(s.updatedAt, now)}` : s.stale ? `stale · ${s.error}` : `down · ${s.error || 'loading'}`}
                  </span>
                </li>
              ))}
            </ul>
            <p className="gtm-footnote">
              Every figure is counted from these public feeds; nothing is estimated. Victim counts are organisations named on
              ransomware leak sites, so the true number of attacks is higher.
            </p>
          </HudPanel>
        </section>
      </main>
    </div>
  );
}
