import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import useCommandTheme from './useCommandTheme';
import HudPanel from '../components/HudPanel';
import ThreatGlobe from '../components/ThreatGlobe';
import Clock from '../components/Clock';
import { get } from '../api';
import './global.css';

const REFRESH_MS = 30_000;
const NEW_FOR_MS = 5 * 60_000;
const VERSION_CHECK_MS = 5 * 60_000;
// People who asked their system for less motion get a still globe by default.
const REDUCED_MOTION = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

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
  malware: { label: 'MALWARE', tone: 'orange', advice: 'New sample seen in the wild. Keep antivirus definitions current and do not open unexpected attachments.' },
  outage: { label: 'OUTAGE', tone: 'green', advice: 'Internet or mobile service disrupted. Expect calls, texts and two-factor codes to be delayed; scammers sometimes pose as the carrier during outages.' }
};

const LAYERS = [
  ['ransomware', 'RANSOM', 'Ransomware campaign arcs'],
  ['web', 'WEB', 'Web (Layer 7) attack arcs'],
  ['ddos', 'DDOS', 'DDoS (Layer 3) attack arcs'],
  ['outages', 'OUTAGES', 'Internet and mobile network outages'],
  ['spikes', 'SPIKES', 'Ransomware hotspot spikes'],
  ['labels', 'LABELS', 'Country labels']
];

function PairList({ pairs, tone, country }) {
  if (!pairs.length) return <p className="gtm-empty">No attack pairs reported in the last 24 hours.</p>;
  const max = pairs[0].share || 1;
  const involves = (p) => p.from === country || p.to === country;
  // With a country selected, list its routes first and fade the others.
  const shown = country ? [...pairs.filter(involves), ...pairs.filter((p) => !involves(p))] : pairs;
  return (
    <ol className={`gtm-bars gtm-pairs tone-${tone}`}>
      {country && !pairs.some(involves) && <li className="gtm-empty">None of the top routes involve this country.</li>}
      {shown.slice(0, 6).map((p) => (
        <li key={`${p.from}-${p.to}`} className={country ? (involves(p) ? 'is-match' : 'is-faded') : ''}>
          <div className="gtm-bar-row">
            <span className="gtm-bar-name">{p.fromName} → {p.toName}</span>
            <span className="gtm-bar-value">{p.share}%</span>
          </div>
          <div className="gtm-bar-track"><i style={{ width: `${(100 * p.share) / max}%` }} /></div>
        </li>
      ))}
    </ol>
  );
}

/** Shown on side panels while a country is selected: what they're limited to, and a way back. */
function CountryChip({ name, onClear }) {
  return (
    <div className="gtm-country-chip" role="status">
      Only <b>{name}</b>
      <button type="button" onClick={onClear} aria-label="Show all countries">✕ ALL</button>
    </div>
  );
}

function StatTile({ label, value, tone = 'cyan', hint, onClick, active }) {
  const body = (
    <>
      <span className="gtm-stat-value">{value}</span>
      <span className="gtm-stat-label">{label}</span>
    </>
  );
  return onClick ? (
    <button type="button" className={`gtm-stat tone-${tone} is-link ${active ? 'active' : ''}`} title={hint ? `${hint} — click to show these events` : 'Click to show these events'} onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className={`gtm-stat tone-${tone}`} title={hint}>{body}</div>
  );
}

function BarList({ items, valueKey, labelKey = 'name', sub, onPick, activeName, matches = null }) {
  const max = items.reduce((m, x) => Math.max(m, x[valueKey]), 0) || 1;
  return (
    <ol className={`gtm-bars ${onPick ? 'pickable' : ''}`}>
      {items.map((x) => (
        <li key={x[labelKey]} className={`${activeName === x[labelKey] ? 'active' : ''} ${matches ? (matches.has(x[labelKey]) ? 'is-match' : 'is-faded') : ''}`}>
          {(() => {
            const body = (
              <>
                <span className="gtm-bar-row">
                  <span className="gtm-bar-name">{x[labelKey]}</span>
                  <span className="gtm-bar-value">{x[valueKey]}</span>
                </span>
                <span className="gtm-bar-track" aria-hidden="true"><i style={{ width: `${(100 * x[valueKey]) / max}%` }} /></span>
                {sub && <span className="gtm-bar-sub">{sub(x)}</span>}
              </>
            );
            // A real button, so keyboards and screen readers treat it as one.
            return onPick ? (
              <button type="button" className="gtm-bar-btn" title="Show on the globe"
                aria-pressed={activeName === x[labelKey]} onClick={() => onPick(x[labelKey])}>{body}</button>
            ) : body;
          })()}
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
  const [focus, setFocus] = useState(null); // { kind: 'group' | 'sector', value }
  const [layers, setLayers] = useState({ ransomware: true, web: true, ddos: true, outages: true, spikes: true, labels: true });
  const [outageView, setOutageView] = useState('mobile'); // 'mobile' | 'all'
  const [focusPlace, setFocusPlace] = useState(null); // { country, lat, lng, label, key }
  // Real states / provinces / nations of the selected country (Natural Earth), loaded on demand.
  const [divisions, setDivisions] = useState(null);
  useEffect(() => {
    if (!selected) return undefined;
    let live = true;
    get(`/api/global/divisions/${selected}`).then((d) => { if (live) setDivisions(d); }).catch(() => {});
    return () => { live = false; };
  }, [selected]);
  const [spin, setSpin] = useState(!REDUCED_MOTION);
  const [announcement, setAnnouncement] = useState(''); // read out by screen readers
  const [speed, setSpeed] = useState(0.3);
  const [globeKey, setGlobeKey] = useState(0); // bumped to rebuild the globe if the GPU resets it
  const [glResets, setGlResets] = useState(0);
  const globeCtl = useRef(null);
  const streamRef = useRef(null);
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
        const first = fresh[0];
        setAnnouncement(`${fresh.length} new event${fresh.length === 1 ? '' : 's'}: ${EVENT_META[first.type]?.label.toLowerCase() || first.type}, ${first.title}${fresh.length > 1 ? ', and more' : ''}.`);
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
    // Browsers slow timers in background tabs; catch up the moment the tab is shown again.
    const onVisible = () => { if (!document.hidden) { load(); setNow(Date.now()); } };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('online', load);
    return () => {
      clearInterval(poll); clearInterval(tick);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('online', load);
    };
  }, [load]);

  // When a new version of the site is deployed, reload this page so a wall display
  // left open picks it up without anyone touching it.
  useEffect(() => {
    const current = document.querySelector('script[type="module"][src*="/assets/"]')?.getAttribute('src');
    if (!current) return undefined;
    const check = async () => {
      try {
        const html = await (await fetch('/', { cache: 'no-store' })).text();
        const latest = html.match(/<script[^>]+type="module"[^>]+src="([^"]+)"/)?.[1];
        if (latest && latest !== current) window.location.reload();
      } catch { /* offline: try again later */ }
    };
    const timer = setInterval(check, VERSION_CHECK_MS);
    return () => clearInterval(timer);
  }, []);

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
  const matchesFocus = (e) => !focus
    || (focus.kind === 'group' && (e.group === focus.value || e.claimedBy === focus.value))
    || (focus.kind === 'sector' && e.sector === focus.value);
  // Drill-downs search the full recent-victim list as well as the live mix.
  const pool = useMemo(() => {
    if (!snap) return [];
    const seen = new Set(snap.events.map((e) => e.id));
    const extra = (snap.victims || []).filter((v) => !seen.has(v.id));
    return [...snap.events, ...extra].sort((x, y) => Date.parse(y.time) - Date.parse(x.time));
  }, [snap]);
  // With a country selected the stream shows only that country's events (from the full recent list).
  const events = (focus || selected ? pool : snap?.events || [])
    .filter((e) => (filter === 'all' || e.type === filter) && matchesFocus(e) && (!selected || e.country === selected))
    .slice(0, focus || selected ? 80 : undefined);
  // Groups active in the selected country, and its sectors (from its victims in the last 30 days).
  const countryGroups = useMemo(() => (selected ? new Set(pool.filter((e) => e.country === selected && e.group).map((e) => e.group)) : null), [selected, pool]);
  const countrySectors = useMemo(() => (selected ? new Set(pool.filter((e) => e.country === selected && e.sector).map((e) => e.sector)) : null), [selected, pool]);
  const countryEvents = country ? pool.filter((e) => e.country === country.code).slice(0, 8) : [];

  // Countries to light up on the globe for the current group / sector focus.
  const highlight = useMemo(() => {
    if (!focus || !snap) return null;
    const codes = snap.countries.filter((c) => (focus.kind === 'group'
      ? c.groups.includes(focus.value)
      : c.topSectors.some((x) => x.name === focus.value))).map((c) => c.code);
    for (const e of pool) if (e.country && matchesFocus(e)) codes.push(e.country);
    return new Set(codes);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus, snap, pool]);
  // A group focus shows only that group's ransomware arcs; the Radar attack arcs have no group.
  // Reuse the same arc objects across refreshes so arcs that are still current keep
  // animating smoothly instead of restarting every 30 seconds.
  const arcCache = useRef(new Map());
  const stableArcs = useMemo(() => {
    const next = new Map();
    for (const a of snap?.arcs || []) {
      const key = `${a.type}|${a.group || ''}|${a.from}|${a.to}`;
      const prev = arcCache.current.get(key);
      next.set(key, prev && prev.share === a.share ? prev : a);
    }
    arcCache.current = next;
    return [...next.values()];
  }, [snap]);
  const shownArcs = useMemo(() => stableArcs.filter((a) => focus?.kind !== 'group' || a.group === focus.value), [stableArcs, focus]);
  // Arc types with at least one current attack; types with none get no legend entry or toggle.
  const arcTypes = useMemo(() => new Set(stableArcs.map((a) => a.type || 'ransomware')), [stableArcs]);
  const outages = snap?.outages || [];
  const listedOutages = (outageView === 'mobile' ? outages.filter((o) => o.mobile) : outages).filter((o) => !selected || o.country === selected);

  const showType = (type) => {
    setFilter((f) => (f === type ? 'all' : type));
    streamRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };
  const pickFocus = (kind, value) => {
    setFocus((f) => (f && f.kind === kind && f.value === value ? null : { kind, value }));
    setFilter('all');
    setSelected(null);
  };
  // Fly to a country, or to the exact state / city when one is given.
  const flyTo = (code, place = null) => {
    if (!code) return;
    setFocusPlace(place ? { country: code, lat: place.lat, lng: place.lng, label: place.label, key: Date.now() } : null);
    setSelected(code);
  };
  const clearCountry = () => { setSelected(null); setFocusPlace(null); };
  const toggleLayer = (k) => setLayers((l) => ({ ...l, [k]: !l[k] }));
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
          <p className="subtitle">Live ransomware campaigns, web and DDoS attack corridors, mobile network outages, exploited vulnerabilities, breaches and botnets from public threat-intelligence feeds.</p>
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

      {snap && !snap.ransomwareKeyConfigured && snap.sources.some((x) => x.id === 'ransomware' && !x.ok && !x.stale) && (
        <div className="alert-banner" role="status">
          The ransomware.live feed is refusing this server ({snap.sources.find((x) => x.id === 'ransomware').error || 'no reply'}), so ransomware
          hotspots are missing. The server admin can fix this by setting a free ransomware.live API key (RANSOMWARE_LIVE_API_KEY).
        </div>
      )}
      {snap?.ransomwareKeyConfigured && /HTTP 40[13]/.test(snap.sources.find((x) => x.id === 'ransomware')?.error || '') && (
        <div className="alert-banner" role="status">
          ransomware.live rejected the server's API key ({snap.sources.find((x) => x.id === 'ransomware').error}), so ransomware
          hotspots are missing. Check the key at ransomware.live/my and update the RANSOMWARE_LIVE_API_KEY secret.
        </div>
      )}
      {snap && !snap.radarConfigured && (
        <div className="alert-banner" role="status">
          Web-attack and DDoS arcs and mobile network outages come from Cloudflare Radar, which needs a free API token on the server
          (CLOUDFLARE_API_TOKEN). Until it is set, only ransomware arcs are shown.
        </div>
      )}
      {error && <div className="alert-banner" role="alert">Could not refresh live data ({error}). Showing the last data received; retrying every 30 seconds.</div>}

      <main className="gtm-grid">
        <section className="gtm-left">
          <HudPanel code="A1" title="Live Totals" variant="bright">
            {!t ? <p className="loading-text">Aggregating feeds<span className="blink">_</span></p> : (
              <div className="gtm-stats">
                <StatTile tone="red" label="Ransomware victims · 24h" onClick={() => showType('ransomware')} active={filter === 'ransomware'} value={fmt(t.ransomwareVictims24h)} hint="Organisations newly claimed on ransomware leak sites" />
                <StatTile tone="red" label="Victims · 7 days" onClick={() => showType('ransomware')} active={filter === 'ransomware'} value={fmt(t.ransomwareVictims7d)} />
                <StatTile tone="orange" label="Victims · 30 days" onClick={() => showType('ransomware')} active={filter === 'ransomware'} value={fmt(t.ransomwareVictims30d)} />
                <StatTile tone="orange" label="Active ransomware groups" value={fmt(t.activeGroups30d)} hint="Groups that posted a victim in the last 30 days" />
                <StatTile label="Countries hit · 30d" value={fmt(t.countriesHit30d)} hint="Reset the globe view"
                  onClick={() => { setFocus(null); setSelected(null); setFilter('all'); globeCtl.current?.reset(); }} />
                <StatTile label="Leak-site victims · all time" value={fmt(t.allTimeVictims, true)} hint={`${fmt(t.trackedGroups)} groups tracked by ransomware.live`} />
                <StatTile tone="amber" label="New exploited CVEs · 30d" onClick={() => showType('exploit')} active={filter === 'exploit'} value={fmt(t.kevAdded30d)} hint={`${fmt(t.kevTotal)} in CISA's catalogue, ${fmt(t.kevRansomware)} used by ransomware`} />
                <StatTile tone="violet" label="Records exposed · 30d" onClick={() => showType('breach')} active={filter === 'breach'} value={fmt(t.recordsExposed30d, true)} hint={`${fmt(t.breachesAdded30d)} breaches disclosed in the last 30 days`} />
                <StatTile tone="red" label="Botnet C2 online" onClick={() => showType('botnet')} active={filter === 'botnet'} value={fmt(t.c2Online)} hint={`${fmt(t.c2Tracked)} servers on abuse.ch's Feodo blocklist`} />
                <StatTile tone="green" label="Mobile network outages · 30d" onClick={() => showType('outage')} active={filter === 'outage'} value={snap.radarConfigured ? fmt(t.mobileOutages) : 'KEY'} hint={snap.radarConfigured ? `${fmt(t.mobileOutagesOngoing)} ongoing · ${fmt(t.outagesOngoing)} Internet disruptions ongoing worldwide` : 'Needs a Cloudflare Radar token'} />
                <StatTile tone="violet" label="Attack corridors · 24h" value={snap.radarConfigured ? fmt(t.attackPairs24h) : 'KEY'} hint="Top web and DDoS attack origin → target country pairs (Cloudflare Radar)" />
                <StatTile tone="orange" label="Malware IOCs · 24h" onClick={() => showType('malware')} active={filter === 'malware'} value={snap.abuseKeyConfigured ? fmt(t.iocs24h) : 'KEY'} hint={snap.abuseKeyConfigured ? `${fmt(t.malwareFamilies24h)} malware families` : 'Needs an abuse.ch key'} />
              </div>
            )}
          </HudPanel>

          <HudPanel code="A2" title="Most Active Ransomware Groups" accent="orange" aside={<span className="hud-meta">30 DAYS</span>}>
            {country && <CountryChip name={country.name} onClear={clearCountry} />}
            {snap ? (
              <BarList items={snap.ransomware.topGroups.slice(0, 8)} valueKey="victims30d" matches={countryGroups}
                onPick={(g) => pickFocus('group', g)} activeName={focus?.kind === 'group' ? focus.value : null}
                sub={(g) => `${g.victims7d} this week · ${g.countries} countr${g.countries === 1 ? 'y' : 'ies'} · last ${timeAgo(g.lastSeen, now)}`} />
            ) : <p className="loading-text">Loading<span className="blink">_</span></p>}
          </HudPanel>

          {snap?.radarConfigured && (
            <HudPanel code="A4" title="Attack Corridors" accent="orange" aside={<span className="hud-meta">24 HOURS</span>}>
            {country && <CountryChip name={country.name} onClear={clearCountry} />}
              <h3 className="gtm-subhead"><i className="lg-arc web" /> Web attacks (Layer 7) · share of mitigated traffic</h3>
              <PairList pairs={snap.attackPairs.web} tone="orange" country={selected} />
              <h3 className="gtm-subhead"><i className="lg-arc ddos" /> DDoS (Layer 3) · share of attack traffic</h3>
              <PairList pairs={snap.attackPairs.ddos} tone="magenta" country={selected} />
              <p className="gtm-footnote">Origin is where attack traffic came from, which is often hijacked machines, not the attacker's home.</p>
            </HudPanel>
          )}

          <HudPanel code="A3" title="Targeted Sectors" aside={<span className="hud-meta">30 DAYS</span>}>
            {country && <CountryChip name={country.name} onClear={clearCountry} />}
            {snap ? <BarList items={snap.ransomware.topSectors} valueKey="count" matches={countrySectors}
              onPick={(x) => pickFocus('sector', x)} activeName={focus?.kind === 'sector' ? focus.value : null} /> : <p className="loading-text">Loading<span className="blink">_</span></p>}
          </HudPanel>
        </section>

        <section className="gtm-center">
          <p id="gtm-globe-summary" className="sr-only">
            {snap ? `Interactive 3D globe. ${t.countriesHit30d} countries had ransomware victims in the last 30 days. Most hit: ${
              snap.countries.slice(0, 5).map((c) => `${c.name} ${c.victims30d}`).join(', ')}. ${
              snap.radarConfigured ? `${t.attackPairs24h} web and DDoS attack routes in the last 24 hours, ${t.outagesOngoing} internet outages ongoing. ` : ''
            }The same data is in the panels and lists on this page; use the country picker below the globe to open a country report.` : 'Loading the threat globe.'}
          </p>
          <div className="sr-only" aria-live="polite" aria-atomic="true">{announcement}</div>
          <div className="gtm-globe-frame" role="region" aria-label="Threat globe" aria-describedby="gtm-globe-summary">
            <span className="gtm-corner tl" /><span className="gtm-corner tr" /><span className="gtm-corner bl" /><span className="gtm-corner br" />
            {snap ? (
              <ThreatGlobe countries={snap.countries} arcs={shownArcs} outages={outages}
                onOutage={(o) => o.country && flyTo(o.country, o.lat != null ? o : null)} pulses={allPulses}
                selected={selected} onSelect={(code) => flyTo(code)} focus={focusPlace} divisions={divisions}
                highlight={highlight} layers={layers} spin={spin} speed={speed} controlRef={globeCtl}
                key={globeKey} onContextLost={() => {
                  setGlResets((n) => n + 1);
                  if (glResets < 3) setTimeout(() => setGlobeKey((k) => k + 1), 800);
                }} />
            ) : (
              <p className="loading-text gtm-globe-loading">Initialising orbital view<span className="blink">_</span></p>
            )}
            <div className="gtm-legend">
              <span><i className="lg-mesh" /> No claims</span>
              <span><i className="lg-hot" /> Ransomware victims (30d)</span>
              {arcTypes.has('ransomware') && <span><i className="lg-arc" /> Ransomware campaign</span>}
              {arcTypes.has('web') && <span><i className="lg-arc web" /> Web attack (L7) · long dashes</span>}
              {arcTypes.has('ddos') && <span><i className="lg-arc ddos" /> DDoS (L3) · dotted</span>}
              {arcTypes.size === 0 && <span>No attack routes reported right now</span>}
              {outages.some((o) => o.mobile) && <span><i className="lg-outage mobile" /> Mobile outage</span>}
              {outages.some((o) => !o.mobile) && <span><i className="lg-outage" /> Internet outage</span>}
              <span><i className="lg-ring" /> New event</span>
            </div>
            {glResets >= 3 && (
              <div className="gtm-gl-lost">
                Your graphics card keeps resetting the 3D view. Close other heavy tabs, or <button type="button" className="link-btn" onClick={() => { setGlResets(0); setGlobeKey((k) => k + 1); }}>try again</button>. All panels keep updating.
              </div>
            )}
            <div className="gtm-hint">Drag to rotate · scroll to zoom · click a country</div>
            <div className="gtm-toolbar" role="toolbar" aria-label="Globe controls">
              <button type="button" className={spin ? 'active' : ''} onClick={() => setSpin((v) => !v)} title="Slow auto-rotation" aria-label="Auto-rotate globe" aria-pressed={spin}><span aria-hidden="true">{spin ? '❚❚ ' : '▶ '}</span>SPIN</button>
              {[['SLOW', 0.15], ['MED', 0.3], ['FAST', 0.9]].map(([l, v]) => (
                <button key={l} type="button" className={speed === v ? 'active' : ''} aria-pressed={speed === v} aria-label={`Rotation speed ${l.toLowerCase()}`} onClick={() => { setSpeed(v); setSpin(true); }}>{l}</button>
              ))}
              <span className="gtm-toolbar-sep" />
              <button type="button" onClick={() => globeCtl.current?.zoom(0.75)} title="Zoom in" aria-label="Zoom in">＋</button>
              <button type="button" onClick={() => globeCtl.current?.zoom(1.33)} title="Zoom out" aria-label="Zoom out">－</button>
              <button type="button" onClick={() => { setSelected(null); globeCtl.current?.reset(); }} title="Reset view" aria-label="Reset globe view">RESET</button>
              <span className="gtm-toolbar-sep" />
              {LAYERS.filter(([k]) => (['ransomware', 'web', 'ddos'].includes(k) ? arcTypes.has(k) : k !== 'outages' || outages.length > 0)).map(([k, l, tip]) => (
                <button key={k} type="button" className={`${layers[k] ? 'active' : ''} layer-${k}`} title={`Show or hide: ${tip}`} aria-pressed={layers[k]} onClick={() => toggleLayer(k)}>{l}</button>
              ))}
            </div>
            {country && !focus && (
              <div className="gtm-focus" role="status">
                SHOWING: <b>{country.name}</b> · {shownArcs.filter((x) => x.from === country.code || x.to === country.code).length} attack routes
                {(() => { const n = outages.filter((o) => o.country === country.code).length; return n ? ` · ${n} outage${n === 1 ? '' : 's'}` : ''; })()}
                <button type="button" onClick={() => { setSelected(null); setFocusPlace(null); globeCtl.current?.reset(); }} aria-label="Show all countries">✕ ALL</button>
              </div>
            )}
            {focus && (
              <div className="gtm-focus">
                {focus.kind === 'group' ? 'GROUP' : 'SECTOR'}: <b>{focus.value}</b> · {highlight?.size ?? 0} countries
                <button type="button" onClick={() => setFocus(null)} aria-label="Clear focus">✕</button>
              </div>
            )}
          </div>

          <div className="gtm-select-hint">
              <label htmlFor="gtm-country-pick">{country ? 'Switch country:' : 'Select a country on the globe, or pick one here for its threat report:'}</label>{' '}
              <select id="gtm-country-pick" className="gtm-country-pick" value={selected || ''} onChange={(ev) => flyTo(ev.target.value)}>
                <option value="">Choose a country…</option>
                {[...(snap?.countries || [])].sort((a, b) => a.name.localeCompare(b.name)).map((c) => (
                  <option key={c.code} value={c.code}>{c.name}{c.victims30d ? ` (${c.victims30d} victims)` : ''}</option>
                ))}
              </select>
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
                {outages.some((o) => o.country === country.code) && (
                  <div>
                    <h3 className="gtm-subhead">Network outages here</h3>
                    <ul className="gtm-mini-events">
                      {outages.filter((o) => o.country === country.code).slice(0, 4).map((o) => (
                        <li key={o.id}>
                          <span className={`gtm-chip tone-${o.ongoing ? 'green' : 'cyan'}`}>{o.ongoing ? 'ONGOING' : 'RESOLVED'}</span>
                          <a href={o.url} target="_blank" rel="noopener noreferrer">{o.network || (o.scope === 'nationwide' ? 'Nationwide' : 'Network')}{o.mobile ? ' · mobile' : ''}</a>
                          <span className="gtm-event-time">{timeAgo(o.start, now)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {country.victims30d > 0 && (
                  <div>
                    <h3 className="gtm-subhead">Where in {country.name}</h3>
                    {country.divisions?.length ? (
                      // Grouped by the real state / province / nation, busiest first.
                      <ul className="gtm-divisions">
                        {country.divisions.map((d) => (
                          <li key={d.name}>
                            <div className="gtm-division-row">
                              <button type="button" className={`gtm-where ${focusPlace?.label === d.name ? 'active' : ''}`} onClick={() => flyTo(country.code, { label: d.name, lat: d.lat, lng: d.lng })}>
                                ◎ {d.name}{d.type ? <span className="gtm-division-type"> {d.type.toLowerCase()}</span> : null}
                              </button>
                              <span className="gtm-bar-value">{d.victims30d}</span>
                            </div>
                            {d.places.length > 0 && (
                              <ul className="gtm-places">
                                {d.places.slice(0, 8).map((p) => {
                                  const at = country.places.find((x) => x.division === d.name && (x.city || x.region || x.label) === p.label);
                                  return (
                                    <li key={p.label}>
                                      {at
                                        ? <button type="button" className={`gtm-where ${focusPlace?.label === at.label ? 'active' : ''}`} onClick={() => flyTo(country.code, at)}>◦ {p.label}</button>
                                        : <span>◦ {p.label}</span>}
                                      <span className="gtm-bar-value">{p.victims30d}</span>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                          </li>
                        ))}
                      </ul>
                    ) : country.places?.length ? (
                      <ul className="gtm-places">
                        {country.places.slice(0, 10).map((p) => (
                          <li key={p.label}>
                            <button type="button" className={`gtm-where ${focusPlace?.label === p.label ? 'active' : ''}`} onClick={() => flyTo(country.code, p)}>◎ {p.label}</button>
                            <span className="gtm-bar-value">{p.victims30d}</span>
                          </li>
                        ))}
                      </ul>
                    ) : null}
                    <p className="gtm-muted gtm-places-note">
                      {country.places?.length
                        ? `${country.victimsUnplaced30d} of ${country.victims30d} victims didn't disclose a location and are shown at the country's centre.`
                        : 'The feeds name no state, province or city for these victims, so they are shown at the country\'s centre.'}
                    </p>
                  </div>
                )}
                <div className="gtm-country-lists">
                  <div><h3>Groups active here</h3><p>{country.groups.length ? country.groups.join(' · ') : 'None in the last 30 days'}</p></div>
                  <div><h3>Most targeted sectors</h3><p>{country.topSectors.length ? country.topSectors.map((s) => `${s.name} (${s.count})`).join(' · ') : 'Not reported'}</p></div>
                </div>
                {countryEvents.length > 0 && (
                  <div>
                    <h3 className="gtm-subhead">Latest events here</h3>
                    <ul className="gtm-mini-events">
                      {countryEvents.map((e) => (
                        <li key={e.id}>
                          <span className={`gtm-chip tone-${EVENT_META[e.type].tone}`}>{EVENT_META[e.type].label}</span>
                          {e.url ? <a href={e.url} target="_blank" rel="noopener noreferrer">{e.title}</a> : e.title}
                          <span className="gtm-event-time">{timeAgo(e.time, now)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </HudPanel>
          ) : (
            null
          )}
        </section>

        <section className="gtm-right">
          <div ref={streamRef} />
          <HudPanel code="B1" title="Live Event Stream" variant="bright" accent="orange"
            aside={<span className="hud-meta">{country ? `${country.name.toUpperCase()} · ` : ''}{events.length} EVENTS</span>}>
            {country && <CountryChip name={country.name} onClear={clearCountry} />}
            <div className="gtm-filters" role="group" aria-label="Filter events">
              {['all', 'ransomware', 'attack', 'exploit', 'breach', 'botnet', 'malware', ...(snap?.radarConfigured ? ['outage'] : [])].map((f) => (
                <button key={f} type="button" className={filter === f ? 'active' : ''} aria-pressed={filter === f} onClick={() => setFilter(f)}>
                  {f === 'all' ? 'ALL' : EVENT_META[f].label}
                </button>
              ))}
            </div>
            <ol className="gtm-events">
              {!snap && <li className="loading-text">Listening<span className="blink">_</span></li>}
              {snap && events.length === 0 && <li className="gtm-empty">No events match{focus ? ` ${focus.value}` : ''} right now.</li>}
              {events.map((e) => {
                const meta = EVENT_META[e.type];
                const where = e.country && snap.countries.find((c) => c.code === e.country);
                return (
                  <li key={e.id} className={`gtm-event tone-${meta.tone} ${isNew(e.id) ? 'is-new' : ''} ${where ? 'is-link' : ''} ${where && where.code === selected ? 'active' : ''}`}
                    onClick={(ev) => { if (where && !ev.target.closest('a, button')) flyTo(where.code, e.place); }}
                    title={where ? `Click to show ${e.place ? `${e.place.label}, ` : ''}${where.name} on the globe` : undefined}>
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
                      {where && <button type="button" className="gtm-where" onClick={() => flyTo(where.code, e.place)}>◎ {e.place ? `${e.place.label}, ${where.name}` : where.name}</button>}
                      {e.group && focus?.value !== e.group && <button type="button" className="gtm-where" onClick={() => pickFocus('group', e.group)}>⌖ {e.group}</button>}
                    </div>
                    <div className="gtm-event-advice">{e.action || meta.advice}</div>
                  </li>
                );
              })}
            </ol>
          </HudPanel>

          {snap?.radarConfigured && (
            <HudPanel code="B2" title="Mobile & Internet Outages" accent="orange"
              aside={<span className="hud-meta">{fmt(t.outagesOngoing)} ONGOING</span>}>
            {country && <CountryChip name={country.name} onClear={clearCountry} />}
              <div className="gtm-filters" role="group" aria-label="Which outages">
                <button type="button" className={outageView === 'mobile' ? 'active' : ''} aria-pressed={outageView === 'mobile'} onClick={() => setOutageView('mobile')}>MOBILE NETWORKS ({outages.filter((o) => o.mobile).length})</button>
                <button type="button" className={outageView === 'all' ? 'active' : ''} aria-pressed={outageView === 'all'} onClick={() => setOutageView('all')}>ALL ({outages.length})</button>
              </div>
              <ol className="gtm-list gtm-outages">
                {listedOutages.length === 0 && <li className="gtm-empty">No {outageView === 'mobile' ? 'mobile network ' : ''}disruptions reported{country ? ` in ${country.name}` : ''} in the last 30 days.</li>}
                {listedOutages.slice(0, 12).map((o) => (
                  <li key={o.id} className={`${o.ongoing ? 'is-ongoing' : ''} ${o.country ? 'is-link' : ''}`}
                    onClick={(ev) => { if (o.country && !ev.target.closest('a')) flyTo(o.country); }}>
                    <div className="gtm-list-top">
                      <span className={`gtm-chip tone-${o.ongoing ? 'green' : 'cyan'}`}>{o.ongoing ? 'ONGOING' : 'RESOLVED'}</span>
                      {o.mobile && <span className="gtm-chip tone-green">MOBILE</span>}
                      {!o.verified && <span className="gtm-muted" title="Detected automatically from a traffic drop; not yet confirmed by Cloudflare">auto-detected</span>}
                      <span className="gtm-event-time">{timeAgo(o.start, now)}</span>
                    </div>
                    <div className="gtm-list-title">
                      <a href={o.url} target="_blank" rel="noopener noreferrer">{o.network || (o.scope === 'nationwide' ? 'Nationwide disruption' : 'Network disruption')}</a>
                      {o.countryName && <> · {o.countryName}</>}{o.asn && <span className="gtm-muted"> AS{o.asn}</span>}
                    </div>
                    <div className="gtm-list-desc">{o.description}</div>
                    {(o.cause || o.end) && (
                      <div className="gtm-event-advice">
                        {o.cause && <>Cause: {o.cause}. </>}
                        {o.end && !o.ongoing && <>Lasted {Math.max(1, Math.round((Date.parse(o.end) - Date.parse(o.start)) / 3600_000))}h.</>}
                      </div>
                    )}
                  </li>
                ))}
              </ol>
              <p className="gtm-footnote">From Cloudflare Radar's outage centre and traffic-anomaly detection. Mobile networks are recognised by carrier name or the outage report.</p>
            </HudPanel>
          )}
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
              ransomware leak sites, so the true number of attacks is higher. A victim is placed in its state, province or city only
              when the feed's own description names it ({snap ? `${fmt(t.victimsPlaced30d)} of ${fmt(t.ransomwareVictims30d)}` : '—'} this month);
              place data from GeoNames (CC BY 4.0) and the countries-states-cities database (ODbL); state / province borders from Natural Earth (public domain).
            </p>
          </HudPanel>
        </section>
      </main>
    </div>
  );
}
