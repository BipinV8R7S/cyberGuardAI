import countries from 'world-countries';
import { CachedSource, fetchJson } from './cachedSource.js';
import { findPlace, getDivisions } from './places.js';

/**
 * Live global threat picture built only from public threat-intelligence feeds.
 * Nothing here is simulated: every number is counted from feed records, and
 * every source reports its own freshness and errors.
 *
 *   ransomware.live  victims claimed on ransomware leak sites (dark web), press-reported attacks
 *   CISA KEV         vulnerabilities confirmed as exploited in the wild
 *   XposedOrNot      publicly disclosed data breaches
 *   abuse.ch Feodo   botnet command-and-control servers
 *   abuse.ch ThreatFox / MalwareBazaar / URLhaus  new malware, IOCs and malware URLs
 *                    (only when ABUSECH_AUTH_KEY is set; free key from auth.abuse.ch)
 *   Cloudflare Radar  top web-attack (Layer 7) and DDoS (Layer 3) origin→target country pairs,
 *                    verified Internet outages and live traffic anomalies, including mobile carriers
 *                    (only when CLOUDFLARE_API_TOKEN is set; free token with "Radar: Read")
 */

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const USER_AGENT = 'CyberGuardAI/0.1 (threat dashboard)';

const COUNTRY = new Map(countries
  .filter((c) => c.cca2 && Array.isArray(c.latlng))
  .map((c) => [c.cca2, { code: c.cca2, ccn3: c.ccn3 || null, name: c.name.common, lat: c.latlng[0], lng: c.latlng[1] }]));
// Non-ISO codes seen in the feeds. Ambiguous ones (e.g. "PO") are left unmapped.
const COUNTRY_ALIASES = { UK: 'GB', KO: 'KR', EL: 'GR' };

export function lookupCountry(code) {
  if (!code || typeof code !== 'string') return null;
  const upper = code.trim().toUpperCase();
  return COUNTRY.get(COUNTRY_ALIASES[upper] || upper) || null;
}

/** Parses the timestamp formats used by the feeds ("2026-12-19 10:00:00 UTC", ISO, "2026-12-19"). */
export function parseTime(value) {
  if (!value || typeof value !== 'string') return null;
  const iso = value.trim().replace(/ UTC$/, 'Z').replace(/^(\d{4}-\d{2}-\d{2}) (\d)/, '$1T$2');
  const t = Date.parse(/[zZ]|[+-]\d{2}:?\d{2}$/.test(iso) || iso.length <= 10 ? iso : `${iso}Z`);
  return Number.isNaN(t) ? null : t;
}

const PLACEHOLDERS = new Set(['none', 'false', 'null', 'n/a', 'not found', 'unknown', '']);
const clean = (v) => (typeof v === 'string' && !PLACEHOLDERS.has(v.trim().toLowerCase()) ? v.trim() : null);
const iso = (t) => (t == null ? null : new Date(t).toISOString());

/** CISA's requiredAction is mostly compliance boilerplate; keep the actionable lead. */
export function shortAction(text) {
  const lead = clean(text)?.split(/,\s*ensuring|\.\s|;\s/)[0]?.trim();
  if (!lead) return null;
  return lead.endsWith('.') ? lead : `${lead}.`;
}

export const SOURCE_INFO = {
  ransomware: { name: 'ransomware.live — leak-site victims', home: 'https://www.ransomware.live' },
  attacks: { name: 'ransomware.live — press-reported attacks', home: 'https://www.ransomware.live' },
  ransomwareTotals: { name: 'ransomware.live — totals', home: 'https://www.ransomware.live' },
  kev: { name: 'CISA Known Exploited Vulnerabilities', home: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  breaches: { name: 'XposedOrNot — disclosed breaches', home: 'https://xposedornot.com' },
  feodo: { name: 'abuse.ch Feodo Tracker — botnet C2', home: 'https://feodotracker.abuse.ch' },
  threatfox: { name: 'abuse.ch ThreatFox — IOCs', home: 'https://threatfox.abuse.ch' },
  malwarebazaar: { name: 'abuse.ch MalwareBazaar — samples', home: 'https://bazaar.abuse.ch' },
  urlhaus: { name: 'abuse.ch URLhaus — malware URLs', home: 'https://urlhaus.abuse.ch' },
  radarL7: { name: 'Cloudflare Radar — web attacks (L7)', home: 'https://radar.cloudflare.com/security/application-layer' },
  radarL3: { name: 'Cloudflare Radar — DDoS attacks (L3)', home: 'https://radar.cloudflare.com/security/network-layer' },
  radarOutages: { name: 'Cloudflare Radar — Internet outages', home: 'https://radar.cloudflare.com/outage-center' },
  radarAnomalies: { name: 'Cloudflare Radar — traffic anomalies', home: 'https://radar.cloudflare.com/outage-center' }
};

// Networks whose name or outage note marks them as mobile carriers.
const MOBILE_TEXT = /\b(mobile|cellular|wireless|gsm|lte|4g|5g)\b/i;
const MOBILE_CARRIERS = /\b(digicel|vodafone|vodacom|mtn|airtel|safaricom|movistar|claro|tigo|telcel|t-mobile|verizon wireless|jio|ooredoo|zain|etisalat|turkcell|beeline|megafon|mts|ufone|jazz|telenor|robi|grameenphone|banglalink|celcom|maxis|digi|globe telecom|smart communications|telkomsel|indosat|xl axiata|viettel|cell c|tele2|orange|natcom|lumitel|libyana|almadar|asiacell|korek|roshan|ncell|dialog|mobitel|unitel|moov|africell|glo\b|9mobile|halotel|econet|netone|telecel|liberty latin|entel|bitel|wom\b|cnt\b)/i;

/** True when an outage or anomaly concerns a mobile network. */
export function isMobileNetwork(name, description) {
  return MOBILE_TEXT.test(description || '') || MOBILE_TEXT.test(name || '') || MOBILE_CARRIERS.test(name || '') || MOBILE_CARRIERS.test(description || '');
}

function monthPaths(now) {
  const d = new Date(now);
  const cur = [d.getUTCFullYear(), d.getUTCMonth() + 1];
  const prev = cur[1] === 1 ? [cur[0] - 1, 12] : [cur[0], cur[1] - 1];
  return [prev, cur].map(([y, m]) => `${y}/${String(m).padStart(2, '0')}`);
}

/** Pull the record list out of an API reply that may be a bare array or wrap it. */
export function listOf(reply) {
  if (Array.isArray(reply)) return reply;
  if (reply && typeof reply === 'object') {
    for (const k of ['victims', 'data', 'results', 'items', 'press']) if (Array.isArray(reply[k])) return reply[k];
  }
  return [];
}

export function createGlobalThreats({
  fetchFn = fetch, now = () => Date.now(),
  abuseKey = process.env.ABUSECH_AUTH_KEY,
  ransomwareKey = process.env.RANSOMWARE_LIVE_API_KEY,
  cloudflareToken = process.env.CLOUDFLARE_API_TOKEN
} = {}) {
  // Keys pasted into a secret often carry a stray space or newline.
  abuseKey = (abuseKey || '').trim();
  ransomwareKey = (ransomwareKey || '').trim();
  cloudflareToken = (cloudflareToken || '').trim();
  const get = (url, init = {}) => fetchJson(fetchFn, url, { ...init, headers: { 'User-Agent': USER_AGENT, ...init.headers } });
  const abuseHeaders = abuseKey ? { 'Auth-Key': abuseKey } : null;
  const opts = (ttlMs) => ({ ttlMs, now });

  // ransomware.live: the free keyed API (api-pro) when a key is set, else the public API.
  // The public API refuses some cloud hosts (it answers 404 from Cloud Run).
  const pro = ransomwareKey ? { headers: { 'X-API-KEY': ransomwareKey } } : null;
  const rl = pro
    ? {
      month: (p) => { const [y, m] = p.split('/'); return get(`https://api-pro.ransomware.live/victims/?year=${y}&month=${m}`, pro); },
      attacks: () => get('https://api-pro.ransomware.live/press/recent', pro),
      totals: async () => { const r = await get('https://api-pro.ransomware.live/stats', pro); return r?.stats || r; }
    }
    : {
      month: (p) => get(`https://api.ransomware.live/v2/victims/${p}`),
      attacks: () => get('https://api.ransomware.live/v2/recentcyberattacks'),
      totals: () => get('https://api.ransomware.live/v2/info')
    };

  const sources = {
    ransomware: new CachedSource(async () => {
      const months = await Promise.all(monthPaths(now()).map((p) => rl.month(p)));
      return months.flatMap(listOf).filter((v) => v && typeof v === 'object');
    }, opts(2 * 60 * 1000)),
    attacks: new CachedSource(async () => listOf(await rl.attacks()), opts(10 * 60 * 1000)),
    ransomwareTotals: new CachedSource(() => rl.totals(), opts(30 * 60 * 1000)),
    kev: new CachedSource(
      () => get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { timeoutMs: 40_000 }),
      opts(6 * HOUR)),
    breaches: new CachedSource(async () => (await get('https://api.xposedornot.com/v1/breaches')).exposedBreaches || [], opts(HOUR)),
    feodo: new CachedSource(() => get('https://feodotracker.abuse.ch/downloads/ipblocklist.json'), opts(5 * 60 * 1000))
  };
  if (abuseHeaders) {
    sources.threatfox = new CachedSource(async () => {
      const r = await get('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { ...abuseHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'get_iocs', days: 1 })
      });
      if (r.query_status !== 'ok') throw new Error(`ThreatFox: ${r.query_status}`);
      return r.data || [];
    }, opts(5 * 60 * 1000));
    sources.malwarebazaar = new CachedSource(async () => {
      const r = await get('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST', headers: abuseHeaders, body: new URLSearchParams({ query: 'get_recent', selector: 'time' })
      });
      if (r.query_status !== 'ok') throw new Error(`MalwareBazaar: ${r.query_status}`);
      return r.data || [];
    }, opts(5 * 60 * 1000));
    sources.urlhaus = new CachedSource(async () => {
      const r = await get('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/', { headers: abuseHeaders });
      if (r.query_status !== 'ok') throw new Error(`URLhaus: ${r.query_status}`);
      return r.urls || [];
    }, opts(5 * 60 * 1000));
  }

  if (cloudflareToken) {
    // Cloudflare rate-limits bursts, so Radar calls go out one at a time.
    let radarQueue = Promise.resolve();
    const radar = (path) => {
      const call = radarQueue.then(() => radarCall(path));
      radarQueue = call.catch(() => {});
      return call;
    };
    const radarCall = async (path) => {
      const r = await get(`https://api.cloudflare.com/client/v4/radar/${path}`, { headers: { Authorization: `Bearer ${cloudflareToken}` } });
      if (r?.success === false) throw new Error(r.errors?.[0]?.message || 'Cloudflare Radar refused the request');
      return r?.result || {};
    };
    sources.radarL7 = new CachedSource(async () => (await radar('attacks/layer7/top/attacks?limit=25&dateRange=1d')).top_0 || [], opts(15 * 60 * 1000));
    sources.radarL3 = new CachedSource(async () => (await radar('attacks/layer3/top/attacks?limit=25&dateRange=1d')).top_0 || [], opts(15 * 60 * 1000));
    sources.radarOutages = new CachedSource(async () => (await radar('annotations/outages?limit=100&dateRange=30d')).annotations || [], opts(15 * 60 * 1000));
    sources.radarAnomalies = new CachedSource(async () => (await radar('traffic_anomalies?limit=100&dateRange=7d')).trafficAnomalies || [], opts(10 * 60 * 1000));
  }

  async function snapshot() {
    const ids = Object.keys(sources);
    const values = await Promise.all(ids.map((id) => sources[id].get()));
    const data = Object.fromEntries(ids.map((id, i) => [id, values[i]]));
    return buildSnapshot(data, now(), {
      sources: ids.map((id) => ({ id, ...SOURCE_INFO[id], ...sources[id].status() })),
      abuseKeyConfigured: Boolean(abuseHeaders),
      ransomwareKeyConfigured: Boolean(pro),
      radarConfigured: Boolean(cloudflareToken)
    });
  }

  /** Loads every feed now; never throws. */
  function warm() {
    snapshot().catch((err) => console.error('[global] warm-up failed:', err.message));
  }

  /**
   * Re-fetches every feed whose copy has expired and waits for them, so the data
   * stays current with no one on the page. Respects each feed's refresh interval,
   * so calling it often costs nothing extra. Never throws.
   */
  async function refreshExpired() {
    const due = Object.entries(sources).filter(([, src]) => !src.isFresh());
    await Promise.all(due.map(([, src]) => src.refresh()));
    return { refreshed: due.map(([id]) => id), sources: Object.keys(sources).map((id) => ({ id, ...sources[id].status() })) };
  }

  /** Checks the feeds on a timer (default every minute). Returns a function that stops it. */
  function startAutoRefresh(intervalMs = 60_000) {
    const timer = setInterval(() => {
      refreshExpired().catch((err) => console.error('[global] auto-refresh failed:', err.message));
    }, intervalMs);
    timer.unref?.();
    return () => clearInterval(timer);
  }

  /** Raw, cached data of one feed (e.g. "breaches", "feodo"), or null if it is unavailable. */
  async function raw(id) {
    try { return sources[id] ? await sources[id].get() : null; } catch { return null; }
  }

  return { snapshot, warm, raw, refreshExpired, startAutoRefresh };
}

/** Victims per real first-level division (state, province, nation), busiest first, then by name. */
function divisionTotals(cc, places) {
  const info = new Map((getDivisions(cc)?.divisions || []).map((d) => [d.name, d]));
  const out = new Map();
  for (const p of places) {
    if (!p.division) continue;
    const d = out.get(p.division) || { name: p.division, type: info.get(p.division)?.type || null, lat: info.get(p.division)?.lat ?? p.lat, lng: info.get(p.division)?.lng ?? p.lng, victims30d: 0, victims7d: 0, places: [] };
    d.victims30d += p.victims30d;
    d.victims7d += p.victims7d;
    // Cities inside the division; a place that is the division itself adds nothing new.
    if (p.city || p.label !== p.division) d.places.push({ label: p.city || p.region || p.label, victims30d: p.victims30d });
    out.set(p.division, d);
  }
  return [...out.values()]
    .map((d) => ({ ...d, places: d.places.sort((a, b) => b.victims30d - a.victims30d || a.label.localeCompare(b.label)) }))
    .sort((a, b) => b.victims30d - a.victims30d || a.name.localeCompare(b.name));
}

/** Pure: turns raw feed data into the page model. Exported for tests. */
export function buildSnapshot(data, nowMs, { sources = [], abuseKeyConfigured = false, ransomwareKeyConfigured = false, radarConfigured = false } = {}) {
  const within = (t, ms) => t != null && t <= nowMs + HOUR && nowMs - t <= ms;
  const byCountry = new Map();
  const countryEntry = (c) => {
    if (!byCountry.has(c.code)) {
      byCountry.set(c.code, { ...c, victims24h: 0, victims7d: 0, victims30d: 0, attacks30d: 0, c2Online: 0, outagesActive: 0, groups: new Set(), sectors: new Map(), places: new Map(), unplaced: 0 });
    }
    return byCountry.get(c.code);
  };
  const events = [];

  // --- Ransomware leak-site victims -------------------------------------------------
  const victims = (Array.isArray(data.ransomware) ? data.ransomware : [])
    .map((v) => ({
      victim: clean(v.victim) || clean(v.post_title) || 'Undisclosed organisation',
      group: clean(v.group) || clean(v.group_name) || 'unknown',
      sector: clean(v.activity),
      domain: clean(v.domain),
      url: clean(v.url),
      time: parseTime(v.discovered) ?? parseTime(v.attackdate),
      country: lookupCountry(v.country),
      description: typeof v.description === 'string' ? v.description : null
    }))
    .filter((v) => within(v.time, 30 * DAY))
    // Where inside the country, when the published description names a state, province or city.
    .map(({ description, ...v }) => ({ ...v, place: v.country ? findPlace(v.country.code, description, v.victim) : null }));
  const placeOut = (p) => (p ? { label: p.label, division: p.division || null, region: p.region, city: p.city, lat: p.lat, lng: p.lng } : null);

  const groups = new Map();
  const sectors = new Map();
  for (const v of victims) {
    const g = groups.get(v.group) || { name: v.group, victims30d: 0, victims7d: 0, countries: new Set(), lastSeen: 0 };
    g.victims30d += 1;
    if (within(v.time, 7 * DAY)) g.victims7d += 1;
    if (v.country) g.countries.add(v.country.code);
    g.lastSeen = Math.max(g.lastSeen, v.time);
    groups.set(v.group, g);
    if (v.sector) sectors.set(v.sector, (sectors.get(v.sector) || 0) + 1);

    if (v.country) {
      const c = countryEntry(v.country);
      c.victims30d += 1;
      if (within(v.time, 7 * DAY)) c.victims7d += 1;
      if (within(v.time, DAY)) c.victims24h += 1;
      c.groups.add(v.group);
      if (v.sector) c.sectors.set(v.sector, (c.sectors.get(v.sector) || 0) + 1);
      if (v.place) {
        const p = c.places.get(v.place.label) || { ...placeOut(v.place), victims30d: 0, victims7d: 0 };
        p.victims30d += 1;
        if (within(v.time, 7 * DAY)) p.victims7d += 1;
        c.places.set(v.place.label, p);
      } else {
        c.unplaced += 1;
      }
    }
    if (within(v.time, 3 * DAY)) {
      events.push({
        id: `rw:${v.group}:${v.victim}`, type: 'ransomware', time: iso(v.time),
        title: v.victim, detail: `Claimed by ${v.group}${v.sector ? ` · ${v.sector}` : ''}`,
        country: v.country?.code || null, place: placeOut(v.place), url: v.url, group: v.group, sector: v.sector || null
      });
    }
  }

  // Arcs: consecutive victims of the same group in different countries (last 7 days).
  const arcs = [];
  const seenArc = new Set();
  const recentByGroup = new Map();
  for (const v of victims) {
    if (!v.country || !within(v.time, 7 * DAY)) continue;
    if (!recentByGroup.has(v.group)) recentByGroup.set(v.group, []);
    recentByGroup.get(v.group).push(v);
  }
  for (const [group, list] of recentByGroup) {
    list.sort((a, b) => a.time - b.time);
    for (let i = 1; i < list.length; i++) {
      const a = list[i - 1].country;
      const b = list[i].country;
      const key = `${group}|${a.code}|${b.code}`;
      if (a.code === b.code || seenArc.has(key)) continue;
      seenArc.add(key);
      // Arc ends sit on the victims' own state / city when it is known.
      const pa = list[i - 1].place || a;
      const pb = list[i].place || b;
      arcs.push({
        type: 'ransomware', group, from: a.code, to: b.code,
        fromPlace: list[i - 1].place?.label || null, toPlace: list[i].place?.label || null,
        fromName: a.name, toName: b.name,
        startLat: pa.lat, startLng: pa.lng, endLat: pb.lat, endLng: pb.lng, time: iso(list[i].time)
      });
    }
  }
  arcs.sort((a, b) => Date.parse(b.time) - Date.parse(a.time));

  // --- Cloudflare Radar: top attack origin → target pairs (last 24 hours) ------------
  const attackArcs = [];
  for (const [type, list] of [['web', data.radarL7], ['ddos', data.radarL3]]) {
    for (const p of (Array.isArray(list) ? list : [])) {
      const a = lookupCountry(p.originCountryAlpha2);
      const b = lookupCountry(p.targetCountryAlpha2);
      if (!a || !b) continue;
      attackArcs.push({
        type, from: a.code, to: b.code, fromName: a.name, toName: b.name,
        share: Math.round(Number(p.value) * 100) / 100 || 0, rank: Number(p.rank) || null,
        startLat: a.lat, startLng: a.lng, endLat: b.lat, endLng: b.lng, time: iso(nowMs)
      });
    }
  }
  const topPairs = (type) => attackArcs.filter((x) => x.type === type).sort((x, y) => y.share - x.share)
    .map(({ from, to, fromName, toName, share }) => ({ from, to, fromName, toName, share }));

  // --- Cloudflare Radar: Internet outages and traffic anomalies -----------------------
  const outages = [];
  const seenOutage = new Set();
  for (const o of (Array.isArray(data.radarOutages) ? data.radarOutages : [])) {
    const start = parseTime(o.startDate);
    if (!within(start, 30 * DAY)) continue;
    const end = parseTime(o.endDate);
    const nets = Array.isArray(o.asnsDetails) ? o.asnsDetails : [];
    const locs = Array.isArray(o.locationsDetails) ? o.locationsDetails : [];
    const code = nets[0]?.location?.code || locs[0]?.code || null;
    const place = lookupCountry(code);
    const network = nets.map((n) => n.name).filter(Boolean).join(', ') || null;
    const description = clean(o.description);
    if (o.id) seenOutage.add(String(o.id));
    outages.push({
      id: `outage:${o.id}`, kind: 'outage', verified: true,
      network, asn: nets[0]?.asn ? Number(nets[0].asn) : null,
      country: place?.code || null, countryName: place?.name || locs[0]?.name || null, lat: place?.lat ?? null, lng: place?.lng ?? null,
      start: iso(start), end: iso(end), ongoing: end == null || end > nowMs,
      cause: clean(o.outage?.outageCause)?.toLowerCase().replace(/_/g, ' ') || null,
      scope: clean(o.outage?.outageType)?.toLowerCase() || null,
      description, url: clean(o.linkedUrl) || 'https://radar.cloudflare.com/outage-center',
      mobile: isMobileNetwork(network, description)
    });
  }
  for (const a of (Array.isArray(data.radarAnomalies) ? data.radarAnomalies : [])) {
    const start = parseTime(a.startDate);
    if (!within(start, 7 * DAY) || (a.outageId && seenOutage.has(String(a.outageId)))) continue;
    const end = parseTime(a.endDate);
    const net = a.asnDetails;
    const code = net?.location?.code || a.locationDetails?.code || null;
    const place = lookupCountry(code);
    outages.push({
      id: `anomaly:${a.uuid}`, kind: 'anomaly', verified: a.status === 'VERIFIED',
      network: clean(net?.name), asn: net?.asn ? Number(net.asn) : null,
      country: place?.code || null, countryName: place?.name || a.locationDetails?.name || null, lat: place?.lat ?? null, lng: place?.lng ?? null,
      start: iso(start), end: iso(end), ongoing: end == null || end > nowMs,
      cause: null, scope: net ? 'network' : 'nationwide',
      description: net ? `Traffic drop detected on ${net.name}` : `Nationwide traffic drop detected in ${place?.name || code}`,
      url: net?.asn ? `https://radar.cloudflare.com/as${net.asn}` : (code ? `https://radar.cloudflare.com/${code.toLowerCase()}` : 'https://radar.cloudflare.com/outage-center'),
      mobile: isMobileNetwork(net?.name, null)
    });
  }
  outages.sort((x, y) => (y.ongoing - x.ongoing) || Date.parse(y.start) - Date.parse(x.start));
  for (const o of outages) {
    const place = lookupCountry(o.country);
    // Every outage country gets an entry so the page can open its report.
    if (place) countryEntry(place).outagesActive += o.ongoing ? 1 : 0;
    if (within(Date.parse(o.start), 3 * DAY)) {
      events.push({
        id: o.id, type: 'outage', time: o.start,
        title: `${o.ongoing ? 'Ongoing' : 'Resolved'} ${o.mobile ? 'mobile network' : o.scope === 'nationwide' ? 'nationwide' : 'network'} disruption${o.network ? ` — ${o.network}` : ''}`,
        detail: o.description || 'Traffic disruption', country: o.country, url: o.url
      });
    }
  }

  // --- Press-reported cyberattacks --------------------------------------------------
  const attacks = (Array.isArray(data.attacks) ? data.attacks : [])
    .map((a) => ({
      victim: clean(a.victim) || clean(a.domain) || 'Undisclosed organisation',
      headline: clean(a.title),
      url: clean(a.url) || clean(a.link),
      claimedBy: clean(a.claim_gang),
      time: parseTime(a.added) ?? parseTime(a.date),
      country: lookupCountry(a.country),
      summary: clean(a.summary) || clean(a.description)
    }))
    .filter((a) => within(a.time, 30 * DAY))
    .map(({ summary, ...a }) => ({ ...a, place: a.country ? findPlace(a.country.code, a.headline, summary, a.victim) : null }));
  for (const a of attacks) {
    if (a.country) countryEntry(a.country).attacks30d += 1;
    events.push({
      id: `attack:${a.victim}:${a.time}`, type: 'attack', time: iso(a.time), title: a.victim,
      detail: a.headline || 'Cyberattack reported in the press', country: a.country?.code || null, place: placeOut(a.place), url: a.url,
      claimedBy: a.claimedBy
    });
  }

  // --- CISA KEV -----------------------------------------------------------------------
  const kevList = Array.isArray(data.kev?.vulnerabilities) ? data.kev.vulnerabilities : [];
  const kevRecent = kevList
    .map((k) => ({
      cve: k.cveID, vendor: k.vendorProject, product: k.product, name: k.vulnerabilityName,
      description: k.shortDescription, action: shortAction(k.requiredAction), dueDate: k.dueDate,
      ransomware: k.knownRansomwareCampaignUse === 'Known', time: parseTime(k.dateAdded),
      url: k.cveID ? `https://nvd.nist.gov/vuln/detail/${k.cveID}` : null
    }))
    .filter((k) => k.time != null)
    .sort((a, b) => b.time - a.time);
  for (const k of kevRecent.filter((x) => within(x.time, 14 * DAY))) {
    events.push({
      id: `kev:${k.cve}`, type: 'exploit', time: iso(k.time), title: `${k.cve} — ${k.vendor} ${k.product}`,
      detail: k.name, country: null, url: k.url, action: k.action
    });
  }

  // --- Disclosed breaches -------------------------------------------------------------
  const breachList = (Array.isArray(data.breaches) ? data.breaches : [])
    .map((b) => ({
      name: b.breachID, domain: clean(b.domain), industry: clean(b.industry), records: Number(b.exposedRecords) || 0,
      exposedData: Array.isArray(b.exposedData) ? b.exposedData : [], breachedAt: iso(parseTime(b.breachedDate)),
      time: parseTime(b.addedDate), passwordRisk: clean(b.passwordRisk)
    }))
    .filter((b) => b.time != null)
    .sort((a, b) => b.time - a.time);
  const breaches30d = breachList.filter((b) => within(b.time, 30 * DAY));
  for (const b of breaches30d) {
    events.push({
      id: `breach:${b.name}`, type: 'breach', time: iso(b.time), title: `${b.name} breach disclosed`,
      detail: `${b.records.toLocaleString('en-US')} records · ${b.exposedData.slice(0, 4).join(', ')}`, country: null,
      url: `https://xposedornot.com/xposed#${encodeURIComponent(b.name)}`
    });
  }

  // --- Botnet C2 (Feodo) --------------------------------------------------------------
  const c2 = Array.isArray(data.feodo) ? data.feodo : [];
  const c2Online = c2.filter((s) => s.status === 'online');
  for (const s of c2Online) {
    const country = lookupCountry(s.country);
    if (country) countryEntry(country).c2Online += 1;
    events.push({
      id: `c2:${s.ip_address}:${s.port}`, type: 'botnet', time: iso(parseTime(s.last_online) ?? nowMs),
      title: `${s.malware} command server online`, detail: `${s.ip_address}:${s.port} · ${s.as_name || 'unknown network'}`,
      country: country?.code || null, url: `https://feodotracker.abuse.ch/browse/host/${s.ip_address}/`
    });
  }

  // --- abuse.ch malware feeds (optional) ----------------------------------------------
  const iocs = (Array.isArray(data.threatfox) ? data.threatfox : []).filter((i) => within(parseTime(i.first_seen), DAY));
  const families = new Map();
  for (const i of iocs) {
    const name = clean(i.malware_printable) || clean(i.malware) || 'Unknown';
    const f = families.get(name) || { name, iocs: 0, threatType: clean(i.threat_type_desc) || clean(i.threat_type) };
    f.iocs += 1;
    families.set(name, f);
  }
  const samples = (Array.isArray(data.malwarebazaar) ? data.malwarebazaar : [])
    .map((s) => ({
      sha256: s.sha256_hash, family: clean(s.signature), fileType: clean(s.file_type), fileName: clean(s.file_name),
      tags: Array.isArray(s.tags) ? s.tags.slice(0, 4) : [], time: parseTime(s.first_seen),
      country: lookupCountry(s.origin_country)?.code || null,
      url: s.sha256_hash ? `https://bazaar.abuse.ch/sample/${s.sha256_hash}/` : null
    }))
    .filter((s) => within(s.time, DAY))
    .sort((a, b) => b.time - a.time);
  for (const s of samples.slice(0, 25)) {
    events.push({
      id: `sample:${s.sha256}`, type: 'malware', time: iso(s.time),
      title: `New ${s.family || 'malware'} sample`, detail: `${s.fileType || 'file'}${s.tags.length ? ` · ${s.tags.join(', ')}` : ''}`,
      country: s.country, url: s.url
    });
  }
  const malwareUrls = (Array.isArray(data.urlhaus) ? data.urlhaus : []).filter((u) => within(parseTime(u.date_added), DAY));

  // --- Assemble -----------------------------------------------------------------------
  // Ransomware claims vastly outnumber everything else, so each event type gets
  // its own share of the stream (newest first within a type) before merging.
  const EVENT_SHARE = { ransomware: 36, attack: 14, exploit: 10, breach: 8, botnet: 6, malware: 16, outage: 10 };
  const byTime = (a, b) => (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0);
  const balanced = Object.entries(EVENT_SHARE).flatMap(([type, n]) => events.filter((e) => e.type === type).sort(byTime).slice(0, n));
  balanced.sort(byTime);
  const countriesOut = [...byCountry.values()]
    .map((c) => ({
      code: c.code, ccn3: c.ccn3, name: c.name, lat: c.lat, lng: c.lng,
      victims24h: c.victims24h, victims7d: c.victims7d, victims30d: c.victims30d,
      attacks30d: c.attacks30d, c2Online: c.c2Online, outagesActive: c.outagesActive,
      // Victims located inside the country (state / province / city), and how many weren't.
      places: [...c.places.values()].sort((a, b) => b.victims30d - a.victims30d).slice(0, 40),
      // The same victims grouped by the real state / province / nation they are in, busiest first.
      divisions: divisionTotals(c.code, c.places.values()),
      victimsUnplaced30d: c.unplaced,
      groups: [...c.groups].slice(0, 8),
      topSectors: [...c.sectors.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([name, count]) => ({ name, count }))
    }))
    .sort((a, b) => b.victims30d - a.victims30d || b.attacks30d - a.attacks30d);

  const totals = data.ransomwareTotals || {};
  return {
    generatedAt: iso(nowMs),
    sources,
    abuseKeyConfigured,
    ransomwareKeyConfigured,
    radarConfigured,
    totals: {
      ransomwareVictims24h: victims.filter((v) => within(v.time, DAY)).length,
      ransomwareVictims7d: victims.filter((v) => within(v.time, 7 * DAY)).length,
      ransomwareVictims30d: victims.length,
      activeGroups30d: groups.size,
      countriesHit30d: new Set(victims.filter((v) => v.country).map((v) => v.country.code)).size,
      victimsUnknownCountry30d: victims.filter((v) => !v.country).length,
      victimsPlaced30d: victims.filter((v) => v.place).length,
      allTimeVictims: Number(totals.victims) || null,
      trackedGroups: Number(totals.groups) || null,
      pressAttacks30d: attacks.length,
      kevTotal: kevList.length || null,
      kevAdded30d: kevRecent.filter((k) => within(k.time, 30 * DAY)).length,
      kevRansomware: kevRecent.filter((k) => k.ransomware).length,
      breachesTotal: breachList.length || null,
      breachesAdded30d: breaches30d.length,
      recordsExposed30d: breaches30d.reduce((s, b) => s + b.records, 0),
      recordsExposedTotal: breachList.reduce((s, b) => s + b.records, 0) || null,
      c2Online: c2Online.length,
      c2Tracked: c2.length,
      iocs24h: abuseKeyConfigured ? iocs.length : null,
      malwareFamilies24h: abuseKeyConfigured ? families.size : null,
      newSamples24h: abuseKeyConfigured ? samples.length : null,
      malwareUrls24h: abuseKeyConfigured ? malwareUrls.length : null,
      malwareUrlsOnline: abuseKeyConfigured ? malwareUrls.filter((u) => u.url_status === 'online').length : null,
      outagesOngoing: radarConfigured ? outages.filter((o) => o.ongoing).length : null,
      mobileOutages: radarConfigured ? outages.filter((o) => o.mobile).length : null,
      mobileOutagesOngoing: radarConfigured ? outages.filter((o) => o.mobile && o.ongoing).length : null,
      attackPairs24h: radarConfigured ? attackArcs.length : null
    },
    countries: countriesOut,
    // Ransomware spread first, then the Radar attack pairs; each arc has a type for its colour.
    // (A country attacking itself cannot be drawn as an arc; it still appears in attackPairs.)
    arcs: [...arcs.slice(0, 90), ...attackArcs.filter((x) => x.from !== x.to)],
    attackPairs: { web: topPairs('web'), ddos: topPairs('ddos') },
    outages: outages.slice(0, 60),
    events: balanced,
    // Newest leak-site victims (30 days) so the page can drill into one group, sector or country.
    victims: [...victims]
      .sort((x, y) => (y.time ?? 0) - (x.time ?? 0))
      .slice(0, 500)
      .map((v) => ({
        id: `rw:${v.group}:${v.victim}`, type: 'ransomware', time: iso(v.time), title: v.victim,
        detail: `Claimed by ${v.group}${v.sector ? ` · ${v.sector}` : ''}`,
        country: v.country?.code || null, place: placeOut(v.place), url: v.url, group: v.group, sector: v.sector || null
      })),
    ransomware: {
      topGroups: [...groups.values()]
        .sort((a, b) => b.victims30d - a.victims30d)
        .slice(0, 10)
        .map((g) => ({ name: g.name, victims30d: g.victims30d, victims7d: g.victims7d, countries: g.countries.size, lastSeen: iso(g.lastSeen) })),
      topSectors: [...sectors.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count }))
    },
    exploits: kevRecent.slice(0, 10).map((k) => ({ ...k, time: iso(k.time) })),
    breaches: breachList.slice(0, 8).map((b) => ({ ...b, time: iso(b.time) })),
    malware: {
      families: [...families.values()].sort((a, b) => b.iocs - a.iocs).slice(0, 10),
      samples: samples.slice(0, 10).map((s) => ({ ...s, time: iso(s.time) }))
    }
  };
}
