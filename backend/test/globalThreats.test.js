import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSnapshot, createGlobalThreats, isMobileNetwork, lookupCountry, parseTime, shortAction } from '../src/lib/globalThreats.js';
import { CachedSource } from '../src/lib/cachedSource.js';
import { createOsintDirectory, trimOsintTree } from '../src/lib/osint.js';
import { startServer } from './helpers.js';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const hoursAgo = (h) => new Date(NOW - h * 3600_000).toISOString();

const victim = (name, group, country, h, activity = 'Manufacturing') => ({
  victim: name, group, country, activity, discovered: hoursAgo(h), attackdate: hoursAgo(h + 1),
  domain: `${name.toLowerCase()}.example`, url: `https://www.ransomware.live/id/${name}`
});

const FEEDS = {
  ransomware: [
    victim('Alpha', 'qilin', 'US', 2),
    victim('Bravo', 'qilin', 'DE', 30),
    victim('Charlie', 'qilin', 'UK', 50), // alias for GB
    victim('Delta', 'akira', 'US', 100, 'Not Found'), // placeholder sector
    victim('Echo', 'akira', '', 5), // no country
    victim('Old', 'akira', 'FR', 24 * 40) // outside 30 days
  ],
  attacks: [{ victim: 'Foxtrot Co', title: 'Foxtrot hit by attack', url: 'https://news.example/f', added: '2026-12-19', country: 'KO', claim_gang: 'False' }],
  ransomwareTotals: { groups: 449, victims: 35950 },
  kev: {
    vulnerabilities: [
      { cveID: 'CVE-2026-0001', vendorProject: 'Acme', product: 'Gateway', vulnerabilityName: 'Acme Gateway RCE', dateAdded: '2026-12-18', requiredAction: 'Apply vendor patch.', knownRansomwareCampaignUse: 'Known' },
      { cveID: 'CVE-2020-0002', vendorProject: 'Old', product: 'Thing', vulnerabilityName: 'Old bug', dateAdded: '2021-11-03', requiredAction: 'Patch.', knownRansomwareCampaignUse: 'Unknown' }
    ]
  },
  breaches: [
    { breachID: 'ShopX', domain: 'shopx.example', addedDate: hoursAgo(48), breachedDate: '2026-01-01T00:00:00+00:00', exposedRecords: 1000, exposedData: ['Email addresses', 'Passwords'] },
    { breachID: 'Ancient', addedDate: '2019-01-01T00:00:00+00:00', exposedRecords: 5, exposedData: [] }
  ],
  feodo: [
    { ip_address: '203.0.113.5', port: 443, status: 'online', as_name: 'EXAMPLE-AS', country: 'NL', last_online: '2026-12-20', malware: 'QakBot' },
    { ip_address: '203.0.113.6', port: 8080, status: 'offline', country: 'US', last_online: '2026-03-07', malware: 'Emotet' }
  ]
};

test('parses feed timestamps and country codes', () => {
  assert.equal(parseTime('2026-12-19 10:00:00 UTC'), Date.parse('2026-12-19T10:00:00Z'));
  assert.equal(parseTime('2026-12-19 10:00:00'), Date.parse('2026-12-19T10:00:00Z'));
  assert.equal(parseTime('2026-12-19'), Date.parse('2026-12-19T00:00:00Z'));
  assert.equal(parseTime('nonsense'), null);
  assert.equal(lookupCountry('uk').code, 'GB');
  assert.equal(lookupCountry('KO').code, 'KR');
  assert.equal(lookupCountry('PO'), null);
  assert.equal(lookupCountry(''), null);
});

test('shortens CISA required actions to the actionable part', () => {
  assert.equal(shortAction('Apply mitigations in accordance with vendor instructions, ensuring compliance with BOD 26-04. Follow guidance.'),
    'Apply mitigations in accordance with vendor instructions.');
  assert.equal(shortAction('Apply updates per vendor instructions.'), 'Apply updates per vendor instructions.');
  assert.equal(shortAction(''), null);
});

test('counts real feed records into totals, countries and groups', () => {
  const s = buildSnapshot(FEEDS, NOW);
  assert.equal(s.totals.ransomwareVictims30d, 5);
  assert.equal(s.totals.ransomwareVictims24h, 2);
  assert.equal(s.totals.ransomwareVictims7d, 5);
  assert.equal(s.totals.victimsUnknownCountry30d, 1);
  assert.equal(s.totals.countriesHit30d, 3);
  assert.equal(s.totals.activeGroups30d, 2);
  assert.equal(s.totals.allTimeVictims, 35950);
  assert.equal(s.totals.kevAdded30d, 1);
  assert.equal(s.totals.kevRansomware, 1);
  assert.equal(s.totals.breachesAdded30d, 1);
  assert.equal(s.totals.recordsExposed30d, 1000);
  assert.equal(s.totals.c2Online, 1);
  assert.equal(s.totals.iocs24h, null, 'abuse.ch numbers are null, not zero, without a key');

  const us = s.countries.find((c) => c.code === 'US');
  assert.equal(us.victims30d, 2);
  assert.deepEqual(us.groups.sort(), ['akira', 'qilin']);
  assert.ok(!us.topSectors.some((x) => /not found/i.test(x.name)), 'placeholder sectors are dropped');
  assert.equal(s.countries.find((c) => c.code === 'KR').attacks30d, 1);
  assert.equal(s.countries.find((c) => c.code === 'NL').c2Online, 1);
  assert.equal(s.ransomware.topGroups[0].name, 'qilin');
});

test('links consecutive victims of the same group across countries', () => {
  const s = buildSnapshot(FEEDS, NOW);
  const pairs = s.arcs.map((a) => `${a.group}:${a.from}>${a.to}`);
  assert.deepEqual(pairs.sort(), ['qilin:DE>US', 'qilin:GB>DE']);
});

test('gives every event type a share of the stream', () => {
  const many = { ...FEEDS, ransomware: Array.from({ length: 200 }, (_, i) => victim(`V${i}`, 'qilin', 'US', i * 0.1)) };
  const s = buildSnapshot(many, NOW);
  const types = new Set(s.events.map((e) => e.type));
  for (const t of ['ransomware', 'attack', 'exploit', 'breach', 'botnet']) assert.ok(types.has(t), `missing ${t}`);
  assert.ok(s.events.filter((e) => e.type === 'ransomware').length <= 36);
});

test('keeps serving the last good data when a refresh fails', async () => {
  let clock = 0;
  let fail = false;
  const src = new CachedSource(async () => {
    if (fail) throw new Error('boom');
    return 'good';
  }, { ttlMs: 10, now: () => clock });
  assert.equal(await src.get(), 'good');
  fail = true;
  clock = 20;
  assert.equal(await src.get(), 'good', 'expired data is served at once while it refreshes');
  await src.refresh();
  assert.deepEqual({ ok: src.status().ok, stale: src.status().stale, error: src.status().error }, { ok: false, stale: true, error: 'boom' });
});

function fakeFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    calls.push({ url, init });
    const hit = Object.entries(routes).find(([prefix]) => url.startsWith(prefix));
    if (!hit) return { ok: false, status: 404, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => (typeof hit[1] === 'function' ? hit[1](url, init) : hit[1]) };
  };
  fn.calls = calls;
  return fn;
}

test('serves expired data immediately and swaps in the refresh', async () => {
  let clock = 0;
  let value = 'v1';
  const src = new CachedSource(async () => value, { ttlMs: 10, now: () => clock });
  assert.equal(await src.get(), 'v1');
  value = 'v2';
  clock = 20;
  assert.equal(await src.get(), 'v1');
  await src.refresh();
  assert.equal(await src.get(), 'v2');
});

test('fetches each feed and reports per-source status, surviving a dead feed', async () => {
  const fetchFn = fakeFetch({
    'https://api.ransomware.live/v2/victims/': (url) => (url.endsWith('2026/12') ? FEEDS.ransomware : []),
    'https://api.ransomware.live/v2/recentcyberattacks': FEEDS.attacks,
    'https://api.ransomware.live/v2/info': FEEDS.ransomwareTotals,
    'https://www.cisa.gov/': FEEDS.kev,
    'https://api.xposedornot.com/v1/breaches': { exposedBreaches: FEEDS.breaches }
    // feodo missing -> 404
  });
  const g = createGlobalThreats({ fetchFn, now: () => NOW, abuseKey: '' });
  const s = await g.snapshot();
  const status = Object.fromEntries(s.sources.map((x) => [x.id, x.ok]));
  assert.deepEqual(status, { ransomware: true, attacks: true, ransomwareTotals: true, kev: true, breaches: true, feodo: false });
  assert.match(s.sources.find((x) => x.id === 'feodo').error, /HTTP 404/);
  assert.equal(s.totals.ransomwareVictims30d, 5);
  assert.ok(fetchFn.calls.some((c) => c.url.endsWith('/v2/victims/2026/11')), 'loads the previous month too');
  assert.ok(!fetchFn.calls.some((c) => c.url.includes('abuse.ch/api')), 'no abuse.ch API calls without a key');
});

test('uses abuse.ch feeds with the Auth-Key header when a key is set', async () => {
  const fetchFn = fakeFetch({
    'https://threatfox-api.abuse.ch/': { query_status: 'ok', data: [
      { malware_printable: 'Cobalt Strike', threat_type: 'botnet_cc', first_seen: '2026-12-20 08:00:00 UTC' },
      { malware_printable: 'Cobalt Strike', threat_type: 'botnet_cc', first_seen: '2026-12-20 09:00:00 UTC' },
      { malware_printable: 'Old', first_seen: '2026-12-01 09:00:00 UTC' }
    ] },
    'https://mb-api.abuse.ch/': { query_status: 'ok', data: [
      { sha256_hash: 'a'.repeat(64), signature: 'AgentTesla', file_type: 'exe', first_seen: '2026-12-20 10:00:00', tags: ['exe'] }
    ] },
    'https://urlhaus-api.abuse.ch/': { query_status: 'ok', urls: [
      { url: 'http://bad.example/x', url_status: 'online', date_added: '2026-12-20 07:00:00 UTC' }
    ] }
  });
  const g = createGlobalThreats({ fetchFn, now: () => NOW, abuseKey: 'test-key' });
  const s = await g.snapshot();
  const abuseCalls = fetchFn.calls.filter((c) => c.url.includes('-api.abuse.ch'));
  assert.equal(abuseCalls.length, 3);
  assert.ok(abuseCalls.every((c) => c.init.headers['Auth-Key'] === 'test-key'));
  assert.equal(s.totals.iocs24h, 2);
  assert.equal(s.malware.families[0].name, 'Cobalt Strike');
  assert.equal(s.totals.newSamples24h, 1);
  assert.equal(s.totals.malwareUrlsOnline, 1);
  assert.ok(s.events.some((e) => e.type === 'malware'));
});

test('trims the OSINT tree to safe links and falls back to the bundled copy', async () => {
  const tree = trimOsintTree({ name: 'root', type: 'folder', children: [
    { name: 'Email', type: 'folder', children: [
      { name: 'Good', type: 'url', url: 'https://good.example', pricing: 'Free', opsec: 'Passive', registration: false, extra: 'dropped' },
      { name: 'Bad', type: 'url', url: 'javascript:alert(1)' }
    ] },
    { name: 'Empty', type: 'folder', children: [] }
  ] });
  assert.deepEqual(tree.children.map((c) => c.name), ['Email']);
  assert.deepEqual(tree.children[0].children[0], {
    name: 'Good', url: 'https://good.example', description: null, bestFor: null, pricing: 'free', status: null, opsec: 'passive', registration: false
  });

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osint-'));
  const bundledPath = path.join(dir, 'bundled.json');
  fs.writeFileSync(bundledPath, JSON.stringify({ capturedAt: '2026-12-20T00:00:00Z', tree }));
  const osint = createOsintDirectory({ fetchFn: async () => { throw new Error('offline'); }, bundledPath });
  const result = await osint.get();
  assert.equal(result.source, 'bundled');
  assert.equal(result.tools, 1);
});

test('the bundled OSINT Framework copy is present and complete', async () => {
  const osint = createOsintDirectory({ fetchFn: async () => { throw new Error('offline'); } });
  const result = await osint.get();
  assert.equal(result.source, 'bundled');
  assert.ok(result.tools > 1000);
  assert.ok(result.tree.children.some((c) => c.name === 'Email Address'));
});

test('serves the snapshot and OSINT directory over the API', async () => {
  const api = await startServer({
    globalThreats: { snapshot: async () => buildSnapshot(FEEDS, NOW) },
    osint: { get: async () => ({ tree: { name: 'root', children: [] }, tools: 0, source: 'live' }) }
  });
  try {
    const snap = await api.get('/api/global/snapshot');
    assert.equal(snap.status, 200);
    assert.equal(snap.body.totals.ransomwareVictims30d, 5);
    const osint = await api.get('/api/osint');
    assert.equal(osint.status, 200);
    assert.equal(osint.body.source, 'live');
  } finally {
    await api.close();
  }
});

test('lists recent victims newest first with group, sector and country for drill-down', () => {
  const s = buildSnapshot(FEEDS, NOW);
  assert.ok(s.victims.length > 0);
  for (let i = 1; i < s.victims.length; i++) assert.ok(Date.parse(s.victims[i - 1].time) >= Date.parse(s.victims[i].time));
  const v = s.victims.find((x) => x.group === 'qilin');
  assert.ok(v && v.type === 'ransomware' && 'sector' in v && 'country' in v);
});

test('uses the ransomware.live keyed API with X-API-KEY when a key is set', async () => {
  const fetchFn = fakeFetch({
    'https://api-pro.ransomware.live/victims/': (url) => (url.includes('month=12') ? { victims: FEEDS.ransomware } : { victims: [] }),
    'https://api-pro.ransomware.live/press/recent': FEEDS.attacks,
    'https://api-pro.ransomware.live/stats': { stats: FEEDS.ransomwareTotals, last_update: '2026-12-20T00:00:00Z' }
  });
  const g = createGlobalThreats({ fetchFn, now: () => NOW, abuseKey: '', ransomwareKey: 'rl-key' });
  const s = await g.snapshot();
  const rlCalls = fetchFn.calls.filter((c) => c.url.includes('ransomware.live'));
  assert.ok(rlCalls.length >= 4 && rlCalls.every((c) => c.url.startsWith('https://api-pro.') && c.init.headers['X-API-KEY'] === 'rl-key'));
  assert.ok(fetchFn.calls.some((c) => c.url.endsWith('year=2026&month=11')), 'loads the previous month too');
  assert.equal(s.ransomwareKeyConfigured, true);
  assert.equal(s.totals.ransomwareVictims30d, 5);
  assert.equal(s.totals.allTimeVictims, Number(FEEDS.ransomwareTotals.victims) || null);
  for (const id of ['ransomware', 'attacks', 'ransomwareTotals']) assert.ok(s.sources.find((x) => x.id === id).ok, id);
});

test('trims pasted keys and reports the API refusal message', async () => {
  const fn = async (url, init = {}) => {
    fn.calls.push({ url, init });
    if (url.includes('api-pro.ransomware.live')) return { ok: false, status: 403, json: async () => ({ message: 'Invalid API key' }) };
    return { ok: false, status: 404, json: async () => { throw new Error('not json'); } };
  };
  fn.calls = [];
  const g = createGlobalThreats({ fetchFn: fn, now: () => NOW, abuseKey: '', ransomwareKey: '  rl-key\n' });
  const s = await g.snapshot();
  assert.ok(fn.calls.filter((c) => c.url.includes('api-pro')).every((c) => c.init.headers['X-API-KEY'] === 'rl-key'));
  assert.equal(s.sources.find((x) => x.id === 'ransomware').error, 'HTTP 403: Invalid API key');
  assert.equal(s.sources.find((x) => x.id === 'kev').error, 'HTTP 404');
});

const RADAR = {
  radarL7: [
    { originCountryAlpha2: 'CN', originCountryName: 'China', targetCountryAlpha2: 'US', targetCountryName: 'United States', value: '16.9', rank: 1 },
    { originCountryAlpha2: 'US', originCountryName: 'United States', targetCountryAlpha2: 'US', targetCountryName: 'United States', value: '8', rank: 2 }
  ],
  radarL3: [{ originCountryAlpha2: 'BR', targetCountryAlpha2: 'US', value: '11.46', rank: 1 }],
  radarOutages: [
    {
      id: 'o1', description: 'Movistar Colombia experienced a major disruption to its fixed and mobile Internet services.',
      startDate: hoursAgo(20), endDate: null, asnsDetails: [{ asn: '3816', name: 'COLOMBIA TELECOMUNICACIONES', location: { code: 'CO', name: 'Colombia' } }],
      locationsDetails: [], outage: { outageCause: 'NETWORK_PROBLEM', outageType: 'NETWORK' }, linkedUrl: 'https://example.com/status'
    },
    {
      id: 'o2', description: 'A power outage caused a drop in Internet traffic.', startDate: hoursAgo(400), endDate: hoursAgo(390),
      asnsDetails: [], locationsDetails: [{ code: 'PF', name: 'French Polynesia' }], outage: { outageCause: 'POWER_OUTAGE', outageType: 'NATIONWIDE' }
    }
  ],
  radarAnomalies: [
    { uuid: 'a1', type: 'AS', status: 'UNVERIFIED', startDate: hoursAgo(10), endDate: hoursAgo(4), asnDetails: { asn: '27653', name: 'Digicel Haiti', location: { code: 'HT', name: 'Haiti' } } },
    { uuid: 'a2', type: 'LOCATION', status: 'UNVERIFIED', startDate: hoursAgo(3), endDate: null, locationDetails: { code: 'CG', name: 'Congo' } },
    { uuid: 'a3', type: 'AS', status: 'VERIFIED', startDate: hoursAgo(20), outageId: 'o1', asnDetails: { asn: '3816', name: 'COLOMBIA TELECOMUNICACIONES', location: { code: 'CO' } } }
  ]
};

test('colours arcs by attack type from Cloudflare Radar origin → target pairs', () => {
  const s = buildSnapshot({ ...FEEDS, ...RADAR }, NOW, { radarConfigured: true });
  const byType = (t) => s.arcs.filter((a) => a.type === t).map((a) => `${a.from}>${a.to}`);
  assert.deepEqual(byType('ransomware').sort(), ['DE>US', 'GB>DE']);
  assert.deepEqual(byType('web'), ['CN>US'], 'a country attacking itself is not drawn');
  assert.deepEqual(byType('ddos'), ['BR>US']);
  assert.equal(s.arcs.find((a) => a.type === 'web').share, 16.9);
  assert.equal(s.attackPairs.web.length, 2, 'but it is still listed');
  assert.equal(s.totals.attackPairs24h, 3);
});

test('lists outages and anomalies, flags mobile networks and skips duplicates', () => {
  const s = buildSnapshot({ ...FEEDS, ...RADAR }, NOW, { radarConfigured: true });
  assert.deepEqual(s.outages.map((o) => o.id), ['anomaly:a2', 'outage:o1', 'anomaly:a1', 'outage:o2'], 'ongoing first, then newest');
  const movistar = s.outages.find((o) => o.id === 'outage:o1');
  assert.equal(movistar.mobile, true);
  assert.equal(movistar.ongoing, true);
  assert.equal(movistar.cause, 'network problem');
  assert.equal(movistar.country, 'CO');
  assert.equal(s.outages.find((o) => o.id === 'anomaly:a1').mobile, true, 'Digicel is a mobile carrier');
  assert.equal(s.outages.find((o) => o.id === 'outage:o2').mobile, false);
  assert.equal(s.totals.outagesOngoing, 2);
  assert.equal(s.totals.mobileOutages, 2);
  assert.equal(s.totals.mobileOutagesOngoing, 1);
  assert.equal(s.countries.find((c) => c.code === 'CO').outagesActive, 1);
  assert.ok(s.events.some((e) => e.type === 'outage' && e.country === 'HT'));
});

test('Radar numbers are null, not zero, without a Cloudflare token', () => {
  const s = buildSnapshot(FEEDS, NOW);
  assert.equal(s.radarConfigured, false);
  assert.equal(s.totals.outagesOngoing, null);
  assert.deepEqual(s.outages, []);
  assert.ok(s.arcs.every((a) => a.type === 'ransomware'));
});

test('isMobileNetwork recognises carriers and mobile wording', () => {
  assert.equal(isMobileNetwork('Vodafone Egypt', null), true);
  assert.equal(isMobileNetwork('FACEBOOK', 'A Meta outage disrupted Facebook'), false);
  assert.equal(isMobileNetwork(null, 'cellular service was cut'), true);
});

test('calls Cloudflare Radar with the bearer token only when one is set', async () => {
  const radar = 'https://api.cloudflare.com/client/v4/radar/';
  const fetchFn = fakeFetch({
    [`${radar}attacks/layer7`]: { success: true, result: { top_0: RADAR.radarL7 } },
    [`${radar}attacks/layer3`]: { success: true, result: { top_0: RADAR.radarL3 } },
    [`${radar}annotations/outages`]: { success: true, result: { annotations: RADAR.radarOutages } },
    [`${radar}traffic_anomalies`]: { success: true, result: { trafficAnomalies: RADAR.radarAnomalies } }
  });
  const s = await createGlobalThreats({ fetchFn, now: () => NOW, abuseKey: '', ransomwareKey: '', cloudflareToken: ' cf-token\n' }).snapshot();
  const calls = fetchFn.calls.filter((c) => c.url.startsWith(radar));
  assert.equal(calls.length, 4);
  assert.ok(calls.every((c) => c.init.headers.Authorization === 'Bearer cf-token'));
  assert.equal(s.radarConfigured, true);
  for (const id of ['radarL7', 'radarL3', 'radarOutages', 'radarAnomalies']) assert.ok(s.sources.find((x) => x.id === id).ok, id);
  assert.equal(s.outages.length, 4);

  const none = fakeFetch({});
  const s2 = await createGlobalThreats({ fetchFn: none, now: () => NOW, abuseKey: '', ransomwareKey: '', cloudflareToken: '' }).snapshot();
  assert.ok(!none.calls.some((c) => c.url.startsWith(radar)));
  assert.ok(!s2.sources.some((x) => x.id.startsWith('radar')));
});

test('refreshExpired fetches only feeds whose data has expired', async () => {
  let clock = NOW;
  const fetchFn = fakeFetch({ 'https://feodotracker.abuse.ch/': [], 'https://www.cisa.gov/': { vulnerabilities: [] } });
  const g = createGlobalThreats({ fetchFn, now: () => clock, abuseKey: '', ransomwareKey: '', cloudflareToken: '' });
  const first = await g.refreshExpired();
  assert.ok(first.refreshed.includes('feodo') && first.refreshed.includes('kev'));
  const calls = fetchFn.calls.length;
  assert.deepEqual((await g.refreshExpired()).refreshed, [], 'nothing is due straight away');
  assert.equal(fetchFn.calls.length, calls);
  clock += 6 * 60 * 1000; // past feodo's 5-minute interval, before KEV's 6 hours
  const later = await g.refreshExpired();
  assert.ok(later.refreshed.includes('feodo') && !later.refreshed.includes('kev'));
});

test('GET /api/global/refresh reports what was refreshed', async () => {
  const api = await startServer({
    globalThreats: { snapshot: async () => buildSnapshot(FEEDS, NOW), refreshExpired: async () => ({ refreshed: ['feodo'], sources: [{ id: 'feodo', ok: true }] }) },
    osint: { get: async () => ({}) }
  });
  try {
    const r = await api.get('/api/global/refresh');
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.refreshed, ['feodo']);
    assert.equal(r.body.live, 1);
  } finally {
    await api.close();
  }
});

test('a failed feed is retried after a minute, not a full interval', async () => {
  let clock = 0;
  let fail = true;
  const src = new CachedSource(async () => { if (fail) throw new Error('HTTP 429'); return 'ok'; }, { ttlMs: 15 * 60_000, now: () => clock });
  await src.get();
  assert.equal(src.status().error, 'HTTP 429');
  clock = 30_000;
  assert.equal(src.isFresh(), true, 'waits a little');
  clock = 61_000;
  fail = false;
  assert.equal(src.isFresh(), false);
  assert.equal(await src.get(), 'ok');
  clock = 5 * 60_000;
  assert.equal(src.isFresh(), true, 'a good copy keeps its full interval');
});

test('Cloudflare Radar requests go out one at a time', async () => {
  let active = 0;
  let peak = 0;
  const fetchFn = async (url) => {
    if (url.includes('cloudflare')) { active += 1; peak = Math.max(peak, active); await new Promise((r) => setTimeout(r, 5)); active -= 1; }
    return { ok: true, status: 200, json: async () => ({ success: true, result: {} }) };
  };
  await createGlobalThreats({ fetchFn, now: () => NOW, abuseKey: '', ransomwareKey: '', cloudflareToken: 't' }).snapshot();
  assert.equal(peak, 1);
});
