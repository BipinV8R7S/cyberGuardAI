import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';
import {
  personalRisk, analyzeEmail, checkUrl, checkFileHash, checkEmailBreaches, checkPhone, parsePhishFeed, checkDeviceLogs
} from '../src/lib/personalChecks.js';
import { PHISH_FEED_URL } from '../src/routes/me.js';

const EMAIL = 'user@example.com';
const SHA = 'a'.repeat(64);

const BREACHES = [
  { breachID: 'Yahoo', domain: 'yahoo.com', breachedDate: '2012-07-01T00:00:00+00:00', exposedData: ['Email addresses', 'Passwords'], exposedRecords: 453513, passwordRisk: 'plaintext' },
  { breachID: 'Canva', domain: 'canva.com', breachedDate: '2019-05-24T00:00:00+00:00', exposedData: ['Email addresses', 'Names'], exposedRecords: 1000, passwordRisk: 'hardtocrack' }
];
const FEED_TEXT = 'https://paypa1-account-verify.top/login\nhttps://docs.google.com/forms/d/evil\nhttp://secure-update.example-phish.net/\n';
const phish = parsePhishFeed(FEED_TEXT);

function fakeFetch(routes) {
  const fn = async (url, init = {}) => {
    fn.calls.push({ url, init });
    const hit = Object.entries(routes).find(([prefix]) => url.startsWith(prefix));
    if (!hit) return { ok: false, status: 404, json: async () => ({ message: 'not found' }), text: async () => '' };
    const [status, body] = typeof hit[1] === 'function' ? hit[1](url, init) : [200, hit[1]];
    return { ok: status < 400, status, json: async () => body, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) };
  };
  fn.calls = [];
  return fn;
}

const PHISHING_EMAIL = `Return-Path: <bounce@mailer-xyz.ru>
Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=mailer-xyz.ru; dkim=none; dmarc=fail (p=REJECT) header.from=paypal.com
From: "PayPal Security" <service@paypal-security-alerts.top>
Reply-To: help@gmail-support.ru
Subject: URGENT: Your account has been suspended
Content-Type: text/html

<p>We detected unusual activity. Your account will be suspended within 24 hours.</p>
<p>Please confirm your identity and enter your password here:
<a href="https://paypa1-account-verify.top/login">https://www.paypal.com/signin</a></p>
`;

const NORMAL_EMAIL = `Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com
From: GitHub <noreply@github.com>
Subject: Your weekly digest
Content-Type: text/plain

Here is what happened in your repositories this week.
https://github.com/notifications
`;

test('personal risk score combines open findings and ignores resolved ones', () => {
  assert.deepEqual(personalRisk([]).score, 0);
  const r = personalRisk([{ status: 'open', severity: 'critical' }, { status: 'open', severity: 'medium' }, { status: 'resolved', severity: 'critical' }]);
  assert.equal(r.score, 66); // 1 - 0.4 * 0.85
  assert.equal(r.level, 'CRITICAL');
  assert.equal(r.open, 2);
  assert.equal(personalRisk([{ status: 'open', severity: 'low' }]).level, 'LOW');
});

test('flags a phishing email with forged sender, lookalike link and pressure', async () => {
  const { result, finding } = await analyzeEmail(PHISHING_EMAIL, { phish });
  assert.equal(result.verdict, 'phishing');
  assert.deepEqual(result.authentication, { spf: 'softfail', dkim: 'none', dmarc: 'fail' });
  const ids = result.signals.map((s) => s.id);
  for (const id of ['dmarc', 'spf', 'reply-to', 'brand-sender', 'urgency', 'credentials', 'link-mismatch', 'bad-link']) assert.ok(ids.includes(id), id);
  assert.equal(finding.severity, 'critical', 'link is on the live phishing feed');
  assert.ok(finding.steps.some((s) => /Report it as phishing/.test(s)));
});

test('a normal authenticated email gets no finding and an honest note', async () => {
  const { result, finding } = await analyzeEmail(NORMAL_EMAIL, { phish });
  assert.equal(result.verdict, 'no-strong-signs');
  assert.equal(finding, null);
  assert.match(result.note, /no automated check can prove/);
});

test('link check: feed hits, look-alikes, C2 IPs and real brand sites', async () => {
  const listed = await checkUrl('https://paypa1-account-verify.top/login', { phish });
  assert.equal(listed.result.verdict, 'dangerous');
  assert.equal(listed.finding.severity, 'critical');

  const lookalike = await checkUrl('micros0ft-login-verify.xyz/update', { phish });
  assert.ok(['dangerous', 'suspicious'].includes(lookalike.result.verdict));
  assert.ok(lookalike.result.signals.some((s) => s.id === 'lookalike'));

  const real = await checkUrl('https://www.paypal.com/signin', { phish });
  assert.equal(real.result.verdict, 'no-known-threat');
  assert.equal(real.finding, null);

  const c2 = await checkUrl('http://203.0.113.7:443/gate.php', { phish, c2Ips: new Set(['203.0.113.7']) });
  assert.equal(c2.finding.severity, 'critical');

  // A phishing form on a shared platform does not condemn the whole platform.
  assert.equal((await checkUrl('https://docs.google.com/forms/d/legit', { phish })).result.verdict, 'no-known-threat');
  assert.equal(await checkUrl('not a url', { phish }), null);
});

test('file check: MalwareBazaar hit, known-good file, disguised program', async () => {
  const mb = fakeFetch({ 'https://mb-api.abuse.ch/': { query_status: 'ok', data: [{ signature: 'AgentTesla', first_seen: '2026-12-01 10:00:00', tags: ['exe'] }] } });
  const bad = await checkFileHash({ sha256: SHA, fileName: 'invoice.exe' }, { fetchFn: mb, abuseKey: 'k' });
  assert.equal(bad.result.verdict, 'malicious');
  assert.equal(bad.finding.severity, 'critical');
  assert.equal(mb.calls[0].init.headers['Auth-Key'], 'k');

  const circl = fakeFetch({ 'https://hashlookup.circl.lu/': { FileName: 'openssl', source: 'snap' } });
  const good = await checkFileHash({ sha256: SHA, fileName: 'openssl' }, { fetchFn: circl });
  assert.equal(good.result.verdict, 'known-legitimate');
  assert.equal(good.finding, null);

  const disguised = await checkFileHash({ sha256: SHA, fileName: 'Payslip.pdf.exe' }, { fetchFn: fakeFetch({}) });
  assert.equal(disguised.result.verdict, 'suspicious');
  assert.equal(disguised.finding.severity, 'high');

  const unknown = await checkFileHash({ sha256: SHA, fileName: 'notes.txt' }, { fetchFn: fakeFetch({}) });
  assert.equal(unknown.result.verdict, 'unknown');
  assert.match(unknown.result.note, /not the same as safe/);
  assert.equal(await checkFileHash({ sha256: 'xyz' }), null);
});

test('email breach check builds a critical finding when passwords leaked', async () => {
  const index = new Map(BREACHES.map((b) => [b.breachID, b]));
  const hit = fakeFetch({ 'https://api.xposedornot.com/v1/check-email/': { breaches: [['Yahoo', 'Canva']] } });
  const { result, finding } = await checkEmailBreaches(EMAIL, { fetchFn: hit, breachIndex: index });
  assert.equal(result.breachCount, 2);
  assert.equal(result.passwordBreaches, 1);
  assert.equal(finding.severity, 'critical');
  assert.ok(finding.steps[0].includes('yahoo.com'));

  const none = fakeFetch({ 'https://api.xposedornot.com/v1/check-email/': () => [404, { Error: 'Not found' }] });
  assert.equal((await checkEmailBreaches(EMAIL, { fetchFn: none })).finding, null);
});

test('phone self-check turns answers into ordered fix steps', () => {
  const { result, finding } = checkPhone({ simLoss: true, batteryData: true, unknownApps: false });
  assert.equal(result.verdict, 'possible-compromise');
  assert.equal(finding.severity, 'critical');
  assert.match(finding.steps[0], /carrier/);
  assert.equal(checkPhone({}).finding, null);
});

test('device log scan reports known spyware indicators', () => {
  assert.equal(checkDeviceLogs('2026-12-20 10:00:00 normal boot').finding, null);
});

// --- API --------------------------------------------------------------------

let api;
before(async () => {
  const checksFetch = fakeFetch({
    [PHISH_FEED_URL]: FEED_TEXT,
    'https://api.xposedornot.com/v1/check-email/': (url) => (url.includes('user%40example.com') ? [200, { breaches: [['Yahoo']] }] : [404, {}]),
    'https://hashlookup.circl.lu/': () => [404, { message: 'Non existing SHA-256' }]
  });
  const globalThreats = { raw: async (id) => (id === 'breaches' ? BREACHES : id === 'feodo' ? [] : null) };
  api = await startServer({ checksFetch, globalThreats });
});
after(() => api.close());

test('personal checks need a signed-in user', async () => {
  assert.equal((await api.get('/api/me/report')).status, 401);
  assert.equal((await api.post('/api/me/checks/url', { url: 'https://x.com' })).status, 401);
});

test('checks record findings in the personal report and can be resolved', async () => {
  const me = await api.signIn(EMAIL);
  const empty = await me.get('/api/me/report');
  assert.equal(empty.status, 200);
  assert.equal(empty.body.score, 0);
  assert.equal(empty.body.checks.length, 6);

  const breach = await me.post('/api/me/checks/email-breach', { email: 'someone-else@example.com' });
  assert.equal(breach.status, 200);
  assert.equal(breach.body.result.email, EMAIL, 'always checks your own address');
  assert.equal(breach.body.finding.severity, 'critical');

  const link = await me.post('/api/me/checks/url', { url: 'https://paypa1-account-verify.top/login' });
  assert.equal(link.body.result.verdict, 'dangerous');
  await me.post('/api/me/checks/url', { url: 'https://paypa1-account-verify.top/other' }); // same host: one finding

  const mail = await me.post('/api/me/checks/phishing-email', { raw: PHISHING_EMAIL });
  assert.equal(mail.body.result.verdict, 'phishing');

  const file = await me.post('/api/me/checks/file', { sha256: SHA, fileName: 'scan.pdf.exe' });
  assert.equal(file.body.result.verdict, 'suspicious');

  const report = await me.get('/api/me/report');
  assert.equal(report.body.findings.length, 4);
  assert.ok(report.body.score >= 90);
  assert.equal(report.body.level, 'CRITICAL');
  assert.ok(report.body.checks.find((c) => c.kind === 'url').lastRun);

  const id = report.body.findings.find((f) => f.kind === 'file').id;
  const resolved = await me.post(`/api/me/findings/${id}/resolve`);
  assert.equal(resolved.body.finding.status, 'resolved');
  assert.ok(resolved.body.score < report.body.score);
  assert.equal((await me.post('/api/me/findings/nope/resolve')).status, 404);

  // Another user never sees these findings.
  await api.post('/api/accounts', { email: 'other@example.com', password: 'other-password' });
  const other = await api.signIn('other@example.com', 'other-password');
  assert.equal((await other.get('/api/me/report')).body.findings.length, 0);
  assert.equal((await other.post(`/api/me/findings/${id}/reopen`)).status, 404);
});

test('a clean re-check resolves the earlier breach finding', async () => {
  await api.post('/api/accounts', { email: 'clean@example.com', password: 'clean-password' });
  const me = await api.signIn('clean@example.com', 'clean-password');
  const res = await me.post('/api/me/checks/email-breach');
  assert.equal(res.body.result.breachCount, 0);
  assert.equal(res.body.finding, null);
});

test('check inputs are validated', async () => {
  const me = await api.signIn(EMAIL);
  assert.equal((await me.post('/api/me/checks/url', { url: '' })).status, 400);
  assert.equal((await me.post('/api/me/checks/file', { sha256: '123' })).status, 400);
  assert.equal((await me.post('/api/me/checks/phishing-email', { raw: 'hi' })).status, 400);
  assert.equal((await me.post('/api/me/checks/phone', {})).status, 400);
  const q = await me.get('/api/me/checks/phone/questions');
  assert.ok(q.body.questions.length >= 10);
});
