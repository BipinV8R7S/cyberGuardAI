import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, DEMO_PASSWORD } from './helpers.js';
import { totp, hotp, base32Encode, base32Decode } from '../src/lib/totp.js';

const EMAIL = 'user@example.com';
let api;

before(async () => { api = await startServer(); });
after(() => api.close());

test('TOTP matches the RFC 6238 SHA-1 test vector', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(base32Decode(secret).toString(), '12345678901234567890');
  // RFC 6238 Appendix B: T = 59s -> 94287082 (8 digits); 6-digit form is 287082.
  assert.equal(totp(secret, 59 * 1000), '287082');
  assert.equal(hotp(secret, 1), '287082');
});

test('create account validates input and rejects duplicates', async () => {
  assert.equal((await api.post('/api/accounts', { email: 'bad', password: 'longenough' })).status, 400);
  assert.equal((await api.post('/api/accounts', { email: 'new@example.com', password: 'short' })).status, 400);

  const created = await api.post('/api/accounts', { email: 'New@Example.com', password: 'longenough' });
  assert.equal(created.status, 201);
  assert.equal(created.body.account.email, 'new@example.com');

  assert.equal((await api.post('/api/accounts', { email: 'new@example.com', password: 'longenough' })).status, 409);
});

test('status returns account state and 404 for unknown accounts', async () => {
  const res = await api.get(`/api/accounts/status?email=${EMAIL}`);
  assert.equal(res.status, 200);
  assert.equal(res.body.account.mfaEnabled, false);
  assert.equal(res.body.account.locked, false);
  assert.equal((await api.get('/api/accounts/status?email=nobody@example.com')).status, 404);
});

test('login succeeds with the right password and fails otherwise', async () => {
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD })).status, 200);
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: 'wrong-password' })).status, 401);
  assert.equal((await api.post('/api/accounts/login', { email: 'nobody@example.com', password: 'x' })).status, 401);
  // A good login resets the failure counter.
  await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD });
});

test('password reset sends a code that sets a new password once', async () => {
  const unknown = await api.post('/api/accounts/reset-password', { email: 'nobody@example.com' });
  assert.equal(unknown.status, 200, 'unknown emails get the same answer');
  assert.equal(unknown.body.devToken, undefined);

  const req = await api.post('/api/accounts/reset-password', { email: EMAIL });
  assert.equal(req.status, 200);
  const token = req.body.devToken;
  assert.ok(token);
  assert.match(api.sent.at(-1).text, new RegExp(token));

  const wrong = await api.post('/api/accounts/reset-password/confirm', { email: EMAIL, token: 'nope', newPassword: 'brand-new-pass' });
  assert.equal(wrong.status, 400);

  const ok = await api.post('/api/accounts/reset-password/confirm', { email: EMAIL, token, newPassword: 'brand-new-pass' });
  assert.equal(ok.status, 200);
  const reused = await api.post('/api/accounts/reset-password/confirm', { email: EMAIL, token, newPassword: 'another-pass-1' });
  assert.equal(reused.status, 400, 'codes are single use');

  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD })).status, 401);
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: 'brand-new-pass' })).status, 200);

  // Put the original password back for the remaining tests.
  const again = await api.post('/api/accounts/reset-password', { email: EMAIL });
  await api.post('/api/accounts/reset-password/confirm', { email: EMAIL, token: again.body.devToken, newPassword: DEMO_PASSWORD });
});

test('MFA setup, verify, login with code and disable', async () => {
  const setup = await api.post('/api/accounts/mfa/setup', { email: EMAIL });
  assert.equal(setup.status, 200);
  assert.match(setup.body.qrDataUrl, /^data:image\/png;base64,/);
  assert.match(setup.body.otpauthUrl, /^otpauth:\/\/totp\//);
  const { secret } = setup.body;

  assert.equal((await api.post('/api/accounts/mfa/verify', { email: EMAIL, code: '000000' })).status, 400);
  const verify = await api.post('/api/accounts/mfa/verify', { email: EMAIL, code: totp(secret) });
  assert.equal(verify.status, 200);
  assert.equal(verify.body.mfaEnabled, true);

  const noCode = await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD });
  assert.equal(noCode.status, 401);
  assert.equal(noCode.body.mfaRequired, true);
  const withCode = await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD, code: totp(secret) });
  assert.equal(withCode.status, 200);

  assert.equal((await api.post('/api/accounts/mfa/disable', { email: EMAIL, code: '123' })).status, 400);
  const disabled = await api.post('/api/accounts/mfa/disable', { email: EMAIL, code: totp(secret) });
  assert.equal(disabled.status, 200);
  assert.equal(disabled.body.mfaEnabled, false);
});

test('manual lock blocks sign-in until unlocked', async () => {
  assert.equal((await api.post('/api/accounts/lock', { email: EMAIL, lock: true, minutes: 0 })).status, 400);

  const lock = await api.post('/api/accounts/lock', { email: EMAIL, lock: true, minutes: 5 });
  assert.equal(lock.status, 200);
  assert.ok(Date.parse(lock.body.lockedUntil) > Date.now());
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD })).status, 423);

  await api.post('/api/accounts/lock', { email: EMAIL, lock: false });
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD })).status, 200);
});

test('a lock that has expired no longer blocks sign-in', async () => {
  await api.store.updateUser(EMAIL, (u) => { u.lockedUntil = new Date(Date.now() - 1000).toISOString(); });
  const status = await api.get(`/api/accounts/status?email=${EMAIL}`);
  assert.equal(status.body.account.locked, false);
  assert.equal((await api.post('/api/accounts/login', { email: EMAIL, password: DEMO_PASSWORD })).status, 200);
});

test('five failed sign-ins lock the account automatically', async () => {
  const email = 'brute@example.com';
  await api.post('/api/accounts', { email, password: 'correct-horse' });
  for (let i = 0; i < 4; i += 1) {
    assert.equal((await api.post('/api/accounts/login', { email, password: 'wrong' })).status, 401);
  }
  const fifth = await api.post('/api/accounts/login', { email, password: 'wrong' });
  assert.equal(fifth.status, 423);
  assert.equal((await api.post('/api/accounts/login', { email, password: 'correct-horse' })).status, 423);
});

test('recent activity records actions newest first', async () => {
  const res = await api.get(`/api/accounts/recent-activity?email=${EMAIL}`);
  assert.equal(res.status, 200);
  const actions = res.body.recentActivity.map((a) => a.action);
  assert.ok(actions.includes('mfa_enabled'));
  assert.ok(actions.includes('account_locked'));
  const ts = res.body.recentActivity.map((a) => a.ts);
  assert.deepEqual(ts, [...ts].sort((a, b) => b - a));
});

test('bad JSON gets a 400, unknown API routes a 404', async () => {
  const res = await fetch(`${api.base}/api/accounts/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{not json'
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'Request body must be valid JSON');
  assert.equal((await api.get('/api/nope')).status, 404);
});
