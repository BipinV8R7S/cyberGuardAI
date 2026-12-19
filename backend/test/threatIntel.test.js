import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';
import { riskSummary } from '../src/routes/threatIntel.js';

let api;

before(async () => { api = await startServer(); });
after(() => api.close());

test('lists seeded threats, highest risk first', async () => {
  const res = await api.get('/api/threat-intel');
  assert.equal(res.status, 200);
  assert.deepEqual(res.body.data.map((t) => t.riskScore), [94, 88, 82]);
});

test('risk score is the average of active threats', async () => {
  const res = await api.get('/api/threat-intel/risk-score');
  assert.equal(res.body.overallRiskScore, 88);
  assert.equal(res.body.level, 'HIGH');
  assert.equal(res.body.criticalThreats, 1);
});

test('risk summary handles an empty list', () => {
  assert.equal(riskSummary([]).overallRiskScore, 0);
  assert.equal(riskSummary([]).level, 'NOMINAL');
});

test('report a threat with validation', async () => {
  const bad = await api.post('/api/threat-intel', { category: 'aliens', title: 'x', riskScore: 500 });
  assert.equal(bad.status, 400);

  const res = await api.post('/api/threat-intel', {
    category: 'Intrusion',
    title: 'Brute force on VPN gateway',
    riskScore: 71,
    indicators: 'Repeated logins, tor exit nodes',
    guidance: 'Rate-limit VPN logins and block known bad IPs.'
  });
  assert.equal(res.status, 201);
  assert.equal(res.body.threat.category, 'intrusion');
  assert.deepEqual(res.body.threat.indicators, ['repeated-logins', 'tor-exit-nodes']);

  const list = await api.get('/api/threat-intel');
  assert.equal(list.body.data.length, 4);
});

test('resolving a threat removes it from the active list and the score', async () => {
  const res = await api.post('/api/threat-intel/threat-003/resolve');
  assert.equal(res.status, 200);
  assert.equal(res.body.threat.status, 'resolved');
  assert.equal((await api.post('/api/threat-intel/threat-003/resolve')).status, 404);

  const list = await api.get('/api/threat-intel');
  assert.ok(!list.body.data.some((t) => t.id === 'threat-003'));
  const all = await api.get('/api/threat-intel?includeResolved=true');
  assert.ok(all.body.data.some((t) => t.id === 'threat-003'));

  const score = await api.get('/api/threat-intel/risk-score');
  assert.equal(score.body.criticalThreats, 0);
});
