import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';
import { parseTransaction } from '../src/routes/fraud.js';

let api;
let received;

before(async () => {
  // Stub the Python call so these tests don't need the ML dependencies.
  api = await startServer({
    fraudScore: async (tx) => {
      received = tx;
      return { riskScore: 91, verdict: 'block' };
    }
  });
});
after(() => api.close());

test('validates transactions', () => {
  assert.throws(() => parseTransaction({ amount: -1, deviceScore: 0.5, velocity: 1, merchantRisk: 1 }), /amount/);
  assert.throws(() => parseTransaction({ amount: 10, deviceScore: 2, velocity: 1, merchantRisk: 1 }), /deviceScore/);
  assert.throws(() => parseTransaction({ amount: 10, deviceScore: 0.5, velocity: 1.5, merchantRisk: 1 }), /velocity/);
  assert.throws(() => parseTransaction({ amount: 10, deviceScore: 0.5, velocity: 1, merchantRisk: 9 }), /merchantRisk/);
});

test('scores a transaction through the model runner', async () => {
  const res = await api.post('/api/fraud/score', { amount: 4500, deviceScore: 0.05, velocity: 6, merchantRisk: 4 });
  assert.equal(res.status, 200);
  assert.equal(res.body.verdict, 'block');
  assert.deepEqual(received, { amount: 4500, device_score: 0.05, velocity: 6, merchant_risk: 4 });
});

test('rejects bad input with 400', async () => {
  const res = await api.post('/api/fraud/score', { amount: 'lots' });
  assert.equal(res.status, 400);
});
