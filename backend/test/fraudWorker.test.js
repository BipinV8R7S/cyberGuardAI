import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FraudWorker } from '../src/lib/fraudWorker.js';

const FAKE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'fake_worker.py');
const workers = [];
function makeWorker(options = {}) {
  const worker = new FraudWorker({ script: FAKE, requestTimeoutMs: 2000, startTimeoutMs: 10_000, ...options });
  workers.push(worker);
  return worker;
}
afterEach(() => { while (workers.length) workers.pop().stop(); });

test('reuses one process across requests, including concurrent ones', async () => {
  const worker = makeWorker();
  const results = await Promise.all([1, 2, 3].map((amount) => worker.score({ amount })));
  assert.deepEqual(results.map((r) => r.echo.amount), [1, 2, 3]);
  const again = await worker.score({ amount: 4 });
  assert.equal(new Set([...results, again].map((r) => r.pid)).size, 1);
});

test('maps worker validation errors to 400', async () => {
  const worker = makeWorker();
  await assert.rejects(worker.score({ amount: -3 }), (err) => err.status === 400 && /Invalid input/.test(err.message));
});

test('restarts after the worker crashes', async () => {
  const worker = makeWorker();
  const before = await worker.score({ amount: 1 });
  await assert.rejects(worker.score({ amount: -1 }), (err) => err.status === 503);
  const after = await worker.score({ amount: 1 });
  assert.notEqual(after.pid, before.pid);
});

test('times out a hung request and recovers', async () => {
  const worker = makeWorker({ requestTimeoutMs: 300 });
  await assert.rejects(worker.score({ amount: -2 }), (err) => err.status === 504);
  const after = await worker.score({ amount: 5 });
  assert.equal(after.echo.amount, 5);
});

test('explains a missing Python package', async () => {
  const worker = makeWorker();
  process.env.FAKE_MISSING_MODULE = '1';
  try {
    await assert.rejects(worker.score({ amount: 1 }), (err) => err.status === 503 && /"sklearn" is missing/.test(err.message));
  } finally {
    delete process.env.FAKE_MISSING_MODULE;
  }
});

test('reports a missing Python interpreter', async () => {
  const worker = makeWorker({ python: 'definitely-not-python' });
  await assert.rejects(worker.score({ amount: 1 }), (err) => err.status === 503 && /cannot start/.test(err.message));
});

test('warmUp waits for the worker and the next score reuses it', async () => {
  const worker = makeWorker();
  assert.equal(await worker.warmUp(10_000), true);
  const first = await worker.score({ amount: 1 });
  const second = await worker.score({ amount: 2 });
  assert.equal(first.pid, second.pid);
});

test('warmUp reports failure without throwing', async () => {
  const worker = makeWorker({ python: 'definitely-not-python' });
  assert.equal(await worker.warmUp(10_000), false);
});
