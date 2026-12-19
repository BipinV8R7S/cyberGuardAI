import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';
import { scanLogs } from '../src/routes/forensics.js';

let api;

before(async () => { api = await startServer(); });
after(() => api.close());

const CLEAN_LOG = `
2024-05-01 10:00:00 com.apple.mobilesafari launched
2024-05-01 10:00:02 networkd connected to apple.com
2024-05-01 10:00:05 backupd completed
`;

const INFECTED_LOG = `
2024-05-01 09:58:11 assistantd request to free247downloads.com
2024-05-01 09:58:12 launchd started process "bh"
2024-05-01 09:58:13 file written: /private/var/tmp/bh
2024-05-01 09:58:20 mobilesafari normal activity
`;

test('clean logs produce a clean verdict', () => {
  const result = scanLogs(CLEAN_LOG);
  assert.equal(result.verdict, 'clean');
  assert.equal(result.matchCount, 0);
});

test('infected logs detect Pegasus indicators with line numbers', () => {
  const result = scanLogs(INFECTED_LOG);
  assert.equal(result.verdict, 'compromise-likely');
  assert.ok(result.matchCount >= 3);
  assert.ok(result.families.includes('Pegasus'));

  const domain = result.matches.find((m) => m.indicator === 'free247downloads.com');
  assert.equal(domain.type, 'domain');
  assert.equal(domain.severity, 'critical');
  assert.equal(domain.occurrences[0].line, 2);
});

test('GET /api/forensics/iocs reports the catalogue', async () => {
  const res = await api.get('/api/forensics/iocs');
  assert.equal(res.status, 200);
  assert.ok(res.body.total > 0);
  assert.ok(res.body.families.includes('Pegasus'));
});

test('POST /api/forensics/scan scans supplied logs', async () => {
  const res = await api.post('/api/forensics/scan', { logs: INFECTED_LOG });
  assert.equal(res.status, 200);
  assert.equal(res.body.verdict, 'compromise-likely');

  assert.equal((await api.post('/api/forensics/scan', { logs: '' })).status, 400);
});
