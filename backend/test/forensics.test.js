import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';
import { scanLogs, buildReport, buildTimeline, inferVectors } from '../src/routes/forensics.js';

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

const TRACE_LOG = `
2024-05-01 09:58:05 imagent received message from apple.madrid service
2024-05-01 09:58:11 assistantd request to free247downloads.com
2024-05-01 09:58:12 launchd started process "bh"
2024-05-01 09:58:13 file written: /private/var/tmp/bh
`;

test('buildTimeline orders indicator hits by timestamp', () => {
  const scan = scanLogs(TRACE_LOG);
  const timeline = buildTimeline(TRACE_LOG, scan.matches);
  assert.ok(timeline.length >= 3);
  const epochs = timeline.map((e) => e.epoch);
  assert.deepEqual(epochs, [...epochs].sort((a, b) => a - b));
  assert.ok(timeline.every((e) => e.ts));
});

test('inferVectors recognises an iMessage zero-click vector', () => {
  const scan = scanLogs(TRACE_LOG);
  const vectors = inferVectors(TRACE_LOG, scan.matches);
  assert.ok(vectors.some((v) => /iMessage/i.test(v.vector)));
});

test('buildReport returns a trace-back and a phased remediation plan', () => {
  const report = buildReport(TRACE_LOG);
  assert.equal(report.verdict, 'compromise-likely');
  assert.equal(report.confidence, 'high');
  assert.ok(report.firstSeen && report.lastSeen);
  assert.ok(Date.parse(report.firstSeen) <= Date.parse(report.lastSeen));

  const phases = report.remediation.map((p) => p.key);
  assert.deepEqual(phases, ['contain', 'eradicate', 'recover', 'harden']);
  // Persistence path present -> full-wipe step is included.
  const eradicate = report.remediation.find((p) => p.key === 'eradicate');
  assert.ok(eradicate.steps.some((s) => /wipe/i.test(s.title)));
});

test('a clean device still gets hardening advice but no removal steps', () => {
  const report = buildReport(CLEAN_LOG);
  assert.equal(report.verdict, 'clean');
  assert.equal(report.timeline.length, 0);
  const phases = report.remediation.map((p) => p.key);
  assert.deepEqual(phases, ['harden']);
});

test('POST /api/forensics/report returns the full report', async () => {
  const res = await api.post('/api/forensics/report', { logs: TRACE_LOG });
  assert.equal(res.status, 200);
  assert.ok(res.body.timeline.length >= 3);
  assert.ok(res.body.remediation.length >= 1);
  assert.equal((await api.post('/api/forensics/report', { logs: '' })).status, 400);
});
