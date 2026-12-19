import { Router } from 'express';
import { HttpError } from '../lib/validation.js';
import { IOC_FEED, allIndicators } from '../data/pegasusIocs.js';
import { buildRemediation } from '../data/remediation.js';

const MAX_INPUT = 200_000; // characters of log text per scan

// Maps the process/service seen near an indicator to a likely delivery vector.
const VECTOR_HINTS = [
  { match: /imessage|apple\.madrid|identityservices|imagent/i, vector: 'Zero-click iMessage exploit', note: 'Indicators near iMessage/identity services suggest a zero-click message delivery chain.' },
  { match: /safari|webkit|mobilesafari|com\.apple\.webkit/i, vector: 'Browser / network injection', note: 'Indicators near Safari/WebKit suggest a malicious web page or network injection.' },
  { match: /whatsapp|net\.whatsapp/i, vector: 'Messaging-app exploit (WhatsApp)', note: 'Indicators near WhatsApp suggest a call/message exploit in that app.' },
  { match: /assistantd|mobileactivation/i, vector: 'Network injection', note: 'Indicators near network/assistant services suggest injected traffic steering the device to a payload.' }
];

const TIMESTAMP_RE = /\b(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)/;

function parseTimestamp(line) {
  const m = TIMESTAMP_RE.exec(line);
  if (!m) return null;
  const t = Date.parse(m[1].replace(' ', 'T'));
  return Number.isNaN(t) ? null : { iso: new Date(t).toISOString(), epoch: t, raw: m[1] };
}

/** Reconstructs an ordered timeline of the lines that matched indicators. */
export function buildTimeline(text, matches) {
  const lines = String(text).split(/\r?\n/);
  const events = [];
  for (const m of matches) {
    for (const occ of m.occurrences) {
      if (!occ.line) continue;
      const raw = lines[occ.line - 1] ?? '';
      const ts = parseTimestamp(raw);
      events.push({
        line: occ.line,
        ts: ts?.iso ?? null,
        epoch: ts?.epoch ?? null,
        indicator: m.indicator,
        type: m.type,
        family: m.family,
        severity: m.severity,
        text: occ.text
      });
    }
  }
  // Order by timestamp when available, otherwise by line number.
  events.sort((a, b) => (a.epoch ?? 0) - (b.epoch ?? 0) || a.line - b.line);
  return events;
}

/** Infers the most likely delivery vector from the lines around each indicator. */
export function inferVectors(text, matches) {
  const lines = String(text).split(/\r?\n/);
  const found = new Map();
  for (const m of matches) {
    for (const occ of m.occurrences) {
      if (!occ.line) continue;
      const window = lines.slice(Math.max(0, occ.line - 3), occ.line + 2).join('\n');
      for (const hint of VECTOR_HINTS) {
        if (hint.match.test(window) && !found.has(hint.vector)) {
          found.set(hint.vector, hint.note);
        }
      }
    }
  }
  return [...found].map(([vector, note]) => ({ vector, note }));
}

/**
 * Full incident report: detection + attack trace-back (timeline, family,
 * delivery vector) + a phased containment / removal / hardening plan.
 */
export function buildReport(text) {
  const scan = scanLogs(text);
  const timeline = buildTimeline(text, scan.matches);
  const vectors = inferVectors(text, scan.matches);
  const dated = timeline.filter((e) => e.epoch != null);

  const ctx = {
    verdict: scan.verdict,
    types: new Set(scan.matches.map((m) => m.type))
  };

  return {
    ...scan,
    confidence: scan.verdict === 'compromise-likely' ? 'high' : scan.verdict === 'suspicious' ? 'medium' : 'none',
    timeline,
    firstSeen: dated[0]?.ts ?? null,
    lastSeen: dated.at(-1)?.ts ?? null,
    likelyVectors: vectors,
    remediation: buildRemediation(ctx)
  };
}

const SEVERITY = {
  domain: 'critical',
  path: 'critical',
  process: 'high'
};

/**
 * Scans device-log text for known spyware indicators of compromise.
 * Detection only: it reports traces a compromised device leaves behind.
 */
export function scanLogs(text, feed = IOC_FEED) {
  const haystack = String(text).toLowerCase();
  const lines = String(text).split(/\r?\n/);
  const matches = [];

  for (const ioc of allIndicators(feed)) {
    const needle = ioc.value.toLowerCase();
    if (!haystack.includes(needle)) continue;

    // Record up to 3 example line numbers for the analyst.
    const examples = [];
    for (let i = 0; i < lines.length && examples.length < 3; i += 1) {
      if (lines[i].toLowerCase().includes(needle)) {
        examples.push({ line: i + 1, text: lines[i].trim().slice(0, 160) });
      }
    }
    matches.push({
      indicator: ioc.value,
      type: ioc.type,
      family: ioc.family,
      severity: SEVERITY[ioc.type] || 'medium',
      note: ioc.note,
      occurrences: examples.length ? examples : [{ line: null, text: null }],
      hitCount: haystack.split(needle).length - 1
    });
  }

  const families = [...new Set(matches.map((m) => m.family))];
  let verdict = 'clean';
  if (matches.some((m) => m.severity === 'critical')) verdict = 'compromise-likely';
  else if (matches.length) verdict = 'suspicious';

  return {
    verdict,
    matchCount: matches.length,
    families,
    matches,
    scannedLines: lines.length,
    feedUpdated: feed.updated,
    summary:
      verdict === 'clean'
        ? 'No known spyware indicators found in the provided logs.'
        : `${matches.length} indicator${matches.length === 1 ? '' : 's'} matched (${families.join(', ')}). Recommend full forensic acquisition and MVT analysis.`
  };
}

export function createForensicsRouter() {
  const router = Router();

  // Expose the indicator catalogue (counts and families), for the UI.
  router.get('/iocs', (req, res) => {
    res.json({
      updated: IOC_FEED.updated,
      families: IOC_FEED.families,
      counts: {
        processes: IOC_FEED.processes.length,
        domains: IOC_FEED.domains.length,
        paths: IOC_FEED.paths.length
      },
      total: allIndicators().length
    });
  });

  // Scan pasted/uploaded log text for indicators.
  router.post('/scan', (req, res) => {
    const text = req.body?.logs;
    if (typeof text !== 'string' || text.trim() === '') throw new HttpError(400, 'logs (text) is required');
    if (text.length > MAX_INPUT) throw new HttpError(413, `logs must be at most ${MAX_INPUT} characters`);
    res.json(scanLogs(text));
  });

  // Full incident report: trace-back timeline + remediation plan.
  router.post('/report', (req, res) => {
    const text = req.body?.logs;
    if (typeof text !== 'string' || text.trim() === '') throw new HttpError(400, 'logs (text) is required');
    if (text.length > MAX_INPUT) throw new HttpError(413, `logs must be at most ${MAX_INPUT} characters`);
    res.json(buildReport(text));
  });

  return router;
}
