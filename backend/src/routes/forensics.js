import { Router } from 'express';
import { HttpError } from '../lib/validation.js';
import { IOC_FEED, allIndicators } from '../data/pegasusIocs.js';

const MAX_INPUT = 200_000; // characters of log text per scan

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

  return router;
}
