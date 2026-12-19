import { Router } from 'express';
import { HttpError, asyncRoute } from '../lib/validation.js';

const CATEGORIES = ['phishing', 'fraud', 'malware', 'intrusion', 'insider', 'ddos', 'other'];

export function riskSummary(threats) {
  if (threats.length === 0) {
    return { overallRiskScore: 0, level: 'NOMINAL', summary: 'No active threats detected across monitored channels.' };
  }
  const avg = threats.reduce((acc, t) => acc + t.riskScore, 0) / threats.length;
  const score = Math.round(avg);
  const critical = threats.filter((t) => t.riskScore >= 90).length;

  let level = 'NOMINAL';
  let summary = 'Threat activity is within normal levels.';
  if (score >= 80 || critical > 0) {
    level = score >= 90 ? 'CRITICAL' : 'HIGH';
    summary = `Elevated threat and fraud risk detected across monitored channels (${threats.length} active, ${critical} critical).`;
  } else if (score >= 50) {
    level = 'ELEVATED';
    summary = `Moderate threat activity: ${threats.length} active signal${threats.length === 1 ? '' : 's'} under watch.`;
  }
  return { overallRiskScore: score, level, summary, activeThreats: threats.length, criticalThreats: critical };
}

function parseThreat(body) {
  const category = String(body?.category ?? '').trim().toLowerCase();
  const title = String(body?.title ?? '').trim();
  const guidance = String(body?.guidance ?? '').trim();
  const riskScore = Number(body?.riskScore);
  const indicators = Array.isArray(body?.indicators)
    ? body.indicators
    : String(body?.indicators ?? '').split(',');

  if (!CATEGORIES.includes(category)) throw new HttpError(400, `category must be one of: ${CATEGORIES.join(', ')}`);
  if (title.length < 3 || title.length > 120) throw new HttpError(400, 'title must be 3-120 characters');
  if (!Number.isInteger(riskScore) || riskScore < 0 || riskScore > 100) {
    throw new HttpError(400, 'riskScore must be a whole number from 0 to 100');
  }
  if (guidance.length > 500) throw new HttpError(400, 'guidance must be at most 500 characters');

  const cleanIndicators = indicators
    .map((i) => String(i).trim().toLowerCase().replace(/\s+/g, '-'))
    .filter(Boolean)
    .slice(0, 12);

  return { category, title, riskScore, indicators: cleanIndicators, guidance: guidance || 'Investigate and contain.' };
}

export function createThreatIntelRouter({ store }) {
  const router = Router();

  router.get('/', asyncRoute(async (req, res) => {
    res.json({ data: await store.listThreats({ includeResolved: req.query.includeResolved === 'true' }) });
  }));

  router.get('/risk-score', asyncRoute(async (req, res) => {
    res.json(riskSummary(await store.listThreats()));
  }));

  router.post('/', asyncRoute(async (req, res) => {
    const threat = await store.addThreat(parseThreat(req.body));
    res.status(201).json({ status: 'ok', threat });
  }));

  router.post('/:id/resolve', asyncRoute(async (req, res) => {
    const threat = await store.resolveThreat(req.params.id);
    if (!threat) throw new HttpError(404, 'No active threat with that id');
    res.json({ status: 'ok', threat });
  }));

  return router;
}
