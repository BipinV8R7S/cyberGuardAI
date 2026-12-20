import { Router } from 'express';
import { HttpError, asyncRoute } from '../lib/validation.js';
import { requireAuth } from '../lib/sessions.js';
import { CachedSource } from '../lib/cachedSource.js';
import {
  personalRisk, checkEmailBreaches, checkUrl, analyzeEmail, checkFileHash, checkDeviceLogs, checkPhone,
  parsePhishFeed, EMPTY_FEED, PHONE_QUESTIONS
} from '../lib/personalChecks.js';

const MAX_FINDINGS = 100;
const MAX_HISTORY = 30;
// OpenPhish's free community feed (their own redirect target for openphish.com/feed.txt).
export const PHISH_FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';

export const CHECKS = {
  'email-breach': { label: 'Email breach check', source: 'XposedOrNot' },
  'phishing-email': { label: 'Phishing email check', source: 'header + content rules, OpenPhish' },
  url: { label: 'Link check', source: 'OpenPhish, URL rules' },
  file: { label: 'File check', source: 'CIRCL hashlookup, MalwareBazaar' },
  device: { label: 'Device spyware scan', source: 'published spyware IOCs' },
  phone: { label: 'Phone self-check', source: 'your answers' }
};

/**
 * Personal security checks for the signed-in user, and the threat report built
 * from their findings. Findings are stored on the user record.
 */
export function createMeRouter({ store, globalThreats = null, fetchFn = fetch, abuseKey = process.env.ABUSECH_AUTH_KEY } = {}) {
  const router = Router();
  router.use(requireAuth(store));
  abuseKey = (abuseKey || '').trim();

  const phishSource = new CachedSource(async () => {
    const res = await fetchFn(PHISH_FEED_URL, { signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return parsePhishFeed(await res.text());
  }, { ttlMs: 15 * 60 * 1000 });

  const feeds = async () => {
    const [phish, feodo] = await Promise.all([
      phishSource.get().catch(() => EMPTY_FEED),
      globalThreats ? globalThreats.raw('feodo') : null
    ]);
    const c2Ips = new Set((Array.isArray(feodo) ? feodo : []).filter((s) => s.status === 'online').map((s) => s.ip_address));
    return { phish: phish || EMPTY_FEED, c2Ips, fetchFn, abuseKey };
  };

  /** Saves a check run and its finding (replacing an open finding with the same key). */
  async function record(email, kind, summary, finding) {
    let saved = null;
    await store.updateUser(email, (u) => {
      u.checks ||= {};
      u.checks[kind] = { at: new Date().toISOString(), summary };
      u.checkHistory = [{ kind, at: new Date().toISOString(), summary }, ...(u.checkHistory || [])].slice(0, MAX_HISTORY);
      if (finding) {
        u.findings ||= [];
        const i = u.findings.findIndex((f) => f.key === finding.key);
        if (i !== -1) {
          saved = { ...finding, id: u.findings[i].id, createdAt: u.findings[i].createdAt, updatedAt: finding.createdAt };
          u.findings.splice(i, 1);
        } else saved = finding;
        u.findings = [saved, ...u.findings].slice(0, MAX_FINDINGS);
      } else if (kind === 'email-breach' || kind === 'phone') {
        // A clean re-run clears the earlier finding for these whole-account checks.
        u.findings = (u.findings || []).map((f) => (f.kind === kind && f.status === 'open'
          ? { ...f, status: 'resolved', resolvedAt: new Date().toISOString(), resolvedBy: 'clean re-check' } : f));
      }
    });
    await store.addActivity(email, `check_${kind}`, summary.slice(0, 80));
    return saved;
  }

  const report = (user) => {
    const findings = (user.findings || []).slice().sort((a, b) => (a.status === b.status ? 0 : a.status === 'open' ? -1 : 1));
    return {
      ...personalRisk(findings),
      email: user.email,
      findings,
      checks: Object.entries(CHECKS).map(([kind, meta]) => ({ kind, ...meta, lastRun: user.checks?.[kind] || null })),
      history: user.checkHistory || []
    };
  };

  router.get('/report', asyncRoute(async (req, res) => {
    res.json(report(req.user));
  }));

  router.get('/checks/phone/questions', (req, res) => {
    res.json({ questions: PHONE_QUESTIONS.map(({ id, q, severity }) => ({ id, q, severity })) });
  });

  router.post('/checks/email-breach', asyncRoute(async (req, res) => {
    const email = req.user.email; // only your own address: breach lists are personal data
    const rawBreaches = globalThreats ? await globalThreats.raw('breaches') : null;
    const breachIndex = new Map((Array.isArray(rawBreaches) ? rawBreaches : []).map((b) => [b.breachID, b]));
    let out;
    try {
      out = await checkEmailBreaches(email, { fetchFn, breachIndex });
    } catch (err) {
      throw new HttpError(502, `The breach database did not answer: ${err.message}. Try again in a minute.`);
    }
    const summary = out.result.breachCount ? `${out.result.breachCount} breaches, ${out.result.passwordBreaches} with passwords` : 'No breaches found';
    const finding = await record(email, 'email-breach', summary, out.finding);
    res.json({ result: out.result, finding });
  }));

  router.post('/checks/url', asyncRoute(async (req, res) => {
    const out = await checkUrl(req.body?.url, await feeds());
    if (!out) throw new HttpError(400, 'Enter a web address such as https://example.com/page');
    const finding = await record(req.user.email, 'url', `${out.result.host}: ${out.result.label}`, out.finding);
    res.json({ result: out.result, finding });
  }));

  router.post('/checks/phishing-email', asyncRoute(async (req, res) => {
    const raw = req.body?.raw;
    if (typeof raw !== 'string' || raw.trim().length < 20) throw new HttpError(400, 'Paste the full email, ideally with headers ("Show original" / "View source")');
    if (raw.length > 200_000) throw new HttpError(413, 'That email is too large (max 200,000 characters)');
    const out = await analyzeEmail(raw, await feeds());
    const finding = await record(req.user.email, 'phishing-email', `${out.result.label} (${out.result.score}/100)`, out.finding);
    res.json({ result: out.result, finding });
  }));

  router.post('/checks/file', asyncRoute(async (req, res) => {
    const out = await checkFileHash({ sha256: req.body?.sha256, fileName: req.body?.fileName, size: req.body?.size }, { fetchFn, abuseKey });
    if (!out) throw new HttpError(400, 'sha256 must be a 64-character hex SHA-256 hash');
    const finding = await record(req.user.email, 'file', `${out.result.fileName || out.result.sha256.slice(0, 12)}: ${out.result.label}`, out.finding);
    res.json({ result: out.result, finding });
  }));

  router.post('/checks/device', asyncRoute(async (req, res) => {
    const logs = req.body?.logs;
    if (typeof logs !== 'string' || !logs.trim()) throw new HttpError(400, 'Paste device logs (for example MVT output or a sysdiagnose log)');
    if (logs.length > 200_000) throw new HttpError(413, 'Logs must be at most 200,000 characters');
    const out = checkDeviceLogs(logs);
    const finding = await record(req.user.email, 'device', out.result.summary, out.finding);
    res.json({ result: out.result, finding });
  }));

  router.post('/checks/phone', asyncRoute(async (req, res) => {
    const answers = req.body?.answers;
    if (!answers || typeof answers !== 'object') throw new HttpError(400, 'answers is required');
    const out = checkPhone(answers);
    const finding = await record(req.user.email, 'phone', out.result.flagged.length ? `${out.result.flagged.length} warning signs` : 'No warning signs reported', out.finding);
    res.json({ result: out.result, finding });
  }));

  const setStatus = (status) => asyncRoute(async (req, res) => {
    let found = null;
    await store.updateUser(req.user.email, (u) => {
      const f = (u.findings || []).find((x) => x.id === req.params.id);
      if (!f) return;
      f.status = status;
      f.resolvedAt = status === 'resolved' ? new Date().toISOString() : null;
      f.resolvedBy = status === 'resolved' ? 'you' : null;
      found = f;
    });
    if (!found) throw new HttpError(404, 'No finding with that id');
    res.json({ finding: found, ...report(await store.getUser(req.user.email)) });
  });
  router.post('/findings/:id/resolve', setStatus('resolved'));
  router.post('/findings/:id/reopen', setStatus('open'));

  router.post('/findings/:id/delete', asyncRoute(async (req, res) => {
    await store.updateUser(req.user.email, (u) => { u.findings = (u.findings || []).filter((f) => f.id !== req.params.id); });
    res.json(report(await store.getUser(req.user.email)));
  }));

  return router;
}

