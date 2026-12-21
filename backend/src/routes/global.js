import { Router } from 'express';
import { asyncRoute } from '../lib/validation.js';
import { getDivisions } from '../lib/places.js';

export function createGlobalRouter({ globalThreats, osint }) {
  const router = Router();

  // Live worldwide threat picture (ransomware.live, CISA KEV, XposedOrNot, abuse.ch).
  router.get('/global/snapshot', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(await globalThreats.snapshot());
  }));

  // Refreshes any feed whose data has expired, then answers. A scheduler (e.g. Cloud
  // Scheduler every few minutes) calls this so feeds stay current with no visitors;
  // each feed's own refresh interval still applies, so extra calls fetch nothing.
  router.get('/global/refresh', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!globalThreats.refreshExpired) return res.json({ refreshed: [] });
    const { refreshed, sources } = await globalThreats.refreshExpired();
    res.json({ refreshed, live: sources.filter((x) => x.ok).length, total: sources.length, at: new Date().toISOString() });
  }));

  // A country's real states / provinces / nations: names, label points and the borders between them.
  router.get('/global/divisions/:cc', (req, res) => {
    const cc = String(req.params.cc || '').toUpperCase();
    const data = /^[A-Z]{2}$/.test(cc) ? getDivisions(cc) : null;
    if (!data) return res.status(404).json({ error: 'No divisions for that country' });
    res.set('Cache-Control', 'public, max-age=86400');
    res.json(data);
  });

  // OSINT Framework tool directory.
  router.get('/osint', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'public, max-age=3600');
    res.json(await osint.get());
  }));

  return router;
}
