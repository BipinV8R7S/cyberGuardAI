import { Router } from 'express';
import { asyncRoute } from '../lib/validation.js';

export function createGlobalRouter({ globalThreats, osint }) {
  const router = Router();

  // Live worldwide threat picture (ransomware.live, CISA KEV, XposedOrNot, abuse.ch).
  router.get('/global/snapshot', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(await globalThreats.snapshot());
  }));

  // OSINT Framework tool directory.
  router.get('/osint', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'public, max-age=3600');
    res.json(await osint.get());
  }));

  return router;
}
