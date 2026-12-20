import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import cors from 'cors';
import compression from 'compression';
import { createStore } from './store.js';
import { createMailer } from './lib/mailer.js';
import { hashPassword } from './lib/passwords.js';
import { HttpError } from './lib/validation.js';
import { createAccountsRouter } from './routes/accounts.js';
import { createThreatIntelRouter } from './routes/threatIntel.js';
import { createFraudRouter } from './routes/fraud.js';
import { createForensicsRouter } from './routes/forensics.js';
import { createGlobalRouter } from './routes/global.js';
import { createMeRouter } from './routes/me.js';
import { createGlobalThreats } from './lib/globalThreats.js';
import { createOsintDirectory } from './lib/osint.js';

export const DEMO_EMAIL = 'user@example.com';

/** Creates the demo account if it does not already exist. */
export async function seedDemoUser(store, password) {
  if (await store.getUser(DEMO_EMAIL)) return false;
  await store.createUser(DEMO_EMAIL, await hashPassword(password));
  await store.addActivity(DEMO_EMAIL, 'account_created', 'seed');
  return true;
}

export function createApp({
  store = createStore(null),
  mailer = createMailer({}),
  exposeDevTokens = false,
  fraudScore,
  staticDir = null,
  globalThreats = createGlobalThreats(),
  osint = createOsintDirectory(),
  checksFetch = fetch,
  abuseKey
} = {}) {
  const app = express();

  app.disable('x-powered-by');
  app.use(compression());
  app.use(cors());
  // Large enough for a pasted raw email or device log (checked again per route).
  app.use(express.json({ limit: '512kb' }));

  // Health check — used by CI and container/orchestrator probes.
  app.get(['/api/health', '/healthz'], (req, res) => {
    res.json({ service: 'CyberGuard AI backend', status: 'online', mailConfigured: mailer.configured });
  });

  app.use('/api/threat-intel', createThreatIntelRouter({ store }));
  app.use('/api/accounts', createAccountsRouter({ store, mailer, exposeDevTokens }));
  app.use('/api/fraud', createFraudRouter(fraudScore ? { score: fraudScore } : {}));
  app.use('/api/forensics', createForensicsRouter());
  app.use('/api', createGlobalRouter({ globalThreats, osint }));
  app.use('/api/me', createMeRouter({ store, globalThreats, fetchFn: checksFetch, abuseKey }));

  // Unknown API routes get JSON 404 (before the SPA fallback below).
  app.use('/api', (req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  const indexHtml = staticDir ? path.join(staticDir, 'index.html') : null;
  if (indexHtml && fs.existsSync(indexHtml)) {
    // Production: serve the built frontend and let the SPA handle client routes.
    // Hashed bundles never change, so browsers may keep them for a year. The page itself
    // must always be re-checked, or an old tab keeps asking for bundles a deploy removed.
    app.use('/assets', express.static(path.join(staticDir, 'assets'), { immutable: true, maxAge: '365d', fallthrough: true }));
    app.use('/assets', (req, res) => res.status(404).type('text/plain').send('Not found'));
    app.use(express.static(staticDir, {
      index: false,
      setHeaders: (res, file) => { if (file.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache'); }
    }));
    app.get(/^(?!\/api\/).*/, (req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(indexHtml);
    });
  } else {
    app.get('/', (req, res) => {
      res.json({ service: 'CyberGuard AI backend', status: 'online', mailConfigured: mailer.configured });
    });
  }

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) {
      return res.status(err.status).json({ error: err.message, ...err.extra });
    }
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Request body must be valid JSON' });
    }
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body is too large' });
    }
    console.error(err);
    return res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}
