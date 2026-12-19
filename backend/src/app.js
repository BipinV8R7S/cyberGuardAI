import express from 'express';
import cors from 'cors';
import { createStore } from './store.js';
import { createMailer } from './lib/mailer.js';
import { hashPassword } from './lib/passwords.js';
import { HttpError } from './lib/validation.js';
import { createAccountsRouter } from './routes/accounts.js';
import { createThreatIntelRouter } from './routes/threatIntel.js';
import { createFraudRouter } from './routes/fraud.js';
import { createForensicsRouter } from './routes/forensics.js';

export const DEMO_EMAIL = 'user@example.com';

/** Creates the demo account on an empty store (development only). */
export async function seedDemoUser(store, password) {
  if (store.getUser(DEMO_EMAIL)) return false;
  store.createUser(DEMO_EMAIL, await hashPassword(password));
  store.addActivity(DEMO_EMAIL, 'account_created', 'seed');
  return true;
}

export function createApp({
  store = createStore(null),
  mailer = createMailer({}),
  exposeDevTokens = false,
  fraudScore
} = {}) {
  const app = express();

  app.disable('x-powered-by');
  app.use(cors());
  app.use(express.json({ limit: '32kb' }));

  app.use('/api/threat-intel', createThreatIntelRouter({ store }));
  app.use('/api/accounts', createAccountsRouter({ store, mailer, exposeDevTokens }));
  app.use('/api/fraud', createFraudRouter(fraudScore ? { score: fraudScore } : {}));
  app.use('/api/forensics', createForensicsRouter());

  app.get('/', (req, res) => {
    res.json({ service: 'CyberGuard AI backend', status: 'online', mailConfigured: mailer.configured });
  });

  app.use('/api', (req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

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
