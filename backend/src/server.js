import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, seedDemoUser, DEMO_EMAIL } from './app.js';
import { createStore } from './store.js';
import { createMailer } from './lib/mailer.js';

const here = path.dirname(fileURLToPath(import.meta.url));
// Cloud Run and most PaaS inject PORT (commonly 8080); default to 4000 locally.
const port = process.env.PORT || 4000;
const host = process.env.HOST || '0.0.0.0';
const isProduction = process.env.NODE_ENV === 'production';

// In a container the app directory is often read-only; default the store to a
// writable location. Override with DATA_FILE for a persistent volume.
const dataFile = process.env.DATA_FILE || (isProduction
  ? '/tmp/cyberguard-db.json'
  : path.resolve(here, '../data/db.json'));

// Serve the built frontend if it is present (STATIC_DIR, or the sibling dist).
const staticDir = process.env.STATIC_DIR || path.resolve(here, '../../frontend/dist');
const haveStatic = fs.existsSync(path.join(staticDir, 'index.html'));

const store = createStore(dataFile);
const mailer = createMailer();

// This is a demo/scaffold platform, so seed the demo account even in production
// (so the dashboard is usable) — but never expose password-reset codes in prod.
const demoPassword = process.env.DEMO_PASSWORD || 'CyberGuard!2026';
if (await seedDemoUser(store, demoPassword)) {
  console.log(`Seeded demo account ${DEMO_EMAIL}`);
}

const app = createApp({
  store,
  mailer,
  exposeDevTokens: !isProduction && !mailer.configured,
  staticDir: haveStatic ? staticDir : null
});

app.listen(port, host, () => {
  console.log(`CyberGuard AI backend listening on http://${host}:${port}`);
  console.log(`Data file: ${dataFile} | Mail: ${mailer.configured ? 'SMTP' : 'console'} | Static: ${haveStatic ? staticDir : 'none'}`);
});
