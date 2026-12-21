import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, seedDemoUser, DEMO_EMAIL } from './app.js';
import { createStore, createPostgresStore } from './store.js';
import { createMailer } from './lib/mailer.js';
import { getFraudWorker } from './routes/fraud.js';
import { createGlobalThreats } from './lib/globalThreats.js';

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

// Persistent Postgres when DATABASE_URL is set (recommended for production);
// otherwise a local JSON-file store. Loaded dynamically so `pg` is only needed
// when a database is actually configured.
let store;
if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_SSL === 'disable' ? false : { rejectUnauthorized: false }
  });
  store = createPostgresStore(pool);
  console.log('Store: PostgreSQL');
} else {
  store = createStore(dataFile);
  console.log(`Store: ${dataFile} (set DATABASE_URL for a persistent database)`);
}
await store.init();

const mailer = createMailer();

// This is a demo/scaffold platform, so seed the demo account even in production
// (so the dashboard is usable) — but never expose password-reset codes in prod.
const demoPassword = process.env.DEMO_PASSWORD || 'CyberGuard!2026';
if (await seedDemoUser(store, demoPassword)) {
  console.log(`Seeded demo account ${DEMO_EMAIL}`);
}

// Live threat feeds: start loading now so the Global Threat Map opens with data.
const globalThreats = createGlobalThreats();
globalThreats.warm();
// Keep the feeds current even when no one has the page open.
const stopAutoRefresh = globalThreats.startAutoRefresh(Number(process.env.GLOBAL_REFRESH_MS) || 60_000);

const app = createApp({
  store,
  globalThreats,
  mailer,
  exposeDevTokens: !isProduction && !mailer.configured,
  staticDir: haveStatic ? staticDir : null
});

// Load the fraud models before accepting traffic, so the first scoring request
// doesn't pay for it. On Cloud Run this also matters for CPU: startup gets a CPU
// boost, while an idle instance is throttled until a request arrives, so loading
// after listen() would crawl until the first request. A failed or slow start is
// not fatal; the worker is retried on first use.
const fraudWorker = getFraudWorker();
const warmStart = Date.now();
if (await fraudWorker.warmUp(Number(process.env.FRAUD_WARMUP_TIMEOUT_MS) || 60_000)) {
  console.log(`Fraud models loaded in ${Date.now() - warmStart} ms`);
}

const server = app.listen(port, host, () => {
  console.log(`CyberGuard AI backend listening on http://${host}:${port}`);
  console.log(`Store: ${store.kind} | Mail: ${mailer.configured ? 'SMTP' : 'console'} | Static: ${haveStatic ? staticDir : 'none'}`);
});

// Cloud Run sends SIGTERM before stopping an instance.
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    fraudWorker.stop();
    stopAutoRefresh();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  });
}
