import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, seedDemoUser, DEMO_EMAIL } from './app.js';
import { createStore } from './store.js';
import { createMailer } from './lib/mailer.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const port = process.env.PORT || 4000;
const isProduction = process.env.NODE_ENV === 'production';
const dataFile = process.env.DATA_FILE || path.resolve(here, '../data/db.json');

const store = createStore(dataFile);
const mailer = createMailer();

if (!isProduction) {
  const demoPassword = process.env.DEMO_PASSWORD || 'CyberGuard!2026';
  if (await seedDemoUser(store, demoPassword)) {
    console.log(`Seeded demo account ${DEMO_EMAIL} (password from DEMO_PASSWORD or the README default)`);
  }
}

// Outside production, reset codes are also returned in the API response so the
// flow can be tried without an email server. Set SMTP_* to send real email.
const app = createApp({ store, mailer, exposeDevTokens: !isProduction && !mailer.configured });

app.listen(port, () => {
  console.log(`CyberGuard AI backend listening on http://localhost:${port}`);
  console.log(`Data file: ${dataFile} | Mail: ${mailer.configured ? 'SMTP' : 'console (dev)'}`);
});
