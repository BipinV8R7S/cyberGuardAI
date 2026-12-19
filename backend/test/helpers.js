import { createApp, seedDemoUser } from '../src/app.js';
import { createStore } from '../src/store.js';

export const DEMO_PASSWORD = 'test-password-123';

/** Starts the app on a random port with an in-memory store. */
export async function startServer(options = {}) {
  const store = createStore(null);
  await seedDemoUser(store, DEMO_PASSWORD);
  const sent = [];
  const mailer = { configured: false, send: async (msg) => { sent.push(msg); } };
  const app = createApp({ store, mailer, exposeDevTokens: true, ...options });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;

  const call = async (method, path, body) => {
    const res = await fetch(base + path, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined
    });
    return { status: res.status, body: await res.json() };
  };

  return {
    store,
    sent,
    base,
    get: (path) => call('GET', path),
    post: (path, body = {}) => call('POST', path, body),
    close: () => new Promise((resolve) => server.close(resolve))
  };
}
