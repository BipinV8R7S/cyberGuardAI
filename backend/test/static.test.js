import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startServer } from './helpers.js';

let api;
let dir;
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-static-'));
  fs.mkdirSync(path.join(dir, 'assets'));
  fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><div id="root"></div>');
  fs.writeFileSync(path.join(dir, 'assets', 'app-abc123.js'), 'console.log(1)');
  api = await startServer({ staticDir: dir });
});
after(async () => { await api.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('a bundle removed by a deploy is a 404, not the HTML page', async () => {
  const missing = await fetch(`${api.base}/assets/app-OLDHASH.js`);
  assert.equal(missing.status, 404);
  assert.doesNotMatch(missing.headers.get('content-type'), /html/);
  const ok = await fetch(`${api.base}/assets/app-abc123.js`);
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get('cache-control'), /immutable/);
});

test('the page itself is always revalidated, on every client route', async () => {
  for (const route of ['/', '/global', '/osint']) {
    const res = await fetch(`${api.base}${route}`);
    assert.equal(res.status, 200, route);
    assert.equal(res.headers.get('cache-control'), 'no-cache', route);
    assert.match(await res.text(), /id="root"/);
  }
});
