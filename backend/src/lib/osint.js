import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CachedSource, fetchJson } from './cachedSource.js';

/**
 * The OSINT Framework (https://osintframework.com, github.com/lockfale/OSINT-Framework,
 * MIT licence, see src/data/OSINT-Framework-LICENSE.txt): a categorised directory of
 * open-source intelligence tools. Served live from the project's repository and
 * refreshed daily, falling back to a bundled copy if GitHub can't be reached.
 */
export const OSINT_SOURCE_URL = 'https://raw.githubusercontent.com/lockfale/OSINT-Framework/master/public/arf.json';
const BUNDLED = path.join(path.dirname(fileURLToPath(import.meta.url)), '../data/osint-framework.json');

const text = (v, max = 400) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
const lower = (v) => (typeof v === 'string' && v.trim() ? v.trim().toLowerCase() : null);

/** Keeps only the fields the UI uses, and only http(s) links. */
export function trimOsintTree(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 8) return null;
  if (node.type === 'url') {
    if (typeof node.url !== 'string' || !/^https?:\/\//i.test(node.url)) return null;
    return {
      name: text(node.name, 120) || node.url,
      url: node.url,
      description: text(node.description),
      bestFor: text(node.bestFor, 200),
      pricing: lower(node.pricing),
      status: lower(node.status),
      opsec: lower(node.opsec),
      registration: typeof node.registration === 'boolean' ? node.registration : null
    };
  }
  const children = (Array.isArray(node.children) ? node.children : [])
    .map((c) => trimOsintTree(c, depth + 1))
    .filter(Boolean);
  if (depth > 0 && children.length === 0) return null;
  return { name: text(node.name, 120) || 'Untitled', children };
}

function countTools(node) {
  return node.url ? 1 : (node.children || []).reduce((n, c) => n + countTools(c), 0);
}

export function createOsintDirectory({ fetchFn = fetch, now = () => Date.now(), bundledPath = BUNDLED } = {}) {
  const live = new CachedSource(async () => {
    const tree = trimOsintTree(await fetchJson(fetchFn, OSINT_SOURCE_URL, { timeoutMs: 30_000 }));
    if (!tree || countTools(tree) < 100) throw new Error('unexpected OSINT Framework data');
    return tree;
  }, { ttlMs: 24 * 60 * 60 * 1000, now });

  let bundled;
  const loadBundled = () => {
    if (bundled === undefined) {
      try {
        bundled = JSON.parse(fs.readFileSync(bundledPath, 'utf8'));
      } catch {
        bundled = null;
      }
    }
    return bundled;
  };

  return {
    async get() {
      const tree = await live.get();
      const status = live.status();
      if (tree) return { tree, tools: countTools(tree), source: 'live', updatedAt: status.updatedAt, error: status.error };
      const fallback = loadBundled();
      if (!fallback) throw new Error(`OSINT Framework unavailable: ${status.error}`);
      return { tree: fallback.tree, tools: countTools(fallback.tree), source: 'bundled', updatedAt: fallback.capturedAt, error: status.error };
    }
  };
}
