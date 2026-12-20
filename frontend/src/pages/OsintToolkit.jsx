import { useEffect, useMemo, useState } from 'react';
import useCommandTheme from './useCommandTheme';
import HudPanel from '../components/HudPanel';
import { get } from '../api';
import './global.css';

/** Flattens the OSINT Framework tree into tools with their category path. */
export function flattenTools(tree) {
  const tools = [];
  const walk = (node, trail) => {
    for (const child of node.children || []) {
      if (child.url) tools.push({ ...child, path: trail, category: trail[0] });
      else walk(child, [...trail, child.name]);
    }
  };
  walk(tree, []);
  return tools;
}

const FILTERS = [
  { id: 'free', label: 'Free', test: (t) => t.pricing === 'free' || t.pricing === 'free/freemium' },
  { id: 'live', label: 'Working', test: (t) => t.status === 'live' },
  { id: 'passive', label: 'Passive (target not alerted)', test: (t) => t.opsec === 'passive' },
  { id: 'nosignup', label: 'No sign-up', test: (t) => t.registration === false }
];

function Badge({ tone, children, title }) {
  return <span className={`osint-badge tone-${tone}`} title={title}>{children}</span>;
}

function ToolCard({ tool }) {
  return (
    <article className="osint-card">
      <div className="osint-card-top">
        <a href={tool.url} target="_blank" rel="noopener noreferrer nofollow">{tool.name}</a>
        <span className="osint-card-path">{tool.path.slice(1).join(' › ')}</span>
      </div>
      {tool.description && <p className="osint-desc">{tool.description}</p>}
      {tool.bestFor && <p className="osint-bestfor"><b>Best for:</b> {tool.bestFor}</p>}
      <div className="osint-badges">
        {tool.pricing && <Badge tone={tool.pricing === 'paid' ? 'orange' : 'cyan'}>{tool.pricing.toUpperCase()}</Badge>}
        {tool.status && tool.status !== 'live' && <Badge tone="red" title="Reported by the OSINT Framework">{tool.status.toUpperCase()}</Badge>}
        {tool.opsec === 'active' && <Badge tone="amber" title="Using this tool may be visible to the person or organisation you research">ACTIVE — MAY ALERT TARGET</Badge>}
        {tool.opsec === 'passive' && <Badge tone="dim">PASSIVE</Badge>}
        {tool.registration && <Badge tone="dim">SIGN-UP</Badge>}
      </div>
    </article>
  );
}

export default function OsintToolkit() {
  useCommandTheme();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [category, setCategory] = useState(null);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(new Set(['live']));

  useEffect(() => {
    get('/api/osint').then(setData).catch((err) => setError(err.message));
  }, []);

  const tools = useMemo(() => (data ? flattenTools(data.tree) : []), [data]);
  const categories = useMemo(() => (data ? data.tree.children.map((c) => c.name) : []), [data]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const tests = FILTERS.filter((f) => active.has(f.id)).map((f) => f.test);
    return tools.filter((t) => {
      if (!q && category && t.category !== category) return false;
      if (q && ![t.name, t.description, t.bestFor, ...t.path].some((v) => v && v.toLowerCase().includes(q))) return false;
      return tests.every((test) => test(t));
    });
  }, [tools, category, query, active]);
  const counts = useMemo(() => {
    const m = new Map();
    for (const t of tools) m.set(t.category, (m.get(t.category) || 0) + 1);
    return m;
  }, [tools]);

  const toggle = (id) => setActive((prev) => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const heading = query.trim() ? `Search results for “${query.trim()}”` : category || 'All categories';
  const shown = filtered.slice(0, 300);

  return (
    <div className="app-shell gtm-page osint-page">
      <div className="bg-grid" aria-hidden="true" />
      <div className="scanlines" aria-hidden="true" />

      <header className="gtm-header">
        <div>
          <p className="eyebrow"><span className="eyebrow-code">CG/AI</span> Open-source intelligence</p>
          <h1 className="gtm-title">OSINT TOOLKIT</h1>
          <p className="subtitle">
            The <a href="https://osintframework.com" target="_blank" rel="noopener noreferrer">OSINT Framework</a> directory:
            {data ? ` ${data.tools.toLocaleString('en-US')} tools in ${categories.length} categories` : ' loading'} for investigating
            usernames, emails, domains, IPs, phone numbers, images, the dark web and more.
          </p>
        </div>
      </header>

      {error && <div className="alert-banner" role="alert">Could not load the OSINT directory ({error}).</div>}

      <main className="osint-grid">
        <aside className="osint-side">
          <HudPanel code="O1" title="Categories" variant="bright">
            <ul className="osint-cats">
              <li>
                <button type="button" className={!category ? 'active' : ''} onClick={() => { setCategory(null); setQuery(''); }}>
                  All categories <span>{tools.length}</span>
                </button>
              </li>
              {categories.map((c) => (
                <li key={c}>
                  <button type="button" className={category === c ? 'active' : ''} onClick={() => { setCategory(c); setQuery(''); }}>
                    {c} <span>{counts.get(c) || 0}</span>
                  </button>
                </li>
              ))}
            </ul>
          </HudPanel>
        </aside>

        <section className="osint-main">
          <HudPanel code="O2" title={heading} aside={<span className="hud-meta">{filtered.length} TOOLS</span>}>
            <div className="osint-controls">
              <input type="search" className="osint-search" placeholder="Search tools, e.g. email breach, reverse image, username…"
                value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search OSINT tools" />
              <div className="gtm-filters" role="group" aria-label="Filters">
                {FILTERS.map((f) => (
                  <button key={f.id} type="button" className={active.has(f.id) ? 'active' : ''} aria-pressed={active.has(f.id)} onClick={() => toggle(f.id)}>
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
            <p className="osint-note">
              Use these tools only for lawful research: your own accounts and assets, or investigations you are authorised to carry out.
              Tools marked <b>ACTIVE</b> contact the target directly and can reveal your interest.
            </p>
            {!data && !error && <p className="loading-text">Loading directory<span className="blink">_</span></p>}
            <div className="osint-cards">
              {shown.map((t) => <ToolCard key={`${t.path.join('/')}/${t.name}/${t.url}`} tool={t} />)}
            </div>
            {filtered.length > shown.length && <p className="gtm-footnote">Showing the first {shown.length}. Narrow the search or pick a category to see the rest.</p>}
            {data && filtered.length === 0 && <p className="gtm-empty">No tools match. Try removing a filter.</p>}
          </HudPanel>
          {data && (
            <p className="gtm-footnote">
              Directory: OSINT Framework by Justin Nordine and contributors (MIT licence),{' '}
              {data.source === 'live' ? `synced from GitHub ${new Date(data.updatedAt).toLocaleString()}` : `bundled copy from ${new Date(data.updatedAt).toLocaleDateString()}`}.
            </p>
          )}
        </section>
      </main>
    </div>
  );
}
