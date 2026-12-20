/**
 * Personal security checks. Each check returns a result for the person who ran
 * it plus, when something needs attention, a *finding*: a plain-language problem
 * with concrete steps to fix it. Findings feed the personal threat report.
 *
 * Every verdict comes from a named source (a breach database, a live phishing
 * feed, a malware hash database, the person's own answers) or a disclosed rule.
 * Where a check cannot know something, it says so rather than guessing.
 */
import crypto from 'node:crypto';
import { scanLogs } from '../routes/forensics.js';
import { fetchJson } from './cachedSource.js';

export const SEVERITY_WEIGHT = { critical: 0.6, high: 0.35, medium: 0.15, low: 0.05, info: 0 };
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const worst = (list) => SEVERITY_ORDER.find((s) => list.includes(s)) || 'info';

/** Personal risk score 0-100 from open findings: each one removes a share of the remaining "safety". */
export function personalRisk(findings) {
  const open = findings.filter((f) => f.status === 'open');
  const safe = open.reduce((acc, f) => acc * (1 - (SEVERITY_WEIGHT[f.severity] ?? 0)), 1);
  const score = Math.round(100 * (1 - safe));
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, open.filter((f) => f.severity === s).length]));
  let level = 'LOW';
  if (counts.critical || score >= 75) level = 'CRITICAL';
  else if (counts.high || score >= 45) level = 'HIGH';
  else if (counts.medium || score >= 15) level = 'ELEVATED';
  const summary = open.length === 0
    ? 'No open problems from the checks you have run.'
    : `${open.length} open problem${open.length === 1 ? '' : 's'}${counts.critical ? `, ${counts.critical} critical` : ''}. Work through the fix steps below.`;
  return { score, level, summary, open: open.length, counts };
}

export function makeFinding({ kind, key, title, severity, summary, details = [], steps = [], source }) {
  return {
    id: crypto.randomUUID().slice(0, 12),
    kind, key, title, severity, summary, details, steps, source,
    status: 'open',
    createdAt: new Date().toISOString(),
    resolvedAt: null
  };
}

// ---------------------------------------------------------------------------
// Email breach check (XposedOrNot)
// ---------------------------------------------------------------------------

const SENSITIVE_DATA = /password|security question|credit card|bank account|social security|passport|government issued|partial credit/i;

export async function checkEmailBreaches(email, { fetchFn = fetch, breachIndex = new Map() } = {}) {
  let names = [];
  const res = await fetchFn(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, {
    headers: { 'User-Agent': 'CyberGuardAI/0.1 (personal check)' }, signal: AbortSignal.timeout(20_000)
  });
  if (res.status === 404) names = [];
  else if (!res.ok) throw new Error(`breach lookup failed (HTTP ${res.status})`);
  else {
    const body = await res.json();
    names = Array.isArray(body?.breaches) ? body.breaches.flat().filter((n) => typeof n === 'string') : [];
  }

  const breaches = names.map((name) => {
    const b = breachIndex.get(name);
    return {
      name,
      domain: b?.domain || null,
      breachedAt: b?.breachedDate || null,
      records: Number(b?.exposedRecords) || null,
      exposedData: Array.isArray(b?.exposedData) ? b.exposedData : [],
      passwordRisk: b?.passwordRisk || null
    };
  }).sort((a, b) => (Date.parse(b.breachedAt || 0) || 0) - (Date.parse(a.breachedAt || 0) || 0));

  const withPasswords = breaches.filter((b) => b.exposedData.some((d) => /password/i.test(d)));
  const plaintext = withPasswords.filter((b) => /plain|easy/i.test(b.passwordRisk || ''));
  const sensitive = [...new Set(breaches.flatMap((b) => b.exposedData.filter((d) => SENSITIVE_DATA.test(d))))];
  const recent = breaches.filter((b) => b.breachedAt && Date.now() - Date.parse(b.breachedAt) < 2 * 365 * 86400_000);

  const result = { email, breachCount: breaches.length, breaches, passwordBreaches: withPasswords.length, source: 'XposedOrNot' };
  if (!breaches.length) return { result, finding: null };

  const severity = plaintext.length || (withPasswords.length && recent.length) ? 'critical'
    : withPasswords.length ? 'high' : sensitive.length ? 'medium' : 'low';
  const steps = [];
  if (withPasswords.length) {
    steps.push(`Change your password on ${withPasswords.slice(0, 5).map((b) => b.domain || b.name).join(', ')}${withPasswords.length > 5 ? ` and ${withPasswords.length - 5} more` : ''}.`);
    steps.push('Change it anywhere else you used the same or a similar password. Attackers try leaked passwords on other sites ("credential stuffing").');
    steps.push('Use a password manager so every site gets a unique password.');
  }
  steps.push(`Turn on two-factor sign-in for ${email}'s mailbox first. Whoever controls your email can reset every other account.`);
  steps.push('Expect convincing phishing that quotes the leaked details. Never act on a "security" email without opening the site yourself.');
  if (sensitive.some((d) => /credit card|bank/i.test(d))) steps.push('Check your bank and card statements and ask your bank about a replacement card.');
  if (sensitive.some((d) => /social security|passport|government/i.test(d))) steps.push('Consider a credit freeze or fraud alert with your national credit bureaus.');

  return {
    result,
    finding: makeFinding({
      kind: 'email-breach',
      key: `breach:${email}`,
      title: `${email} appears in ${breaches.length} data breach${breaches.length === 1 ? '' : 'es'}`,
      severity,
      summary: withPasswords.length
        ? `${withPasswords.length} of these breaches leaked passwords${plaintext.length ? `, ${plaintext.length} stored as plain text or easy-to-crack hashes` : ''}.`
        : `Leaked data includes ${[...new Set(breaches.flatMap((b) => b.exposedData))].slice(0, 5).join(', ') || 'your email address'}.`,
      details: breaches.slice(0, 12).map((b) => `${b.name}${b.breachedAt ? ` (${b.breachedAt.slice(0, 4)})` : ''}: ${b.exposedData.slice(0, 5).join(', ') || 'email address'}`),
      steps,
      source: 'XposedOrNot breach database'
    })
  };
}

// ---------------------------------------------------------------------------
// URL analysis
// ---------------------------------------------------------------------------

const BRANDS = ['paypal', 'microsoft', 'office365', 'outlook', 'apple', 'icloud', 'amazon', 'netflix', 'google', 'gmail', 'facebook',
  'instagram', 'whatsapp', 'linkedin', 'dhl', 'fedex', 'ups', 'usps', 'royalmail', 'docusign', 'dropbox', 'adobe', 'binance',
  'coinbase', 'metamask', 'chase', 'wellsfargo', 'bankofamerica', 'hsbc', 'barclays', 'santander', 'roblox', 'steam', 'sbi', 'hdfc', 'icici'];
// Real domains for the brands above (a brand name inside any other domain is suspicious).
const BRAND_DOMAINS = {
  paypal: ['paypal.com'], microsoft: ['microsoft.com', 'live.com', 'microsoftonline.com', 'office.com'], office365: ['office.com', 'office365.com'],
  outlook: ['outlook.com', 'live.com'], apple: ['apple.com'], icloud: ['icloud.com', 'apple.com'], amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amazonaws.com'],
  netflix: ['netflix.com'], google: ['google.com', 'googleusercontent.com', 'withgoogle.com'], gmail: ['gmail.com', 'google.com'],
  facebook: ['facebook.com', 'fb.com', 'facebookmail.com'], instagram: ['instagram.com'], whatsapp: ['whatsapp.com', 'whatsapp.net'],
  linkedin: ['linkedin.com'], dhl: ['dhl.com', 'dhl.de'], fedex: ['fedex.com'], ups: ['ups.com'], usps: ['usps.com'], royalmail: ['royalmail.com'],
  docusign: ['docusign.com', 'docusign.net'], dropbox: ['dropbox.com'], adobe: ['adobe.com'], binance: ['binance.com'], coinbase: ['coinbase.com'],
  metamask: ['metamask.io'], chase: ['chase.com'], wellsfargo: ['wellsfargo.com'], bankofamerica: ['bankofamerica.com'], hsbc: ['hsbc.com', 'hsbc.co.uk'],
  barclays: ['barclays.co.uk', 'barclays.com'], santander: ['santander.com', 'santander.co.uk'], roblox: ['roblox.com'], steam: ['steampowered.com', 'steamcommunity.com'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'], hdfc: ['hdfcbank.com'], icici: ['icicibank.com']
};
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc'];
const RISKY_TLDS = ['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'cf', 'tk', 'ml', 'ga', 'work', 'support', 'rest', 'cam', 'quest', 'cfd', 'sbs'];
const FREE_HOSTING = ['vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'github.io', 'weebly.com',
  'wixsite.com', 'blogspot.com', 'glitch.me', 'repl.co', '000webhostapp.com', 'ipfs.io', 'r2.dev', 'square.site'];
// Letters attackers swap for look-alikes.
const LOOKALIKE = [[/0/g, 'o'], [/1/g, 'l'], [/3/g, 'e'], [/5/g, 's'], [/rn/g, 'm'], [/vv/g, 'w']];

const endsWithDomain = (host, d) => host === d || host.endsWith(`.${d}`);

// Shared platforms: a phishing page on one of these says nothing about the rest of the host.
const SHARED_HOSTS = ['google.com', 'googleusercontent.com', 'forms.gle', 'microsoft.com', 'sharepoint.com', 'onedrive.live.com', 'live.com',
  'dropbox.com', 'github.com', 'gitlab.com', 'notion.site', 'canva.com', 'adobe.com', 'amazonaws.com', 'cloudfront.net', 'azurewebsites.net',
  'blob.core.windows.net', 'telegra.ph', 'linktr.ee', 'jotform.com', 'typeform.com', 'wordpress.com', 'medium.com', 'webflow.io', 'framer.app'];
export const EMPTY_FEED = { urls: new Set(), hosts: new Set() };

/** Builds lookup sets from the OpenPhish feed text (one URL per line). */
export function parsePhishFeed(text) {
  const urls = new Set();
  const hosts = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    const v = line.trim();
    if (!v) continue;
    urls.add(v);
    urls.add(v.replace(/\/$/, ''));
    try {
      const h = new URL(v).hostname.toLowerCase();
      if (!SHARED_HOSTS.some((d) => endsWithDomain(h, d)) && !FREE_HOSTING.includes(h)) hosts.add(h);
    } catch { /* skip malformed */ }
  }
  return { urls, hosts, size: urls.size };
}

export function normalizeUrl(input) {
  let s = String(input || '').trim();
  if (!s || s.length > 2048) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `http://${s}`;
  try {
    const u = new URL(s);
    if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.')) return null;
    return u;
  } catch {
    return null;
  }
}

/** Disclosed rules for one URL. Each signal: { id, weight, text }. */
export function urlSignals(u, { phish = EMPTY_FEED, c2Ips = new Set() } = {}) {
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const signals = [];
  const add = (id, weight, text) => signals.push({ id, weight, text });
  const href = u.href;

  if (phish.urls.has(href) || phish.urls.has(href.replace(/\/$/, '')) || phish.hosts.has(host)) {
    add('openphish', 95, 'Listed on the OpenPhish live phishing feed.');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    add('ip-host', 30, 'Uses a raw IP address instead of a domain name.');
    if (c2Ips.has(host)) add('c2', 95, 'This IP is a live malware command server (abuse.ch Feodo Tracker).');
  }
  if (host.startsWith('xn--') || host.includes('.xn--')) add('punycode', 35, 'Uses an internationalised (punycode) domain, a common trick to imitate real domains.');
  if (u.username || u.password || /@/.test(u.href.split('?')[0].replace(/^[a-z]+:\/\//i, '').split('/')[0])) add('userinfo', 35, 'Contains "@" before the domain, which hides the real destination.');
  if (SHORTENERS.some((d) => endsWithDomain(host, d))) add('shortener', 15, 'A link shortener hides where it goes.');
  const tld = host.split('.').pop();
  if (RISKY_TLDS.includes(tld)) add('tld', 15, `The ".${tld}" domain ending is heavily abused for phishing.`);
  if (FREE_HOSTING.some((d) => endsWithDomain(host, d))) add('free-host', 15, 'Hosted on a free site builder, which scammers use for throwaway pages.');
  if (host.split('.').length >= 5) add('deep-subdomain', 15, 'Unusually many sub-domains, often used to bury a fake brand name.');
  if (u.protocol === 'http:') add('no-https', 10, 'Not encrypted (http, not https).');

  // Brand impersonation: brand name (or a look-alike spelling) in a domain that isn't the brand's.
  const flat = LOOKALIKE.reduce((s, [re, ch]) => s.replace(re, ch), host).replace(/-/g, '');
  for (const brand of BRANDS) {
    const official = BRAND_DOMAINS[brand] || [];
    if (official.some((d) => endsWithDomain(host, d))) continue;
    if (host.replace(/-/g, '').includes(brand)) { add('brand', 40, `Uses the name "${brand}" but is not ${brand}'s real website.`); break; }
    if (flat.includes(brand)) { add('lookalike', 50, `Spelled to look like "${brand}" (look-alike letters).`); break; }
  }
  if (/login|signin|verify|account|secure|update|wallet|unlock|recover|confirm|billing|support/i.test(host) && signals.some((s) => ['brand', 'lookalike', 'free-host', 'tld'].includes(s.id))) {
    add('bait-words', 10, 'The domain itself contains words like "login", "verify" or "secure".');
  }
  return signals;
}

export function verdictFor(score) {
  if (score >= 70) return { verdict: 'dangerous', label: 'Dangerous', severity: 'high' };
  if (score >= 40) return { verdict: 'suspicious', label: 'Suspicious', severity: 'medium' };
  return { verdict: 'no-known-threat', label: 'No known threat', severity: 'info' };
}

const scoreOf = (signals) => Math.min(100, signals.reduce((s, x) => s + x.weight, 0));

async function urlhausLookup(url, { fetchFn, abuseKey }) {
  if (!abuseKey) return null;
  try {
    const r = await fetchJson(fetchFn, 'https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST', headers: { 'Auth-Key': abuseKey }, body: new URLSearchParams({ url }), timeoutMs: 10_000
    });
    return r?.query_status === 'ok' ? { listed: true, threat: r.threat, status: r.url_status } : { listed: false };
  } catch {
    return null;
  }
}

export async function checkUrl(input, ctx = {}) {
  const u = normalizeUrl(input);
  if (!u) return null;
  const signals = urlSignals(u, ctx);
  const uh = await urlhausLookup(u.href, ctx);
  if (uh?.listed) signals.push({ id: 'urlhaus', weight: 95, text: `Listed on abuse.ch URLhaus as a malware link (${uh.threat || 'malware'}, ${uh.status || 'status unknown'}).` });
  const score = scoreOf(signals);
  const v = verdictFor(score);
  const listed = signals.some((s) => ['openphish', 'urlhaus', 'c2'].includes(s.id));
  const severity = listed ? 'critical' : v.severity;
  const sources = ['disclosed URL rules', 'OpenPhish live feed', ...(ctx.abuseKey ? ['abuse.ch URLhaus'] : []), 'abuse.ch Feodo Tracker'];

  const result = { url: u.href, host: u.hostname, score, ...v, verdict: listed ? 'dangerous' : v.verdict, label: listed ? 'Dangerous' : v.label, signals, sources };
  if (severity === 'info') return { result, finding: null };
  return {
    result,
    finding: makeFinding({
      kind: 'url',
      key: `url:${u.hostname}`,
      title: `${listed ? 'Known malicious' : 'Suspicious'} link: ${u.hostname}`,
      severity,
      summary: signals.map((s) => s.text).slice(0, 3).join(' '),
      details: [u.href.slice(0, 200), ...signals.map((s) => s.text)],
      steps: [
        'Do not open the link or enter any details on that page.',
        'If you already entered a password there, change it now (on the real site, typed by hand) and turn on two-factor sign-in.',
        'If you entered card or bank details, call your bank on the number on your card.',
        'If a file downloaded, delete it and run a full antivirus scan.',
        'Report it: forward phishing emails to your provider (Gmail: ⋮ → Report phishing) and to reportphishing@apwg.org.'
      ],
      source: sources.join(', ')
    })
  };
}

// ---------------------------------------------------------------------------
// Phishing email analysis (pasted raw message, headers included)
// ---------------------------------------------------------------------------

export function parseRawEmail(raw) {
  const text = String(raw).replace(/\r\n/g, '\n');
  const split = text.search(/\n\s*\n/);
  const headerText = split === -1 ? text : text.slice(0, split);
  const body = split === -1 ? '' : text.slice(split).trim();
  const headers = {};
  let last = null;
  for (const line of headerText.split('\n')) {
    if (/^[ \t]/.test(line) && last) { headers[last][headers[last].length - 1] += ` ${line.trim()}`; continue; }
    const m = /^([A-Za-z0-9-]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    last = m[1].toLowerCase();
    (headers[last] ||= []).push(m[2]);
  }
  return { headers, body, hasHeaders: Object.keys(headers).length > 0 };
}

function addressOf(v) {
  if (!v) return { name: '', email: '', domain: '' };
  const m = /^\s*"?([^"<]*?)"?\s*<([^>]+)>/.exec(v);
  const email = (m ? m[2] : v).trim().toLowerCase().replace(/^mailto:/, '');
  const name = m ? m[1].trim() : '';
  const domain = (email.split('@')[1] || '').replace(/[>\s].*$/, '');
  return { name, email, domain };
}

const baseDomain = (d) => d.split('.').slice(-2).join('.');

function decodeQP(s) {
  return s.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export function extractLinks(body) {
  const html = decodeQP(body);
  const links = [];
  const anchorRe = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = anchorRe.exec(html)) && links.length < 40) {
    links.push({ href: m[1].trim(), text: m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim().slice(0, 120) });
  }
  const plainRe = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
  while ((m = plainRe.exec(html)) && links.length < 60) {
    if (!links.some((l) => l.href === m[0])) links.push({ href: m[0], text: '' });
  }
  return links;
}

const URGENCY = [
  /urgent|immediately|right away|act now|final (notice|warning)/i,
  /(account|mailbox|password).{0,40}(suspend|disabled|locked|expire|deactivat|terminat)/i,
  /verify (your )?(account|identity|information)|confirm (your )?(identity|account|details)/i,
  /(within|in) (24|48|72) hours|today only/i,
  /unusual (sign[- ]?in|activity|login)|security alert/i
];
const MONEY = /gift ?cards?|wire transfer|bitcoin|crypto(currency)? wallet|invoice (attached|overdue)|refund|payment (failed|declined|pending)|you (have )?won|inheritance/i;
const CREDENTIALS = /(enter|update|confirm|re-?enter|provide).{0,30}(password|passcode|pin|card number|cvv|login details|bank details)/i;
const RISKY_ATTACHMENT = /filename\*?=\s*"?[^"\n;]*\.(exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|msi|iso|img|lnk|hta|jar|html?|svg|one|docm|xlsm|zip|rar|7z)"?/i;

export async function analyzeEmail(raw, ctx = {}) {
  const { headers, body, hasHeaders } = parseRawEmail(raw);
  const signals = [];
  const add = (id, weight, text) => signals.push({ id, weight, text });
  const from = addressOf(headers.from?.[0]);
  const replyTo = addressOf(headers['reply-to']?.[0]);
  const returnPath = addressOf(headers['return-path']?.[0]);
  const subject = headers.subject?.[0] || '';
  const auth = (headers['authentication-results'] || []).join(' ').toLowerCase();
  const authResult = (k) => (new RegExp(`\\b${k}=(\\w+)`).exec(auth) || [])[1] || null;
  const spf = authResult('spf') || ((headers['received-spf']?.[0] || '').toLowerCase().split(/\s/)[0] || null);
  const dkim = authResult('dkim');
  const dmarc = authResult('dmarc');

  if (!hasHeaders) add('no-headers', 0, 'Only the message text was pasted, so sender checks (SPF, DKIM, DMARC) could not run. Paste the full original ("Show original" in Gmail) for a stronger check.');
  if (dmarc && /fail/.test(dmarc)) add('dmarc', 45, `DMARC failed: the sender domain (${from.domain || 'unknown'}) did not authorise this message.`);
  if (spf && /fail|softfail/.test(spf)) add('spf', 25, `SPF ${spf}: the sending server is not allowed to send for ${from.domain || 'that domain'}.`);
  if (dkim && /fail/.test(dkim)) add('dkim', 25, 'DKIM failed: the message signature does not match, so it may have been forged or altered.');
  if (hasHeaders && !auth && !headers['received-spf']) add('no-auth', 5, 'No authentication results in the headers (some providers strip them).');

  if (replyTo.domain && from.domain && baseDomain(replyTo.domain) !== baseDomain(from.domain)) {
    add('reply-to', 30, `Replies go to ${replyTo.email}, a different domain from the sender ${from.email}.`);
  }
  if (returnPath.domain && from.domain && baseDomain(returnPath.domain) !== baseDomain(from.domain)) {
    add('return-path', 10, `Bounce address (${returnPath.domain}) differs from the sender domain (${from.domain}).`);
  }
  const nameEmail = /[\w.+-]+@[\w-]+\.[\w.-]+/.exec(from.name || '');
  if (nameEmail && addressOf(nameEmail[0]).domain !== from.domain) add('display-spoof', 35, `The display name shows "${nameEmail[0]}" but the real sender is ${from.email}.`);
  const brandInName = BRANDS.find((b) => (from.name || '').toLowerCase().replace(/\s/g, '').includes(b));
  if (brandInName && from.domain && !(BRAND_DOMAINS[brandInName] || []).some((d) => endsWithDomain(from.domain, d))) {
    add('brand-sender', 35, `Claims to be ${brandInName} but was sent from ${from.domain}.`);
  }
  if (from.domain) {
    const senderSignals = urlSignals(new URL(`http://${from.domain}`), ctx).filter((s) => ['lookalike', 'brand', 'punycode', 'tld'].includes(s.id));
    for (const s of senderSignals) add(`sender-${s.id}`, Math.round(s.weight * 0.8), `Sender domain: ${s.text}`);
  }

  const text = `${subject}\n${decodeQP(body).replace(/<[^>]+>/g, ' ')}`;
  const urgencyHits = URGENCY.filter((re) => re.test(text)).length;
  if (urgencyHits) add('urgency', Math.min(25, 10 * urgencyHits), 'Pressure language (urgent deadlines, account suspension or "verify now").');
  if (CREDENTIALS.test(text)) add('credentials', 25, 'Asks you to enter or confirm a password, PIN or card details.');
  if (MONEY.test(text)) add('money', 15, 'Mentions payments, refunds, gift cards or crypto.');
  const att = RISKY_ATTACHMENT.exec(body);
  if (att) add('attachment', 35, `Has a risky attachment type (.${att[1]}).`);

  const links = extractLinks(body);
  const linkResults = [];
  for (const l of links.slice(0, 15)) {
    const checked = await checkUrl(l.href, ctx);
    if (!checked) continue;
    const shown = /\b([a-z0-9-]+\.)+[a-z]{2,}\b/i.exec(l.text || '');
    const mismatch = shown && normalizeUrl(shown[0]) && baseDomain(normalizeUrl(shown[0]).hostname) !== baseDomain(checked.result.host);
    linkResults.push({ href: checked.result.url, text: l.text, verdict: checked.result.verdict, score: checked.result.score, mismatch: Boolean(mismatch), signals: checked.result.signals.map((s) => s.text) });
  }
  const mism = linkResults.filter((l) => l.mismatch);
  if (mism.length) add('link-mismatch', 35, `A link shows one address but goes to another (${mism[0].text} → ${normalizeUrl(mism[0].href)?.hostname}).`);
  const badLinks = linkResults.filter((l) => l.verdict === 'dangerous');
  if (badLinks.length) add('bad-link', badLinks.some((l) => l.score >= 95) ? 70 : 45, `${badLinks.length} link${badLinks.length === 1 ? '' : 's'} rated dangerous (${normalizeUrl(badLinks[0].href)?.hostname}).`);
  else if (linkResults.some((l) => l.verdict === 'suspicious')) add('sus-link', 20, 'Contains suspicious links.');

  const listed = linkResults.some((l) => l.score >= 95 && l.verdict === 'dangerous');
  const score = scoreOf(signals);
  const v = verdictFor(score);
  const severity = listed ? 'critical' : v.verdict === 'dangerous' ? 'high' : v.severity;
  const verdict = score >= 70 || listed ? 'phishing' : score >= 40 ? 'suspicious' : 'no-strong-signs';
  const label = { phishing: 'Likely phishing', suspicious: 'Suspicious', 'no-strong-signs': 'No strong phishing signs' }[verdict];

  const result = {
    verdict, label, score, subject: subject.slice(0, 200), from: from.email || null, replyTo: replyTo.email || null,
    authentication: { spf, dkim, dmarc }, signals, links: linkResults,
    note: verdict === 'no-strong-signs' ? 'No rule fired strongly, but no automated check can prove an email is safe. If it asks for money or a login, confirm through a channel you trust.' : null
  };
  if (severity === 'info') return { result, finding: null };
  return {
    result,
    finding: makeFinding({
      kind: 'phishing-email',
      key: `email:${from.email || 'unknown'}:${subject.slice(0, 60)}`,
      title: `${label}: "${subject.slice(0, 70) || '(no subject)'}"${from.email ? ` from ${from.email}` : ''}`,
      severity,
      summary: signals.filter((s) => s.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 3).map((s) => s.text).join(' '),
      details: signals.filter((s) => s.weight > 0).map((s) => s.text),
      steps: [
        'Do not click links, open attachments or reply.',
        'Report it as phishing in your mail app (Gmail: ⋮ → Report phishing; Outlook: Report → Report phishing), then delete it.',
        'If you clicked and entered a password: change it on the real site (type the address yourself), turn on two-factor sign-in and sign out other sessions.',
        ...(att ? ['If you opened the attachment: disconnect from the internet and run a full antivirus scan before using the device for banking or email.'] : []),
        'If it claims to be from a company or a colleague, contact them through a number or address you already know.'
      ],
      source: 'email header checks (SPF/DKIM/DMARC), disclosed content rules, OpenPhish live feed'
    })
  };
}

// ---------------------------------------------------------------------------
// File check by SHA-256 (the file never leaves the browser)
// ---------------------------------------------------------------------------

const DANGEROUS_EXT = /\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|msi|lnk|jar|iso|img|apk|dmg|pkg|app)$/i;
const DOC_EXT = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp4|mp3|zip|rar)$/i;

export async function checkFileHash({ sha256, fileName = '', size = null }, { fetchFn = fetch, abuseKey = '' } = {}) {
  const hash = String(sha256 || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(hash)) return null;
  const name = String(fileName || '').slice(0, 200);
  const sources = [];
  let malware = null;
  let known = null;
  let malwareLookup = 'not configured';

  if (abuseKey) {
    sources.push('abuse.ch MalwareBazaar');
    try {
      const r = await fetchJson(fetchFn, 'https://mb-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': abuseKey }, body: new URLSearchParams({ query: 'get_info', hash }), timeoutMs: 12_000
      });
      malwareLookup = 'checked';
      if (r?.query_status === 'ok' && Array.isArray(r.data) && r.data[0]) {
        const d = r.data[0];
        malware = { family: d.signature || null, firstSeen: d.first_seen || null, tags: d.tags || [], fileType: d.file_type || null, url: `https://bazaar.abuse.ch/sample/${hash}/` };
      }
    } catch (err) {
      malwareLookup = `failed (${err.message})`;
    }
  }

  sources.push('CIRCL hashlookup');
  try {
    const res = await fetchFn(`https://hashlookup.circl.lu/lookup/sha256/${hash}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(10_000) });
    if (res.ok) {
      const d = await res.json();
      known = { fileName: d.FileName || null, product: d.ProductName || d['ProductCode']?.ProductName || null, source: d.source || 'known-software database' };
    }
  } catch { /* lookup optional */ }

  const doubleExt = /\.[a-z0-9]{2,4}\.(exe|scr|js|vbs|bat|cmd|com|pif|lnk|hta)$/i.test(name);
  const exeLike = DANGEROUS_EXT.test(name);
  let verdict = 'unknown';
  let severity = 'info';
  if (malware) { verdict = 'malicious'; severity = 'critical'; }
  else if (known) verdict = 'known-legitimate';
  else if (doubleExt) { verdict = 'suspicious'; severity = 'high'; }
  else if (exeLike) { verdict = 'unverified-program'; severity = 'low'; }

  const label = {
    malicious: `Known malware${malware?.family ? ` (${malware.family})` : ''}`,
    'known-legitimate': 'Matches a known legitimate file',
    suspicious: 'Suspicious file name',
    'unverified-program': 'Unverified program',
    unknown: 'Not found in the databases checked'
  }[verdict];
  const result = {
    sha256: hash, fileName: name || null, size, verdict, label, malware, known, sources,
    malwareLookup,
    note: verdict === 'unknown' || verdict === 'unverified-program'
      ? `Not listed as malware${abuseKey ? '' : ' (the malware database lookup needs the server\'s abuse.ch key, so only the known-software database was checked)'}. Unknown is not the same as safe: brand-new malware is not in any database yet.`
      : null,
    doubleExtension: doubleExt
  };
  if (severity === 'info') return { result, finding: null };
  return {
    result,
    finding: makeFinding({
      kind: 'file',
      key: `file:${hash}`,
      title: `${label}: ${name || `${hash.slice(0, 12)}…`}`,
      severity,
      summary: malware
        ? `This exact file is in MalwareBazaar${malware.family ? ` as ${malware.family}` : ''}${malware.firstSeen ? `, first seen ${malware.firstSeen.slice(0, 10)}` : ''}.`
        : doubleExt ? 'The name hides a program behind a document-style extension (e.g. "invoice.pdf.exe"), a classic malware trick.'
          : 'It is a program that is not in the known-software database. Only run it if it came straight from the publisher.',
      details: [`SHA-256 ${hash}`, ...(malware?.tags?.length ? [`Tags: ${malware.tags.join(', ')}`] : []), ...(malware?.url ? [malware.url] : [])],
      steps: malware || doubleExt ? [
        'Do not open or run the file. Delete it and empty the trash/recycle bin.',
        'If you already opened it: disconnect from the internet, run a full scan with your antivirus (Windows: Microsoft Defender → Full scan; Mac: install a reputable scanner), and change passwords from a different, clean device.',
        'Check for new startup items, browser extensions or remote-access apps you did not install.',
        'If it came by email, report the email as phishing.'
      ] : [
        'Only run programs downloaded from the publisher\'s official site or app store.',
        'Check the publisher\'s digital signature (Windows: right-click → Properties → Digital Signatures).'
      ],
      source: sources.join(', ')
    })
  };
}

// ---------------------------------------------------------------------------
// Computer / device: spyware indicator scan of pasted logs
// ---------------------------------------------------------------------------

export function checkDeviceLogs(logs) {
  const scan = scanLogs(logs);
  const result = { verdict: scan.verdict, matchCount: scan.matchCount, families: scan.families, summary: scan.summary, scannedLines: scan.scannedLines,
    matches: scan.matches.slice(0, 20).map((m) => ({ indicator: m.indicator, type: m.type, family: m.family, severity: m.severity })) };
  if (scan.verdict === 'clean') return { result, finding: null };
  return {
    result,
    finding: makeFinding({
      kind: 'device',
      key: `device:${scan.families.sort().join(',')}`,
      title: `Spyware indicators in device logs (${scan.families.join(', ')})`,
      severity: scan.verdict === 'compromise-likely' ? 'critical' : 'high',
      summary: scan.summary,
      details: scan.matches.slice(0, 10).map((m) => `${m.type} ${m.indicator} (${m.family})`),
      steps: [
        'Treat the device as compromised: stop using it for sensitive messages, banking and work.',
        'Use a separate clean device to change your Apple ID / Google and email passwords and to sign out other sessions.',
        'Update the device to the latest OS version; on iPhone, turn on Lockdown Mode (Settings → Privacy & Security).',
        'Get a full forensic check with Amnesty\'s Mobile Verification Toolkit (MVT), or contact Access Now\'s Digital Security Helpline (free, 24/7).',
        'If the indicators are confirmed, back up only photos and documents, then factory-reset or replace the device.'
      ],
      source: 'Spyware indicator catalogue (Amnesty International / Citizen Lab published IOCs)'
    })
  };
}

// ---------------------------------------------------------------------------
// Phone: guided self-check (phones cannot be scanned remotely)
// ---------------------------------------------------------------------------

export const PHONE_QUESTIONS = [
  { id: 'unknownApps', q: 'Apps you did not install, or apps that reappear after deleting them?', severity: 'high',
    fix: 'Uninstall them. On Android, first remove their rights in Settings → Security → Device admin apps, and check Settings → Accessibility for services you do not recognise.' },
  { id: 'unknownProfile', q: 'A configuration profile or "device management" you did not set up (iPhone: Settings → General → VPN & Device Management)?', severity: 'critical',
    fix: 'Remove profiles you do not recognise. Unknown management profiles can read traffic and install apps. If it will not remove, back up and factory-reset.' },
  { id: 'accessibility', q: 'Unknown apps with Accessibility, "Display over other apps" or notification access (Android)?', severity: 'high',
    fix: 'Turn those permissions off and uninstall the app. This is how banking trojans read your screen and one-time codes.' },
  { id: 'signInAlerts', q: 'Sign-in or password-reset alerts for your accounts that you did not trigger?', severity: 'high',
    fix: 'Change that account\'s password from a trusted device, turn on two-factor sign-in, and sign out all other sessions.' },
  { id: 'simLoss', q: 'Phone suddenly showed "No service"/"SOS only" while others had signal, or texts/calls stopped arriving?', severity: 'critical',
    fix: 'Call your carrier from another phone right away. This is the main sign of SIM swapping, used to steal SMS codes. Ask for a SIM/port-out PIN and move accounts from SMS codes to an authenticator app.' },
  { id: 'popups', q: 'Pop-up ads outside apps, or a browser homepage that changed on its own?', severity: 'medium',
    fix: 'Find the app causing it (most recently installed first) and uninstall it; reset your browser settings.' },
  { id: 'batteryData', q: 'Battery draining, phone hot when idle, or a sudden jump in mobile data use?', severity: 'low',
    fix: 'Check Settings → Battery and data usage per app; uninstall anything unexpected. Alone this is a weak sign; many normal apps cause it.' },
  { id: 'sideloaded', q: 'Installed apps from outside the official store (APK files or third-party stores)?', severity: 'medium',
    fix: 'Remove apps not from the Play Store / App Store, and turn off "Install unknown apps" for your browser and messaging apps.' },
  { id: 'jailbroken', q: 'Is the phone rooted or jailbroken?', severity: 'medium',
    fix: 'Rooting/jailbreaking removes the OS protections against spyware. Restore the official firmware if you do not need it.' },
  { id: 'outdated', q: 'Is the phone more than one major OS version behind, or no longer receiving updates?', severity: 'medium',
    fix: 'Install all updates (Settings → Software update). A phone that no longer gets security updates should be replaced for banking and email.' },
  { id: 'noLock', q: 'No screen lock, or a simple PIN like 1234 / a pattern?', severity: 'low',
    fix: 'Set a 6-digit-or-longer PIN or a passcode and enable biometric unlock.' }
];

export function checkPhone(answers = {}) {
  const yes = PHONE_QUESTIONS.filter((q) => answers[q.id] === true);
  const answered = PHONE_QUESTIONS.filter((q) => typeof answers[q.id] === 'boolean').length;
  const severity = yes.length ? worst(yes.map((q) => q.severity)) : 'info';
  const result = {
    answered, total: PHONE_QUESTIONS.length, flagged: yes.map((q) => ({ id: q.id, q: q.q, severity: q.severity, fix: q.fix })),
    verdict: !yes.length ? 'no-signs-reported' : ['critical', 'high'].includes(severity) ? 'possible-compromise' : 'weak-signs',
    note: 'Phones cannot be scanned from a website: this check is based on your answers. For a technical check of an iPhone or Android, use the Mobile Verification Toolkit (MVT) and paste its logs into the Device check.'
  };
  if (!yes.length) return { result, finding: null };
  return {
    result,
    finding: makeFinding({
      kind: 'phone',
      key: 'phone:self-check',
      title: `Phone self-check: ${yes.length} warning sign${yes.length === 1 ? '' : 's'}`,
      severity,
      summary: yes.slice(0, 3).map((q) => q.q.replace(/\?$/, '')).join('; '),
      details: yes.map((q) => q.q),
      steps: yes.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)).map((q) => q.fix),
      source: 'your answers to the phone self-check'
    })
  };
}
