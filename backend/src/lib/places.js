import fs from 'node:fs';

/**
 * Places a victim inside its country (state / province / major city) from the
 * text the feeds publish about it, e.g. "an Illinois-based provider", "Austin, TX",
 * "headquartered in Lyon". Only that country's own places are considered, and
 * null is returned when the text names none, so a location is never guessed.
 */

const DATA = JSON.parse(fs.readFileSync(new URL('../data/places.json', import.meta.url), 'utf8'));
export const PLACE_SOURCES = DATA.sources;
// Real first-level divisions (states, provinces, nations) with label points and the borders between them.
const DIVS = JSON.parse(fs.readFileSync(new URL('../data/divisions.json', import.meta.url), 'utf8'));
export const DIVISION_SOURCE = DIVS.source;

/** A country's divisions: names, types, label points and the borders between them. */
export function getDivisions(cc) {
  const c = DIVS.countries[cc];
  if (!c) return null;
  return {
    country: cc,
    divisions: c.divisions.map(([name, type, lat, lng]) => ({ name, type, lat, lng })),
    borders: c.borders,
    source: DIVS.source
  };
}
const divisionAt = (cc, i) => {
  const d = i >= 0 ? DIVS.countries[cc]?.divisions[i] : null;
  return d ? { name: d[0], type: d[1], lat: d[2], lng: d[3] } : null;
};

// Words that are also place names but usually aren't meant as one in a company description.
const NOT_PLACES = new Set([
  'mobile', 'reading', 'independence', 'nice', 'split', 'bath', 'union', 'liberty', 'victory', 'progress',
  'commerce', 'enterprise', 'paradise', 'opportunity', 'industry', 'temple', 'surprise', 'university',
  'federal', 'national', 'capital', 'central', 'north', 'south', 'east', 'west', 'northern', 'southern',
  'eastern', 'western', 'upper', 'lower', 'city', 'santa', 'san', 'saint', 'jersey', 'man'
]);
const GENERIC = /^(?:(?:north|south|east|west|central|northern|southern|eastern|western|north-east|north-west|south-east|south-west|northeast|northwest|southeast|southwest|upper|lower|middle|capital|federal|greater)\s*)+(?:region|province|district|department|governorate|state|territory|area|county|division|zone)?$/i;
const SUFFIX = / (?:Region|Province|Governorate|County|Prefecture|Oblast|Krai|District|Department|State|Voivodeship|Municipality|Parish|Canton|Emirate)$/;
const fold = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const usable = (name) => name.length >= 4 && !NOT_PLACES.has(name.toLowerCase()) && !GENERIC.test(name);

const cache = new Map();
function countryIndex(cc) {
  if (cache.has(cc)) return cache.get(cc);
  const raw = DATA.countries[cc];
  let idx = null;
  if (raw) {
    // A "region" named like the country itself (the data lists "United Kingdom" as one) says nothing about where.
    const countryName = fold(new Intl.DisplayNames(['en'], { type: 'region' }).of(cc) || '').toLowerCase();
    const regions = new Map(); // folded alias -> region
    const byIso = new Map();
    for (const [name, lat, lng, iso, div] of raw.regions) {
      const r = { name, lat, lng, iso, division: divisionAt(cc, div) };
      byIso.set(iso, r);
      for (const alias of [name, name.replace(SUFFIX, '')]) {
        if (usable(alias) && fold(alias).toLowerCase() !== countryName && !regions.has(fold(alias))) regions.set(fold(alias), r);
      }
    }
    const cities = new Map();
    for (const [name, lat, lng, , admin, div] of raw.cities) {
      const key = fold(name);
      if (usable(name) && !cities.has(key)) cities.set(key, { name, lat, lng, region: admin ? byIso.get(admin) || null : null, division: divisionAt(cc, div) });
    }
    const alt = (keys) => [...keys.keys()].sort((a, b) => b.length - a.length).map(esc).join('|');
    // Capitalised names only, so ordinary words don't match.
    const word = (keys) => (keys.size ? new RegExp(`(?<![\\p{L}])(${alt(keys)})(?![\\p{L}])`, 'u') : null);
    idx = { regions, cities, byIso, regionRx: word(regions), cityRx: word(cities) };
    // US / Canada / Australia write "Austin, TX" with a postal code for the state.
    if (['US', 'CA', 'AU'].includes(cc)) {
      const codes = [...byIso.keys()].filter((k) => /^[A-Z]{2,3}$/.test(k));
      idx.cityCodeRx = new RegExp(`(?<![\\p{L}])(\\p{Lu}[\\p{L}.'-]+(?: \\p{Lu}[\\p{L}.'-]+){0,2}), (${codes.join('|')})(?![\\p{L}])`, 'u');
    }
  }
  cache.set(cc, idx);
  return idx;
}

const result = (region, city, at) => ({
  // The real first-level division (state / province / nation) the place lies in.
  // A city's own recorded state wins over the (simplified) border it sits next to.
  division: (at?.region?.division || at?.division || region?.division)?.name || null,
  region: region?.name || null,
  city: city || null,
  // "Abu Dhabi, Abu Dhabi Emirate" reads as just "Abu Dhabi".
  label: city && region && !fold(region.name).includes(fold(city)) ? `${city}, ${region.name}` : city || region.name,
  lat: (at || region).lat,
  lng: (at || region).lng
});

/** First place inside country `cc` named in the given texts, or null. */
export function findPlace(cc, ...texts) {
  const idx = countryIndex(cc);
  const text = fold(texts.filter((t) => typeof t === 'string' && t.trim()).join(' \n '))
    // Where a company is registered or incorporated says little about where it is.
    .replace(/(?<![\p{L}])[\p{Lu}][\p{L} ]{2,30}?[- ](?:registered|incorporated|chartered)\b/gu, ' ')
    .replace(/\b(?:registered|incorporated) in [\p{Lu}][\p{L}]+(?: [\p{Lu}][\p{L}]+)?/gu, ' ');
  if (!idx || !text.trim()) return null;

  if (idx.cityCodeRx) {
    const m = text.match(idx.cityCodeRx);
    if (m) {
      const region = idx.byIso.get(m[2]);
      const city = idx.cities.get(m[1]);
      return city && (!city.region || city.region === region) ? result(region, city.name, city) : result(region, m[1]);
    }
  }
  const c = idx.cityRx && text.match(idx.cityRx);
  const r = idx.regionRx && text.match(idx.regionRx);
  if (c && (!r || c.index <= r.index)) {
    const city = idx.cities.get(c[1]);
    // Only the city's own region (known for the US); a region named elsewhere in the text may be another place.
    return result(city.region, city.name, city);
  }
  if (r) return result(idx.regions.get(r[1]));
  return null;
}
