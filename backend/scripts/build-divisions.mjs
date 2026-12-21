/**
 * Builds backend/src/data/divisions.json — every country's real first-level divisions
 * (US states, German Länder, UK nations, French régions, Indian states, ...) with a label
 * point and the borders between them — and tags each city / region in places.json with
 * the division it lies in, so victims can be grouped by state on the map.
 *
 * Source: Natural Earth 1:10m Admin 1 – States, Provinces (public domain).
 *
 * Run from a folder with the tools installed:
 *   npm i topojson-server topojson-client topojson-simplify d3-geo
 *   curl -LO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_10m_admin_1_states_provinces.geojson
 *   node <this file> ne_10m_admin_1_states_provinces.geojson <repo>/backend/src/data
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const req = createRequire(path.join(process.cwd(), 'x.js'));
const load = async (name) => {
  try { return await import(name); } catch { return import(pathToFileURL(req.resolve(name)).href); }
};
const { topology } = await load('topojson-server');
const { merge, mesh } = await load('topojson-client');
const { presimplify, simplify } = await load('topojson-simplify');
const { geoArea, geoCentroid, geoContains, geoDistance } = await load('d3-geo');

const [srcFile, outDir] = process.argv.slice(2);
const features = JSON.parse(fs.readFileSync(srcFile, 'utf8')).features;

// Where Natural Earth's units are second-level (councils, départements, provinces),
// group them into the first-level division people know.
const GROUP_BY = {
  GB: (p) => p.geonunit, // England, Scotland, Wales, Northern Ireland
  FR: (p) => p.region, IT: (p) => p.region, ES: (p) => p.region, PH: (p) => p.region,
  SI: (p) => p.region, LV: (p) => p.region, MK: (p) => p.region, MT: (p) => p.region
};
const TYPE = { GB: 'Nation', FR: 'Region', IT: 'Region', ES: 'Autonomous community', PH: 'Region', SI: 'Region', LV: 'Region', MK: 'Region', MT: 'Region' };
const round = (n) => Math.round(n * 100) / 100;

const byCountry = new Map();
for (const f of features) {
  const cc = f.properties.iso_a2;
  if (!/^[A-Z]{2}$/.test(cc) || !f.geometry) continue;
  if (!byCountry.has(cc)) byCountry.set(cc, []);
  byCountry.get(cc).push(f);
}

const out = {};
for (const [cc, list] of [...byCountry].sort()) {
  const group = GROUP_BY[cc];
  const keyOf = (p) => (group && group(p)) || p.name_en || p.name;
  const topo = topology({ d: { type: 'FeatureCollection', features: list.map((f) => ({ ...f, properties: { key: keyOf(f.properties), type: f.properties.type_en } })) } }, 1e5);
  const simple = simplify(presimplify(topo), 1e-4);
  const geoms = simple.objects.d.geometries;
  const keys = [...new Set(geoms.map((g) => g.properties.key))].filter(Boolean);
  const divisions = keys.map((key) => {
    const own = geoms.filter((g) => g.properties.key === key);
    const shape = merge(simple, own);
    // Label at the centre of the largest piece, so islands don't pull it out to sea.
    const parts = shape.type === 'MultiPolygon' ? shape.coordinates.map((c) => ({ type: 'Polygon', coordinates: c })) : [shape];
    const main = parts.reduce((a, b) => (geoArea(b) > geoArea(a) ? b : a));
    const [lng, lat] = geoCentroid(main);
    return { name: key, type: group ? TYPE[cc] : own[0].properties.type || 'Division', lat: round(lat), lng: round(lng), shape, area: geoArea(shape) };
  });
  // Borders between divisions only (the country's own outline is already on the globe).
  const borders = mesh(simple, simple.objects.d, (a, b) => a !== b && a.properties.key !== b.properties.key);
  const lines = (borders.coordinates || []).map((line) => line.map(([x, y]) => [round(y), round(x)]));
  out[cc] = {
    divisions: divisions.map((d) => [d.name, d.type, d.lat, d.lng]),
    borders: lines,
    _shapes: divisions
  };
}

/** Index of the division containing a point (or the nearest one for points just off the coast). */
function divisionOf(cc, lat, lng) {
  const c = out[cc];
  if (!c) return -1;
  const at = [lng, lat];
  const hit = c._shapes.findIndex((d) => geoContains(d.shape, at));
  if (hit >= 0) return hit;
  let best = -1;
  let bestD = 0.035; // ~220 km
  c._shapes.forEach((d, i) => {
    const dist = geoDistance(at, [d.lng, d.lat]);
    if (dist < bestD) { bestD = dist; best = i; }
  });
  return best;
}

const placesFile = path.join(outDir, 'places.json');
const places = JSON.parse(fs.readFileSync(placesFile, 'utf8'));
let tagged = 0;
let total = 0;
for (const [cc, p] of Object.entries(places.countries)) {
  for (const r of p.regions) { r.length = 4; r.push(divisionOf(cc, r[1], r[2])); total++; if (r[4] >= 0) tagged++; }
  for (const c of p.cities) { c.length = 5; c.push(divisionOf(cc, c[1], c[2])); total++; if (c[5] >= 0) tagged++; }
}
places.sources = places.sources.replace(/; Natural Earth.*$/, '') + '; Natural Earth admin-1 divisions (public domain)';
fs.writeFileSync(placesFile, JSON.stringify(places));

for (const c of Object.values(out)) delete c._shapes;
fs.writeFileSync(path.join(outDir, 'divisions.json'), JSON.stringify({ source: 'Natural Earth 1:10m Admin 1 – States, Provinces (public domain)', countries: out }));
console.log(Object.keys(out).length, 'countries;', tagged, 'of', total, 'places tagged with a division');
