/**
 * Builds backend/src/data/places.json: every country's states/provinces and its
 * cities of 100,000+ people, with coordinates. Used to place threat-feed victims
 * inside their country from the text the feeds publish about them.
 *
 * Sources (attribution required, shown on the map page):
 *   GeoNames cities via the all-the-cities package          CC BY 4.0
 *   countries-states-cities-database via country-state-city  ODbL 1.0
 *
 * Run from an empty folder:  npm i all-the-cities country-state-city && node <this file> <out.json>
 */
const fs = require('node:fs');
const cities = require(require.resolve('all-the-cities', { paths: [process.cwd()] }));
const { State } = require(require.resolve('country-state-city', { paths: [process.cwd()] }));

const round = (n) => Math.round(Number(n) * 100) / 100;
const out = {};
const entry = (cc) => (out[cc] ||= { regions: [], cities: [] });

for (const s of State.getAllStates()) {
  if (!s.latitude || !s.longitude || !s.name) continue;
  entry(s.countryCode).regions.push([s.name, round(s.latitude), round(s.longitude), s.isoCode]);
}
for (const c of cities) {
  if (c.population < 100_000) continue;
  const [lng, lat] = c.loc.coordinates;
  // For the US, GeoNames' admin code is the state's postal code (e.g. "TX").
  entry(c.country).cities.push([c.name, round(lat), round(lng), c.population, c.country === 'US' ? c.adminCode : null]);
}
for (const v of Object.values(out)) v.cities.sort((a, b) => b[3] - a[3]);
fs.writeFileSync(process.argv[2], JSON.stringify({
  sources: 'GeoNames (CC BY 4.0) via all-the-cities; countries-states-cities-database (ODbL 1.0) via country-state-city',
  countries: out
}));
console.log(Object.keys(out).length, 'countries');
