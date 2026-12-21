import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findPlace, getDivisions } from '../src/lib/places.js';
import { buildSnapshot } from '../src/lib/globalThreats.js';

test('finds a US state from "<State>-based" and a city from "City, ST"', () => {
  assert.equal(findPlace('US', 'Vision Infonet Inc. is an Illinois-based provider').label, 'Illinois');
  const austin = findPlace('US', 'Clinic group headquartered in Austin, TX with 12 sites');
  assert.equal(austin.label, 'Austin, Texas');
  assert.ok(Math.abs(austin.lat - 30.27) < 0.2 && Math.abs(austin.lng + 97.74) < 0.2, 'at the city, not the state centre');
  assert.equal(findPlace('US', 'A school in Springfield, IL').label, 'Springfield, Illinois');
});

test('works for every country, only with that country\'s own places', () => {
  assert.equal(findPlace('DE', 'Lackas Rhein-Ruhr GmbH, Amtsgericht Duisburg').label, 'Duisburg');
  assert.equal(findPlace('BR', 'municipal government of Salvador, the capital of the state of Bahia').label, 'Salvador');
  assert.equal(findPlace('CA', 'Nova Scotia Health is the primary public healthcare organisation').label, 'Nova Scotia');
  assert.equal(findPlace('FR', 'designer furniture brand based in Paris').label, 'Paris');
  assert.equal(findPlace('GB', 'offices in Paris and Berlin'), null, 'places in other countries are ignored');
});

test('never guesses: no place named means null', () => {
  assert.equal(findPlace('US', 'regional hospital system · United States | [PENDING EXPOSURE]'), null);
  assert.equal(findPlace('US', 'a mobile app for reading news'), null, 'ordinary words are not places');
  assert.equal(findPlace('US', ''), null);
  assert.equal(findPlace('XX', 'Chicago'), null, 'unknown country');
});

test('where a company is registered is not where it is', () => {
  assert.equal(findPlace('US', 'a Delaware-registered entity operating out of New Orleans').label, 'New Orleans, Louisiana');
});

test('snapshot places victims, arc ends and country breakdowns inside the country', () => {
  const NOW = Date.parse('2026-12-20T12:00:00Z');
  const at = (h) => new Date(NOW - h * 3600_000).toISOString();
  const s = buildSnapshot({
    ransomware: [
      { victim: 'Alpha', group: 'qilin', country: 'DE', discovered: at(30), description: 'Logistics firm in Hamburg' },
      { victim: 'Bravo', group: 'qilin', country: 'US', discovered: at(2), description: 'An Ohio-based manufacturer' },
      { victim: 'Charlie', group: 'akira', country: 'US', discovered: at(5), description: 'Insurance company' }
    ]
  }, NOW);
  const us = s.countries.find((c) => c.code === 'US');
  assert.deepEqual(us.places.map((p) => [p.label, p.victims30d]), [['Ohio', 1]]);
  assert.equal(us.victimsUnplaced30d, 1);
  assert.equal(s.totals.victimsPlaced30d, 2);
  const arc = s.arcs[0];
  assert.equal(arc.fromPlace, 'Hamburg');
  assert.equal(arc.toPlace, 'Ohio');
  assert.ok(Math.abs(arc.endLat - 40.3) < 1, 'arc ends in Ohio, not the US centre');
  assert.equal(s.victims.find((v) => v.title === 'Bravo').place.label, 'Ohio');
  assert.equal(s.victims.find((v) => v.title === 'Charlie').place, null);
});

test('the country\'s own name is not a place inside it', () => {
  assert.equal(findPlace('GB', 'A United Kingdom law firm'), null);
  assert.equal(findPlace('US', 'A Georgia-based clinic').label, 'Georgia');
});

test('places are grouped by the real state / province / nation they lie in', () => {
  assert.equal(findPlace('GB', 'Law firm based in Liverpool').division, 'England');
  assert.equal(findPlace('GB', 'Distillery in Glasgow').division, 'Scotland');
  assert.equal(findPlace('GB', 'Council offices in Cardiff').division, 'Wales');
  assert.equal(findPlace('US', 'Clinic group headquartered in Austin, TX').division, 'Texas');
  assert.equal(findPlace('US', 'A hospital in St. Louis').division, 'Missouri', 'border city keeps its own state');
  assert.equal(findPlace('DE', 'Logistics firm in Hamburg').division, 'Hamburg');
  assert.equal(findPlace('DE', 'Maschinenbau in Stuttgart').division, 'Baden-Württemberg');
  assert.equal(findPlace('FR', 'designer furniture brand based in Lyon').division, 'Auvergne-Rhône-Alpes');

  const NOW = Date.parse('2026-12-20T12:00:00Z');
  const at = (h) => new Date(NOW - h * 3600_000).toISOString();
  const s = buildSnapshot({
    ransomware: [
      { victim: 'A', group: 'qilin', country: 'GB', discovered: at(3), description: 'Accountants in Liverpool' },
      { victim: 'B', group: 'qilin', country: 'GB', discovered: at(4), description: 'Retailer in Manchester' },
      { victim: 'C', group: 'akira', country: 'GB', discovered: at(5), description: 'Brewery in Edinburgh' }
    ]
  }, NOW);
  const gb = s.countries.find((c) => c.code === 'GB');
  assert.deepEqual(gb.divisions.map((d) => [d.name, d.victims30d]), [['England', 2], ['Scotland', 1]]);
  assert.deepEqual(gb.divisions[0].places.map((p) => p.label), ['Liverpool', 'Manchester']);
  assert.equal(gb.divisions[0].type, 'Nation');
});

test('divisions endpoint data has names, label points and borders', () => {
  const gb = getDivisions('GB');
  assert.deepEqual(gb.divisions.map((d) => d.name).sort(), ['England', 'Northern Ireland', 'Scotland', 'Wales']);
  assert.ok(gb.borders.length > 0 && gb.borders[0][0].length === 2);
  assert.equal(getDivisions('US').divisions.length >= 50, true);
  assert.equal(getDivisions('XX'), null);
});
