import { useEffect, useImperativeHandle, useMemo, useRef } from 'react';
import Globe from 'globe.gl';
import { feature } from 'topojson-client';
import worldTopo from 'world-atlas/countries-110m.json';
import { geoArea, geoCentroid } from 'd3-geo';
import { cleanShapes } from './cleanShapes';

const COUNTRY_SHAPES = cleanShapes(feature(worldTopo, worldTopo.objects.countries).features);


// A label point for every country: the centre of its largest landmass, so France
// is labelled in France rather than between it and French Guiana.
const COUNTRY_LABELS = COUNTRY_SHAPES.map((f) => {
  const g = f.geometry;
  const main = g.type === 'MultiPolygon'
    ? g.coordinates.map((c) => ({ type: 'Polygon', coordinates: c })).sort((a, b) => geoArea(b) - geoArea(a))[0]
    : g;
  const [lng, lat] = geoCentroid(main);
  return { ccn3: f.id, atlasName: f.properties.name, lat, lng, area: geoArea(main) };
}).filter((l) => Number.isFinite(l.lat) && Number.isFinite(l.lng));
const MESH_IDLE = 'rgba(80, 165, 255, 0.32)';

// Tooltips are HTML; feed text (group and country names) must not become markup.
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);

// One colour per attack type, used for the arcs and the page legend.
export const ARC_COLORS = {
  ransomware: ['rgba(255, 60, 80, 0.15)', 'rgba(255, 70, 90, 0.95)'],
  web: ['rgba(255, 150, 40, 0.15)', 'rgba(255, 170, 50, 0.95)'],
  ddos: ['rgba(235, 60, 220, 0.2)', 'rgba(250, 90, 235, 0.95)'] // magenta, so it never reads as the blue globe
};
const OUTAGE_COLOR = { mobile: '#3dff9a', other: '#ffd23f' };
// Everything not involving the selected country fades to this, so its own attacks stand out.
const FADED_ARC = ['rgba(110, 140, 190, 0.02)', 'rgba(110, 140, 190, 0.07)'];
const FADED = 'rgba(110, 140, 190, 0.18)';
// With a country selected its own arcs are drawn see-through too, so they never hide its place names.
const SOFT_ARC = Object.fromEntries(Object.entries(ARC_COLORS).map(([k, [a, b]]) => [k, [a.replace(/[\d.]+\)$/, '0.05)'), b.replace(/[\d.]+\)$/, '0.32)')]]));
// The globe's label font has no accents: "Münster" would show as "M?nster".
const plain = (t) => String(t).normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ß/g, 'ss').replace(/[^\x20-\x7e]/g, '');
// Each arc type also has its own dash pattern, so it can be told apart without colour.
export const ARC_DASH = { ransomware: [0.35, 1.4], web: [0.9, 0.5], ddos: [0.06, 0.18] };
const REDUCED_MOTION = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

function arcTip(a) {
  if (a.type === 'web') return `<div class="globe-tip"><b>Web attacks (L7)</b><br/>${esc(a.fromName)} → ${esc(a.toName)}<br/>${a.share}% of all mitigated attack traffic · last 24h<br/><i>Cloudflare Radar</i></div>`;
  if (a.type === 'ddos') return `<div class="globe-tip"><b>DDoS attacks (L3)</b><br/>${esc(a.fromName)} → ${esc(a.toName)}<br/>${a.share}% of network-layer attack traffic · last 24h<br/><i>Cloudflare Radar</i></div>`;
  const end = (place, name, code) => esc(place ? `${place}, ${name || code}` : name || code);
  return `<div class="globe-tip"><b>Ransomware campaign</b><br/>Same group (${esc(a.group)}): ${end(a.fromPlace, a.fromName, a.from)} → ${end(a.toPlace, a.toName, a.to)}<br/><i>ransomware.live</i></div>`;
}

/**
 * Victim spikes placed where the victims are: one per state / province / city named in
 * the feed, plus one at the country's centre for victims whose location wasn't disclosed.
 */
export function spikePoints(countries) {
  const out = [];
  for (const c of countries) {
    if (!c.victims30d) continue;
    for (const p of c.places || []) {
      out.push({ code: c.code, lat: p.lat, lng: p.lng, victims: p.victims30d, title: `${p.label}, ${c.name}`, located: true });
    }
    const rest = c.places ? c.victimsUnplaced30d : c.victims30d;
    if (rest > 0) out.push({ code: c.code, lat: c.lat, lng: c.lng, victims: rest, title: c.places?.length ? `${c.name} — location not disclosed` : c.name, located: false });
  }
  return out;
}

function outageMarker(o, onPick) {
  const el = document.createElement('button');
  el.type = 'button';
  el.className = `globe-outage ${o.mobile ? 'is-mobile' : ''} ${o.ongoing ? 'is-ongoing' : ''}`;
  el.style.setProperty('--c', o.mobile ? OUTAGE_COLOR.mobile : OUTAGE_COLOR.other);
  el.title = `${o.ongoing ? 'ONGOING' : 'Resolved'} ${o.mobile ? 'mobile network ' : ''}disruption — ${o.network || o.countryName || ''}\n${o.description || ''}`;
  // The outage panel lists the same outages for keyboard and screen-reader users;
  // markers on the far side of the globe would otherwise be invisible tab stops.
  el.tabIndex = -1;
  el.setAttribute('aria-hidden', 'true');
  el.addEventListener('click', (ev) => { ev.stopPropagation(); onPick?.(o); });
  return el;
}

const shortName = (n) => n
  .replace(/^United States of America$/, 'United States')
  .replace(/^Dem\. Rep\. Congo$/, 'DR Congo')
  .replace(/^Bosnia and Herz\.$/, 'Bosnia & Herz.');

/**
 * Names of the states, provinces and cities where victims are: all of them for the
 * selected country, otherwise the busiest places worldwide.
 */
function placeLabels(countries, selected, byCode, divisions = null) {
  const all = [];
  for (const c of countries) {
    if (selected && c.code !== selected) continue;
    for (const p of c.places || []) all.push({ ...p, code: c.code, country: c.name });
  }
  all.sort((a, b) => b.victims30d - a.victims30d);
  // Text and spacing scale with the selected country, so a small country like the
  // UK gets small, well-spaced labels instead of a pile of overlapping ones.
  const span = selected ? countrySpan(byCode.get(selected)) : 40;
  const size = selected ? Math.max(0.16, Math.min(0.62, span * 0.032)) : 0.5;
  // Each label's box in degrees (text sits centred above its dot). A quieter label whose
  // box would touch one already shown is left to its tooltip and the "Where in" list.
  const box = (text, lat, lng, sz) => {
    const k = Math.cos((lat * Math.PI) / 180) || 1;
    const w = (text.length * sz * 0.62) / k;
    return { x0: lng - w / 2 - sz * 0.3, x1: lng + w / 2 + sz * 0.3, y0: lat - sz * 0.4, y1: lat + sz * 1.5 };
  };
  const candidates = [];
  const country = selected ? countries.find((c) => c.code === selected) : null;
  if (selected && divisions?.country === selected) {
    // The country's real states / provinces / nations: hit ones first (busiest first), named with their count.
    const hits = new Map((country?.divisions || []).map((d) => [d.name, d]));
    const dsize = size * 1.25;
    const divs = divisions.divisions.map((d) => ({ ...d, hit: hits.get(d.name) }))
      .sort((x, y) => (y.hit?.victims30d || 0) - (x.hit?.victims30d || 0));
    for (const d of divs.filter((x) => x.hit)) {
      candidates.push({ kind: 'division', lat: d.lat, lng: d.lng, size: dsize, text: `${d.name} · ${d.hit.victims30d}`, count: d.hit.victims30d, title: `${d.name} (${(d.type || 'division').toLowerCase()}), ${country.name}` });
    }
    // Then the cities and counties named inside them.
    for (const p of all) {
      if (p.label === p.division) continue;
      candidates.push({ kind: 'place', lat: p.lat, lng: p.lng, size, text: `${p.city || p.region || p.label} · ${p.victims30d}`, count: p.victims30d, title: `${p.label}${p.division && !p.label.includes(p.division) ? `, ${p.division}` : ''}, ${p.country}` });
    }
    // Quiet divisions last, named without a count, so the whole country reads as a map.
    for (const d of divs.filter((x) => !x.hit)) {
      candidates.push({ kind: 'quiet', lat: d.lat, lng: d.lng, size: size * 0.95, text: d.name, count: 0, title: `${d.name} (${(d.type || 'division').toLowerCase()}), ${country?.name || ''} — no claims in 30 days` });
    }
  } else {
    for (const p of all) {
      candidates.push({ kind: 'place', lat: p.lat, lng: p.lng, size, text: `${p.city || p.region || p.label} · ${p.victims30d}`, count: p.victims30d, title: `${p.label}, ${p.country}` });
    }
  }
  const kept = [];
  const limit = selected ? 60 : 15;
  for (const c of candidates) {
    if (kept.length >= limit) break;
    const bx = box(c.text, c.lat, c.lng, c.size);
    if (kept.some(({ bx: o }) => bx.x0 < o.x1 && bx.x1 > o.x0 && bx.y0 < o.y1 && bx.y1 > o.y0)) continue;
    kept.push({ c, bx });
  }
  return kept.map(({ c }) => ({
    lat: c.lat, lng: c.lng, code: selected || null, place: true, hot: false, kind: c.kind,
    text: plain(c.text).toUpperCase(),
    count: c.count,
    size: c.size,
    dot: c.kind === 'quiet' ? 0.001 : Math.max(0.05, c.size * (c.kind === 'division' ? 0.36 : 0.3)),
    title: c.title
  }));
}

/**
 * Returns `items` with each one swapped for the object handed out last time under the
 * same key, so globe.gl sees unchanged items as the same objects and leaves them alone.
 */
function stableList(cache, items, keyOf) {
  const next = new Map();
  const out = items.map((it) => {
    const k = keyOf(it);
    const prev = cache.get(k);
    const keep = prev && !next.has(k) ? prev : it;
    next.set(k, keep);
    return keep;
  });
  cache.clear();
  next.forEach((v, k) => cache.set(k, v));
  return out;
}

/** Rough width of a country in degrees, from the area of its main landmass. */
function countrySpan(label) {
  return label ? Math.max(2, (Math.sqrt(label.area) * 180) / Math.PI) : 20;
}

/** Labels for all countries; the most-hit countries get bigger, brighter labels. */
function countryLabels(byCcn3, hotList, hide = null) {
  const hot = new Set(hotList.map((c) => c.code));
  return COUNTRY_LABELS.filter((l) => !hide || byCcn3.get(l.ccn3)?.code !== hide).map((l) => {
    const c = byCcn3.get(l.ccn3);
    const isHot = Boolean(c && hot.has(c.code));
    // Small countries get small text so neighbours stay readable.
    const size = isHot ? 0.95 : Math.max(0.32, Math.min(0.75, 0.32 + Math.sqrt(l.area) * 2.2));
    return { ...l, code: c?.code || null, text: plain(c?.name || shortName(l.atlasName)).toUpperCase(), size, hot: isHot };
  });
}

/**
 * Mesh colour for a country's 30-day victim count: blue when quiet, shading
 * through violet to hot red only for the most-hit countries (log scale).
 */
function heat(victims, max) {
  if (!victims) return MESH_IDLE;
  const t = Math.pow(Math.min(1, Math.log1p(victims) / Math.log1p(Math.max(max, 1))), 1.6);
  const r = Math.round(90 + 165 * t);
  const g = Math.round(150 - 100 * t);
  const b = Math.round(255 - 175 * t);
  return `rgba(${r}, ${g}, ${b}, ${(0.5 + 0.5 * t).toFixed(2)})`;
}

/**
 * Interactive 3D threat globe.
 *   countries: [{ code, ccn3, name, lat, lng, victims30d, ... }]
 *   arcs:      [{ type: 'ransomware' | 'web' | 'ddos', startLat, startLng, endLat, endLng, ... }]
 *   outages:   [{ lat, lng, mobile, ongoing, network, description }] Internet / mobile network disruptions
 *   pulses:    [{ lat, lng, id }] locations of brand-new events (ring bursts)
 *   highlight: Set of country codes to emphasise (group / sector focus), or null
 *   layers:    { ransomware, web, ddos, outages, spikes, labels } visibility
 *   spin, speed: slow auto-rotation on/off and its speed
 *   controlRef: receives { zoom(factor), reset() }
 */
const HOME_VIEW = { lat: 25, lng: -30, altitude: 1.9 };

export default function ThreatGlobe({
  countries, arcs, outages = [], pulses, selected, onSelect, onOutage, focus = null, divisions = null,
  highlight = null, layers = { ransomware: true, web: true, ddos: true, outages: true, spikes: true, labels: true }, spin = true, speed = 0.3, controlRef, onContextLost
}) {
  const mountRef = useRef(null);
  // globe.gl matches data to 3D objects by identity: handing it fresh objects on every
  // refresh rebuilds every text label and spike, which stalls the spin. Unchanged items
  // keep their previous object so only real changes are rebuilt.
  const reuse = useRef({ labels: new Map(), points: new Map() });
  const globeRef = useRef(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const onOutageRef = useRef(onOutage);
  onOutageRef.current = onOutage;

  const spinRef = useRef({ spin, speed, selected });
  spinRef.current = { spin, speed, selected };
  const onLostRef = useRef(onContextLost);
  onLostRef.current = onContextLost;
  // Rebuilding the country mesh is the most expensive step, so only do it when the numbers change,
  // not on every 30-second refresh that returns the same data.
  const meshSig = countries.map((c) => `${c.ccn3}:${c.victims30d}:${c.victims7d}:${c.c2Online}`).join('|');
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const byCcn3 = useMemo(() => new Map(countries.filter((c) => c.ccn3).map((c) => [c.ccn3, c])), [meshSig]);
  // Country code -> its label point and area (for zoom and label sizing).
  const labelByCode = useMemo(() => {
    const m = new Map();
    for (const l of COUNTRY_LABELS) { const c = byCcn3.get(l.ccn3); if (c) m.set(c.code, l); }
    return m;
  }, [byCcn3]);
  const selectedSpan = selected ? countrySpan(labelByCode.get(selected)) : 40;
  const maxVictims = useMemo(() => countries.reduce((m, c) => Math.max(m, c.victims30d), 0), [countries]);

  // Create the globe once.
  useEffect(() => {
    const el = mountRef.current;
    const globe = Globe({ animateIn: true })(el)
      .backgroundColor('rgba(0,0,0,0)')
      .globeImageUrl('/textures/earth-night.jpg')
      .bumpImageUrl('/textures/earth-topology.png')
      .showGlobe(true)
      .showAtmosphere(true)
      .atmosphereColor('#3a8dff')
      .atmosphereAltitude(0.22)
      .hexPolygonResolution(3)
      .hexPolygonMargin(0.45)
      .hexPolygonAltitude(0.006)
      .hexPolygonsTransitionDuration(600)
      .arcStroke((a) => (a.type === 'ransomware' ? 0.45 : 0.35 + Math.min(0.9, (a.share || 0) / 12)))
      .arcDashLength((a) => (ARC_DASH[a.type] || ARC_DASH.ransomware)[0])
      .arcDashGap((a) => (ARC_DASH[a.type] || ARC_DASH.ransomware)[1])
      .arcDashInitialGap(() => Math.random() * 2)
      .arcDashAnimateTime((a) => (REDUCED_MOTION ? 0 : a.type === 'ddos' ? 1600 : a.type === 'web' ? 2100 : 2600))
      .arcAltitudeAutoScale(0.45)
      .arcsTransitionDuration(0)
      .ringColor(() => (t) => `rgba(255, 70, 90, ${1 - t})`)
      .ringMaxRadius(5)
      .ringPropagationSpeed(2.2)
      .ringRepeatPeriod(1400)
      .labelSize(1.25)
      .labelDotRadius(0.45)
      .labelColor(() => 'rgba(240, 248, 255, 0.95)')
      .labelResolution(3)
      .labelAltitude(0.03)
      .labelIncludeDot(true)
      .pointAltitude((d) => d.alt)
      .pointRadius(0.32)
      .pointColor(() => '#ff3b4e')
      .pointsTransitionDuration(600)
      .htmlAltitude(0.015)
      .htmlTransitionDuration(0);

    // Real night-side Earth imagery, cooled slightly toward blue so the mesh reads on top.
    const material = globe.globeMaterial();
    material.color.set('#9fc4ff');
    material.emissive?.set?.('#06142e');
    material.shininess = 8;

    const controls = globe.controls();
    controls.autoRotate = !REDUCED_MOTION;
    controls.autoRotateSpeed = -0.3; // negative: the surface moves left to right
    controls.enableDamping = true;
    controls.minDistance = 130;
    controls.maxDistance = 700;
    let resume;
    let ramp;
    // Only dragging pauses the slow spin (not the mouse wheel or a page scroll over the
    // globe). It picks up 3 s after the user lets go and eases back to speed, so the globe
    // never sits frozen and then jumps (unless spin is off or a country is selected).
    const easeIn = () => {
      cancelAnimationFrame(ramp);
      const st = spinRef.current;
      if (!st.spin || st.selected) return;
      const target = -st.speed;
      const t0 = performance.now();
      controls.autoRotateSpeed = 0;
      controls.autoRotate = true;
      const step = (t) => {
        const k = Math.min(1, (t - t0) / 1500);
        controls.autoRotateSpeed = target * k * k * (3 - 2 * k);
        if (k < 1) ramp = requestAnimationFrame(step);
      };
      ramp = requestAnimationFrame(step);
    };
    const pause = () => {
      cancelAnimationFrame(ramp);
      controls.autoRotate = false;
      clearTimeout(resume);
    };
    const release = () => {
      clearTimeout(resume);
      if (!controls.autoRotate) resume = setTimeout(easeIn, 3_000);
    };
    el.addEventListener('pointerdown', pause);
    window.addEventListener('pointerup', release);
    globe.pointOfView(HOME_VIEW);

    // Cap the render resolution: a full 3x retina canvas costs a lot of GPU memory for no visible gain.
    const renderer = globe.renderer();
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    const canvas = renderer.domElement;
    // The globe region carries the description; the raw canvas is just pixels.
    canvas.setAttribute('aria-hidden', 'true');
    const onLost = (e) => { e.preventDefault(); onLostRef.current?.(); };
    canvas.addEventListener('webglcontextlost', onLost);
    // Stop drawing while the tab is hidden.
    const onVisibility = () => (document.hidden ? globe.pauseAnimation() : globe.resumeAnimation());
    document.addEventListener('visibilitychange', onVisibility);

    const resize = () => globe.width(el.clientWidth).height(el.clientHeight);
    const observer = new ResizeObserver(resize);
    observer.observe(el);
    resize();

    globeRef.current = globe;
    return () => {
      clearTimeout(resume);
      cancelAnimationFrame(ramp);
      el.removeEventListener('pointerdown', pause);
      window.removeEventListener('pointerup', release);
      observer.disconnect();
      canvas.removeEventListener('webglcontextlost', onLost);
      document.removeEventListener('visibilitychange', onVisibility);
      globe._destructor?.();
      // Free the GL context now rather than waiting for garbage collection.
      try { renderer.dispose(); renderer.forceContextLoss?.(); } catch { /* already gone */ }
      el.replaceChildren();
      globeRef.current = null;
    };
  }, []);

  // Country mesh coloured by activity; clicking selects a country.
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    globe
      .hexPolygonsData(COUNTRY_SHAPES)
      .hexPolygonColor((f) => {
        const c = byCcn3.get(f.id);
        if (selected && c && c.code === selected) return 'rgba(120, 200, 255, 0.34)';
        if (selected) return 'rgba(60, 120, 230, 0.12)';
        if (highlight) return c && highlight.has(c.code) ? '#ff3b4e' : 'rgba(70, 140, 255, 0.16)';
        return heat(c?.victims30d, maxVictims);
      })
      // Finer, tighter hexes for a small selected country so it isn't drawn in big blobs.
      .hexPolygonResolution((f) => (selected && byCcn3.get(f.id)?.code === selected && selectedSpan < 12 ? 4 : 3))
      .hexPolygonMargin((f) => (selected && byCcn3.get(f.id)?.code === selected ? 0.3 : 0.45))
      .hexPolygonLabel((f) => {
        const c = byCcn3.get(f.id);
        const name = esc(c?.name || f.properties.name);
        const where = (c?.places || []).slice(0, 4).map((p) => `${esc(p.label)} (${p.victims30d})`).join(', ');
        return c
          ? `<div class="globe-tip"><b>${name}</b><br/>${c.victims30d} ransomware victims (30d)<br/>${c.victims7d} in the last 7 days${where ? `<br/>Where: ${where}` : ''}${c.c2Online ? `<br/>${c.c2Online} botnet C2 online` : ''}</div>`
          : `<div class="globe-tip"><b>${name}</b><br/>No claims in the last 30 days</div>`;
      })
      .onHexPolygonClick((f) => {
        const c = byCcn3.get(f.id);
        if (c) onSelectRef.current?.(c.code);
      });
  }, [byCcn3, maxVictims, selected, selectedSpan, highlight]);

  // Hotspot spikes, labels for the most-hit countries, arcs and pulses.
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const hot = countries.filter((c) => c.victims30d > 0 && (!highlight || highlight.has(c.code)));
    const spikes = spikePoints(hot);
    const maxSpike = spikes.reduce((m, p) => Math.max(m, p.victims), 1);
    globe
      // Zoomed in on a small country, spikes shrink with it so they don't swamp the map.
      .pointsData(!layers.spikes ? [] : stableList(reuse.current.points, spikes.map((p) => {
        const local = selected && p.code === selected;
        const scale = local ? Math.max(0.15, Math.min(1, selectedSpan / 25)) : 1;
        const h = Math.log1p(p.victims) / Math.log1p(maxSpike);
        return { ...p, alt: (0.01 + 0.18 * h) * scale * (p.located || !local ? 1 : 0.6), r: (p.located ? 0.28 : 0.36) * Math.max(0.3, scale) };
      }), (p) => `${p.code}|${p.lat}|${p.lng}|${p.victims}|${p.located}|${p.alt.toFixed(4)}|${p.r.toFixed(4)}|${p.title}`))
      .pointColor((p) => (selected && p.code !== selected ? FADED : p.located ? '#ff3b4e' : selected ? 'rgba(255, 138, 92, 0.55)' : '#ff8a5c'))
      .pointRadius((p) => p.r)
      .pointLabel((p) => `<div class="globe-tip"><b>${esc(p.title)}</b><br/>${p.victims} ransomware victim${p.victims === 1 ? '' : 's'} (30d)${p.located ? '' : '<br/><i>The feed gives only the country</i>'}</div>`)
      .onPointClick((c) => onSelectRef.current?.(c.code))
      // Every country is named; the most-hit ones larger and brighter.
      // While a country's own places are named, its big name label (also in the banner) is left out.
      .labelsData(layers.labels ? (() => {
        const places = placeLabels(hot, selected, labelByCode, divisions);
        const cap = Math.max(0.3, selectedSpan * 0.05);
        const names = countryLabels(byCcn3, hot.slice(0, 12), selected && places.length ? selected : null)
          .map((l) => (selected && l.code !== selected ? { ...l, size: Math.min(l.size, cap) } : l));
        return stableList(reuse.current.labels, [...names, ...places], (l) => `${l.kind || ''}|${l.code}|${l.text}|${l.lat}|${l.lng}|${l.size}|${l.dot ?? ''}|${l.hot}|${l.place}|${l.title || ''}`);
      })() : [])
      .labelLat((l) => l.lat)
      .labelLng((l) => l.lng)
      .labelText((l) => l.text)
      .labelSize((l) => l.size)
      .labelDotRadius((l) => (l.hot ? 0.45 : l.place ? l.dot : 0.12))
      .labelLabel((l) => (l.place ? `<div class="globe-tip"><b>${esc(l.title)}</b>${l.count ? `<br/>${esc(l.count)} ransomware victim${l.count === 1 ? '' : 's'} (30d)` : ''}</div>` : ''))
      .labelColor((l) => (l.kind === 'division' ? '#ffe9a8' : l.kind === 'quiet' ? 'rgba(160, 210, 255, 0.55)' : l.place ? '#ffd27a' : selected && l.code !== selected ? 'rgba(150, 180, 230, 0.22)'
        : l.hot || l.code === selected ? 'rgba(240, 248, 255, 0.95)' : 'rgba(170, 205, 255, 0.62)'))
      .onLabelClick((l) => l.code && onSelectRef.current?.(l.code))
      // Only real attacks are drawn: every arc comes from a feed record, none are decorative.
      .arcsData(arcs.filter((a) => ARC_COLORS[a.type || 'ransomware'] && layers[a.type || 'ransomware'] !== false))
      // With a country selected, only arcs to or from it keep their colour.
      // With a country selected every arc is blurred back: its own stay faintly coloured and thin,
      // the rest almost vanish, so arcs no longer pile up over the country's place names.
      .arcColor((a) => (!selected ? ARC_COLORS[a.type] || ARC_COLORS.ransomware
        : a.from === selected || a.to === selected ? SOFT_ARC[a.type] || SOFT_ARC.ransomware : FADED_ARC))
      .arcStroke((a) => {
        const base = a.type === 'ransomware' ? 0.45 : 0.35 + Math.min(0.9, (a.share || 0) / 12);
        return selected ? Math.min(base, 0.18 + selectedSpan * 0.012) : base;
      })
      .arcLabel(arcTip);
  }, [countries, byCcn3, labelByCode, selectedSpan, divisions, arcs, maxVictims, highlight, layers, selected]);

  // Outage markers (mobile networks in green, others in amber). Rebuilt only when the list changes.
  const outageSig = outages.map((o) => `${o.id}:${o.ongoing}`).join('|');
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const shown = layers.outages === false ? [] : outages.filter((o) => o.lat != null && o.lng != null);
    globe
      .htmlElementsData(shown)
      .htmlLat((o) => o.lat)
      .htmlLng((o) => o.lng)
      .htmlElement((o) => {
        const el = outageMarker(o, (x) => onOutageRef.current?.(x));
        if (selected && o.country !== selected) el.classList.add('is-faded');
        return el;
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [outageSig, layers.outages, selected]);

  // Slow spin: on unless switched off or a country is being inspected.
  useEffect(() => {
    const controls = globeRef.current?.controls();
    if (!controls) return;
    controls.autoRotateSpeed = -speed;
    controls.autoRotate = spin && !selected;
  }, [spin, speed, selected]);

  useImperativeHandle(controlRef, () => ({
    zoom(factor) {
      const g = globeRef.current;
      if (!g) return;
      const pov = g.pointOfView();
      g.pointOfView({ ...pov, altitude: Math.min(4.5, Math.max(0.35, pov.altitude * factor)) }, 500);
    },
    reset() {
      globeRef.current?.pointOfView(HOME_VIEW, 1000);
    }
  }), []);

  useEffect(() => {
    globeRef.current?.ringsData(REDUCED_MOTION ? [] : pulses);
  }, [pulses]);

  // The selected country's real internal borders (states, provinces, nations), from Natural Earth.
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const lines = selected && divisions?.country === selected ? divisions.borders : [];
    globe
      .pathsData(lines)
      .pathPoints((l) => l)
      .pathPointLat((p) => p[0])
      .pathPointLng((p) => p[1])
      .pathPointAlt(0.0075)
      .pathColor(() => 'rgba(150, 215, 255, 0.75)')
      .pathStroke(null)
      .pathTransitionDuration(0);
  }, [selected, divisions]);

  // Fly to a selected country, or to the exact place picked (a state or city).
  // Only when the selection changes, not on every data refresh.
  const countriesRef = useRef(countries);
  countriesRef.current = countries;
  useEffect(() => {
    if (!globeRef.current) return;
    if (focus && focus.country === selected) {
      globeRef.current.pointOfView({ lat: focus.lat, lng: focus.lng, altitude: 0.75 }, 1200);
      return;
    }
    const c = countriesRef.current.find((x) => x.code === selected);
    // Zoom to fit the country: close in on small ones, stay wide for large ones.
    const span = countrySpan(labelByCode.get(selected));
    const label = labelByCode.get(selected);
    if (c) globeRef.current.pointOfView({ lat: label?.lat ?? c.lat, lng: label?.lng ?? c.lng, altitude: Math.max(0.35, Math.min(1.5, span / 28)) }, 1200);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, focus]);

  return <div ref={mountRef} className="threat-globe" />;
}
