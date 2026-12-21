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
  el.setAttribute('aria-label', el.title);
  el.addEventListener('click', (ev) => { ev.stopPropagation(); onPick?.(o); });
  return el;
}

const shortName = (n) => n
  .replace(/^United States of America$/, 'United States')
  .replace(/^Dem\. Rep\. Congo$/, 'DR Congo')
  .replace(/^Bosnia and Herz\.$/, 'Bosnia & Herz.');

/** Labels for all countries; the most-hit countries get bigger, brighter labels. */
function countryLabels(byCcn3, hotList) {
  const hot = new Set(hotList.map((c) => c.code));
  return COUNTRY_LABELS.map((l) => {
    const c = byCcn3.get(l.ccn3);
    const isHot = Boolean(c && hot.has(c.code));
    // Small countries get small text so neighbours stay readable.
    const size = isHot ? 0.95 : Math.max(0.32, Math.min(0.75, 0.32 + Math.sqrt(l.area) * 2.2));
    return { ...l, code: c?.code || null, text: (c?.name || shortName(l.atlasName)).toUpperCase(), size, hot: isHot };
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
  countries, arcs, outages = [], pulses, selected, onSelect, onOutage, focus = null,
  highlight = null, layers = { ransomware: true, web: true, ddos: true, outages: true, spikes: true, labels: true }, spin = true, speed = 0.3, controlRef, onContextLost
}) {
  const mountRef = useRef(null);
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
      .arcDashLength(0.35)
      .arcDashGap(1.4)
      .arcDashInitialGap(() => Math.random() * 2)
      .arcDashAnimateTime((a) => (a.type === 'ddos' ? 1600 : a.type === 'web' ? 2100 : 2600))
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
    controls.autoRotate = true;
    controls.autoRotateSpeed = -0.3; // negative: the surface moves left to right
    controls.enableDamping = true;
    controls.minDistance = 130;
    controls.maxDistance = 700;
    let resume;
    // Dragging pauses the slow spin; it picks up again 8 s after the user lets go
    // (unless spin is switched off or a country report is open).
    const pause = () => {
      controls.autoRotate = false;
      clearTimeout(resume);
      resume = setTimeout(() => {
        const st = spinRef.current;
        controls.autoRotate = st.spin && !st.selected;
      }, 8_000);
    };
    controls.addEventListener('start', pause);
    globe.pointOfView(HOME_VIEW);

    // Cap the render resolution: a full 3x retina canvas costs a lot of GPU memory for no visible gain.
    const renderer = globe.renderer();
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    const canvas = renderer.domElement;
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
      observer.disconnect();
      canvas.removeEventListener('webglcontextlost', onLost);
      document.removeEventListener('visibilitychange', onVisibility);
      controls.removeEventListener('start', pause);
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
        if (selected && c && c.code === selected) return '#ffe066';
        if (highlight) return c && highlight.has(c.code) ? '#ff3b4e' : 'rgba(70, 140, 255, 0.16)';
        return heat(c?.victims30d, maxVictims);
      })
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
  }, [byCcn3, maxVictims, selected, highlight]);

  // Hotspot spikes, labels for the most-hit countries, arcs and pulses.
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const hot = countries.filter((c) => c.victims30d > 0 && (!highlight || highlight.has(c.code)));
    const spikes = spikePoints(hot);
    const maxSpike = spikes.reduce((m, p) => Math.max(m, p.victims), 1);
    globe
      .pointsData(!layers.spikes ? [] : spikes.map((p) => ({ ...p, alt: 0.01 + 0.18 * (Math.log1p(p.victims) / Math.log1p(maxSpike)) })))
      .pointColor((p) => (p.located ? '#ff3b4e' : '#ff8a5c'))
      .pointRadius((p) => (p.located ? 0.28 : 0.36))
      .pointLabel((p) => `<div class="globe-tip"><b>${esc(p.title)}</b><br/>${p.victims} ransomware victim${p.victims === 1 ? '' : 's'} (30d)${p.located ? '' : '<br/><i>The feed gives only the country</i>'}</div>`)
      .onPointClick((c) => onSelectRef.current?.(c.code))
      // Every country is named; the most-hit ones larger and brighter.
      .labelsData(layers.labels ? countryLabels(byCcn3, hot.slice(0, 12)) : [])
      .labelLat((l) => l.lat)
      .labelLng((l) => l.lng)
      .labelText((l) => l.text)
      .labelSize((l) => l.size)
      .labelDotRadius((l) => (l.hot ? 0.45 : 0.12))
      .labelColor((l) => (l.hot ? 'rgba(240, 248, 255, 0.95)' : 'rgba(170, 205, 255, 0.62)'))
      .onLabelClick((l) => l.code && onSelectRef.current?.(l.code))
      // Only real attacks are drawn: every arc comes from a feed record, none are decorative.
      .arcsData(arcs.filter((a) => ARC_COLORS[a.type || 'ransomware'] && layers[a.type || 'ransomware'] !== false))
      .arcColor((a) => ARC_COLORS[a.type] || ARC_COLORS.ransomware)
      .arcLabel(arcTip);
  }, [countries, byCcn3, arcs, maxVictims, highlight, layers]);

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
      .htmlElement((o) => outageMarker(o, (x) => onOutageRef.current?.(x)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [outageSig, layers.outages]);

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
    globeRef.current?.ringsData(pulses);
  }, [pulses]);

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
    if (c) globeRef.current.pointOfView({ lat: c.lat, lng: c.lng, altitude: 1.35 }, 1200);
  }, [selected, focus]);

  return <div ref={mountRef} className="threat-globe" />;
}
