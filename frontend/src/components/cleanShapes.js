/**
 * Drops degenerate polygons (rings with fewer than 3 distinct points) from
 * GeoJSON country features. world-atlas includes a zero-area sliver for North
 * Korea that makes h3's polygon fill (used for the hex mesh) throw.
 */
export function cleanShapes(features) {
  const distinct = (ring) => new Set(ring.map((p) => `${p[0]},${p[1]}`)).size;
  const usable = (poly) => Array.isArray(poly) && poly[0] && distinct(poly[0]) >= 3;
  return features.flatMap((f) => {
    const g = f.geometry;
    if (!g) return [];
    if (g.type === 'Polygon') return usable(g.coordinates) ? [f] : [];
    if (g.type === 'MultiPolygon') {
      const polys = g.coordinates.filter(usable);
      return polys.length ? [{ ...f, geometry: { type: 'MultiPolygon', coordinates: polys } }] : [];
    }
    return [f];
  });
}
