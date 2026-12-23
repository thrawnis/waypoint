/* "Places near me": pure helpers, run in the browser so the device's
   location never leaves it. Exported for node tests. */
(function (root) {
  'use strict';

  var GF_RANK = { dedicated: 3, options: 2, limited: 1, none: 0, '': -1 };

  function distanceKm(lat1, lng1, lat2, lng2) {
    var R = 6371.0088;
    var toRad = Math.PI / 180;
    var dLat = (lat2 - lat1) * toRad;
    var dLng = (lng2 - lng1) * toRad;
    var a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(lat1 * toRad) * Math.cos(lat2 * toRad) * Math.sin(dLng / 2) * Math.sin(dLng / 2);
    return 2 * R * Math.asin(Math.min(1, Math.sqrt(a)));
  }

  /* places: [{lat, lng, rating, gluten_free, ...}]
     opts: {gf: '' | 'options' | 'dedicated', includeUnrated: bool, limit: n, maxKm: n} */
  function nearest(places, lat, lng, opts) {
    opts = opts || {};
    var minGf = opts.gf ? GF_RANK[opts.gf] : null;
    var out = [];
    for (var i = 0; i < places.length; i++) {
      var p = places[i];
      if (typeof p.lat !== 'number' || typeof p.lng !== 'number') continue;
      if (!opts.includeUnrated && !p.rating) continue;
      if (minGf !== null && (GF_RANK[p.gluten_free || ''] || -1) < minGf) continue;
      var d = distanceKm(lat, lng, p.lat, p.lng);
      if (opts.maxKm && d > opts.maxKm) continue;
      out.push(Object.assign({}, p, { km: d }));
    }
    out.sort(function (a, b) { return a.km - b.km || (b.rating || 0) - (a.rating || 0); });
    return out.slice(0, opts.limit || 25);
  }

  function usesMiles(locale) {
    return /^en-(US|GB|LR|MM)$/i.test(locale || '');
  }

  function formatDistance(km, locale) {
    if (usesMiles(locale)) {
      var mi = km / 1.609344;
      if (mi < 0.1) return Math.round(mi * 5280 / 10) * 10 + ' ft';
      return (mi < 10 ? mi.toFixed(1) : Math.round(mi)) + ' mi';
    }
    if (km < 1) return Math.round(km * 1000 / 10) * 10 + ' m';
    return (km < 10 ? km.toFixed(1) : Math.round(km)) + ' km';
  }

  var api = { distanceKm: distanceKm, nearest: nearest, formatDistance: formatDistance, usesMiles: usesMiles };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.WaypointNear = api;
})(this);
