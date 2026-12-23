const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const near = require(path.join(__dirname, '..', '..', 'static', 'js', 'near.js'));

const here = { lat: 45.5152, lng: -122.6784 };   // downtown Portland
const places = [
  { id: 1, name: 'Far rated', lat: 47.6062, lng: -122.3321, rating: 5, gluten_free: 'dedicated' },
  { id: 2, name: 'Near rated', lat: 45.5200, lng: -122.6800, rating: 4, gluten_free: 'options' },
  { id: 3, name: 'Nearest unrated', lat: 45.5153, lng: -122.6785, rating: null, gluten_free: '' },
  { id: 4, name: 'Mid limited', lat: 45.53, lng: -122.70, rating: 3, gluten_free: 'limited' },
  { id: 5, name: 'No coords', lat: null, lng: null, rating: 5, gluten_free: 'dedicated' },
];

test('distance is right (Portland to Seattle ~234 km)', () => {
  const d = near.distanceKm(45.5152, -122.6784, 47.6062, -122.3321);
  assert.ok(d > 230 && d < 238, d);
});

test('nearest rated first, unrated and coordless skipped', () => {
  const r = near.nearest(places, here.lat, here.lng);
  assert.deepStrictEqual(r.map((p) => p.id), [2, 4, 1]);
  assert.ok(r[0].km < 1);
});

test('can include unrated places', () => {
  const r = near.nearest(places, here.lat, here.lng, { includeUnrated: true });
  assert.strictEqual(r[0].id, 3);
});

test('gluten-free filter: options or better', () => {
  assert.deepStrictEqual(near.nearest(places, here.lat, here.lng, { gf: 'options' }).map((p) => p.id), [2, 1]);
});

test('gluten-free filter: dedicated only', () => {
  assert.deepStrictEqual(near.nearest(places, here.lat, here.lng, { gf: 'dedicated' }).map((p) => p.id), [1]);
});

test('limit and max distance', () => {
  assert.strictEqual(near.nearest(places, here.lat, here.lng, { limit: 1 }).length, 1);
  assert.deepStrictEqual(near.nearest(places, here.lat, here.lng, { maxKm: 50 }).map((p) => p.id), [2, 4]);
});

test('does not change the input', () => {
  const copy = JSON.stringify(places);
  near.nearest(places, here.lat, here.lng);
  assert.strictEqual(JSON.stringify(places), copy);
});

test('distance formatting by locale', () => {
  assert.strictEqual(near.formatDistance(0.5, 'de-DE'), '500 m');
  assert.strictEqual(near.formatDistance(3.24, 'fr'), '3.2 km');
  assert.strictEqual(near.formatDistance(42.4, 'en-AU'), '42 km');
  assert.strictEqual(near.formatDistance(1.609344, 'en-US'), '1.0 mi');
  assert.strictEqual(near.formatDistance(0.05, 'en-US'), '160 ft');
  assert.strictEqual(near.formatDistance(40, 'en-GB'), '25 mi');
});
