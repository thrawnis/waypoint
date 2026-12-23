const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const push = require(path.join(__dirname, '..', '..', 'static', 'js', 'push.js'));

const full = { PushManager: function () {}, Notification: { permission: 'default' }, matchMedia: () => ({ matches: false }) };
const iphone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Version/17.4 Mobile/15E148 Safari/604.1';

test('desktop browser with push support is ready', () => {
  assert.strictEqual(push.support({ window: full, navigator: { serviceWorker: {}, userAgent: 'Chrome' } }), 'ready');
});

test('iPhone Safari must use the home-screen app', () => {
  assert.strictEqual(push.support({ window: full, navigator: { serviceWorker: {}, userAgent: iphone } }), 'needs-home-screen');
});

test('iPhone home-screen app is ready', () => {
  assert.strictEqual(push.support({ window: full, navigator: { serviceWorker: {}, userAgent: iphone, standalone: true } }), 'ready');
});

test('iPad that reports as a Mac is treated as iOS', () => {
  assert.strictEqual(push.support({ window: full, navigator: { serviceWorker: {}, userAgent: 'Macintosh', platform: 'MacIntel', maxTouchPoints: 5 } }), 'needs-home-screen');
});

test('no push support', () => {
  assert.strictEqual(push.support({ window: {}, navigator: { userAgent: 'Old' } }), 'unsupported');
});

test('blocked by the user', () => {
  const w = { ...full, Notification: { permission: 'denied' } };
  assert.strictEqual(push.support({ window: w, navigator: { serviceWorker: {}, userAgent: 'Chrome' } }), 'denied');
});

test('application server key decodes to 65 raw bytes', () => {
  const key = 'BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8';
  const bytes = push.keyToBytes(key);
  assert.strictEqual(bytes.length, 65);
  assert.strictEqual(bytes[0], 4);
});
