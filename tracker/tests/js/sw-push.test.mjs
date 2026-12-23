// Service worker push handlers, against the rendered /sw.js (SW_PATH).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const SW_PATH = process.env.SW_PATH;
const ORIGIN = 'https://waypoint.example';

function loadWorker({ windows = [] } = {}) {
  const listeners = {};
  const shown = [];
  const opened = [];
  const self = {
    location: new URL(ORIGIN + '/sw.js'),
    addEventListener: (type, fn) => { listeners[type] = fn; },
    skipWaiting: async () => {},
    registration: { showNotification: async (title, opts) => { shown.push({ title, ...opts }); } },
    clients: {
      claim: async () => {},
      matchAll: async () => windows,
      openWindow: async (url) => { opened.push(url); },
    },
  };
  const ctx = vm.createContext({ self, caches: {}, fetch: async () => {}, Response, Headers, URL, Promise });
  vm.runInContext(fs.readFileSync(SW_PATH, 'utf8'), ctx);
  async function fire(type, event) {
    let p;
    listeners[type]({ ...event, waitUntil: (x) => { p = x; } });
    await p;
  }
  return { fire, shown, opened };
}

const data = (obj) => ({ json: () => obj });

test('push shows the generic notification it was sent', { skip: !SW_PATH }, async () => {
  const w = loadWorker();
  await w.fire('push', { data: data({ title: 'Waypoint', body: 'Someone asked to join one of your groups.', url: '/groups/3/', tag: 'join_request' }) });
  assert.equal(w.shown.length, 1);
  assert.equal(w.shown[0].title, 'Waypoint');
  assert.equal(w.shown[0].body, 'Someone asked to join one of your groups.');
  assert.equal(w.shown[0].tag, 'join_request');
  assert.equal(w.shown[0].data.url, ORIGIN + '/groups/3/');
});

test('a push without readable data still shows something', { skip: !SW_PATH }, async () => {
  const w = loadWorker();
  await w.fire('push', { data: { json: () => { throw new Error('bad'); } } });
  assert.equal(w.shown.length, 1);
  assert.equal(w.shown[0].title, 'Waypoint');
});

test('links to other sites are replaced with the home page', { skip: !SW_PATH }, async () => {
  const w = loadWorker();
  await w.fire('push', { data: data({ body: 'x', url: 'https://evil.example/phish' }) });
  assert.equal(w.shown[0].data.url, ORIGIN + '/');
  await w.fire('push', { data: data({ body: 'x', url: 'javascript:alert(1)' }) });
  assert.equal(w.shown[1].data.url, ORIGIN + '/');
});

test('tapping opens the page when the app is closed', { skip: !SW_PATH }, async () => {
  const w = loadWorker();
  let closed = false;
  await w.fire('notificationclick', { notification: { close: () => { closed = true; }, data: { url: ORIGIN + '/reviews/for-me/' } } });
  assert.ok(closed);
  assert.deepEqual(w.opened, [ORIGIN + '/reviews/for-me/']);
});

test('tapping reuses an open window', { skip: !SW_PATH }, async () => {
  const nav = [];
  let focused = false;
  const win = { url: ORIGIN + '/', focus: async () => { focused = true; }, navigate: async (u) => { nav.push(u); } };
  const w = loadWorker({ windows: [win] });
  await w.fire('notificationclick', { notification: { close() {}, data: { url: ORIGIN + '/groups/3/' } } });
  assert.ok(focused);
  assert.deepEqual(nav, [ORIGIN + '/groups/3/']);
  assert.deepEqual(w.opened, []);
});
