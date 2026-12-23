/*
 * Waypoint service worker. Served from /sw.js (not /static/) so its scope is
 * the whole site, with Cache-Control: no-cache so a deploy's new worker is
 * picked up on the next launch.
 *
 * What it caches — and, more importantly, what it never caches:
 *   - ONLY same-origin files under the static prefix ({{ static_prefix }}):
 *     icons, the manifest, CSS/JS. They're public, identical for everyone,
 *     and content-hashed by collectstatic, so cache-first is safe.
 *   - NEVER pages, API responses, uploaded photos ({{ media_prefix }}), or
 *     anything else: those are per-user or private and always go straight to
 *     the network. The fetch handler below doesn't even call respondWith()
 *     for them, so the browser handles them exactly as if there were no
 *     service worker.
 *   - When a page can't load because the server is unreachable, it shows the
 *     "Can't reach the server" screen, which is built into this file, so it
 *     needs no cache entry and contains no user data.
 *
 * Updates: every deploy changes VERSION, so the browser installs the new
 * worker, which takes over at once and deletes the old caches. Pages are
 * never cached, so the next page load is always the new version — an old
 * shell can't get stuck. Open pages are never reloaded automatically; they
 * show an "Update available" notice instead (see static/js/pwa.js).
 */
const VERSION = {{ version_json|safe }};
const CACHE = 'waypoint-static-' + VERSION;
const STATIC_PREFIX = {{ static_prefix_json|safe }};
const PRECACHE = {{ precache_json|safe }};
const OFFLINE_HTML = {{ offline_html_json|safe }};

// The single rule for what may be stored. Everything else is network-only.
function isCacheable(request) {
  if (request.method !== 'GET') return false;
  if (request.headers.has('range')) return false;
  const url = new URL(request.url);
  return url.origin === self.location.origin && url.pathname.startsWith(STATIC_PREFIX);
}

function offlineResponse() {
  return new Response(OFFLINE_HTML, {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      // A missing icon must not stop the worker installing (the offline
      // screen is built in, so nothing here is essential).
      .then((c) => Promise.all(PRECACHE.map((u) => c.add(u).catch(() => {}))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;

  // Pages: always from the network (they hold private, per-user data), with
  // the built-in offline screen only when the network request itself fails.
  // Server responses (errors, redirects to sign-in) are passed through as-is.
  if (req.mode === 'navigate') {
    event.respondWith(fetch(req).catch(offlineResponse));
    return;
  }

  // Not a static file: no respondWith(), so it goes to the network untouched
  // and nothing about it is ever stored.
  if (!isCacheable(req)) return;

  event.respondWith(
    caches.open(CACHE).then((cache) => cache.match(req).then((hit) => hit || fetch(req).then((resp) => {
      if (resp.ok && resp.type === 'basic') cache.put(req, resp.clone());
      return resp;
    })))
  );
});

// ── Push notifications ───────────────────────────────────────────────────────
// The server sends only generic text (no names, places or reviews) and a
// same-site link. Each push must show a notification (Safari requires it).
function safeUrl(url) {
  try {
    const u = new URL(url || '/', self.location.origin);
    return u.origin === self.location.origin ? u.href : self.location.origin + '/';
  } catch (e) {
    return self.location.origin + '/';
  }
}

self.addEventListener('push', (event) => {
  let msg = {};
  try { msg = event.data ? event.data.json() : {}; } catch (e) { msg = {}; }
  const title = typeof msg.title === 'string' && msg.title ? msg.title.slice(0, 60) : 'Waypoint';
  const body = typeof msg.body === 'string' ? msg.body.slice(0, 200) : 'You have something new in Waypoint.';
  event.waitUntil(self.registration.showNotification(title, {
    body,
    tag: typeof msg.tag === 'string' ? msg.tag : undefined,
    icon: STATIC_PREFIX + 'icons/icon-192.png',
    badge: STATIC_PREFIX + 'icons/icon-192.png',
    data: { url: safeUrl(msg.url) },
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = safeUrl(event.notification.data && event.notification.data.url);
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of all) {
      if (new URL(client.url).origin === self.location.origin && 'focus' in client) {
        await client.focus();
        if ('navigate' in client) return client.navigate(url);
        return undefined;
      }
    }
    return self.clients.openWindow(url);
  })());
});
