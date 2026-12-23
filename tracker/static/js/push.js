/* Push notification opt-in for this device (Account security page).
   Subscribing must start from a tap: browsers (iOS especially) refuse to ask
   for permission otherwise. Pure helpers are exported for node tests. */
(function (root) {
  'use strict';

  function isIOS(nav) {
    nav = nav || {};
    return /iPad|iPhone|iPod/.test(nav.userAgent || '') ||
      (nav.platform === 'MacIntel' && nav.maxTouchPoints > 1);
  }

  /* What this browser can do: 'unsupported' | 'needs-home-screen' | 'denied' | 'ready' */
  function support(env) {
    var w = env.window || {};
    var nav = env.navigator || {};
    var standalone = !!(nav.standalone || (w.matchMedia && w.matchMedia('(display-mode: standalone)').matches));
    if (isIOS(nav) && !standalone) return 'needs-home-screen';   // iOS: only from the home-screen app
    if (!('serviceWorker' in nav) || !w.PushManager || !w.Notification) return 'unsupported';
    if (w.Notification.permission === 'denied') return 'denied';
    return 'ready';
  }

  function keyToBytes(b64url) {
    var pad = '='.repeat((4 - (b64url.length % 4)) % 4);
    var b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
    var raw = (typeof atob === 'function' ? atob(b64) : Buffer.from(b64, 'base64').toString('binary'));
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function post(url, body, csrf) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(body || {}),
    }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { j.status = r.status; return j; }); });
  }

  function init(cfg) {
    var box = document.getElementById('push-box');
    if (!box) return;
    var status = box.querySelector('[data-push-status]');
    var onBtn = box.querySelector('[data-push-on]');
    var offBtn = box.querySelector('[data-push-off]');
    var testBtn = box.querySelector('[data-push-test]');
    function show(text, state) {
      status.textContent = text;
      onBtn.hidden = state !== 'off';
      offBtn.hidden = testBtn.hidden = state !== 'on';
    }
    var s = support({ window: window, navigator: navigator });
    if (s === 'needs-home-screen') return show('On iPhone and iPad, add Waypoint to your Home Screen (Share → Add to Home Screen), open it from there, then come back here.', 'none');
    if (s === 'unsupported') return show("This browser doesn't support notifications.", 'none');
    if (s === 'denied') return show('Notifications are blocked for Waypoint. Allow them in your browser or phone settings, then reload.', 'none');

    navigator.serviceWorker.ready.then(function (reg) {
      return reg.pushManager.getSubscription().then(function (sub) {
        show(sub ? 'On for this device.' : 'Off for this device.', sub ? 'on' : 'off');

        onBtn.addEventListener('click', function () {
          onBtn.disabled = true;
          Notification.requestPermission().then(function (perm) {
            if (perm !== 'granted') throw new Error(perm === 'denied' ? 'blocked' : 'dismissed');
            return reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyToBytes(cfg.publicKey) });
          }).then(function (newSub) {
            return post(cfg.subscribeUrl, newSub.toJSON(), cfg.csrf).then(function (res) {
              if (!res.ok) { newSub.unsubscribe(); throw new Error(res.error || 'server'); }
              sub = newSub;
              show('On for this device.', 'on');
            });
          }).catch(function (e) {
            show(e.message === 'blocked' ? 'Notifications are blocked for Waypoint. Allow them in settings, then reload.'
              : e.message === 'dismissed' ? 'Off for this device.' : "Couldn't turn on notifications (" + e.message + ').', 'off');
          }).then(function () { onBtn.disabled = false; });
        });

        offBtn.addEventListener('click', function () {
          if (!sub) return show('Off for this device.', 'off');
          var endpoint = sub.endpoint;
          sub.unsubscribe().catch(function () {}).then(function () {
            return post(cfg.unsubscribeUrl, { endpoint: endpoint }, cfg.csrf);
          }).then(function () { sub = null; show('Off for this device.', 'off'); });
        });

        testBtn.addEventListener('click', function () {
          testBtn.disabled = true;
          post(cfg.testUrl, {}, cfg.csrf).then(function (res) {
            status.textContent = res.ok ? 'Test sent. It should arrive in a few seconds.' : (res.error || "Couldn't send a test.");
          }).then(function () { testBtn.disabled = false; });
        });
      });
    });
  }

  var api = { support: support, keyToBytes: keyToBytes, isIOS: isIOS, init: init };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.WaypointPush = api;
})(this);
