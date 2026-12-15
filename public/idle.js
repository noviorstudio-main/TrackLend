/* TrackLend auto-lock: logs you out after 10 minutes without activity.
   Loaded by the app, billing and admin pages. While you are active it pings the
   server once a minute so the server-side idle limit (11 min) never ends a session
   you are still using. */
(function () {
  var IDLE_MS = 10 * 60 * 1000;   // lock after this long with no activity
  var PING_MS = 60 * 1000;        // keep-alive while active (server limit is 11 min, see IDLE_MS in server.js)
  var CHECK_MS = 15 * 1000;
  var KEY = 'tracklend-last-active';   // shared between tabs so a busy tab keeps the others awake
  var last = Date.now(), lastPing = last, lastWrite = 0, locking = false;

  function stored() { try { return parseInt(localStorage.getItem(KEY) || '0', 10) || 0; } catch (e) { return 0; } }
  function write(t) { try { localStorage.setItem(KEY, String(t)); } catch (e) {} }
  function lastActive() { return Math.max(last, stored()); }

  function lock() {
    if (locking) return;
    locking = true;
    try { localStorage.removeItem(KEY); } catch (e) {}
    var go = function () { location.replace('/login?locked=1'); };
    try { fetch('/api/logout', { method: 'POST', credentials: 'same-origin', keepalive: true }).then(go, go); } catch (e) { go(); }
    setTimeout(go, 1500);
  }
  function check() { if (!locking && Date.now() - lastActive() >= IDLE_MS) lock(); }
  function ping() {
    lastPing = Date.now();
    try {
      fetch('/api/ping', { method: 'POST', credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { if (r.status === 401) lock(); }, function () {});
    } catch (e) {}
  }
  function activity() {
    var now = Date.now();
    if (now - lastActive() >= IDLE_MS) { lock(); return; }   // coming back after being idle: lock instead of carrying on
    last = now;
    if (now - lastWrite > 5000) { lastWrite = now; write(now); }
    if (now - lastPing >= PING_MS) ping();
  }

  ['pointerdown', 'pointermove', 'keydown', 'wheel', 'scroll', 'touchstart', 'input'].forEach(function (t) {
    window.addEventListener(t, activity, { passive: true, capture: true });
  });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) check(); });
  window.addEventListener('focus', check);
  window.addEventListener('pageshow', function (e) { if (e.persisted) { check(); if (!locking) ping(); } });
  setInterval(check, CHECK_MS);
  write(last);
})();
