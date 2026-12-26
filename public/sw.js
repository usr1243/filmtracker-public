// Service Worker: hält NUR die App-Seite "/" auf dem Gerät vor, damit sie sofort (auch ohne Netz) aufgeht.
// Filmdaten (/api/*) und alles andere laufen unverändert am Service Worker vorbei.
// Im Hintergrund wird immer die aktuelle Seite geholt; hat sie sich geändert, sagt er der App Bescheid
// ("shell-updated") und die App lädt sich selbst neu. Nach einem Deploy ist also nichts von Hand zu tun.
// Notausstieg: diese Datei durch `self.registration.unregister()` ersetzen und deployen.
const CACHE = 'filmtracker-shell-1';

self.addEventListener('install', (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then((c) => refresh(c)).catch(() => {}));
});
self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k.startsWith('filmtracker-shell-') && k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.mode !== 'navigate' || url.origin !== self.location.origin || url.pathname !== '/') return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match('/');
    const net = refresh(cache);
    if (!hit) return net;
    e.waitUntil(net.catch(() => {}));
    return hit;
  })());
});

async function refresh(cache) {
  const res = await fetch('/', { cache: 'no-cache' });
  if (!res.ok || res.redirected) return res;
  const text = await res.clone().text();
  if (!text.includes('id="grid"') || !text.trimEnd().endsWith('</html>')) return res; // nie eine fremde/halbe Seite speichern
  const old = await cache.match('/');
  const oldText = old ? await old.text() : null;
  if (oldText === text) return res;
  await cache.put('/', res.clone());
  if (oldText !== null) for (const c of await self.clients.matchAll({ type: 'window' })) c.postMessage('shell-updated');
  return res;
}
