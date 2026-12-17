/* OWS Hub · limpieza de service workers viejos en desarrollo local.
   En 127.0.0.1:5500 el navegador puede conservar el SW de otro proyecto
   (por ejemplo WaverNote) y servir HTML/CSS cacheados aunque el servidor
   actual tenga archivos nuevos. Este SW reemplaza esa registración, borra
   las cachés del origen y se desregistra para dejar paso al servidor local. */

const IS_LOCAL = /^(127\.0\.0\.1|localhost|\[::1\])$/.test(self.location.hostname);

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    if (IS_LOCAL) {
      try {
        const keys = await caches.keys();
        await Promise.all(keys.map((key) => caches.delete(key)));
      } catch (_) {}
    }
    try { await self.clients.claim(); } catch (_) {}
    try {
      const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      await self.registration.unregister();
      for (const client of clients) {
        try { client.navigate(client.url); } catch (_) {}
      }
    } catch (_) {}
  })());
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(
    fetch(event.request, { cache: "no-store" }).catch(() => fetch(event.request).catch(() => Response.error()))
  );
});
