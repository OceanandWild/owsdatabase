/* ==========================================================================
   RINCÓN TURBOPODER — service worker de notificaciones push
   Muestra el aviso aunque la página esté cerrada. Si la página está abierta,
   el chat ya avisa por SSE y acá no duplicamos.
   ========================================================================== */

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (error) { data = {}; }
  event.waitUntil((async function () {
    const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    // Solo evitamos el aviso si hay una ventana a la vista: si está en segundo
    // plano (o el móvil la suspendió), el push es la única forma de enterarse.
    const visible = clientList.some(function (client) {
      if (typeof client.visibilityState === 'string') return client.visibilityState === 'visible';
      return true;
    });
    if (visible) return;
    const icon = new URL('icon-192.png', self.registration.scope).href;
    await self.registration.showNotification(data.title || 'Rincón Turbopoder', {
      body: data.body || 'Tenés un mensaje nuevo.',
      icon: icon,
      badge: icon,
      tag: data.tag || 'tp-chat',
      renotify: true,
      data: {
        url: data.url || self.registration.scope,
        threadId: data.threadId || ''
      }
    });
  })());
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const info = event.notification.data || {};
  const target = info.url || self.registration.scope;
  event.waitUntil((async function () {
    const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of clientList) {
      if (client.url.indexOf(self.registration.scope) === 0) {
        if (info.threadId && client.postMessage) {
          client.postMessage({ type: 'tp-chat-open', threadId: info.threadId });
        }
        if (client.focus) await client.focus();
        return;
      }
    }
    if (self.clients.openWindow) await self.clients.openWindow(target);
  })());
});
