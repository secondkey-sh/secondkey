'use strict';
// The approval site's service worker. It does one thing: show the notifications SecondKey sends
// to this device, say that it did, and open the site where a tap on one leads. It caches
// nothing, so every page still comes fresh from the Mac.

// A link in a notification may lead only to this site.
function here(u) {
  try {
    const url = new URL(u, self.location.origin);
    return url.origin === self.location.origin ? url.pathname + url.search : '/';
  } catch (_) {
    return '/';
  }
}

self.addEventListener('push', (event) => {
  let m = {};
  try {
    m = event.data ? event.data.json() : {};
  } catch (_) {
    m = {};
  }
  const url = here(m.url || '/');
  const text = (v, d) => (typeof v === 'string' && v ? v.slice(0, 300) : d);
  // replace: the request this notification asked about ended on the Mac or by itself. Same
  // tag, so it takes the old one's place, quietly. (A phone must show something for every
  // push, so it cannot just remove the old one.)
  const quiet = m.replace === true;
  event.waitUntil(self.registration.showNotification(text(m.title, 'SecondKey'), {
    body: text(m.body, 'Something needs your attention. Open SecondKey to see it.'),
    icon: '/assets/icon-192.png',
    tag: url,
    silent: quiet,
    renotify: false,
    data: { url },
  }).then(() => {
    // Shown: say so, so SecondKey does not send it through ntfy as well. The code came
    // encrypted to this phone and works once.
    if (typeof m.ack !== 'string' || !m.ack) return undefined;
    return fetch('/ui/push/ack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify({ ack: m.ack }),
    }).catch(() => undefined);
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = here(event.notification.data && event.notification.data.url);
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of open) {
      if ('navigate' in c) {
        const w = await c.navigate(url).catch(() => null);
        return (w || c).focus();
      }
    }
    return self.clients.openWindow(url);
  })());
});
