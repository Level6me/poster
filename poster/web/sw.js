/* Poster Service Worker — Offline App Shell + Native Web Push + Deep Link + Badge Sync */
const CACHE_NAME = 'poster-shell-v4';
const SHELL_URLS = [
  '/',
  '/manifest.webmanifest',
  '/assets/apple-touch-icon.png',
  '/assets/icon-192.png',
  '/assets/app-icon.svg',
  '/assets/aui.bundle.css',
  '/assets/aui.bundle.js',
  '/assets/theme-init.js',
  '/assets/poster.css',
  '/assets/poster.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_URLS).catch(() => {}))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/health') return;

  if (req.mode === 'navigate' || url.pathname === '/') {
    event.respondWith(
      fetch(req)
        .then((resp) => {
          if (resp && resp.ok) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((c) => c.put('/', copy)).catch(() => {});
          }
          return resp;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  if (url.pathname.startsWith('/assets/') || url.pathname === '/manifest.webmanifest') {
    event.respondWith(
      caches.match(req).then((cached) => {
        if (cached) return cached;
        return fetch(req).then((resp) => {
          if (resp && resp.ok) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {});
          }
          return resp;
        });
      })
    );
  }
});

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (_) {
    data = { title: 'Poster', body: event.data ? event.data.text() : '' };
  }

  const title = data.title || 'Poster 新消息';
  const options = {
    body: data.body || '',
    icon: data.icon || '/assets/icon-192.png',
    badge: '/assets/icon-192.png',
    tag: data.tag || 'poster-default',
    renotify: Boolean(data.tag),
    silent: data.level === 'passive',
    data: {
      id: data.id || 0,
      card_key: data.card_key || '',
      url: data.url || (data.id ? `/#m=${data.id}` : '/'),
      copy: data.copy || '',
      channel: data.channel || 'default',
    },
  };
  if (data.image) {
    options.image = data.image;
  }

  const tasks = [self.registration.showNotification(title, options)];

  if (typeof data.badge === 'number') {
    const badgeApi = self.navigator && typeof self.navigator.setAppBadge === 'function'
      ? self.navigator
      : (self.registration && typeof self.registration.setAppBadge === 'function' ? self.registration : null);
    if (badgeApi) {
      tasks.push(
        (data.badge > 0 ? badgeApi.setAppBadge(data.badge) : badgeApi.clearAppBadge()).catch(() => {})
      );
    }
  }

  tasks.push(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        client.postMessage({ type: 'PUSH_RECEIVED', payload: data });
      }
    })
  );

  event.waitUntil(Promise.all(tasks));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const ndata = (event.notification && event.notification.data) || {};
  const targetUrl = ndata.url || (ndata.id ? `/#m=${ndata.id}` : '/');

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ('focus' in client) {
          client.focus();
          client.postMessage({
            type: 'OPEN_MESSAGE',
            id: ndata.id || 0,
            url: targetUrl,
            copy: ndata.copy || '',
          });
          return;
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});

self.addEventListener('message', (event) => {
  const msg = event.data || {};
  if (msg.type === 'SET_BADGE' && typeof msg.count === 'number') {
    const badgeApi = self.navigator && typeof self.navigator.setAppBadge === 'function'
      ? self.navigator
      : (self.registration && typeof self.registration.setAppBadge === 'function' ? self.registration : null);
    if (badgeApi) {
      (msg.count > 0 ? badgeApi.setAppBadge(msg.count) : badgeApi.clearAppBadge()).catch(() => {});
    }
  }
});
