/* Poster Service Worker — Instant Stale-While-Revalidate App Shell + Native Web Push + Deep Link + Badge Sync */
const CACHE_NAME = 'poster-shell-v10';
const MEDIA_CACHE_NAME = 'poster-media-v1';
const MAX_MEDIA_CACHE_ITEMS = 500;
const SHELL_URLS = ['/'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_URLS).catch((err) => console.warn('SW precache partial fail:', err)))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== CACHE_NAME && k !== MEDIA_CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

async function putAndTrimMediaCache(req, resp) {
  try {
    const cache = await caches.open(MEDIA_CACHE_NAME);
    await cache.put(req, resp);
    const keys = await cache.keys();
    if (keys.length > MAX_MEDIA_CACHE_ITEMS) {
      const drop = keys.slice(0, keys.length - MAX_MEDIA_CACHE_ITEMS);
      await Promise.all(drop.map((k) => cache.delete(k)));
    }
  } catch (_) {}
}

async function precacheMediaUrls(urls) {
  if (!Array.isArray(urls) || !urls.length) return;
  try {
    const cache = await caches.open(MEDIA_CACHE_NAME);
    const localUrls = Array.from(
      new Set(urls.filter((u) => typeof u === 'string' && u.startsWith('/media/')))
    ).slice(0, 16);
    await Promise.all(
      localUrls.map(async (path) => {
        try {
          const hit = await cache.match(path);
          if (hit) return;
          const resp = await fetch(path, { credentials: 'same-origin' });
          if (resp && resp.ok && resp.status === 200) {
            await putAndTrimMediaCache(new Request(path), resp.clone());
          }
        } catch (_) {}
      })
    );
  } catch (_) {}
}

async function putAndPruneVersionedAsset(cache, req, resp) {
  await cache.put(req, resp);
  try {
    const targetUrl = new URL(req.url);
    const keys = await cache.keys();
    await Promise.all(
      keys
        .filter((k) => {
          const ku = new URL(k.url);
          return ku.origin === targetUrl.origin && ku.pathname === targetUrl.pathname && ku.search !== targetUrl.search;
        })
        .map((k) => cache.delete(k))
    );
  } catch (err) {
    console.warn('SW prune old asset versions failed:', err);
  }
}

async function warmVersionedAssetsFromHtml(cache, htmlResp) {
  try {
    const html = await htmlResp.text();
    const matches = html.match(/\/assets\/[a-zA-Z0-9._-]+\?v=[a-f0-9]+/g) || [];
    const unique = Array.from(new Set(matches));
    await Promise.all(
      unique.map(async (assetUrl) => {
        const existing = await cache.match(assetUrl);
        if (existing) return;
        const resp = await fetch(assetUrl);
        if (resp && resp.ok) {
          await putAndPruneVersionedAsset(cache, new Request(assetUrl), resp.clone());
        }
      })
    );
  } catch (err) {
    console.warn('SW warm versioned assets failed:', err);
  }
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/health') return;

  // Instant launch: Stale-While-Revalidate for App Shell navigation ('/')
  if (req.mode === 'navigate' || url.pathname === '/') {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const cached = await cache.match('/');
        const netPromise = fetch(req)
          .then((resp) => {
            if (resp && resp.ok) {
              const forCache = resp.clone();
              const forWarm = resp.clone();
              cache
                .put('/', forCache)
                .then(() => warmVersionedAssetsFromHtml(cache, forWarm))
                .catch(() => {});
            }
            return resp;
          })
          .catch(() => null);

        if (cached) {
          event.waitUntil(netPromise);
          return cached;
        }
        const fresh = await netPromise;
        return fresh || new Response('离线中，请检查网络连接', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      })
    );
    return;
  }

  if (url.pathname.startsWith('/media/')) {
    event.respondWith(
      caches.open(MEDIA_CACHE_NAME).then(async (cache) => {
        const cacheKey = new Request(url.pathname);
        const hit = (await cache.match(cacheKey)) || (await cache.match(req));
        if (hit) return hit;
        const resp = await fetch(req);
        if (resp && resp.ok && resp.status === 200) {
          putAndTrimMediaCache(cacheKey, resp.clone());
        }
        return resp;
      })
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
            caches
              .open(CACHE_NAME)
              .then((c) => putAndPruneVersionedAsset(c, req, copy))
              .catch(() => {});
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

  const syncBadgeTask = () => {
    if (typeof data.badge !== 'number') return Promise.resolve();
    const badgeApi = self.navigator && typeof self.navigator.setAppBadge === 'function'
      ? self.navigator
      : (self.registration && typeof self.registration.setAppBadge === 'function' ? self.registration : null);
    if (!badgeApi) return Promise.resolve();
    return (data.badge > 0 ? badgeApi.setAppBadge(data.badge) : badgeApi.clearAppBadge()).catch(() => {});
  };

  // Silent lock-screen retraction when message is retracted or deleted
  if (data.delete) {
    const retractTag = data.tag || (data.card_key ? data.card_key : (data.id ? `poster-${data.id}` : ''));
    const retractTasks = [syncBadgeTask()];
    if (retractTag && self.registration && typeof self.registration.getNotifications === 'function') {
      retractTasks.push(
        self.registration
          .getNotifications({ tag: retractTag })
          .then((list) => Promise.all((list || []).map((n) => n.close())))
          .catch(() => {})
      );
    }
    retractTasks.push(
      self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
        for (const client of clients) {
          client.postMessage({ type: 'PUSH_RETRACTED', payload: data });
        }
      })
    );
    event.waitUntil(Promise.all(retractTasks));
    return;
  }

  const title = data.title || 'Poster 新消息';
  const options = {
    body: data.body || '',
    icon: data.icon || '/assets/icon-192.png',
    badge: '/assets/icon-192.png',
    tag: data.tag || 'poster-default',
    renotify: Boolean(data.tag) && data.level !== 'passive',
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

  if (!data.privacy) {
    const pushMedia = [
      ...(Array.isArray(data.media_urls) ? data.media_urls : []),
      ...(data.image ? [data.image] : []),
    ];
    if (pushMedia.length) {
      tasks.push(precacheMediaUrls(pushMedia));
    }
  }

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
  } else if (msg.type === 'CACHE_MEDIA' && Array.isArray(msg.urls)) {
    event.waitUntil(precacheMediaUrls(msg.urls));
  }
});
