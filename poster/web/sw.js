/* Poster Service Worker — Network-First App Shell + Native Web Push + Deep Link + Badge Sync */
const SHELL_CACHE_VERSION = 12;
const MEDIA_CACHE_VERSION = 2;
const MEDIA_CACHE_PREFIX = 'poster-media-v';
const CACHE_NAME = `poster-shell-v${SHELL_CACHE_VERSION}`;
const MEDIA_CACHE_NAME = `${MEDIA_CACHE_PREFIX}${MEDIA_CACHE_VERSION}`;
const MAX_MEDIA_CACHE_ITEMS = 500;
const NAV_NETWORK_TIMEOUT_MS = 2500;
// 基础 app shell；带 ?v= 的当前版本 assets 从 HTML 解析后一并预缓存。
const SHELL_URLS = ['/', '/manifest.webmanifest', '/assets/icon-192.png', '/assets/app-icon.svg'];
const VERSIONED_ASSET_RE = /\/(?:assets\/[a-zA-Z0-9._-]+|manifest\.webmanifest)\?v=[a-f0-9]+/g;

function versionedAssetsFromHtml(html) {
  return Array.from(new Set(String(html || '').match(VERSIONED_ASSET_RE) || []));
}

function isPrivateHost(h) {
  const host = String(h || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '::1' || host === '0.0.0.0' || host === '::' ||
      host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host)) return true;
  const m = host.match(/^172\.(\d+)\./);
  return !!(m && Number(m[1]) >= 16 && Number(m[1]) <= 31);
}

// L2: notificationclick 的目标 URL 只允许 http/https，且必须是同源或公网
// （非私网）。任何 javascript:/data:/自定义 scheme、私网或本机地址都回退根路径。
function safeNotificationUrl(raw) {
  const base = self.location.origin;
  const fallback = new URL('/', base).href;
  let u;
  try { u = new URL(String(raw || '/'), base); } catch (_) { return fallback; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return fallback;
  if (u.origin !== base && isPrivateHost(u.hostname)) return fallback;
  return u.href;
}

// M7: install 预缓存完整 app shell —— 当前 HTML + HTML 引用的当前版本 assets。
// addAll 任一失败即 reject => 不调用 skipWaiting，旧 SW 继续服务，避免半成品接管。
async function precacheFullShell() {
  const cache = await caches.open(CACHE_NAME);
  const htmlResp = await fetch('/', { cache: 'reload' });
  if (!htmlResp || !htmlResp.ok) throw new Error('app shell HTML unavailable');
  const htmlText = await htmlResp.clone().text();
  await cache.put('/', htmlResp.clone());
  const assets = versionedAssetsFromHtml(htmlText);
  const urls = Array.from(new Set(SHELL_URLS.slice(1).concat(assets)));
  if (urls.length) await cache.addAll(urls);
  return urls;
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    precacheFullShell()
      .then(() => self.skipWaiting())
      .catch((err) => {
        // 预缓存失败时绝不 skipWaiting（保留旧 SW 的完整 shell）。
        console.warn('SW app shell precache failed; skipWaiting aborted:', err);
      })
  );
});

async function purgeMediaCaches() {
  const keys = await caches.keys();
  await Promise.all(
    keys
      .filter((k) => k.indexOf(MEDIA_CACHE_PREFIX) === 0)
      .map((k) => caches.delete(k))
  );
}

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

// A short network budget keeps navigation responsive offline: try the network
// first so updates land immediately, then fall back to the cached app shell.
function fetchWithTimeout(req, ms) {
  const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), ms) : null;
  const clear = () => { if (timer) clearTimeout(timer); };
  return fetch(req, ctrl ? { signal: ctrl.signal } : undefined).then(
    (resp) => { clear(); return resp; },
    (err) => { clear(); throw err; }
  );
}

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
    const unique = versionedAssetsFromHtml(html);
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

// M7: 离线回退前校验缓存 HTML 引用的版本化 assets 是否都仍在 CACHE_NAME 中，
// 只有 shell 与 assets 版本一致才返回缓存页，避免离线打开半成品或混版页面。
async function shellAssetsConsistent(cache, htmlResp) {
  try {
    const html = await htmlResp.clone().text();
    const assets = versionedAssetsFromHtml(html);
    const keys = await cache.keys();
    const present = new Set(keys.map((k) => {
      const u = new URL(k.url);
      return u.pathname + u.search;
    }));
    return assets.every((a) => present.has(a));
  } catch (_) {
    return false;
  }
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/health') return;

  // Network-first navigation with a short timeout; fall back to the cached shell.
  if (req.mode === 'navigate' || url.pathname === '/') {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        try {
          const resp = await fetchWithTimeout(req, NAV_NETWORK_TIMEOUT_MS);
          if (resp && resp.ok) {
            const forCache = resp.clone();
            const forWarm = resp.clone();
            cache
              .put('/', forCache)
              .then(() => warmVersionedAssetsFromHtml(cache, forWarm))
              .catch(() => {});
            return resp;
          }
        } catch (_) {}
        const cached = await cache.match('/');
        if (cached && await shellAssetsConsistent(cache, cached)) return cached;
        return new Response('离线中，请检查网络连接', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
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
    // M7: assets 只在 CACHE_NAME 内匹配，杜绝跨(含 media)缓存误命中旧版本资源。
    event.respondWith(
      caches.open(CACHE_NAME).then((cache) => cache.match(req)).then((cached) => {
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
  const rawData = event.notification && event.notification.data;
  // L2: 校验通知数据必须是本服务创建的普通对象，并校验目标 URL 白名单。
  const ndata = (rawData && typeof rawData === 'object' && !Array.isArray(rawData)) ? rawData : {};
  const targetUrl = safeNotificationUrl(ndata.url || (ndata.id ? `/#m=${ndata.id}` : '/'));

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
  // L2: 仅接受同源受控页面消息，拒绝任意来源驱动角标/缓存操作。
  if (event.origin && event.origin !== self.location.origin) return;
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
  } else if (msg.type === 'PURGE_MEDIA_CACHE') {
    // Logout / mailbox switch: drop media only, never the app shell cache.
    event.waitUntil(
      purgeMediaCaches().then(() =>
        self.clients
          .matchAll({ type: 'window', includeUncontrolled: true })
          .then((clients) => {
            for (const client of clients) {
              client.postMessage({ type: 'MEDIA_CACHE_PURGED' });
            }
          })
          .catch(() => {})
      )
    );
  }
});
