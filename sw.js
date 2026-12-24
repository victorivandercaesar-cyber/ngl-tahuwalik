// Lightweight static-only Service Worker for ngl.tahuwalik.site
// Privacy guarantee: NEVER caches Supabase requests, API responses, auth tokens, or message data.

const CACHE_NAME = 'ngl-static-v1';

const STATIC_ASSETS = [
  './',
  './index.html',
  './inbox.html',
  './send.html',
  './reset.html',
  './styles.css',
  './config.js',
  './crypto.js',
  './app.js',
  './manifest.json',
  './icon-192.png',
  './icon-512.png',
];

const STATIC_PATH_SET = new Set([
  '/',
  '/index.html',
  '/inbox.html',
  '/send.html',
  '/reset.html',
  '/styles.css',
  '/config.js',
  '/crypto.js',
  '/app.js',
  '/manifest.json',
  '/icon-192.png',
  '/icon-512.png',
]);

const HTML_PATHS = new Set([
  '/',
  '/index.html',
  '/inbox.html',
  '/send.html',
  '/reset.html',
]);

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(STATIC_ASSETS))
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
            .filter((key) => key !== CACHE_NAME)
            .map((key) => caches.delete(key))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;

  // Only handle GET requests
  if (request.method !== 'GET') return;

  const url = new URL(request.url);

  // Never cache Supabase or any cross-origin request
  if (url.origin !== self.location.origin) return;
  if (url.hostname.includes('supabase.co')) return;

  // Only handle explicitly allowlisted static shell assets
  if (!STATIC_PATH_SET.has(url.pathname)) return;

  // Cache key strips query string & hash so send.html?u=... maps safely to ./send.html
  const cacheKey = url.pathname === '/' ? './index.html' : `.${url.pathname}`;

  if (request.mode === 'navigate' || HTML_PATHS.has(url.pathname)) {
    // Network-first for HTML pages, offline fallback to cached shell
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response && response.ok && response.type === 'basic') {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(cacheKey, copy));
          }
          return response;
        })
        .catch(() => caches.match(cacheKey))
    );
    return;
  }

  // Stale-while-revalidate for static CSS/JS/manifest/icons
  event.respondWith(
    caches.match(cacheKey).then((cached) => {
      const networkFetch = fetch(request)
        .then((response) => {
          if (response && response.ok && response.type === 'basic') {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(cacheKey, copy));
          }
          return response;
        })
        .catch(() => cached);

      return cached || networkFetch;
    })
  );
});
