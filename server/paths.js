'use strict';

// この中継が使う受け口の並び。
// 外から見たときに普通のアプリの API と CDN に見える道筋を名乗り、
// これまでの /bridge/... も同じ受け口として受け続ける。
const MANIFEST = Object.freeze({
  ws: '/api/v1/sync',
  stream: '/api/v1/events',
  upload: '/api/v1/events/upload',
  asset: '/cdn/assets/logo.png',
  h2: '/api/v1/chunk/stream',
  range: '/api/v1/chunk',
  poll: '/api/v1/sync/poll',
  generate: '/api/v1/sync/new',
});

const LEGACY = Object.freeze({
  server: '/bridge/server',
  stream: '/bridge/stream',
  upload: '/bridge/upload',
  h2: '/bridge/h2',
  range: '/bridge/range',
  poll: '/bridge/poll',
  generate: '/bridge/generate',
  versions: '/bridge/versions',
  download: '/bridge/download',
});

const ASSET_PREFIXES = ['/cdn/assets/', '/bridge/assets/'];

// routeFor は、道筋から受け口の種類を返す。知らない道筋は null。
function routeFor(pathname) {
  if (!pathname) return null;
  if (pathname === MANIFEST.ws || pathname === LEGACY.server) return 'server';
  if (pathname === MANIFEST.stream || pathname === LEGACY.stream) return 'stream';
  if (pathname === MANIFEST.upload || pathname === LEGACY.upload) return 'upload';
  if (pathname === MANIFEST.h2 || pathname === LEGACY.h2) return 'h2';
  if (pathname === MANIFEST.range || pathname === LEGACY.range) return 'range';
  if (pathname === MANIFEST.poll || pathname === LEGACY.poll) return 'poll';
  if (pathname === MANIFEST.generate || pathname === LEGACY.generate) return 'generate';
  if (pathname === LEGACY.versions) return 'versions';
  if (pathname === LEGACY.download) return 'download';
  for (const prefix of ASSET_PREFIXES) {
    if (pathname.startsWith(prefix)) return 'asset';
  }
  return null;
}

// isSocketPath は、WebSocket を開く道筋かを返す。
function isSocketPath(pathname) {
  return pathname === MANIFEST.ws || pathname === LEGACY.server;
}

// manifestFor は、クライアントへ名乗る道筋を返す。
function manifestFor() {
  return { ...MANIFEST };
}

module.exports = { MANIFEST, LEGACY, routeFor, isSocketPath, manifestFor };
