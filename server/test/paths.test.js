'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { MANIFEST, LEGACY, routeFor, isSocketPath, manifestFor } = require('../paths');

test('これまでの道筋をそのまま受け付ける', () => {
  assert.strictEqual(routeFor('/bridge/server'), 'server');
  assert.strictEqual(routeFor('/bridge/stream'), 'stream');
  assert.strictEqual(routeFor('/bridge/upload'), 'upload');
  assert.strictEqual(routeFor('/bridge/h2'), 'h2');
  assert.strictEqual(routeFor('/bridge/range'), 'range');
  assert.strictEqual(routeFor('/bridge/poll'), 'poll');
  assert.strictEqual(routeFor('/bridge/generate'), 'generate');
  assert.strictEqual(routeFor('/bridge/versions'), 'versions');
  assert.strictEqual(routeFor('/bridge/download'), 'download');
  assert.strictEqual(routeFor('/bridge/assets/logo.png'), 'asset');
});

test('普通の API と CDN に見える道筋を受け付ける', () => {
  assert.strictEqual(routeFor('/api/v1/sync'), 'server');
  assert.strictEqual(routeFor('/api/v1/events'), 'stream');
  assert.strictEqual(routeFor('/api/v1/events/upload'), 'upload');
  assert.strictEqual(routeFor('/api/v1/chunk/stream'), 'h2');
  assert.strictEqual(routeFor('/api/v1/chunk'), 'range');
  assert.strictEqual(routeFor('/api/v1/sync/poll'), 'poll');
  assert.strictEqual(routeFor('/api/v1/sync/new'), 'generate');
  assert.strictEqual(routeFor('/cdn/assets/app.js'), 'asset');
});

test('知らない道筋は受け付けない', () => {
  for (const path of ['/', '/bridge', '/api/v1', '/api/v2/sync', '/cdn', '/cdn/other/x.png']) {
    assert.strictEqual(routeFor(path), null, path);
  }
});

test('WebSocket を開ける道筋は server だけ', () => {
  assert.strictEqual(isSocketPath(MANIFEST.ws), true);
  assert.strictEqual(isSocketPath(LEGACY.server), true);
  assert.strictEqual(isSocketPath(MANIFEST.poll), false);
  assert.strictEqual(isSocketPath('/api/v1/events'), false);
});

test('名乗る道筋はすべて / から始まる', () => {
  const manifest = manifestFor();
  for (const key of ['ws', 'stream', 'upload', 'asset', 'h2', 'range', 'poll', 'generate']) {
    assert.ok(manifest[key].startsWith('/'), key);
    assert.notStrictEqual(routeFor(manifest[key]), null, key);
  }
});
