'use strict';

const crypto = require('crypto');
const { Duplex } = require('stream');

const TLS_HANDSHAKE = 0x16;
const TLS_MAJOR = 0x03;
const SERVER_HELLO = 0x02;

class PeekSocket {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.ended = false;
    this.handlers = [];
    socket.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.wake();
    });
    socket.on('end', () => {
      this.ended = true;
      this.wake();
    });
    socket.on('error', () => {
      this.ended = true;
      this.wake();
    });
  }

  wake() {
    const waiting = this.handlers;
    this.handlers = [];
    for (const handler of waiting) handler();
  }

  async need(count, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (this.buffer.length < count) {
      if (this.ended) throw new Error('connection closed');
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error('timed out waiting for data');
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          const index = this.handlers.indexOf(handler);
          if (index >= 0) this.handlers.splice(index, 1);
          resolve();
        }, remaining);
        const handler = () => {
          clearTimeout(timer);
          resolve();
        };
        this.handlers.push(handler);
      });
    }
    return this.buffer.subarray(0, count);
  }

  take(count) {
    const out = this.buffer.subarray(0, count);
    this.buffer = this.buffer.subarray(count);
    return out;
  }

  toDuplex() {
    const socket = this.socket;
    const leftover = this.buffer;
    this.buffer = Buffer.alloc(0);
    const duplex = new Duplex({
      read: () => socket.resume(),
      write: (chunk, _encoding, callback) => socket.write(chunk, callback),
      final: (callback) => {
        socket.end();
        callback();
      },
      destroy: (err, callback) => {
        socket.destroy();
        callback(err);
      },
    });
    if (leftover.length > 0) duplex.push(leftover);
    socket.removeAllListeners('data');
    socket.on('data', (chunk) => {
      if (!duplex.push(chunk)) socket.pause();
    });
    socket.once('end', () => duplex.push(null));
    socket.once('error', (err) => duplex.destroy(err));
    socket.once('close', () => duplex.destroy());
    return duplex;
  }
}

function recordHeader(type, length) {
  const header = Buffer.alloc(5);
  header[0] = type;
  header[1] = TLS_MAJOR;
  header[2] = 0x03;
  header.writeUInt16BE(length, 3);
  return header;
}

function looksLikeTLS(head) {
  return head.length >= 2 && head[0] === TLS_HANDSHAKE && head[1] === TLS_MAJOR;
}

// readClientHelloSession は、届いた ClientHello から SessionID を取り出す。
// 形が読めないときは空を返し、相手を古い形として扱う。
function readClientHelloSession(body) {
  if (!body || body.length < 38) return Buffer.alloc(0);
  if (body[0] !== 0x01) return Buffer.alloc(0);
  let offset = 4; // handshake の種類と長さ
  if (body.length < offset + 2 + 32 + 1) return Buffer.alloc(0);
  offset += 2 + 32; // legacy_version と random
  const sessionLen = body[offset];
  offset += 1;
  if (sessionLen > 32 || body.length < offset + sessionLen) return Buffer.alloc(0);
  return body.subarray(offset, offset + sessionLen);
}

function extension(kind, data) {
  const head = Buffer.alloc(4);
  head.writeUInt16BE(kind, 0);
  head.writeUInt16BE(data.length, 2);
  return Buffer.concat([head, data]);
}

// buildServerHello は、ClientHello への返事を ServerHello の形で組み立てる。
function buildServerHello(clientHelloBody) {
  const sessionId = readClientHelloSession(clientHelloBody);
  const random = crypto.randomBytes(32);
  const share = crypto.randomBytes(32);

  const supportedVersions = extension(0x002b, Buffer.from([0x03, 0x04]));
  const keyShare = extension(0x0033, Buffer.concat([
    Buffer.from([0x00, 0x1d, 0x00, 0x20]),
    share,
  ]));

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    Buffer.from([0x13, 0x01]), // TLS_AES_128_GCM_SHA256
    Buffer.from([0x00]), // 圧縮なし
    Buffer.from([(supportedVersions.length + keyShare.length) >> 8,
      (supportedVersions.length + keyShare.length) & 0xff]),
    supportedVersions,
    keyShare,
  ]);

  const handshake = Buffer.alloc(4);
  handshake[0] = SERVER_HELLO;
  handshake.writeUIntBE(body.length, 1, 3);
  const message = Buffer.concat([handshake, body]);
  return Buffer.concat([recordHeader(TLS_HANDSHAKE, message.length), message]);
}

async function acceptFakeHandshake(peek) {
  const head = await peek.need(5, 4000);
  if (!looksLikeTLS(head)) return false;
  const header = peek.take(5);
  const length = header.readUInt16BE(3);
  if (length <= 0 || length > 8192) throw new Error('invalid hello');
  await peek.need(length, 4000);
  const body = peek.take(length);

  peek.socket.write(buildServerHello(body));
  return true;
}

module.exports = { acceptFakeHandshake, PeekSocket, buildServerHello, readClientHelloSession };
