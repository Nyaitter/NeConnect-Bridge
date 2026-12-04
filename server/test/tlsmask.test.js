'use strict';

const test = require('node:test');
const assert = require('node:assert');
const net = require('net');

const { acceptFakeHandshake, PeekSocket, buildServerHello } = require('../tlsmask');

// 3バイトの長さを付けた握手のまとまりを作る。
function handshake(type, body) {
  const head = Buffer.from([type, 0, 0, 0]);
  head.writeUIntBE(body.length, 1, 3);
  return Buffer.concat([head, body]);
}

function clientHelloRecord(sessionId) {
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    Buffer.alloc(32, 0x11),
    Buffer.from([sessionId.length]),
    sessionId,
  ]);
  const message = handshake(0x01, body);
  const head = Buffer.from([0x16, 0x03, 0x01, 0, 0]);
  head.writeUInt16BE(message.length, 3);
  return Buffer.concat([head, message]);
}

// 相手の返事を1つ読み取る。
function readRecord(socket) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 5) {
        const length = buf.readUInt16BE(3);
        if (buf.length >= 5 + length) {
          socket.off('data', onData);
          resolve(buf.subarray(0, 5 + length));
        }
      }
    };
    socket.on('data', onData);
    socket.on('error', reject);
  });
}

function withServer(t, onSocket) {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => onSocket(socket));
    server.listen(0, '127.0.0.1', () => resolve(server));
    t.after(() => server.close());
  });
}

test('ServerHello は ClientHello の SessionID を返す', () => {
  const session = Buffer.alloc(32, 0x42);
  const reply = buildServerHello(clientHelloRecord(session).subarray(5));
  assert.strictEqual(reply[0], 0x16);
  assert.strictEqual(reply[5], 0x02);
  const length = reply.readUIntBE(6, 3);
  const body = reply.subarray(9, 9 + length);
  assert.strictEqual(body[0], 0x03);
  assert.strictEqual(body[1], 0x03);
  assert.strictEqual(body[34], 32);
  assert.deepStrictEqual(body.subarray(35, 67), session);
  // supported_versions と key_share が入っている。
  assert.ok(body.includes(Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])));
  assert.ok(body.includes(Buffer.from([0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20])));
});

test('これまでの乱数だけの挨拶にも ServerHello を返す', () => {
  const old = Buffer.alloc(240, 0x5a);
  old[0] = 0x03;
  old[1] = 0x03;
  const reply = buildServerHello(old);
  assert.strictEqual(reply[0], 0x16);
  assert.strictEqual(reply[5], 0x02);
});

test('接続の上で握手を受け、そのまま中身を渡せる', async (t) => {
  let accepted = null;
  const server = await withServer(t, (socket) => {
    const peek = new PeekSocket(socket);
    acceptFakeHandshake(peek).then((ok) => {
      accepted = ok;
      const duplex = peek.toDuplex();
      duplex.on('data', (chunk) => duplex.write(Buffer.concat([Buffer.from('echo:'), chunk])));
    }).catch(() => {
      accepted = false;
    });
  });

  const client = net.createConnection(server.address().port, '127.0.0.1');
  t.after(() => client.destroy());
  const session = Buffer.alloc(16, 0x24);
  client.write(clientHelloRecord(session));
  const reply = await readRecord(client);
  assert.strictEqual(reply[0], 0x16);
  assert.strictEqual(reply[5], 0x02);

  client.write(Buffer.from('hello'));
  const echoed = await new Promise((resolve) => {
    client.once('data', (chunk) => resolve(chunk.toString()));
  });
  assert.strictEqual(echoed, 'echo:hello');
  assert.strictEqual(accepted, true);
});
