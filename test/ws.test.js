// WebSocket layer: RFC 6455 worked examples, a randomised parser test against
// the encoder, protocol-violation handling, and interop with the independent
// WebSocket client built into Node (undici).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { acceptKey, encodeFrame, FrameParser, OP, handleUpgrade } from '../server/ws.js';
import { prng, SEED } from './helpers.js';

const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

test('handshake accept key, RFC 6455 section 1.3', () => {
  assert.equal(acceptKey('dGhlIHNhbXBsZSBub25jZQ=='), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
});

test('frame examples, RFC 6455 section 5.7', () => {
  const unmasked = hex('810548656c6c6f');
  const masked = hex('818537fa213d7f9f4d5158');
  assert.deepEqual(encodeFrame(OP.TEXT, 'Hello'), unmasked);
  assert.deepEqual(encodeFrame(OP.TEXT, 'Hello', { maskKey: hex('37fa213d') }), masked);
  const p = new FrameParser({ requireMask: false });
  assert.deepEqual(p.push(unmasked).map((f) => [f.opcode, f.payload.toString()]), [[1, 'Hello']]);
  assert.deepEqual(p.push(masked).map((f) => f.payload.toString()), ['Hello']);
  // Fragmented "Hel" + "lo".
  const frags = p.push(hex('010348656c 80026c6f'));
  assert.deepEqual(frags.map((f) => [f.fin, f.opcode, f.payload.toString()]), [[false, 1, 'Hel'], [true, 0, 'lo']]);
  // Ping with a body, and the 16-bit and 64-bit length forms.
  assert.deepEqual(encodeFrame(OP.PING, 'Hello'), hex('890548656c6c6f'));
  assert.deepEqual(encodeFrame(OP.BINARY, Buffer.alloc(256)).subarray(0, 4), hex('827e0100'));
  assert.deepEqual(encodeFrame(OP.BINARY, Buffer.alloc(65536)).subarray(0, 10), hex('827f0000000000010000'));
});

test('parser reassembles random frames split at random byte boundaries', () => {
  const r = prng(SEED + 7);
  for (let round = 0; round < 300; round++) {
    const frames = [];
    for (let i = 0; i < 1 + r.int(6); i++) {
      const sizes = [r.int(126), 126 + r.int(1000), 65536 + r.int(4000)];
      const len = r.pick(r.next() < 0.1 ? sizes : sizes.slice(0, 2));
      frames.push({ opcode: r.pick([OP.TEXT, OP.BINARY]), payload: Buffer.from(r.bytes(len)), mask: Buffer.from(r.bytes(4)) });
    }
    const wire = Buffer.concat(frames.map((f) => encodeFrame(f.opcode, f.payload, { maskKey: f.mask })));
    const p = new FrameParser({ requireMask: true, maxPayload: 1 << 20 });
    const out = [];
    for (let off = 0; off < wire.length;) {
      const n = 1 + r.int(3000);
      out.push(...p.push(wire.subarray(off, off + n)));
      off += n;
    }
    assert.equal(out.length, frames.length);
    out.forEach((f, i) => { assert.equal(f.opcode, frames[i].opcode); assert.ok(f.payload.equals(frames[i].payload)); });
  }
});

test('parser rejects protocol violations', () => {
  const bad = [
    [hex('810548656c6c6f'), 1002],                       // unmasked client frame
    [hex('c18000000000'), 1002],                         // RSV1 set
    [hex('838000000000'), 1002],                         // reserved opcode 3
    [hex('09 80 00000000'), 1002],                       // fragmented ping
    [Buffer.concat([hex('89fe007e00000000'), Buffer.alloc(126)]), 1002], // control frame > 125 bytes
    [hex('82ff8000000000000000'), 1009],                 // 64-bit length with MSB set
  ];
  for (const [wire, code] of bad) {
    const p = new FrameParser({ requireMask: true });
    assert.throws(() => p.push(wire), (e) => e.closeCode === code, wire.toString('hex'));
  }
  const p = new FrameParser({ requireMask: true, maxPayload: 100 });
  assert.throws(() => p.push(encodeFrame(OP.BINARY, Buffer.alloc(101), { maskKey: Buffer.alloc(4) })), (e) => e.closeCode === 1009);
});

function echoServer(opts = {}) {
  const server = http.createServer();
  server.on('upgrade', (req, socket, head) => {
    const c = handleUpgrade(req, socket, head, opts);
    if (c) c.on('message', (m) => c.send(m));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

test('interop with Node built-in WebSocket client: text, binary, large, many', async () => {
  const server = await echoServer({ maxPayload: 1 << 20 });
  const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/`);
  ws.binaryType = 'arraybuffer';
  await new Promise((r) => { ws.onopen = r; });
  const got = [];
  const want = ['hello', 'unicode: é中😀', 'x'.repeat(70000)];
  const bin = new Uint8Array(5000).map((_, i) => i * 7);
  const done = new Promise((r) => { ws.onmessage = (e) => { got.push(e.data); if (got.length === want.length + 1 + 200) r(); }; });
  for (const s of want) ws.send(s);
  ws.send(bin);
  for (let i = 0; i < 200; i++) ws.send(`m${i}`);
  await done;
  assert.deepEqual(got.slice(0, 3), want);
  assert.deepEqual(new Uint8Array(got[3]), bin);
  assert.deepEqual(got.slice(4), Array.from({ length: 200 }, (_, i) => `m${i}`));
  const closed = new Promise((r) => { ws.onclose = (e) => r(e.code); });
  ws.close(1000);
  assert.equal(await closed, 1000);
  server.close();
});

function rawRequest(port, headers) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(`GET / HTTP/1.1\r\nHost: x\r\n${headers}\r\n`));
    let data = '';
    s.on('data', (d) => { data += d; if (data.includes('\r\n\r\n')) { resolve(data.split('\r\n')[0]); s.destroy(); } });
  });
}

test('handshake validation: bad version, bad key, foreign origin', async () => {
  const server = await echoServer({ checkOrigin: (o) => !o || o === 'http://good' });
  const port = server.address().port;
  const base = 'Upgrade: websocket\r\nConnection: Upgrade\r\n';
  assert.match(await rawRequest(port, `${base}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n`), /101/);
  assert.match(await rawRequest(port, `${base}Sec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n`), /400/);
  assert.match(await rawRequest(port, `${base}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c2hvcnQ=\r\n`), /400/);
  assert.match(await rawRequest(port, `${base}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://evil\r\n`), /403/);
  server.close();
});

test('server answers ping with pong and closes on invalid UTF-8', async () => {
  const server = await echoServer();
  const port = server.address().port;
  const s = net.connect(port, '127.0.0.1');
  await new Promise((r) => s.on('connect', r));
  s.write('GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n');
  let buf = Buffer.alloc(0);
  s.on('data', (d) => { buf = Buffer.concat([buf, d]); });
  const until = async (pred) => { for (let i = 0; i < 100 && !pred(); i++) await new Promise((r) => setTimeout(r, 10)); };
  await until(() => buf.includes('\r\n\r\n'));
  buf = buf.subarray(buf.indexOf('\r\n\r\n') + 4);
  const mask = Buffer.from([1, 2, 3, 4]);
  s.write(encodeFrame(OP.PING, 'abc', { maskKey: mask }));
  await until(() => buf.length >= 5);
  assert.deepEqual(buf.subarray(0, 5), hex('8a03616263'));
  buf = Buffer.alloc(0);
  s.write(encodeFrame(OP.TEXT, Buffer.from([0xc3, 0x28]), { maskKey: mask }));
  await until(() => buf.length >= 4);
  assert.equal(buf[0], 0x88);
  assert.equal(buf.readUInt16BE(2), 1007);
  s.destroy();
  server.close();
});
