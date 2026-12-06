// End to end over real sockets: HTTP server, our WebSocket implementation,
// the relay, and two or more ChatClients using Node's WebSocket client.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../server/app.js';
import { ChatClient } from '../src/protocol/client.js';

async function start() {
  const server = createServer();
  const seen = [];
  const orig = server.relay.send.bind(server.relay);
  server.relay.send = (st, msg, ...rest) => { seen.push(JSON.stringify(msg)); return orig(st, msg, ...rest); };
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return { server, seen, port, url: `ws://127.0.0.1:${port}/ws` };
}

function collect(client, n, ms = 10000) {
  const got = [];
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`received ${got.length} of ${n} messages`)), ms);
    client.on('message', (m) => { got.push(m); if (got.length === n) { clearTimeout(timer); resolve(got); } });
    client.on('decrypt_error', (e) => { clearTimeout(timer); reject(new Error(`decrypt error: ${e.code}`)); });
  });
}

test('two users chat; the server never sees plaintext', async () => {
  const { server, seen, url } = await start();
  const alice = await (await ChatClient.create({ url, user: 'alice' })).connect();
  const bob = await (await ChatClient.create({ url, user: 'bob' })).connect();
  const secrets = Array.from({ length: 10 }, (_, i) => `top secret number ${i} ${'z'.repeat(i * 13)}`);
  const atBob = collect(bob, 5);
  const atAlice = collect(alice, 5);
  for (let i = 0; i < 10; i++) {
    if (i % 2 === 0) await alice.sendText('bob', secrets[i]);
    else await bob.sendText('alice', secrets[i]);
  }
  assert.deepEqual((await atBob).map((m) => m.text), secrets.filter((_, i) => i % 2 === 0));
  assert.deepEqual((await atAlice).map((m) => m.text), secrets.filter((_, i) => i % 2 === 1));
  assert.equal(seen.length, 10);
  for (const s of secrets) assert.ok(!seen.some((w) => w.includes(s) || w.includes('top secret')), 'plaintext reached the server');
  assert.equal(await alice.party.safetyNumberWith('bob'), await bob.party.safetyNumberWith('alice'));
  alice.close(); bob.close(); server.close();
});

test('messages to an offline user are queued and decrypted after login', async () => {
  const { server, url } = await start();
  const bob = await (await ChatClient.create({ url, user: 'bob' })).connect();
  const bobParty = bob.party;
  bob.close();
  await new Promise((r) => setTimeout(r, 50));
  const alice = await (await ChatClient.create({ url, user: 'alice' })).connect();
  const acks = [];
  for (let i = 0; i < 3; i++) acks.push(await alice.sendText('bob', `while you were away ${i}`));
  assert.ok(acks.every((a) => a.queued));
  const bob2 = await ChatClient.create({ url, user: 'bob', party: bobParty });
  const got = collect(bob2, 3);
  await bob2.connect();
  assert.deepEqual((await got).map((m) => m.text), [0, 1, 2].map((i) => `while you were away ${i}`));
  alice.close(); bob2.close(); server.close();
});

test('concurrent sends from one client are serialised correctly', async () => {
  const { server, url } = await start();
  const alice = await (await ChatClient.create({ url, user: 'alice' })).connect();
  const bob = await (await ChatClient.create({ url, user: 'bob' })).connect();
  const got = collect(bob, 50);
  await Promise.all(Array.from({ length: 50 }, (_, i) => alice.sendText('bob', `burst ${i}`)));
  const texts = (await got).map((m) => m.text).sort();
  assert.deepEqual(texts, Array.from({ length: 50 }, (_, i) => `burst ${i}`).sort());
  alice.close(); bob.close(); server.close();
});

test('impostor with the same name is refused; a relay-injected message is rejected by the client', async () => {
  const { server, url } = await start();
  const alice = await (await ChatClient.create({ url, user: 'alice' })).connect();
  const bob = await (await ChatClient.create({ url, user: 'bob' })).connect();
  await assert.rejects((await ChatClient.create({ url, user: 'alice' })).connect(), /name_taken/);
  const atBob = collect(bob, 1);
  await alice.sendText('bob', 'genuine');
  await atBob;
  // A malicious server forges a message "from alice".
  const errors = [];
  bob.on('decrypt_error', (e) => errors.push(e.code));
  const target = server.relay.online.get('bob');
  target.send({ t: 'msg', from: 'alice', env: { v: 1, h: 'A'.repeat(56) + '==', c: 'AAAA' }, ts: 0 });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(errors.length, 1);
  alice.close(); bob.close(); server.close();
});

test('static files are served with security headers and no path traversal', async () => {
  const { server, port } = await start();
  const res = await fetch(`http://127.0.0.1:${port}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await fetch(`http://127.0.0.1:${port}/protocol/ratchet.js`)).status, 200);
  for (const p of ['/..%2fpackage.json', '/protocol/..%2f..%2fpackage.json', '/%2e%2e/server/relay.js']) {
    assert.equal((await fetch(`http://127.0.0.1:${port}${p}`)).status, 404, p);
  }
  const h = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json();
  assert.equal(h.ok, true);
  server.close();
});
