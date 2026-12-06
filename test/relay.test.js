// Relay logic without sockets: authentication, name ownership, routing,
// limits. Clients are plain objects that record what the relay sent them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Relay, authMessage, LIMITS } from '../server/relay.js';
import { Party, encodeBundle } from '../src/protocol/session.js';
import { ed25519Sign, ed25519Generate } from '../src/protocol/primitives.js';
import { toB64, fromB64 } from '../src/protocol/encoding.js';

function fakeClient() {
  const c = { inbox: [], closed: false };
  c.send = (o) => c.inbox.push(o);
  c.close = () => { c.closed = true; };
  c.last = () => c.inbox[c.inbox.length - 1];
  c.find = (t) => c.inbox.filter((m) => m.t === t);
  return c;
}

async function login(relay, user, party, { signer } = {}) {
  const c = fakeClient();
  const h = relay.connect(c);
  await h.handle({ t: 'hello', user, ik_sig: toB64(party.ikSig.pub) });
  const ch = c.last();
  if (ch.t !== 'challenge') return { c, h, err: ch.code };
  const sig = await ed25519Sign((signer || party.ikSig).priv, authMessage(fromB64(ch.nonce), user));
  await h.handle({ t: 'auth', sig: toB64(sig) });
  return { c, h, err: c.last().t === 'error' ? c.last().code : null };
}

function publishMsg(party, id = 1) {
  const p = party.publishable();
  const b = encodeBundle({ ...p, opk: null });
  delete b.opk;
  b.opks = p.opks.map((o) => ({ id: o.id, pub: toB64(o.pub) }));
  return { t: 'publish', id, bundle: b };
}

test('login proves possession of the identity key', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 1 });
  const ok = await login(relay, 'alice', alice);
  assert.equal(ok.err, null);
  assert.equal(ok.c.last().t, 'welcome');
  const wrongSigner = await login(new Relay(), 'alice', alice, { signer: await ed25519Generate() });
  assert.equal(wrongSigner.err, 'auth_failed');
});

test('a challenge can be answered only once', async () => {
  const relay = new Relay();
  const p = await Party.create({ opkCount: 1 });
  const c = fakeClient();
  const h = relay.connect(c);
  await h.handle({ t: 'hello', user: 'alice', ik_sig: toB64(p.ikSig.pub) });
  await h.handle({ t: 'auth', sig: toB64(new Uint8Array(64)) });
  assert.equal(c.last().code, 'auth_failed');
  const sig = await ed25519Sign(p.ikSig.priv, authMessage(fromB64(c.inbox[0].nonce), 'alice'));
  await h.handle({ t: 'auth', sig: toB64(sig) });
  assert.equal(c.last().code, 'no_challenge');
});

test('usernames belong to the first identity key (no squatting or takeover)', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 1 });
  const mallory = await Party.create({ opkCount: 1 });
  await login(relay, 'alice', alice);
  assert.equal((await login(relay, 'alice', mallory)).err, 'name_taken');
  assert.equal((await login(relay, 'alice', alice)).err, null); // the owner can log in again
  assert.equal((await login(relay, 'Bad Name!', mallory)).err, 'bad_name');
});

test('requests before authentication are refused', async () => {
  const relay = new Relay();
  const c = fakeClient();
  const h = relay.connect(c);
  for (const t of ['send', 'fetch', 'publish', 'list']) {
    await h.handle({ t, id: 1 });
    assert.equal(c.last().code, 'not_authenticated');
  }
});

test('publish checks the signed prekey and that the bundle belongs to the user', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 3 });
  const other = await Party.create({ opkCount: 1 });
  const { c, h } = await login(relay, 'alice', alice);
  const forged = publishMsg(alice);
  forged.bundle.spk = toB64(other.publishable().spk);
  await h.handle(forged);
  assert.equal(c.last().code, 'bad_signature');
  await h.handle(publishMsg(other));
  assert.equal(c.last().code, 'key_mismatch');
  await h.handle(publishMsg(alice));
  assert.equal(c.find('published')[0].opks, 3);
});

test('fetch hands out each one-time prekey once, then falls back to none', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 2 });
  const bob = await Party.create({ opkCount: 1 });
  const A = await login(relay, 'alice', alice);
  await A.h.handle(publishMsg(alice));
  const B = await login(relay, 'bob', bob);
  const ids = [];
  for (let i = 0; i < 3; i++) {
    await B.h.handle({ t: 'fetch', id: i, user: 'alice' });
    ids.push(B.c.last().bundle.opk && B.c.last().bundle.opk.id);
  }
  assert.deepEqual(ids, [1, 2, null]);
  assert.ok(A.c.find('opk_low').length > 0); // owner was asked to top up
  await A.h.handle({ t: 'add_opks', id: 9, opks: [{ id: 50, pub: toB64(new Uint8Array(32).fill(5)) }] });
  await B.h.handle({ t: 'fetch', id: 4, user: 'alice' });
  assert.equal(B.c.last().bundle.opk.id, 50);
});

test('sender name is the authenticated one; client-supplied "from" is ignored', async () => {
  const relay = new Relay();
  const parties = await Promise.all([1, 2, 3].map(() => Party.create({ opkCount: 1 })));
  const A = await login(relay, 'alice', parties[0]);
  const B = await login(relay, 'bob', parties[1]);
  const M = await login(relay, 'mallory', parties[2]);
  await M.h.handle({ t: 'send', id: 1, to: 'bob', from: 'alice', env: { v: 1, h: 'x', c: 'y' } });
  const got = B.c.find('msg');
  assert.equal(got.length, 1);
  assert.equal(got[0].from, 'mallory');
  assert.equal(A.c.find('msg').length, 0);
});

test('offline messages are queued, delivered on login, and the queue is bounded', async () => {
  const limits = { ...LIMITS, maxQueuedPerUser: 3 };
  const relay = new Relay({ limits });
  const alice = await Party.create({ opkCount: 1 });
  const bob = await Party.create({ opkCount: 1 });
  const B = await login(relay, 'bob', bob);
  B.h.disconnect();
  const A = await login(relay, 'alice', alice);
  for (let i = 0; i < 4; i++) await A.h.handle({ t: 'send', id: i, to: 'bob', env: { v: 1, n: i } });
  assert.deepEqual(A.c.find('ack').map((a) => a.queued), [true, true, true]);
  assert.equal(A.c.last().code, 'queue_full');
  const B2 = await login(relay, 'bob', bob);
  assert.deepEqual(B2.c.find('msg').map((m) => m.env.n), [0, 1, 2]);
});

test('oversized envelopes and unknown recipients are refused', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 1 });
  const bob = await Party.create({ opkCount: 1 });
  const A = await login(relay, 'alice', alice);
  await login(relay, 'bob', bob);
  await A.h.handle({ t: 'send', id: 1, to: 'bob', env: { v: 1, c: 'A'.repeat(LIMITS.maxEnvelopeBytes) } });
  assert.equal(A.c.last().code, 'bad_envelope');
  await A.h.handle({ t: 'send', id: 2, to: 'nobody', env: { v: 1 } });
  assert.equal(A.c.last().code, 'unknown_user');
});

test('token bucket rate limit', async () => {
  let now = 0;
  const relay = new Relay({ now: () => now });
  const alice = await Party.create({ opkCount: 1 });
  const A = await login(relay, 'alice', alice);
  let limited = 0;
  for (let i = 0; i < LIMITS.burst + 20; i++) {
    await A.h.handle({ t: 'list', id: i });
    if (A.c.last().code === 'rate_limited') limited++;
  }
  assert.ok(limited >= 20, `limited ${limited}`);
  now += 1000; // refills ratePerSec tokens
  await A.h.handle({ t: 'list', id: 999 });
  assert.equal(A.c.last().t, 'users');
});

test('a second login for the same user replaces the first connection', async () => {
  const relay = new Relay();
  const alice = await Party.create({ opkCount: 1 });
  const first = await login(relay, 'alice', alice);
  await login(relay, 'alice', alice);
  assert.equal(first.c.closed, true);
});
