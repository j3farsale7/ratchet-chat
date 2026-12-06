// Unit tests for X3DH, the Double Ratchet and the Party session layer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Party, encodeEnvelope, decodeEnvelope, encodeBundle, decodeBundle, safetyNumber } from '../src/protocol/session.js';
import { utf8, fromUtf8, equal } from '../src/protocol/encoding.js';
import * as x3dh from '../src/protocol/x3dh.js';
import * as dr from '../src/protocol/ratchet.js';
import { x25519Generate, ed25519Generate } from '../src/protocol/primitives.js';
import { MAX_SKIP } from '../src/protocol/constants.js';

async function pair({ opk = true } = {}) {
  const a = await Party.create({ opkCount: 3 });
  const b = await Party.create({ opkCount: 3 });
  const pub = b.publishable();
  await a.startSession('bob', b.bundleWith(opk ? pub.opks[0] : null));
  return { a, b };
}
const send = async (from, to, text) => encodeEnvelope(await from.encrypt(to, utf8(text)));
const recv = async (who, from, env) => fromUtf8(await who.decrypt(from, decodeEnvelope(env)));

test('X3DH: both sides derive the same key, with and without a one-time prekey', async () => {
  for (const useOpk of [true, false]) {
    const me = { ikSig: await ed25519Generate(), ikDh: await x25519Generate() };
    const bob = { ikSig: await ed25519Generate(), ikDh: await x25519Generate() };
    const spk = await x25519Generate();
    const opk = await x25519Generate();
    const bundle = {
      ikSig: bob.ikSig.pub, ikDh: bob.ikDh.pub, spkId: 7, spk: spk.pub,
      spkSig: await x3dh.signSpk(bob.ikSig.priv, bob.ikDh.pub, 7, spk.pub),
      opk: useOpk ? { id: 3, pub: opk.pub } : null,
    };
    const i = await x3dh.initiate(me, bundle);
    const r = await x3dh.respond(bob, i.pre, spk, useOpk ? opk : null);
    assert.ok(equal(i.sk, r.sk));
    assert.ok(equal(i.ad, r.ad));
    assert.equal(i.pre.opkId, useOpk ? 3 : null);
  }
});

test('X3DH: a forged signed prekey or swapped DH identity key is rejected', async () => {
  const b = await Party.create({ opkCount: 1 });
  const a = await Party.create({ opkCount: 1 });
  const good = b.bundleWith(null);
  const evil = await x25519Generate();
  await assert.rejects(a.startSession('bob', { ...good, spk: evil.pub }), { code: 'bad_signature' });
  await assert.rejects(a.startSession('bob', { ...good, ikDh: evil.pub }), { code: 'bad_signature' });
  await assert.rejects(a.startSession('bob', { ...good, spkId: good.spkId + 1 }), { code: 'bad_signature' });
  assert.equal(a.peerIdentity('bob'), null); // nothing was pinned from a bad bundle
});

test('basic conversation in both directions, with and without OPK', async () => {
  for (const opk of [true, false]) {
    const { a, b } = await pair({ opk });
    assert.equal(await recv(b, 'alice', await send(a, 'bob', 'hello')), 'hello');
    assert.equal(await recv(a, 'bob', await send(b, 'alice', 'hi back')), 'hi back');
    for (let i = 0; i < 5; i++) {
      assert.equal(await recv(b, 'alice', await send(a, 'bob', `a${i}`)), `a${i}`);
      assert.equal(await recv(a, 'bob', await send(b, 'alice', `b${i}`)), `b${i}`);
    }
  }
});

test('one-time prekey is consumed exactly once', async () => {
  const { a, b } = await pair();
  const before = b.opks.size;
  await recv(b, 'alice', await send(a, 'bob', 'x'));
  assert.equal(b.opks.size, before - 1);
  // A second initiator naming the same (now deleted) OPK id must fail.
  const c = await Party.create({ opkCount: 1 });
  await c.startSession('bob', b.bundleWith({ id: 1, pub: (await x25519Generate()).pub }));
  await assert.rejects(b.decrypt('carol', decodeEnvelope(await send(c, 'bob', 'y'))), { code: 'unknown_prekey' });
});

test('X3DH header is repeated until the first reply arrives, then dropped', async () => {
  const { a, b } = await pair();
  const e1 = await send(a, 'bob', '1');
  const e2 = await send(a, 'bob', '2');
  assert.ok(e1.pre && e2.pre);
  await recv(b, 'alice', e2); // first message late: e2 alone sets up the session
  await recv(b, 'alice', e1);
  await recv(a, 'bob', await send(b, 'alice', 'r'));
  assert.equal((await send(a, 'bob', '3')).pre, undefined);
});

test('out-of-order delivery across several DH ratchet steps', async () => {
  const { a, b } = await pair();
  await recv(b, 'alice', await send(a, 'bob', 'start'));
  const held = [];
  for (let round = 0; round < 3; round++) {
    held.push(await send(b, 'alice', `b${round}x`), await send(b, 'alice', `b${round}y`));
    // Alice only reads the last one, which forces a ratchet step and skips a key.
    assert.equal(await recv(a, 'bob', held.pop()), `b${round}y`);
    await recv(b, 'alice', await send(a, 'bob', `a${round}`));
  }
  assert.equal(a.describe('bob').skippedKeys, 3);
  for (const env of held.reverse()) await recv(a, 'bob', env);
  assert.equal(a.describe('bob').skippedKeys, 0);
});

test('replayed and duplicated messages are rejected', async () => {
  const { a, b } = await pair();
  const e1 = await send(a, 'bob', '1');
  const e2 = await send(a, 'bob', '2');
  await recv(b, 'alice', e2);
  await recv(b, 'alice', e1); // uses the skipped key
  await assert.rejects(recv(b, 'alice', e1));
  await assert.rejects(recv(b, 'alice', e2));
});

test('any single-bit change to header or ciphertext is rejected and leaves state unchanged', async () => {
  const { a, b } = await pair();
  await recv(b, 'alice', await send(a, 'bob', 'setup'));
  const env = await send(a, 'bob', 'target message');
  const d = decodeEnvelope(env);
  for (const field of ['header', 'ct']) {
    for (let bit = 0; bit < d[field].length * 8; bit += 7) {
      const t = { ...d, [field]: d[field].slice() };
      t[field][bit >> 3] ^= 1 << (bit & 7);
      await assert.rejects(b.decrypt('alice', t));
    }
  }
  assert.equal(await recv(b, 'alice', env), 'target message');
});

test('AD binding: a message cannot be moved to a different session', async () => {
  const { a, b } = await pair();
  const c = await Party.create({ opkCount: 1 });
  await c.startSession('bob', b.bundleWith(null));
  await recv(b, 'alice', await send(a, 'bob', 'from alice'));
  await recv(b, 'carol', await send(c, 'bob', 'from carol'));
  const env = await send(a, 'bob', 'only for the alice session');
  await assert.rejects(recv(b, 'carol', env));
  assert.equal(await recv(b, 'alice', env), 'only for the alice session');
});

test('MAX_SKIP bounds the work an attacker can force', async () => {
  const { a, b } = await pair();
  await recv(b, 'alice', await send(a, 'bob', 'setup'));
  const env = decodeEnvelope(await send(a, 'bob', 'x'));
  const h = dr.decodeHeader(env.header);
  const forged = dr.encodeHeader({ ...h, n: h.n + MAX_SKIP + 1 });
  await assert.rejects(b.decrypt('alice', { ...env, header: forged }), { code: 'too_many_skipped' });
});

test('forward secrecy: a later state cannot decrypt earlier messages', async () => {
  const { a, b } = await pair();
  const old = [];
  for (let i = 0; i < 4; i++) {
    const e = await send(a, 'bob', `old ${i}`);
    old.push(e);
    await recv(b, 'alice', e);
    await recv(a, 'bob', await send(b, 'alice', 'ok'));
  }
  // Attacker steals Bob's entire state now.
  const stolen = Party.restore(structuredClone(b.snapshot()));
  for (const e of old) await assert.rejects(recv(stolen, 'alice', e));
});

test('post-compromise security: one DH round trip locks out a passive attacker', async () => {
  const { a, b } = await pair();
  await recv(b, 'alice', await send(a, 'bob', 'hi'));
  await recv(a, 'bob', await send(b, 'alice', 'hi'));
  const eve = Party.restore(structuredClone(b.snapshot())); // full copy of Bob's state
  const m1 = await send(a, 'bob', 'eve can read this one');
  assert.equal(await recv(eve, 'alice', m1), 'eve can read this one');
  await recv(b, 'alice', m1);
  await recv(a, 'bob', await send(b, 'alice', 'fresh ratchet key'));
  const m2 = await send(a, 'bob', 'secret again');
  await assert.rejects(recv(eve, 'alice', m2));
  assert.equal(await recv(b, 'alice', m2), 'secret again');
});

test('identity pinning: a changed identity key for a known name is refused', async () => {
  const { a, b } = await pair();
  await recv(b, 'alice', await send(a, 'bob', 'hi'));
  const mallory = await Party.create({ opkCount: 1 });
  await mallory.startSession('bob', b.bundleWith(null));
  await assert.rejects(recv(b, 'alice', await send(mallory, 'bob', 'I am alice')), { code: 'identity_changed' });
  const fake = await Party.create({ opkCount: 1 });
  await assert.rejects(a.startSession('bob', fake.bundleWith(null)), { code: 'identity_changed' });
});

test('simultaneous initiation converges: both directions keep working', async () => {
  const a = await Party.create({ opkCount: 2 });
  const b = await Party.create({ opkCount: 2 });
  await a.startSession('bob', b.bundleWith(null));
  await b.startSession('alice', a.bundleWith(null));
  const ea = await send(a, 'bob', 'a first');
  const eb = await send(b, 'alice', 'b first');
  assert.equal(await recv(b, 'alice', ea), 'a first');
  assert.equal(await recv(a, 'bob', eb), 'b first');
  for (let i = 0; i < 4; i++) {
    assert.equal(await recv(b, 'alice', await send(a, 'bob', `a${i}`)), `a${i}`);
    assert.equal(await recv(a, 'bob', await send(b, 'alice', `b${i}`)), `b${i}`);
  }
});

test('signed prekey rotation keeps exactly one previous key', async () => {
  const b = await Party.create({ opkCount: 1 });
  const a = await Party.create({ opkCount: 1 });
  const bundle = b.bundleWith(null);
  await b.rotateSpk();
  await a.startSession('bob', bundle); // still names the previous SPK
  assert.equal(await recv(b, 'alice', await send(a, 'bob', 'old spk')), 'old spk');
  await b.rotateSpk();
  const c = await Party.create({ opkCount: 1 });
  await c.startSession('bob', bundle); // now two rotations old
  await assert.rejects(recv(b, 'carol', await send(c, 'bob', 'too old')), { code: 'unknown_prekey' });
  const d = await Party.create({ opkCount: 1 });
  await assert.rejects(d.encrypt('bob', utf8('x')), { code: 'no_session' });
});

test('wire format: envelopes and bundles round trip and reject garbage', async () => {
  const { a, b } = await pair();
  const env = await send(a, 'bob', 'x');
  assert.deepEqual(encodeEnvelope(decodeEnvelope(env)), env);
  const bundle = b.bundleWith({ id: 2, pub: b.publishable().opks[1].pub });
  assert.deepEqual(encodeBundle(decodeBundle(encodeBundle(bundle))), encodeBundle(bundle));
  for (const bad of [null, {}, { v: 2, h: '', c: '' }, { ...env, h: '!!' }, { ...env, pre: { ...env.pre, ek: 'AAAA' } }]) {
    assert.throws(() => decodeEnvelope(bad));
  }
  assert.throws(() => decodeBundle({ ...encodeBundle(bundle), spk_sig: 'AAAA' }));
});

test('safety number is symmetric and changes with either key', async () => {
  const x = new Uint8Array(64).fill(1);
  const y = new Uint8Array(64).fill(2);
  const z = new Uint8Array(64).fill(3);
  assert.equal(await safetyNumber(x, y), await safetyNumber(y, x));
  assert.notEqual(await safetyNumber(x, y), await safetyNumber(x, z));
  assert.match(await safetyNumber(x, y), /^(\d{5} ){5}\d{5}$/);
});
