import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toB64, fromB64, toHex, fromHex, u32be, readU32be } from '../src/protocol/encoding.js';
import { pad, unpad } from '../src/protocol/padding.js';
import { prng, SEED } from './helpers.js';

test('base64 matches Node Buffer on random inputs (reference model)', () => {
  const r = prng(SEED);
  for (let i = 0; i < 2000; i++) {
    const b = r.bytes(r.int(70));
    const ref = Buffer.from(b).toString('base64');
    assert.equal(toB64(b), ref);
    assert.deepEqual(fromB64(ref), b);
  }
});

test('base64 rejects malformed input', () => {
  for (const s of ['abc', 'ab$=', '====', 'a===', 'ab=c']) assert.throws(() => fromB64(s));
});

test('hex and u32 round trip', () => {
  assert.equal(toHex(fromHex('00ff10ab')), '00ff10ab');
  for (const n of [0, 1, 255, 65536, 0xdeadbeef, 0xffffffff]) assert.equal(readU32be(u32be(n), 0), n);
  assert.throws(() => u32be(-1));
  assert.throws(() => u32be(2 ** 32));
});

test('padding round trips and always hides length within a 64-byte bucket', () => {
  const r = prng(SEED + 1);
  for (let len = 0; len < 300; len++) {
    const pt = r.bytes(len);
    const p = pad(pt);
    assert.equal(p.length % 64, 0);
    assert.ok(p.length > len && p.length <= len + 64);
    assert.deepEqual(unpad(p), pt);
  }
});

test('unpad rejects bad padding', () => {
  assert.throws(() => unpad(new Uint8Array(64)));          // no 0x80 marker
  assert.throws(() => unpad(new Uint8Array(63)));          // not a block multiple
  const p = new Uint8Array(128); p[0] = 0x80;              // marker more than a block from the end
  assert.throws(() => unpad(p));
  const q = pad(new Uint8Array([1, 2, 3])); q[q.length - 1] = 1;
  assert.throws(() => unpad(q));
});
