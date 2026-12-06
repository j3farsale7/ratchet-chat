// Known-answer tests from the RFCs. They check that the platform primitives
// are wired up correctly (key formats, argument order, lengths).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fromHex, toHex, utf8 } from '../src/protocol/encoding.js';
import * as P from '../src/protocol/primitives.js';

test('X25519, RFC 7748 section 6.1', async () => {
  const a = await P.x25519FromPrivate(
    fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
    fromHex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'));
  const b = await P.x25519FromPrivate(
    fromHex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'),
    fromHex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'));
  const shared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
  assert.equal(toHex(await P.x25519(a.priv, b.pub)), shared);
  assert.equal(toHex(await P.x25519(b.priv, a.pub)), shared);
});

test('X25519 rejects small-order points (all-zero output)', async () => {
  const a = await P.x25519Generate();
  await assert.rejects(P.x25519(a.priv, new Uint8Array(32)));
});

test('Ed25519, RFC 8032 section 7.1 test 1', async () => {
  const pub = fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  const k = await P.ed25519FromPrivate(fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'), pub);
  const sig = await P.ed25519Sign(k.priv, new Uint8Array(0));
  assert.equal(toHex(sig), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065'
    + '224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
  assert.equal(await P.ed25519Verify(pub, sig, new Uint8Array(0)), true);
  sig[0] ^= 1;
  assert.equal(await P.ed25519Verify(pub, sig, new Uint8Array(0)), false);
});

test('HMAC-SHA-256, RFC 4231 test case 2', async () => {
  const mac = await P.hmacSha256(utf8('Jefe'), utf8('what do ya want for nothing?'));
  assert.equal(toHex(mac), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
});

test('HKDF-SHA-256, RFC 5869 test case 1', async () => {
  const okm = await P.hkdf(new Uint8Array(22).fill(0x0b), fromHex('000102030405060708090a0b0c'),
    fromHex('f0f1f2f3f4f5f6f7f8f9'), 42);
  assert.equal(toHex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('AES-256-GCM, GCM specification test case 16', async () => {
  const key = fromHex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
  const iv = fromHex('cafebabefacedbaddecaf888');
  const pt = fromHex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
    + '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
  const aad = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
  const ct = await P.aesGcmEncrypt(key, iv, pt, aad);
  assert.equal(toHex(ct), '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
    + '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662' + '76fc6ece0f4e1768cddf8853bb2d551b');
  assert.deepEqual(await P.aesGcmDecrypt(key, iv, ct, aad), pt);
  ct[5] ^= 1;
  await assert.rejects(P.aesGcmDecrypt(key, iv, ct, aad));
});
