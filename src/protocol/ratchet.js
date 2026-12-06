// Double Ratchet (Perrin and Marlinspike, "The Double Ratchet Algorithm",
// revision 1, 2016), without header encryption.
//
// Every operation that changes state works on a copy and only commits it when
// the message authenticates. A forged or corrupted message therefore never
// changes the session.

import { concat, equal, toHex, u32be, readU32be, utf8 } from './encoding.js';
import { x25519Generate, x25519, hkdf, hmacSha256, aesGcmEncrypt, aesGcmDecrypt } from './primitives.js';
import { HEADER_LEN, INFO_ROOT, INFO_MSG, MAX_SKIP, MAX_SKIPPED_TOTAL, MAX_PLAINTEXT } from './constants.js';
import { pad, unpad } from './padding.js';
import { ProtocolError } from './errors.js';

const ZERO32 = new Uint8Array(32);
const ONE = new Uint8Array([1]);
const TWO = new Uint8Array([2]);
const infoRoot = utf8(INFO_ROOT);
const infoMsg = utf8(INFO_MSG);

export async function kdfRoot(rk, dhOut) {
  const out = await hkdf(dhOut, rk, infoRoot, 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}

export async function kdfChain(ck) {
  const mk = await hmacSha256(ck, ONE);
  const next = await hmacSha256(ck, TWO);
  return [next, mk];
}

async function messageKeys(mk) {
  const out = await hkdf(mk, ZERO32, infoMsg, 44);
  return [out.slice(0, 32), out.slice(32, 44)];
}

export function encodeHeader(h) {
  return concat(h.dh, u32be(h.pn), u32be(h.n));
}

export function decodeHeader(b) {
  if (!(b instanceof Uint8Array) || b.length !== HEADER_LEN) throw new ProtocolError('bad_header');
  return { dh: b.slice(0, 32), pn: readU32be(b, 32), n: readU32be(b, 36) };
}

function clone(s) {
  return { ...s, skipped: new Map(s.skipped) };
}

// Alice: she knows Bob's signed prekey, which acts as his first ratchet key.
export async function initInitiator(sk, bobRatchetPub, ad) {
  const DHs = await x25519Generate();
  const [RK, CKs] = await kdfRoot(sk, await x25519(DHs.priv, bobRatchetPub));
  return { DHs, DHr: bobRatchetPub, RK, CKs, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map(), AD: ad };
}

// Bob: his signed prekey pair is his first ratchet key pair.
export function initResponder(sk, spkPair, ad) {
  return { DHs: spkPair, DHr: null, RK: sk, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map(), AD: ad };
}

export function canSend(s) {
  return s.CKs !== null;
}

// Returns [newState, headerBytes, ciphertext].
export async function encrypt(state, plaintext) {
  if (plaintext.length > MAX_PLAINTEXT) throw new ProtocolError('too_long');
  if (!canSend(state)) throw new ProtocolError('cannot_send', 'session has not received a message yet');
  const s = clone(state);
  const [ck, mk] = await kdfChain(s.CKs);
  s.CKs = ck;
  const header = encodeHeader({ dh: s.DHs.pub, pn: s.PN, n: s.Ns });
  s.Ns += 1;
  const [key, iv] = await messageKeys(mk);
  const ct = await aesGcmEncrypt(key, iv, pad(plaintext), concat(s.AD, header));
  return [s, header, ct];
}

// Returns [newState, plaintext]. Throws ProtocolError and leaves the caller's
// state untouched if the message does not authenticate.
export async function decrypt(state, headerBytes, ct) {
  const h = decodeHeader(headerBytes);
  const s = clone(state);
  const aad = concat(s.AD, headerBytes);

  const id = skippedId(h.dh, h.n);
  const smk = s.skipped.get(id);
  if (smk) {
    const pt = await open(smk, ct, aad);
    s.skipped.delete(id);
    return [s, pt];
  }

  if (s.DHr === null || !equal(h.dh, s.DHr)) {
    await skipKeys(s, h.pn);
    await dhRatchet(s, h);
  } else if (h.n < s.Nr) {
    throw new ProtocolError('replay', 'message key already used or expired');
  }
  await skipKeys(s, h.n);
  const [ck, mk] = await kdfChain(s.CKr);
  s.CKr = ck;
  s.Nr += 1;
  const pt = await open(mk, ct, aad);
  return [s, pt];
}

async function open(mk, ct, aad) {
  const [key, iv] = await messageKeys(mk);
  let p;
  try {
    p = await aesGcmDecrypt(key, iv, ct, aad);
  } catch {
    throw new ProtocolError('auth_failed', 'message failed authentication');
  }
  return unpad(p);
}

function skippedId(dh, n) {
  return toHex(dh) + ':' + n;
}

async function skipKeys(s, until) {
  if (s.CKr === null) return;
  if (until - s.Nr > MAX_SKIP) throw new ProtocolError('too_many_skipped');
  while (s.Nr < until) {
    const [ck, mk] = await kdfChain(s.CKr);
    s.CKr = ck;
    s.skipped.set(skippedId(s.DHr, s.Nr), mk);
    s.Nr += 1;
    if (s.skipped.size > MAX_SKIPPED_TOTAL) {
      s.skipped.delete(s.skipped.keys().next().value); // drop the oldest
    }
  }
}

async function dhRatchet(s, h) {
  s.PN = s.Ns;
  s.Ns = 0;
  s.Nr = 0;
  s.DHr = h.dh;
  [s.RK, s.CKr] = await kdfRoot(s.RK, await x25519(s.DHs.priv, s.DHr));
  s.DHs = await x25519Generate();
  [s.RK, s.CKs] = await kdfRoot(s.RK, await x25519(s.DHs.priv, s.DHr));
}
