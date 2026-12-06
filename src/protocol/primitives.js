// Thin wrappers over WebCrypto. No cryptographic algorithm is implemented
// here: X25519, Ed25519, HKDF-SHA-256, HMAC-SHA-256 and AES-256-GCM all come
// from the platform (the browser, or OpenSSL inside Node).

import { concat } from './encoding.js';

const subtle = globalThis.crypto.subtle;

export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

// ---- X25519 -------------------------------------------------------------

// A DH key pair is { priv: CryptoKey, pub: Uint8Array(32) }. Private keys are
// created non-extractable, so script code (including an attacker's injected
// script) cannot read the raw scalar out of the browser.
export async function x25519Generate() {
  const kp = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  return { priv: kp.privateKey, pub };
}

// Only used by the known-answer tests.
export async function x25519FromPrivate(privBytes, pubBytes) {
  const priv = await subtle.importKey('jwk',
    { kty: 'OKP', crv: 'X25519', d: b64url(privBytes), x: b64url(pubBytes) },
    { name: 'X25519' }, false, ['deriveBits']);
  return { priv, pub: pubBytes };
}

export async function x25519(priv, pubBytes) {
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 32) throw new Error('bad X25519 public key');
  const pub = await subtle.importKey('raw', pubBytes, { name: 'X25519' }, true, []);
  const out = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
  // Reject the all-zero output produced by small-order points (RFC 7748 s6.1).
  let acc = 0;
  for (const x of out) acc |= x;
  if (acc === 0) throw new Error('X25519 produced all-zero output');
  return out;
}

// ---- Ed25519 ------------------------------------------------------------

export async function ed25519Generate() {
  const kp = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  return { priv: kp.privateKey, pub };
}

// Only used by the known-answer tests.
export async function ed25519FromPrivate(privBytes, pubBytes) {
  const priv = await subtle.importKey('jwk',
    { kty: 'OKP', crv: 'Ed25519', d: b64url(privBytes), x: b64url(pubBytes) },
    { name: 'Ed25519' }, false, ['sign']);
  return { priv, pub: pubBytes };
}

export async function ed25519Sign(priv, msg) {
  return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, priv, msg));
}

export async function ed25519Verify(pubBytes, sig, msg) {
  if (pubBytes.length !== 32 || sig.length !== 64) return false;
  try {
    const pub = await subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, true, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, pub, sig, msg);
  } catch {
    return false;
  }
}

// ---- Hashes, MAC, KDF -----------------------------------------------------

export async function sha256(data) {
  return new Uint8Array(await subtle.digest('SHA-256', data));
}

export async function hmacSha256(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}

export async function hkdf(ikm, salt, info, length) {
  const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info }, k, length * 8));
}

// ---- AEAD -------------------------------------------------------------------

export async function aesGcmEncrypt(key, iv, plaintext, aad) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, plaintext));
}

// Throws on authentication failure.
export async function aesGcmDecrypt(key, iv, ciphertext, aad) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, ciphertext));
}

function b64url(b) {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export { concat };
