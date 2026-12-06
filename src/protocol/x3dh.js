// Extended Triple Diffie-Hellman key agreement (Marlinspike and Perrin, 2016),
// adapted to use separate Ed25519 (signing) and X25519 (DH) identity keys
// instead of XEdDSA. Both identity keys are bound together by the signed
// prekey signature, so neither can be swapped on its own.

import { concat, utf8, u32be } from './encoding.js';
import { x25519, x25519Generate, hkdf, ed25519Sign, ed25519Verify } from './primitives.js';
import { INFO_X3DH, SPK_SIG_LABEL, LABEL } from './constants.js';
import { ProtocolError } from './errors.js';

const FF32 = new Uint8Array(32).fill(0xff);
const ZERO32 = new Uint8Array(32);
const infoX3dh = utf8(INFO_X3DH);

export function spkSignedData(ikDh, spkId, spkPub) {
  return concat(utf8(SPK_SIG_LABEL), ikDh, u32be(spkId), spkPub);
}

export async function signSpk(ikSigPriv, ikDh, spkId, spkPub) {
  return ed25519Sign(ikSigPriv, spkSignedData(ikDh, spkId, spkPub));
}

export async function verifyBundle(b) {
  return ed25519Verify(b.ikSig, b.spkSig, spkSignedData(b.ikDh, b.spkId, b.spk));
}

// AD binds the session to both parties' identity keys, initiator first.
export function associatedData(initIkSig, initIkDh, respIkSig, respIkDh) {
  return concat(utf8(LABEL), initIkSig, initIkDh, respIkSig, respIkDh);
}

async function deriveSk(dhs) {
  return hkdf(concat(FF32, ...dhs), ZERO32, infoX3dh, 32);
}

// Initiator side. `me` = { ikSig: {pub}, ikDh: {priv, pub} }.
// Returns { sk, ad, pre } where `pre` goes on the wire.
export async function initiate(me, bundle) {
  if (!(await verifyBundle(bundle))) throw new ProtocolError('bad_signature', 'signed prekey signature is invalid');
  const ek = await x25519Generate();
  const dhs = [
    await x25519(me.ikDh.priv, bundle.spk),
    await x25519(ek.priv, bundle.ikDh),
    await x25519(ek.priv, bundle.spk),
  ];
  if (bundle.opk) dhs.push(await x25519(ek.priv, bundle.opk.pub));
  const sk = await deriveSk(dhs);
  const ad = associatedData(me.ikSig.pub, me.ikDh.pub, bundle.ikSig, bundle.ikDh);
  const pre = {
    ikSig: me.ikSig.pub, ikDh: me.ikDh.pub, ek: ek.pub,
    spkId: bundle.spkId, opkId: bundle.opk ? bundle.opk.id : null,
  };
  return { sk, ad, pre };
}

// Responder side. `spk` and `opk` are the private pairs the initiator named.
export async function respond(me, pre, spk, opk) {
  const dhs = [
    await x25519(spk.priv, pre.ikDh),
    await x25519(me.ikDh.priv, pre.ek),
    await x25519(spk.priv, pre.ek),
  ];
  if (opk) dhs.push(await x25519(opk.priv, pre.ek));
  const sk = await deriveSk(dhs);
  const ad = associatedData(pre.ikSig, pre.ikDh, me.ikSig.pub, me.ikDh.pub);
  return { sk, ad };
}
