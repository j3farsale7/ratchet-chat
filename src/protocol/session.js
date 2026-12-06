// A Party is one user's protocol state: identity keys, prekeys, and the
// sessions with each peer. It knows nothing about the network; the client
// hands it bundles and envelopes and gets envelopes and plaintext back.

import { toB64, fromB64, toHex, concat, utf8, equal } from './encoding.js';
import { x25519Generate, ed25519Generate, sha256 } from './primitives.js';
import * as x3dh from './x3dh.js';
import * as dr from './ratchet.js';
import { VERSION, MAX_SESSIONS, SAFETY_LABEL } from './constants.js';
import { ProtocolError } from './errors.js';

// ---- wire format ----------------------------------------------------------

export function encodeEnvelope(e) {
  const out = { v: VERSION, h: toB64(e.header), c: toB64(e.ct) };
  if (e.pre) {
    out.pre = {
      ik_sig: toB64(e.pre.ikSig), ik_dh: toB64(e.pre.ikDh), ek: toB64(e.pre.ek),
      spk_id: e.pre.spkId, opk_id: e.pre.opkId,
    };
  }
  return out;
}

export function decodeEnvelope(o) {
  if (!o || typeof o !== 'object' || o.v !== VERSION) throw new ProtocolError('bad_envelope', 'unknown version');
  try {
    const e = { header: fromB64(o.h), ct: fromB64(o.c), pre: null };
    if (o.pre) {
      const p = o.pre;
      e.pre = {
        ikSig: fromB64(p.ik_sig), ikDh: fromB64(p.ik_dh), ek: fromB64(p.ek),
        spkId: p.spk_id, opkId: p.opk_id === null || p.opk_id === undefined ? null : p.opk_id,
      };
      for (const k of ['ikSig', 'ikDh', 'ek']) if (e.pre[k].length !== 32) throw new Error();
      if (!Number.isInteger(e.pre.spkId) || (e.pre.opkId !== null && !Number.isInteger(e.pre.opkId))) throw new Error();
    }
    return e;
  } catch {
    throw new ProtocolError('bad_envelope', 'malformed envelope');
  }
}

export function encodeBundle(b) {
  return {
    v: VERSION, ik_sig: toB64(b.ikSig), ik_dh: toB64(b.ikDh),
    spk_id: b.spkId, spk: toB64(b.spk), spk_sig: toB64(b.spkSig),
    opk: b.opk ? { id: b.opk.id, pub: toB64(b.opk.pub) } : null,
  };
}

export function decodeBundle(o) {
  try {
    const b = {
      ikSig: fromB64(o.ik_sig), ikDh: fromB64(o.ik_dh), spkId: o.spk_id,
      spk: fromB64(o.spk), spkSig: fromB64(o.spk_sig),
      opk: o.opk ? { id: o.opk.id, pub: fromB64(o.opk.pub) } : null,
    };
    if (b.ikSig.length !== 32 || b.ikDh.length !== 32 || b.spk.length !== 32 || b.spkSig.length !== 64) throw new Error();
    if (!Number.isInteger(b.spkId) || (b.opk && (!Number.isInteger(b.opk.id) || b.opk.pub.length !== 32))) throw new Error();
    return b;
  } catch {
    throw new ProtocolError('bad_bundle', 'malformed prekey bundle');
  }
}

// ---- safety numbers -------------------------------------------------------

export async function safetyNumber(ikA, ikB) {
  const [x, y] = [ikA, ikB].sort((a, b) => (toHex(a) < toHex(b) ? -1 : 1));
  const d = await sha256(concat(utf8(SAFETY_LABEL), x, y));
  const groups = [];
  for (let i = 0; i < 6; i++) {
    let n = 0;
    for (let j = 0; j < 5; j++) n = n * 256 + d[i * 5 + j];
    groups.push(String(n % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}

// ---- Party --------------------------------------------------------------

export class Party {
  static async create({ opkCount = 20 } = {}) {
    const p = new Party();
    p.ikSig = await ed25519Generate();
    p.ikDh = await x25519Generate();
    p.spks = new Map();     // id -> pair; current and previous are kept
    p.spkSigs = new Map();
    p.spkId = 0;
    p.opks = new Map();     // id -> pair, deleted after use
    p.nextOpkId = 1;
    p.sessions = new Map(); // peer -> [record], most recent first
    p.pinned = new Map();   // peer -> identity blob (trust on first use)
    await p.rotateSpk();
    await p.addOpks(opkCount);
    return p;
  }

  // Plain-data copy of the whole state. Every value is structured-cloneable
  // (CryptoKey, Uint8Array, Map), so the browser can keep it in IndexedDB
  // without ever exporting a private key.
  snapshot() {
    const { ikSig, ikDh, spks, spkSigs, spkId, opks, nextOpkId, sessions, pinned } = this;
    return { ikSig, ikDh, spks, spkSigs, spkId, opks, nextOpkId, sessions, pinned };
  }

  static restore(snap) {
    return Object.assign(new Party(), snap);
  }

  get identity() {
    return concat(this.ikSig.pub, this.ikDh.pub);
  }

  async rotateSpk() {
    this.spkId += 1;
    const pair = await x25519Generate();
    this.spks.set(this.spkId, pair);
    this.spkSigs.set(this.spkId, await x3dh.signSpk(this.ikSig.priv, this.ikDh.pub, this.spkId, pair.pub));
    for (const id of [...this.spks.keys()]) if (id < this.spkId - 1) { this.spks.delete(id); this.spkSigs.delete(id); }
  }

  async addOpks(n) {
    const out = [];
    for (let i = 0; i < n; i++) {
      const id = this.nextOpkId++;
      const pair = await x25519Generate();
      this.opks.set(id, pair);
      out.push({ id, pub: pair.pub });
    }
    return out;
  }

  // What gets uploaded to the server: the signed prekey plus a list of
  // one-time prekeys. The server hands out one OPK per bundle fetch.
  publishable() {
    return {
      ikSig: this.ikSig.pub, ikDh: this.ikDh.pub, spkId: this.spkId,
      spk: this.spks.get(this.spkId).pub, spkSig: this.spkSigs.get(this.spkId),
      opks: [...this.opks].map(([id, pair]) => ({ id, pub: pair.pub })),
    };
  }

  bundleWith(opk) {
    const p = this.publishable();
    return { ikSig: p.ikSig, ikDh: p.ikDh, spkId: p.spkId, spk: p.spk, spkSig: p.spkSig, opk: opk || null };
  }

  hasSession(peer) {
    return (this.sessions.get(peer) || []).length > 0;
  }

  checkPin(peer, identity) {
    const known = this.pinned.get(peer);
    if (known && !equal(known, identity)) {
      throw new ProtocolError('identity_changed', `identity key for ${peer} has changed`);
    }
  }

  peerIdentity(peer) {
    return this.pinned.get(peer) || null;
  }

  async safetyNumberWith(peer) {
    const id = this.pinned.get(peer);
    return id ? safetyNumber(this.identity, id) : null;
  }

  // Start a session from a fetched bundle (initiator side).
  async startSession(peer, bundle) {
    const identity = concat(bundle.ikSig, bundle.ikDh);
    this.checkPin(peer, identity);
    // initiate() verifies the signed prekey before anything is trusted or pinned.
    const { sk, ad, pre } = await x3dh.initiate({ ikSig: this.ikSig, ikDh: this.ikDh }, bundle);
    const ratchet = await dr.initInitiator(sk, bundle.spk, ad);
    this.pinned.set(peer, identity);
    this.addRecord(peer, { ratchet, pre, ek: pre.ek });
  }

  addRecord(peer, rec) {
    const list = this.sessions.get(peer) || [];
    list.unshift(rec);
    if (list.length > MAX_SESSIONS) list.length = MAX_SESSIONS;
    this.sessions.set(peer, list);
  }

  async encrypt(peer, plaintext) {
    const list = this.sessions.get(peer);
    if (!list || !list.length) throw new ProtocolError('no_session', `no session with ${peer}`);
    const rec = list[0];
    const [state, header, ct] = await dr.encrypt(rec.ratchet, plaintext);
    rec.ratchet = state;
    return { pre: rec.pre, header, ct };
  }

  async decrypt(peer, env) {
    const list = this.sessions.get(peer) || [];
    if (env.pre) {
      const rec = list.find((r) => r.ek && equal(r.ek, env.pre.ek));
      if (rec) return this.decryptWith(peer, rec, env);
      return this.acceptNewSession(peer, env);
    }
    let lastErr = new ProtocolError('no_session', `no session with ${peer}`);
    for (const rec of list) {
      try {
        return await this.decryptWith(peer, rec, env);
      } catch (e) {
        if (!(e instanceof ProtocolError)) throw e;
        lastErr = e;
      }
    }
    throw lastErr;
  }

  async decryptWith(peer, rec, env) {
    const [state, pt] = await dr.decrypt(rec.ratchet, env.header, env.ct);
    rec.ratchet = state;
    rec.pre = null; // the peer has our session, stop sending the X3DH header
    const list = this.sessions.get(peer);
    const i = list.indexOf(rec);
    if (i > 0) { list.splice(i, 1); list.unshift(rec); }
    return pt;
  }

  async acceptNewSession(peer, env) {
    const pre = env.pre;
    const identity = concat(pre.ikSig, pre.ikDh);
    this.checkPin(peer, identity);
    const spk = this.spks.get(pre.spkId);
    if (!spk) throw new ProtocolError('unknown_prekey', 'signed prekey not found');
    let opk = null;
    if (pre.opkId !== null) {
      opk = this.opks.get(pre.opkId);
      if (!opk) throw new ProtocolError('unknown_prekey', 'one-time prekey not found or already used');
    }
    const { sk, ad } = await x3dh.respond({ ikSig: this.ikSig, ikDh: this.ikDh }, pre, spk, opk);
    const ratchet0 = dr.initResponder(sk, spk, ad);
    const [ratchet, pt] = await dr.decrypt(ratchet0, env.header, env.ct);
    // Only now, after the message authenticated, commit everything.
    if (opk) this.opks.delete(pre.opkId);
    this.pinned.set(peer, identity);
    this.addRecord(peer, { ratchet, pre: null, ek: pre.ek });
    return pt;
  }

  // Introspection for the protocol inspector panel in the UI.
  describe(peer) {
    const list = this.sessions.get(peer) || [];
    if (!list.length) return null;
    const s = list[0].ratchet;
    return {
      sessions: list.length,
      sendingKey: toHex(s.DHs.pub),
      receivingKey: s.DHr ? toHex(s.DHr) : null,
      sent: s.Ns, received: s.Nr, previousChain: s.PN,
      skippedKeys: s.skipped.size,
      pendingPrekeyHeader: !!list[0].pre,
    };
  }
}
