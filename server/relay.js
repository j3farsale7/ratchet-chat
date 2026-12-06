// The relay: a directory of prekey bundles plus a message router. It never
// holds a key that can decrypt anything. What it does enforce:
//   * a username belongs to the first Ed25519 identity key that registers it,
//     and every login proves possession of that key (challenge signature);
//   * the sender name on a forwarded message is the authenticated one, never a
//     value the client supplied;
//   * signed prekeys are checked before they are published;
//   * size, rate and queue limits.

import { webcrypto, randomBytes } from 'node:crypto';

const subtle = webcrypto.subtle;
const enc = new TextEncoder();

export const AUTH_LABEL = 'RatchetChat-v1 Auth';
export const SPK_LABEL = 'RatchetChat-v1 SPK';
const NAME_RE = /^[a-z0-9_]{3,20}$/;

export const LIMITS = {
  maxEnvelopeBytes: 32 * 1024,
  maxQueuedPerUser: 200,
  maxOpks: 100,
  ratePerSec: 20,
  burst: 60,
  opkLowWater: 5,
};

const b64 = (s) => {
  if (typeof s !== 'string') throw new Error('expected base64');
  const b = Buffer.from(s, 'base64');
  if (b.toString('base64') !== s) throw new Error('bad base64');
  return new Uint8Array(b);
};

export function authMessage(nonce, user) {
  return Buffer.concat([enc.encode(AUTH_LABEL), nonce, enc.encode(user)]);
}

async function verifyEd25519(pub, sig, msg) {
  try {
    const k = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, k, sig, msg);
  } catch {
    return false;
  }
}

function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

export class Relay {
  constructor({ now = () => Date.now(), limits = LIMITS } = {}) {
    this.now = now;
    this.limits = limits;
    this.owners = new Map();   // user -> ik_sig (base64), first come first served
    this.bundles = new Map();  // user -> { ik_sig, ik_dh, spk_id, spk, spk_sig, opks: [] }
    this.online = new Map();   // user -> client
    this.queues = new Map();   // user -> [msg]
    this.stats = { connections: 0, authenticated: 0, forwarded: 0, queued: 0, rejected: 0, bytes: 0 };
  }

  // A client is anything with send(obj) and close(). Returns the per-connection
  // handler the transport calls with each parsed JSON message.
  connect(client) {
    this.stats.connections++;
    const st = { user: null, nonce: null, pendingUser: null, pendingKey: null, tokens: this.limits.burst, last: this.now() };
    const reply = (o) => client.send(o);
    const error = (code, id) => { this.stats.rejected++; reply({ t: 'error', code, id }); };

    const handle = async (msg) => {
      if (!this.takeToken(st)) return error('rate_limited', msg && msg.id);
      if (!msg || typeof msg !== 'object' || typeof msg.t !== 'string') return error('bad_request');
      try {
        if (!st.user) return await this.preAuth(st, client, msg, reply, error);
        switch (msg.t) {
          case 'publish': return await this.publish(st, msg, reply, error);
          case 'add_opks': return this.addOpks(st, msg, reply, error);
          case 'fetch': return this.fetch(st, msg, reply, error);
          case 'send': return this.send(st, msg, reply, error);
          case 'list': return reply({ t: 'users', id: msg.id, users: this.userList() });
          default: return error('unknown_type', msg.id);
        }
      } catch {
        return error('bad_request', msg.id);
      }
    };

    const disconnect = () => {
      if (st.user && this.online.get(st.user) === client) {
        this.online.delete(st.user);
        this.broadcast({ t: 'presence', user: st.user, online: false });
      }
    };
    return { handle, disconnect, state: st };
  }

  takeToken(st) {
    const t = this.now();
    st.tokens = Math.min(this.limits.burst, st.tokens + ((t - st.last) / 1000) * this.limits.ratePerSec);
    st.last = t;
    if (st.tokens < 1) return false;
    st.tokens -= 1;
    return true;
  }

  async preAuth(st, client, msg, reply, error) {
    if (msg.t === 'hello') {
      if (typeof msg.user !== 'string' || !NAME_RE.test(msg.user)) return error('bad_name');
      const key = b64(msg.ik_sig);
      if (key.length !== 32) return error('bad_key');
      const owner = this.owners.get(msg.user);
      if (owner && owner !== msg.ik_sig) return error('name_taken');
      st.pendingUser = msg.user;
      st.pendingKey = msg.ik_sig;
      st.nonce = randomBytes(32);
      return reply({ t: 'challenge', nonce: st.nonce.toString('base64') });
    }
    if (msg.t === 'auth') {
      if (!st.nonce) return error('no_challenge');
      const nonce = st.nonce;
      st.nonce = null; // one attempt per challenge
      const ok = await verifyEd25519(b64(st.pendingKey), b64(msg.sig), authMessage(nonce, st.pendingUser));
      if (!ok) return error('auth_failed');
      const owner = this.owners.get(st.pendingUser);
      if (owner && owner !== st.pendingKey) return error('name_taken');
      this.owners.set(st.pendingUser, st.pendingKey);
      st.user = st.pendingUser;
      this.stats.authenticated++;
      const prev = this.online.get(st.user);
      this.online.set(st.user, client);
      if (prev && prev !== client) prev.close();
      reply({ t: 'welcome', user: st.user, has_bundle: this.bundles.has(st.user) });
      const q = this.queues.get(st.user) || [];
      this.queues.delete(st.user);
      for (const m of q) reply(m);
      this.broadcast({ t: 'presence', user: st.user, online: true }, st.user);
      return undefined;
    }
    return error('not_authenticated', msg.id);
  }

  checkOpks(list) {
    if (!Array.isArray(list)) throw new Error('opks');
    return list.map((o) => {
      if (!Number.isInteger(o.id) || o.id < 0 || b64(o.pub).length !== 32) throw new Error('opk');
      return { id: o.id, pub: o.pub };
    });
  }

  async publish(st, msg, reply, error) {
    const b = msg.bundle;
    if (!b || b.ik_sig !== this.owners.get(st.user)) return error('key_mismatch', msg.id);
    const ikSig = b64(b.ik_sig);
    const ikDh = b64(b.ik_dh);
    const spk = b64(b.spk);
    if (ikDh.length !== 32 || spk.length !== 32 || !Number.isInteger(b.spk_id)) return error('bad_bundle', msg.id);
    const signed = Buffer.concat([enc.encode(SPK_LABEL), ikDh, u32(b.spk_id), spk]);
    if (!(await verifyEd25519(ikSig, b64(b.spk_sig), signed))) return error('bad_signature', msg.id);
    const opks = this.checkOpks(b.opks || []).slice(0, this.limits.maxOpks);
    this.bundles.set(st.user, { ik_sig: b.ik_sig, ik_dh: b.ik_dh, spk_id: b.spk_id, spk: b.spk, spk_sig: b.spk_sig, opks });
    reply({ t: 'published', id: msg.id, opks: opks.length });
    this.broadcast({ t: 'users', users: this.userList() });
    return undefined;
  }

  addOpks(st, msg, reply, error) {
    const bundle = this.bundles.get(st.user);
    if (!bundle) return error('no_bundle', msg.id);
    const add = this.checkOpks(msg.opks);
    bundle.opks = bundle.opks.concat(add).slice(0, this.limits.maxOpks);
    return reply({ t: 'opks_added', id: msg.id, opks: bundle.opks.length });
  }

  fetch(st, msg, reply, error) {
    const b = this.bundles.get(msg.user);
    if (!b) return error('unknown_user', msg.id);
    const opk = b.opks.shift() || null;
    const { opks, ...pub } = b;
    reply({ t: 'bundle', id: msg.id, user: msg.user, bundle: { v: 1, ...pub, opk } });
    if (b.opks.length < this.limits.opkLowWater) {
      const owner = this.online.get(msg.user);
      if (owner) owner.send({ t: 'opk_low', remaining: b.opks.length });
    }
    return undefined;
  }

  send(st, msg, reply, error) {
    if (typeof msg.to !== 'string' || !this.owners.has(msg.to)) return error('unknown_user', msg.id);
    const size = Buffer.byteLength(JSON.stringify(msg.env || null));
    if (!msg.env || typeof msg.env !== 'object' || size > this.limits.maxEnvelopeBytes) return error('bad_envelope', msg.id);
    // `from` is always the authenticated name, never taken from the client.
    const out = { t: 'msg', from: st.user, env: msg.env, ts: this.now() };
    this.stats.bytes += size;
    const target = this.online.get(msg.to);
    if (target) {
      target.send(out);
      this.stats.forwarded++;
      return reply({ t: 'ack', id: msg.id, queued: false });
    }
    const q = this.queues.get(msg.to) || [];
    if (q.length >= this.limits.maxQueuedPerUser) return error('queue_full', msg.id);
    q.push(out);
    this.queues.set(msg.to, q);
    this.stats.queued++;
    return reply({ t: 'ack', id: msg.id, queued: true });
  }

  userList() {
    return [...this.bundles.keys()].sort().map((u) => ({ user: u, online: this.online.has(u) }));
  }

  broadcast(o, except) {
    for (const [u, c] of this.online) if (u !== except) c.send(o);
  }
}
