// Network client: speaks the relay protocol over a WebSocket and drives a
// Party. Works in browsers and in Node 22+ (both have a global WebSocket).
// All Party operations go through one queue so that concurrent sends and
// receives can never interleave inside a ratchet step.

import { Party, encodeEnvelope, decodeEnvelope, encodeBundle, decodeBundle } from './session.js';
import { toB64, fromB64, utf8, fromUtf8, concat } from './encoding.js';
import { ed25519Sign } from './primitives.js';

const AUTH_LABEL = 'RatchetChat-v1 Auth';

export class ChatClient {
  constructor({ url, user, party, WebSocketImpl = globalThis.WebSocket }) {
    this.url = url;
    this.user = user;
    this.party = party;
    this.WS = WebSocketImpl;
    this.handlers = new Map();
    this.pending = new Map();
    this.nextId = 1;
    this.queue = Promise.resolve();
    this.users = [];
  }

  static async create(opts) {
    const party = opts.party || await Party.create();
    return new ChatClient({ ...opts, party });
  }

  on(ev, fn) {
    if (!this.handlers.has(ev)) this.handlers.set(ev, []);
    this.handlers.get(ev).push(fn);
    return this;
  }

  emit(ev, ...a) {
    for (const fn of this.handlers.get(ev) || []) fn(...a);
  }

  // Serialise every operation that touches protocol state.
  locked(fn) {
    const body = async () => {
      try { return await fn(); } finally { this.emit('state'); }
    };
    const run = this.queue.then(body, body);
    this.queue = run.catch(() => {});
    return run;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const ws = new this.WS(this.url);
      this.ws = ws;
      let welcomed = false;
      ws.onopen = () => this.raw({ t: 'hello', user: this.user, ik_sig: toB64(this.party.ikSig.pub) });
      ws.onerror = () => { if (!welcomed) reject(new Error('connection failed')); };
      ws.onclose = () => {
        for (const [, p] of this.pending) p.reject(new Error('connection closed'));
        this.pending.clear();
        this.emit('close');
      };
      ws.onmessage = async (ev) => {
        let m;
        try { m = JSON.parse(ev.data); } catch { return; }
        if (!welcomed) {
          if (m.t === 'challenge') {
            const msg = concat(utf8(AUTH_LABEL), fromB64(m.nonce), utf8(this.user));
            const sig = await ed25519Sign(this.party.ikSig.priv, msg);
            this.raw({ t: 'auth', sig: toB64(sig) });
          } else if (m.t === 'welcome') {
            welcomed = true;
            try {
              await this.publish();
              resolve(this);
            } catch (e) { reject(e); }
          } else if (m.t === 'error') {
            reject(new Error(m.code));
            ws.close();
          }
          return;
        }
        this.dispatch(m);
      };
    });
  }

  raw(o) {
    this.ws.send(JSON.stringify(o));
  }

  request(o) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.raw({ ...o, id });
    });
  }

  dispatch(m) {
    if (m.id !== undefined && this.pending.has(m.id)) {
      const p = this.pending.get(m.id);
      this.pending.delete(m.id);
      if (m.t === 'error') p.reject(Object.assign(new Error(m.code), { code: m.code }));
      else p.resolve(m);
      return undefined;
    }
    switch (m.t) {
      case 'msg': return this.onEnvelope(m);
      case 'users': this.users = m.users; return this.emit('users', m.users);
      case 'presence': return this.emit('presence', m);
      case 'opk_low': return this.replenish();
      case 'error': return this.emit('error', new Error(m.code));
      default: return undefined;
    }
  }

  async publish() {
    const p = this.party.publishable();
    const b = encodeBundle({ ...p, opk: null });
    delete b.opk;
    b.opks = p.opks.map((o) => ({ id: o.id, pub: toB64(o.pub) }));
    await this.request({ t: 'publish', bundle: b });
    const users = await this.request({ t: 'list' });
    this.users = users.users;
    this.emit('users', this.users);
  }

  replenish() {
    return this.locked(async () => {
      const opks = await this.party.addOpks(20);
      await this.request({ t: 'add_opks', opks: opks.map((o) => ({ id: o.id, pub: toB64(o.pub) })) });
    });
  }

  sendText(peer, text) {
    return this.sendBytes(peer, utf8(text));
  }

  sendBytes(peer, bytes) {
    return this.locked(async () => {
      if (!this.party.hasSession(peer)) {
        const r = await this.request({ t: 'fetch', user: peer });
        await this.party.startSession(peer, decodeBundle(r.bundle));
      }
      const env = await this.party.encrypt(peer, bytes);
      const wire = encodeEnvelope(env);
      const ack = await this.request({ t: 'send', to: peer, env: wire });
      this.emit('sent', { to: peer, env: wire, queued: ack.queued });
      return ack;
    });
  }

  onEnvelope(m) {
    return this.locked(async () => {
      try {
        const pt = await this.party.decrypt(m.from, decodeEnvelope(m.env));
        let text = null;
        try { text = fromUtf8(pt); } catch { /* binary payload */ }
        this.emit('message', { from: m.from, text, bytes: pt, ts: m.ts, env: m.env });
      } catch (e) {
        this.emit('decrypt_error', { from: m.from, code: e.code || 'error', message: e.message, env: m.env });
      }
    });
  }

  close() {
    if (this.ws) this.ws.close();
  }
}
