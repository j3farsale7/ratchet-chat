// Random conversation driver shared by the JS-only and the cross-language
// random tests. Two endpoints exchange messages through an adversarial
// network that reorders, drops, duplicates and corrupts. The model is simple:
// every message that is delivered unmodified must decrypt to exactly what was
// sent, and every replayed or corrupted message must be rejected.

import { prng } from './helpers.js';
import { encodeEnvelope, decodeEnvelope } from '../src/protocol/session.js';
import { utf8, fromUtf8 } from '../src/protocol/encoding.js';

export function jsEndpoint(name, party) {
  return {
    name,
    party,
    canSend: (peer) => party.hasSession(peer),
    send: async (peer, text) => encodeEnvelope(await party.encrypt(peer, utf8(text))),
    recv: async (peer, env) => fromUtf8(await party.decrypt(peer, decodeEnvelope(env))),
  };
}

// An endpoint is { name, send(peerName, text) -> env, recv(peerName, env) -> text, canSend(peerName) }.
export async function runScenario(seed, A, B, { steps = 120 } = {}) {
  const r = prng(seed);
  const stats = { sent: 0, delivered: 0, outOfOrder: 0, dropped: 0, replays: 0, tampers: 0, ratchetTurns: 0 };
  const links = {
    [A.name]: { from: A, to: B, queue: [], done: [] },
    [B.name]: { from: B, to: A, queue: [], done: [] },
  };
  let lastSender = null;
  let counter = 0;

  async function send(link) {
    const text = `${link.from.name}#${counter++}:${'x'.repeat(r.int(200))}`;
    const env = await link.from.send(link.to.name, text);
    link.queue.push({ env, text, seq: stats.sent });
    stats.sent++;
    if (lastSender !== link.from.name) stats.ratchetTurns++;
    lastSender = link.from.name;
  }

  async function deliver(link, idx) {
    const [m] = link.queue.splice(idx, 1);
    if (link.queue.some((q) => q.seq < m.seq)) stats.outOfOrder++;
    const got = await link.to.recv(link.from.name, m.env);
    if (got !== m.text) throw new Error(`seed ${seed}: wrong plaintext, expected ${m.text.slice(0, 20)}, got ${String(got).slice(0, 20)}`);
    link.done.push(m);
    stats.delivered++;
  }

  async function mustReject(link, env, what) {
    let ok = false;
    try { await link.to.recv(link.from.name, env); } catch { ok = true; }
    if (!ok) throw new Error(`seed ${seed}: ${what} was accepted`);
  }

  for (let step = 0; step < steps; step++) {
    const roll = r.int(100);
    const link = links[r.next() < 0.5 ? A.name : B.name];
    if (roll < 40) {
      if (link.from.canSend(link.to.name)) await send(link);
    } else if (roll < 80) {
      if (link.queue.length) await deliver(link, r.int(link.queue.length));
    } else if (roll < 86) {
      if (link.queue.length) { link.queue.splice(r.int(link.queue.length), 1); stats.dropped++; }
    } else if (roll < 93) {
      if (link.done.length) { await mustReject(link, r.pick(link.done).env, 'replay'); stats.replays++; }
    } else if (link.queue.length) {
      const m = r.pick(link.queue);
      const env = structuredClone(m.env);
      const field = r.next() < 0.5 ? 'c' : 'h';
      const bytes = Buffer.from(env[field], 'base64');
      bytes[r.int(bytes.length)] ^= 1 << r.int(8);
      env[field] = bytes.toString('base64');
      await mustReject(link, env, 'tampered message');
      stats.tampers++;
    }
  }
  // Drain: everything still in flight must arrive intact, in random order.
  for (const link of Object.values(links)) {
    while (link.queue.length) await deliver(link, r.int(link.queue.length));
  }
  return stats;
}

export function addStats(total, s) {
  for (const [k, v] of Object.entries(s)) total[k] = (total[k] || 0) + v;
  return total;
}
