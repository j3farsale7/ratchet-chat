// Measurements behind the results tables and figures. Writes
// docs/results/bench.json. Numbers depend on the machine; the README records
// the machine they came from.
//
// Usage: node tools/bench.mjs [--quick]

import { writeFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Party, encodeEnvelope, decodeEnvelope } from '../src/protocol/session.js';
import { utf8 } from '../src/protocol/encoding.js';
import { createServer } from '../server/app.js';
import { ChatClient } from '../src/protocol/client.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const QUICK = process.argv.includes('--quick');
const N = (n) => (QUICK ? Math.max(5, Math.round(n / 10)) : n);

const now = () => Number(process.hrtime.bigint()) / 1e6; // ms
const pct = (arr, p) => { const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };
const mean = (arr) => arr.reduce((a, b) => a + b, 0) / arr.length;

async function pair(opk = true) {
  const a = await Party.create({ opkCount: 1 });
  const b = await Party.create({ opkCount: 1 });
  await a.startSession('bob', b.bundleWith(opk ? b.publishable().opks[0] : null));
  return { a, b };
}

async function timeIt(n, fn) {
  for (let i = 0; i < Math.min(20, n); i++) await fn(i); // warm-up
  const t = [];
  for (let i = 0; i < n; i++) { const t0 = now(); await fn(i); t.push(now() - t0); }
  return { mean: mean(t), p50: pct(t, 50), p95: pct(t, 95), n };
}

async function protocolCosts() {
  const out = {};
  out.partyCreate20 = await timeIt(N(50), () => Party.create({ opkCount: 20 }));
  // X3DH handshake: initiator side, then the responder's first decrypt.
  {
    const b = await Party.create({ opkCount: 0 });
    const a = await Party.create({ opkCount: 0 });
    const opks = await b.addOpks(N(300) + 20);
    let i = 0;
    out.x3dhInitiate = await timeIt(N(300), () => a.startSession(`bob${i}`, b.bundleWith(opks[i++])));
  }
  const pt = utf8('x'.repeat(100));
  // Steady chain (no DH step): Alice sends many in a row, Bob decrypts in order.
  {
    const { a, b } = await pair();
    await b.decrypt('alice', await a.encrypt('bob', pt));
    out.encryptSameChain = await timeIt(N(2000), () => a.encrypt('bob', pt));
    const { a: a2, b: b2 } = await pair();
    await b2.decrypt('alice', await a2.encrypt('bob', pt));
    const envs = [];
    for (let k = 0; k < N(2000) + 20; k++) envs.push(await a2.encrypt('bob', pt));
    let i = 0;
    out.decryptSameChain = await timeIt(N(2000), () => b2.decrypt('alice', envs[i++]));
  }
  // Alternating: every message triggers a DH ratchet step on receipt.
  {
    const { a, b } = await pair();
    let turn = 0;
    await b.decrypt('alice', await a.encrypt('bob', pt));
    out.roundTripWithRatchet = await timeIt(N(1000), async () => {
      // Each send follows a receive, so every decrypt performs a DH ratchet step.
      const [s, r, to, from] = turn++ % 2 ? [a, b, 'bob', 'alice'] : [b, a, 'alice', 'bob'];
      await r.decrypt(from, await s.encrypt(to, pt));
    });
  }
  return out;
}

async function skipCost() {
  const rows = [];
  for (const gap of [0, 10, 50, 100, 250, 500, 1000]) {
    const t = [];
    for (let rep = 0; rep < (QUICK ? 2 : 8); rep++) {
      const { a, b } = await pair();
      await b.decrypt('alice', await a.encrypt('bob', utf8('setup')));
      for (let i = 0; i < gap; i++) await a.encrypt('bob', utf8('lost'));
      const env = await a.encrypt('bob', utf8('late'));
      const t0 = now();
      await b.decrypt('alice', env);
      t.push(now() - t0);
    }
    rows.push({ gap, ms: mean(t) });
  }
  return rows;
}

async function overhead() {
  const rows = [];
  const { a, b } = await pair();
  for (let len = 0; len <= 1024; len += 4) {
    const first = encodeEnvelope(await a.encrypt('bob', utf8('y'.repeat(len))));
    rows.push({ len, wireWithX3dh: JSON.stringify(first).length });
  }
  for (const r of rows) r.cipherBytes = Math.ceil((r.len + 1) / 64) * 64 + 16;
  // After the first reply the X3DH header is dropped.
  await b.decrypt('alice', decodeEnvelope(encodeEnvelope(await a.encrypt('bob', utf8('z')))));
  await a.decrypt('bob', await b.encrypt('alice', utf8('ok')));
  for (const r of rows) {
    r.wire = JSON.stringify(encodeEnvelope(await a.encrypt('bob', utf8('y'.repeat(r.len))))).length;
  }
  return rows;
}

async function relayLoad() {
  const rows = [];
  const pairs = QUICK ? [1, 4] : [1, 2, 4, 8, 16, 32];
  for (const np of pairs) {
    const server = createServer();
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const url = `ws://127.0.0.1:${server.address().port}/ws`;
    const clients = [];
    for (let i = 0; i < np; i++) {
      const s = await (await ChatClient.create({ url, user: `snd${i}` })).connect();
      const r = await (await ChatClient.create({ url, user: `rcv${i}` })).connect();
      clients.push([s, r]);
    }
    // Lift the per-connection rate limit for the load test only.
    server.relay.limits = { ...server.relay.limits, ratePerSec: 1e9, burst: 1e9 };
    for (const [, r] of clients) r.connected = true;
    const perPair = N(200);
    const lat = [];
    const t0 = now();
    await Promise.all(clients.map(async ([s, r], i) => {
      const sentAt = new Map();
      let got = 0;
      const done = new Promise((resolve) => {
        r.on('message', (m) => { lat.push(now() - sentAt.get(m.text)); if (++got === perPair) resolve(); });
      });
      for (let k = 0; k < perPair; k++) {
        const text = `p${i} m${k}`;
        sentAt.set(text, now());
        await s.sendText(`rcv${i}`, text);
      }
      await done;
    }));
    const secs = (now() - t0) / 1000;
    rows.push({ pairs: np, messages: np * perPair, msgsPerSec: (np * perPair) / secs, p50: pct(lat, 50), p95: pct(lat, 95), p99: pct(lat, 99) });
    for (const [s, r] of clients) { s.close(); r.close(); }
    server.close();
    console.log(`  relay ${np} pair(s): ${rows.at(-1).msgsPerSec.toFixed(0)} msg/s, p50 ${rows.at(-1).p50.toFixed(2)} ms`);
  }
  return rows;
}

const result = {
  machine: { cpu: os.cpus()[0].model.trim(), cores: os.cpus().length, node: process.version, platform: `${os.platform()} ${os.arch()}` },
  quick: QUICK,
};
console.log('protocol costs...');
result.protocol = await protocolCosts();
console.log('skipped-key cost...');
result.skip = await skipCost();
console.log('wire overhead...');
result.overhead = await overhead();
console.log('relay load...');
result.relay = await relayLoad();
await mkdir(path.join(ROOT, 'docs', 'results'), { recursive: true });
await writeFile(path.join(ROOT, 'docs', 'results', 'bench.json'), JSON.stringify(result, null, 2) + '\n');
for (const [k, v] of Object.entries(result.protocol)) console.log(`  ${k.padEnd(22)} mean ${v.mean.toFixed(3)} ms  p95 ${v.p95.toFixed(3)} ms`);
console.log('wrote docs/results/bench.json');
process.exit(0);
