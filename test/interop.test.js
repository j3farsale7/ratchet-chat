// Cross-implementation tests: the JavaScript protocol against the independent
// Python reference (ref/ratchet_ref.py). Any disagreement in the key schedule,
// AAD, header or padding makes decryption fail.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { Party, encodeEnvelope, decodeEnvelope, encodeBundle, decodeBundle } from '../src/protocol/session.js';
import { utf8, fromUtf8, toB64, fromB64 } from '../src/protocol/encoding.js';
import { runScenario, addStats, jsEndpoint } from './scenario.js';
import { SEED, SCALE } from './helpers.js';

const PY = process.env.PYTHON || 'python3';
const REF = fileURLToPath(new URL('../ref/ratchet_ref.py', import.meta.url));
const probe = spawnSync(PY, ['-c', 'import cryptography'], { encoding: 'utf8' });
const skip = probe.status !== 0 && process.env.REQUIRE_INTEROP !== '1'
  ? 'Python with the cryptography package not found (pip install cryptography)' : false;

class RefProcess {
  constructor() {
    this.p = spawn(PY, [REF], { stdio: ['pipe', 'pipe', 'inherit'] });
    this.waiting = [];
    createInterface({ input: this.p.stdout }).on('line', (l) => this.waiting.shift()(JSON.parse(l)));
  }

  call(req) {
    return new Promise((resolve) => {
      this.waiting.push(resolve);
      this.p.stdin.write(JSON.stringify(req) + '\n');
    });
  }

  close() { this.p.stdin.end(); }
}

function refEndpoint(name, ref) {
  const sessions = new Set();
  return {
    name,
    canSend: (peer) => sessions.has(peer),
    markSession: (peer) => sessions.add(peer),
    send: async (peer, text) => {
      const r = await ref.call({ op: 'encrypt', peer, pt: toB64(utf8(text)) });
      if (r.error) throw new Error(r.error);
      return r.env;
    },
    recv: async (peer, env) => {
      const r = await ref.call({ op: 'decrypt', peer, env });
      if (r.error) throw new Error(r.error);
      sessions.add(peer);
      return fromUtf8(fromB64(r.pt));
    },
  };
}

test('interop: JS initiator to Python responder and back', { skip }, async () => {
  const ref = new RefProcess();
  try {
    const a = await Party.create({ opkCount: 1 });
    const { bundle } = await ref.call({ op: 'bundle' });
    await a.startSession('bob', decodeBundle(bundle));
    const env = encodeEnvelope(await a.encrypt('bob', utf8('hello from JS')));
    assert.equal(fromUtf8(fromB64((await ref.call({ op: 'decrypt', peer: 'alice', env })).pt)), 'hello from JS');
    const back = await ref.call({ op: 'encrypt', peer: 'alice', pt: toB64(utf8('hello from Python')) });
    assert.equal(fromUtf8(await a.decrypt('bob', decodeEnvelope(back.env))), 'hello from Python');
  } finally { ref.close(); }
});

test('interop: Python initiator to JS responder, with and without OPK', { skip }, async () => {
  for (const useOpk of [true, false]) {
    const ref = new RefProcess();
    try {
      const b = await Party.create({ opkCount: 1 });
      const opk = useOpk ? b.publishable().opks[0] : null;
      assert.deepEqual(await ref.call({ op: 'start', peer: 'bob', bundle: encodeBundle(b.bundleWith(opk)) }), {});
      const r = await ref.call({ op: 'encrypt', peer: 'bob', pt: toB64(utf8('hi JS')) });
      assert.equal(fromUtf8(await b.decrypt('alice', decodeEnvelope(r.env))), 'hi JS');
      assert.equal(b.opks.size, useOpk ? 0 : 1);
    } finally { ref.close(); }
  }
});

test('interop: Python rejects a JS bundle with a bad signature', { skip }, async () => {
  const ref = new RefProcess();
  try {
    const b = await Party.create({ opkCount: 1 });
    const bundle = encodeBundle(b.bundleWith(null));
    bundle.spk = toB64(fromB64(bundle.ik_dh)); // swap in a different key
    assert.ok((await ref.call({ op: 'start', peer: 'bob', bundle })).error);
  } finally { ref.close(); }
});

const SCENARIOS = Math.round(40 * SCALE);

test(`interop: random adversarial conversations, JS and Python (${SCENARIOS} scenarios)`, { skip }, async (t) => {
  const total = {};
  for (let i = 0; i < SCENARIOS; i++) {
    const ref = new RefProcess();
    try {
      const js = await Party.create({ opkCount: 2 });
      const jsEnd = jsEndpoint('alice', js);
      const pyEnd = refEndpoint('bob', ref);
      if (i % 2 === 0) {
        const { bundle } = await ref.call({ op: 'bundle', opk: i % 4 === 0 });
        await js.startSession('bob', decodeBundle(bundle));
        addStats(total, await runScenario(SEED + 10000 + i, jsEnd, pyEnd));
      } else {
        const r = await ref.call({ op: 'start', peer: 'alice', bundle: encodeBundle(js.bundleWith(i % 4 === 1 ? js.publishable().opks[0] : null)) });
        assert.deepEqual(r, {});
        pyEnd.markSession('alice');
        addStats(total, await runScenario(SEED + 10000 + i, pyEnd, jsEnd));
      }
    } finally { ref.close(); }
  }
  t.diagnostic(`STATS random-interop ${JSON.stringify({ scenarios: SCENARIOS, ...total })}`);
});
