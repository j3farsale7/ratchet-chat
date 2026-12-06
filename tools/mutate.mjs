// Bug injection (mutation testing). Each mutant is a small, deliberate bug in
// the protocol, the WebSocket layer, the relay or the client. For each one the
// repository is copied to a temporary folder, the bug is applied, and the full
// test suite runs. A mutant is "killed" when at least one test fails. Every
// mutant must be killed; a survivor means a gap in the tests.
//
// Usage: node tools/mutate.mjs [--jobs N] [--only id,id] [--no-write]

import { spawn } from 'node:child_process';
import { mkdtemp, cp, readFile, writeFile, rm, mkdir } from 'node:fs/promises';
import { tmpdir, availableParallelism } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const MUTANTS = [
  { id: 'x3dh-skip-spk-verify', file: 'src/protocol/x3dh.js', what: 'Initiator skips the signed prekey signature check',
    find: 'if (!(await verifyBundle(bundle)))', repl: 'if (false && !(await verifyBundle(bundle)))' },
  { id: 'x3dh-drop-dh4', file: 'src/protocol/x3dh.js', what: 'Initiator leaves the one-time prekey out of the key derivation',
    find: 'if (bundle.opk) dhs.push(', repl: 'if (false) dhs.push(' },
  { id: 'x3dh-ad-order', file: 'src/protocol/x3dh.js', what: 'Responder builds associated data in the wrong order',
    find: 'const ad = associatedData(pre.ikSig, pre.ikDh, me.ikSig.pub, me.ikDh.pub);', repl: 'const ad = associatedData(me.ikSig.pub, me.ikDh.pub, pre.ikSig, pre.ikDh);' },
  { id: 'dr-reuse-chain-key', file: 'src/protocol/ratchet.js', what: 'Sending chain key is not advanced (message key reuse)',
    find: '  s.CKs = ck;\n  const header', repl: '  const header' },
  { id: 'dr-header-not-in-aad', file: 'src/protocol/ratchet.js', what: 'Message header is not authenticated',
    find: 'concat(s.AD, header)', repl: 's.AD', alsoFind: 'const aad = concat(s.AD, headerBytes);', alsoRepl: 'const aad = s.AD;' },
  { id: 'dr-keep-skipped-key', file: 'src/protocol/ratchet.js', what: 'Skipped message key is not deleted after use (replay)',
    find: '    s.skipped.delete(id);\n', repl: '' },
  { id: 'dr-not-transactional', file: 'src/protocol/ratchet.js', what: 'Decrypt mutates session state before authentication',
    find: 'return { ...s, skipped: new Map(s.skipped) };', repl: 'return s;' },
  { id: 'dr-no-max-skip', file: 'src/protocol/ratchet.js', what: 'No bound on skipped message keys (DoS)',
    find: 'if (until - s.Nr > MAX_SKIP)', repl: 'if (false)' },
  { id: 'dr-pn-zero', file: 'src/protocol/ratchet.js', what: 'Previous chain length is not recorded on a ratchet step',
    find: 's.PN = s.Ns;', repl: 's.PN = 0;' },
  { id: 'dr-mk-equals-next-ck', file: 'src/protocol/ratchet.js', what: 'Message key derived with the chain key constant (mk = next ck)',
    find: 'const mk = await hmacSha256(ck, ONE);', repl: 'const mk = await hmacSha256(ck, TWO);' },
  { id: 'dr-no-new-dh-key', file: 'src/protocol/ratchet.js', what: 'No fresh DH key pair on a ratchet step (no healing)',
    find: '  s.DHs = await x25519Generate();\n  [s.RK, s.CKs]', repl: '  [s.RK, s.CKs]' },
  { id: 'const-root-label', file: 'src/protocol/constants.js', what: 'Root KDF label differs from the specification',
    find: "export const INFO_ROOT = LABEL + ' Root';", repl: "export const INFO_ROOT = LABEL + ' root';" },
  { id: 'pad-no-check', file: 'src/protocol/padding.js', what: 'Unpadding accepts malformed padding',
    find: "if (i < 0 || p[i] !== 0x80 || p.length - i > block) throw", repl: 'if (i < 0) throw' },
  { id: 'session-keep-opk', file: 'src/protocol/session.js', what: 'One-time prekey is not deleted after use',
    find: 'if (opk) this.opks.delete(pre.opkId);', repl: '' },
  { id: 'session-no-pin-check', file: 'src/protocol/session.js', what: 'Incoming session ignores a changed identity key',
    find: '    this.checkPin(peer, identity);\n    const spk', repl: '    const spk' },
  { id: 'session-keep-prekey-header', file: 'src/protocol/session.js', what: 'X3DH header is never dropped after a reply',
    find: '    rec.pre = null; // the peer', repl: '    // the peer' },
  { id: 'ws-no-unmask', file: 'server/ws.js', what: 'Server does not unmask client frames',
    find: 'payload[i] ^= b[maskOff + (i & 3)];', repl: 'payload[i] ^= 0;' },
  { id: 'ws-len16-off-by-one', file: 'server/ws.js', what: 'Off-by-one in the 16-bit length encoding',
    find: 'head.writeUInt16BE(len, 2);', repl: 'head.writeUInt16BE(len - 1, 2);' },
  { id: 'ws-allow-unmasked', file: 'server/ws.js', what: 'Server accepts unmasked client frames',
    find: 'if (this.requireMask && !masked)', repl: 'if (false && !masked)' },
  { id: 'ws-no-utf8-check', file: 'server/ws.js', what: 'Text frames are not checked for valid UTF-8',
    find: "try { s = utf8.decode(data); } catch { throw new WsError(1007, 'invalid UTF-8'); }", repl: "s = data.toString('utf8');" },
  { id: 'relay-trust-from', file: 'server/relay.js', what: 'Relay uses the sender name supplied by the client',
    find: "const out = { t: 'msg', from: st.user,", repl: "const out = { t: 'msg', from: msg.from || st.user," },
  { id: 'relay-skip-auth', file: 'server/relay.js', what: 'Relay ignores a bad login signature',
    find: "if (!ok) return error('auth_failed');", repl: '' },
  { id: 'relay-allow-squat', file: 'server/relay.js', what: 'Relay lets a new key take over an existing name',
    find: 'if (owner && owner !== ', repl: 'if (false && owner !== ', all: true },
  { id: 'relay-reuse-opk', file: 'server/relay.js', what: 'Relay hands out the same one-time prekey repeatedly',
    find: 'const opk = b.opks.shift() || null;', repl: 'const opk = b.opks[0] || null;' },
  { id: 'relay-skip-spk-verify', file: 'server/relay.js', what: 'Relay publishes bundles without checking the signature',
    find: "if (!(await verifyEd25519(ikSig, b64(b.spk_sig), signed))) return error('bad_signature', msg.id);", repl: '' },
  { id: 'http-path-traversal', file: 'server/app.js', what: 'Static file server allows path traversal',
    find: 'if (!file.startsWith(dir + path.sep)) break;', repl: '' },
  { id: 'client-no-lock', file: 'src/protocol/client.js', what: 'Client does not serialise protocol operations',
    find: 'const run = this.queue.then(body, body);', repl: 'const run = body();' },
];

function run(cwd, env) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const p = spawn(process.execPath, ['--test', '--test-reporter=tap', '--test-timeout=60000', 'test/*.test.js'], { cwd, env: { ...process.env, ...env } });
    let out = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { out += d; });
    const timer = setTimeout(() => p.kill('SIGKILL'), 300000);
    p.on('close', (code) => {
      clearTimeout(timer);
      const failed = [...out.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1]);
      resolve({ code, failed, seconds: (Date.now() - t0) / 1000 });
    });
  });
}

async function applyMutant(dir, m) {
  const f = path.join(dir, m.file);
  let src = await readFile(f, 'utf8');
  const n = src.split(m.find).length - 1;
  if (n === 0) throw new Error(`${m.id}: pattern not found in ${m.file}`);
  if (n > 1 && !m.all) throw new Error(`${m.id}: pattern found ${n} times in ${m.file}`);
  src = src.split(m.find).join(m.repl);
  if (m.alsoFind) {
    if (!src.includes(m.alsoFind)) throw new Error(`${m.id}: second pattern not found`);
    src = src.replace(m.alsoFind, m.alsoRepl);
  }
  await writeFile(f, src);
}

async function copyRepo() {
  const dir = await mkdtemp(path.join(tmpdir(), 'rc-mutant-'));
  for (const d of ['src', 'server', 'public', 'test', 'ref', 'package.json']) {
    await cp(path.join(ROOT, d), path.join(dir, d), { recursive: true });
  }
  return dir;
}

async function main() {
  const args = process.argv.slice(2);
  const jobs = Number(args[args.indexOf('--jobs') + 1]) || Math.max(1, Math.min(4, availableParallelism() - 1));
  const only = args.includes('--only') ? args[args.indexOf('--only') + 1].split(',') : null;
  const env = { TEST_SCALE: process.env.TEST_SCALE || '0.3', REQUIRE_INTEROP: '1' };
  const list = MUTANTS.filter((m) => !only || only.includes(m.id));

  console.log('Baseline (no mutation)...');
  const base = await run(ROOT, env);
  if (base.code !== 0) {
    console.error('Baseline test run failed; fix the tests first.', base.failed);
    process.exit(1);
  }
  console.log(`  passes in ${base.seconds.toFixed(1)} s\n`);

  const results = [];
  let next = 0;
  async function worker() {
    while (next < list.length) {
      const m = list[next++];
      const dir = await copyRepo();
      try {
        await applyMutant(dir, m);
        const r = await run(dir, env);
        const killed = r.code !== 0;
        results.push({ id: m.id, file: m.file, what: m.what, killed, failedTests: r.failed.length, firstFailure: r.failed[0] || null, seconds: r.seconds });
        console.log(`${killed ? 'KILLED  ' : 'SURVIVED'} ${m.id.padEnd(28)} ${r.failed.length} failing test(s)${r.failed[0] ? ', e.g. "' + r.failed[0] + '"' : ''}`);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }
  }
  await Promise.all(Array.from({ length: jobs }, worker));
  results.sort((a, b) => list.findIndex((m) => m.id === a.id) - list.findIndex((m) => m.id === b.id));
  const killed = results.filter((r) => r.killed).length;
  console.log(`\n${killed}/${results.length} mutants killed`);
  if (!only && !args.includes('--no-write')) {
    await mkdir(path.join(ROOT, 'docs', 'results'), { recursive: true });
    await writeFile(path.join(ROOT, 'docs', 'results', 'mutation.json'), JSON.stringify({ killed, total: results.length, results }, null, 2) + '\n');
  }
  process.exit(killed === results.length ? 0 : 1);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
