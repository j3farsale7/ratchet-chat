// Draws the SVG figures in docs/ from docs/results/*.json (written by
// tools/bench.mjs and tools/mutate.mjs), plus the architecture and protocol
// diagrams. No dependencies: the SVG is written by hand.
//
// Usage: node tools/figures.mjs

import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = path.join(ROOT, 'docs');
const C = { s1: '#257de0', s2: '#f47230', s3: '#00b894', ink: '#191919', ink2: '#666666', grid: '#e6e6e6', axis: '#bdbdbd', bg: '#ffffff', box: '#f4f6fa', boxLine: '#c9d1de' };
const FONT = 'font-family="-apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif"';
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function niceMax(v) {
  const p = 10 ** Math.floor(Math.log10(v || 1));
  for (const m of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}
const fmt = (v) => (v >= 1000 ? `${+(v / 1000).toFixed(1)}k` : v >= 10 ? String(Math.round(v)) : String(+v.toFixed(2)));

// Line chart. series: [{ name, color, points: [[x, y]], label }]
function lineChart({ title, subtitle, xLabel, yLabel, series, xTicks, xLog = false, yMax, step = false }) {
  const W = 720; const H = 400; const L = 70; const R = 150; const T = 64; const B = 56;
  const pw = W - L - R; const ph = H - T - B;
  const xs = series.flatMap((s) => s.points.map((p) => p[0]));
  const ys = series.flatMap((s) => s.points.map((p) => p[1]));
  const xMin = Math.min(...xs); const xMax = Math.max(...xs);
  const ym = yMax || niceMax(Math.max(...ys) * 1.05);
  const tx = (x) => L + (xLog ? (Math.log10(x + 1) - Math.log10(xMin + 1)) / (Math.log10(xMax + 1) - Math.log10(xMin + 1)) : (x - xMin) / (xMax - xMin)) * pw;
  const ty = (y) => T + ph - (y / ym) * ph;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" ${FONT}>\n<rect width="${W}" height="${H}" fill="${C.bg}"/>\n`;
  s += `<text x="${L}" y="28" font-size="17" font-weight="600" fill="${C.ink}">${esc(title)}</text>\n`;
  if (subtitle) s += `<text x="${L}" y="48" font-size="12.5" fill="${C.ink2}">${esc(subtitle)}</text>\n`;
  for (let i = 0; i <= 5; i++) {
    const v = (ym / 5) * i; const y = ty(v);
    s += `<line x1="${L}" x2="${L + pw}" y1="${y}" y2="${y}" stroke="${i ? C.grid : C.axis}" stroke-width="1"/>\n`;
    s += `<text x="${L - 8}" y="${y + 4}" font-size="12" fill="${C.ink2}" text-anchor="end">${fmt(v)}</text>\n`;
  }
  for (const x of xTicks) {
    s += `<text x="${tx(x)}" y="${T + ph + 20}" font-size="12" fill="${C.ink2}" text-anchor="middle">${fmt(x)}</text>\n`;
  }
  s += `<text x="${L + pw / 2}" y="${H - 12}" font-size="12.5" fill="${C.ink2}" text-anchor="middle">${esc(xLabel)}</text>\n`;
  s += `<text transform="translate(18 ${T + ph / 2}) rotate(-90)" font-size="12.5" fill="${C.ink2}" text-anchor="middle">${esc(yLabel)}</text>\n`;
  series.forEach((ser, si) => {
    let d = '';
    ser.points.forEach(([x, y], i) => {
      if (i === 0) d += `M${tx(x).toFixed(1)},${ty(y).toFixed(1)}`;
      else if (step) d += `H${tx(x).toFixed(1)}V${ty(y).toFixed(1)}`;
      else d += `L${tx(x).toFixed(1)},${ty(y).toFixed(1)}`;
    });
    s += `<path d="${d}" fill="none" stroke="${ser.color}" stroke-width="2" stroke-linejoin="round" ${ser.dash ? 'stroke-dasharray="6 4"' : ''}/>\n`;
    if (!step && !ser.noDots) for (const [x, y] of ser.points) s += `<circle cx="${tx(x).toFixed(1)}" cy="${ty(y).toFixed(1)}" r="4" fill="${ser.color}" stroke="${C.bg}" stroke-width="2"><title>${esc(ser.name)}: ${fmt(x)}, ${y.toFixed(3)}</title></circle>\n`;
    const [lx, ly] = ser.points[ser.points.length - 1];
    s += `<text x="${tx(lx) + 10}" y="${ty(ly) + 4 + (ser.labelDy || 0)}" font-size="12.5" fill="${C.ink}">${esc(ser.label || ser.name)}</text>\n`;
  });
  return s + '</svg>\n';
}

// Vertical bar chart with one series.
function barChart({ title, subtitle, xLabel, yLabel, bars, color }) {
  const W = 720; const H = 400; const L = 70; const R = 30; const T = 64; const B = 56;
  const pw = W - L - R; const ph = H - T - B;
  const ym = niceMax(Math.max(...bars.map((b) => b.v)) * 1.1);
  const ty = (y) => T + ph - (y / ym) * ph;
  const bw = Math.min(56, (pw / bars.length) * 0.6);
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" ${FONT}>\n<rect width="${W}" height="${H}" fill="${C.bg}"/>\n`;
  s += `<text x="${L}" y="28" font-size="17" font-weight="600" fill="${C.ink}">${esc(title)}</text>\n`;
  if (subtitle) s += `<text x="${L}" y="48" font-size="12.5" fill="${C.ink2}">${esc(subtitle)}</text>\n`;
  for (let i = 0; i <= 5; i++) {
    const v = (ym / 5) * i; const y = ty(v);
    s += `<line x1="${L}" x2="${L + pw}" y1="${y}" y2="${y}" stroke="${i ? C.grid : C.axis}"/>\n`;
    s += `<text x="${L - 8}" y="${y + 4}" font-size="12" fill="${C.ink2}" text-anchor="end">${fmt(v)}</text>\n`;
  }
  bars.forEach((b, i) => {
    const cx = L + (pw / bars.length) * (i + 0.5);
    const y = ty(b.v); const h = T + ph - y; const r = Math.min(4, h);
    s += `<path d="M${cx - bw / 2},${T + ph}V${y + r}Q${cx - bw / 2},${y} ${cx - bw / 2 + r},${y}H${cx + bw / 2 - r}Q${cx + bw / 2},${y} ${cx + bw / 2},${y + r}V${T + ph}Z" fill="${color}"><title>${esc(b.x)}: ${fmt(b.v)}</title></path>\n`;
    s += `<text x="${cx}" y="${y - 6}" font-size="12" fill="${C.ink}" text-anchor="middle">${fmt(b.v)}</text>\n`;
    s += `<text x="${cx}" y="${T + ph + 20}" font-size="12" fill="${C.ink2}" text-anchor="middle">${esc(b.x)}</text>\n`;
  });
  s += `<text x="${L + pw / 2}" y="${H - 12}" font-size="12.5" fill="${C.ink2}" text-anchor="middle">${esc(xLabel)}</text>\n`;
  s += `<text transform="translate(18 ${T + ph / 2}) rotate(-90)" font-size="12.5" fill="${C.ink2}" text-anchor="middle">${esc(yLabel)}</text>\n`;
  return s + '</svg>\n';
}

function box(x, y, w, h, title, lines = [], fill = C.box) {
  let s = `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="${fill}" stroke="${C.boxLine}"/>\n`;
  s += `<text x="${x + w / 2}" y="${y + 24}" font-size="14" font-weight="600" fill="${C.ink}" text-anchor="middle">${esc(title)}</text>\n`;
  lines.forEach((l, i) => { s += `<text x="${x + w / 2}" y="${y + 46 + i * 17}" font-size="12" fill="${C.ink2}" text-anchor="middle">${esc(l)}</text>\n`; });
  return s;
}
const arrowDefs = `<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="${C.ink2}"/></marker></defs>\n`;
function link(x1, y1, x2, y2, label, both = false, dy = -8) {
  let s = `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${C.ink2}" stroke-width="1.5" marker-end="url(#ah)" ${both ? 'marker-start="url(#ah)"' : ''}/>\n`;
  if (label) s += `<text x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 + dy}" font-size="11.5" fill="${C.ink2}" text-anchor="middle">${esc(label)}</text>\n`;
  return s;
}

function architecture() {
  const W = 900; const H = 470;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" ${FONT}>\n<rect width="${W}" height="${H}" fill="${C.bg}"/>\n${arrowDefs}`;
  s += `<text x="30" y="32" font-size="17" font-weight="600" fill="${C.ink}">RatchetChat architecture</text>\n`;
  s += `<text x="30" y="52" font-size="12.5" fill="${C.ink2}">Keys and plaintext exist only inside the two browsers. The relay stores public prekeys and forwards opaque envelopes.</text>\n`;
  // Browser A
  s += `<rect x="30" y="80" width="250" height="360" rx="12" fill="none" stroke="${C.s1}" stroke-width="1.5" stroke-dasharray="5 4"/>\n<text x="155" y="100" font-size="13" font-weight="600" fill="${C.s1}" text-anchor="middle">Browser (Alice)</text>\n`;
  s += box(50, 115, 210, 70, 'UI (public/app.js)', ['chat view, protocol inspector', 'textContent only, strict CSP']);
  s += box(50, 200, 210, 92, 'Protocol (src/protocol)', ['X3DH key agreement', 'Double Ratchet sessions', 'padding, safety numbers']);
  s += box(50, 307, 210, 56, 'WebCrypto', ['X25519 Ed25519 HKDF AES-GCM']);
  s += box(50, 375, 210, 50, 'IndexedDB', ['non-extractable keys']);
  // Browser B
  s += `<rect x="620" y="80" width="250" height="360" rx="12" fill="none" stroke="${C.s1}" stroke-width="1.5" stroke-dasharray="5 4"/>\n<text x="745" y="100" font-size="13" font-weight="600" fill="${C.s1}" text-anchor="middle">Browser (Bob)</text>\n`;
  s += box(640, 115, 210, 70, 'UI (public/app.js)', ['chat view, protocol inspector', 'textContent only, strict CSP']);
  s += box(640, 200, 210, 92, 'Protocol (src/protocol)', ['X3DH key agreement', 'Double Ratchet sessions', 'padding, safety numbers']);
  s += box(640, 307, 210, 56, 'WebCrypto', ['X25519 Ed25519 HKDF AES-GCM']);
  s += box(640, 375, 210, 50, 'IndexedDB', ['non-extractable keys']);
  // Server
  s += `<rect x="335" y="80" width="230" height="360" rx="12" fill="none" stroke="${C.s2}" stroke-width="1.5" stroke-dasharray="5 4"/>\n<text x="450" y="100" font-size="13" font-weight="600" fill="${C.s2}" text-anchor="middle">Node.js server (untrusted)</text>\n`;
  s += box(350, 115, 200, 70, 'HTTP static files', ['client code, security headers', 'path traversal guard']);
  s += box(350, 200, 200, 70, 'WebSocket (RFC 6455)', ['own implementation', 'framing, masking, limits']);
  s += box(350, 285, 200, 140, 'Relay', ['login by Ed25519 challenge', 'name owned by first key', 'prekey bundle directory', 'one-time prekey hand-out', 'offline queue, rate limit', 'sender name from auth only']);
  s += link(260, 235, 350, 235, 'WebSocket', true, -10);
  s += link(640, 235, 550, 235, 'WebSocket', true, -10);
  s += `<text x="305" y="256" font-size="11.5" fill="${C.ink2}" text-anchor="middle">JSON</text><text x="595" y="256" font-size="11.5" fill="${C.ink2}" text-anchor="middle">JSON</text>\n`;
  for (const x of [155, 745]) {
    s += link(x, 185, x, 200, '', true, 0);
    s += link(x, 292, x, 307, '', true, 0);
  }
  return s + '</svg>\n';
}

function protocolFlow() {
  const W = 900; const H = 600;
  const xa = 140; const xs = 450; const xb = 760;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" ${FONT}>\n<rect width="${W}" height="${H}" fill="${C.bg}"/>\n${arrowDefs}`;
  s += `<text x="30" y="32" font-size="17" font-weight="600" fill="${C.ink}">Session setup and first messages</text>\n`;
  for (const [x, n, col] of [[xa, 'Alice', C.s1], [xs, 'Relay', C.s2], [xb, 'Bob', C.s1]]) {
    s += `<rect x="${x - 60}" y="50" width="120" height="34" rx="8" fill="${C.box}" stroke="${col}"/>\n<text x="${x}" y="72" font-size="14" font-weight="600" fill="${C.ink}" text-anchor="middle">${n}</text>\n`;
    s += `<line x1="${x}" y1="84" x2="${x}" y2="${H - 20}" stroke="${C.axis}" stroke-dasharray="4 4"/>\n`;
  }
  let y = 115;
  const msg = (x1, x2, label, sub) => {
    s += link(x1, y, x2, y, label, false, -7);
    if (sub) s += `<text x="${(x1 + x2) / 2}" y="${y + 16}" font-size="11" fill="${C.ink2}" text-anchor="middle">${esc(sub)}</text>\n`;
    y += 44;
  };
  const note = (x, lines) => {
    const w = 250; const h = 14 + lines.length * 16;
    s += `<rect x="${x - w / 2}" y="${y - 12}" width="${w}" height="${h}" rx="6" fill="#fff7ef" stroke="#f3c9a8"/>\n`;
    lines.forEach((l, i) => { s += `<text x="${x}" y="${y + 4 + i * 16}" font-size="11.5" fill="${C.ink}" text-anchor="middle">${esc(l)}</text>\n`; });
    y += h + 16;
  };
  msg(xb, xs, 'hello / challenge / auth', 'Bob proves he holds his identity key');
  msg(xb, xs, 'publish: IK, signed SPK, OPKs', 'relay verifies the SPK signature');
  msg(xa, xs, 'fetch bundle for bob');
  msg(xs, xa, 'IK_B, SPK_B, sig, one OPK_B', 'each OPK handed out once');
  note(xa, ['verify sig, make ephemeral EK_A', 'SK = HKDF(DH1 | DH2 | DH3 | DH4)', 'init ratchet with SPK_B as Bob\'s key']);
  msg(xa, xs, 'send { pre: IK_A, EK_A, ids; h; c }');
  msg(xs, xb, 'msg from alice (name set by relay)');
  note(xb, ['same DHs give the same SK', 'delete OPK_B, pin IK_A, decrypt', 'DH ratchet step: new key pair']);
  msg(xb, xa, 'reply { h: new ratchet key; c }', 'via the relay; Alice ratchets and drops the X3DH header');
  return s + '</svg>\n';
}

async function main() {
  const bench = JSON.parse(await readFile(path.join(DOCS, 'results', 'bench.json'), 'utf8'));
  await writeFile(path.join(DOCS, 'architecture.svg'), architecture());
  await writeFile(path.join(DOCS, 'protocol-flow.svg'), protocolFlow());

  await writeFile(path.join(DOCS, 'skip-cost.svg'), lineChart({
    title: 'Cost of decrypting a late message',
    subtitle: 'Time to decrypt when N earlier messages in the chain were never delivered (keys derived and stored)',
    xLabel: 'Messages skipped (N)', yLabel: 'Decrypt time (ms)',
    xTicks: bench.skip.map((r) => r.gap).filter((g) => g !== 10 && g !== 50),
    series: [{ name: 'decrypt', color: C.s1, label: `${bench.skip.at(-1).ms.toFixed(1)} ms at MAX_SKIP`, points: bench.skip.map((r) => [r.gap, r.ms]) }],
  }));

  const ov = bench.overhead;
  await writeFile(path.join(DOCS, 'overhead.svg'), lineChart({
    title: 'Message size on the wire',
    subtitle: 'JSON envelope length vs plaintext length. Padding rounds every message up to a 64-byte bucket.',
    xLabel: 'Plaintext length (bytes)', yLabel: 'Envelope size (bytes)',
    xTicks: [0, 128, 256, 384, 512, 640, 768, 896, 1024],
    series: [
      { name: 'with X3DH header', label: 'with X3DH header', color: C.s2, noDots: true, points: ov.map((r) => [r.len, r.wireWithX3dh]) },
      { name: 'after first reply', label: 'after first reply', color: C.s1, noDots: true, points: ov.map((r) => [r.len, r.wire]) },
      { name: 'plaintext', label: 'plaintext', color: C.ink2, dash: true, noDots: true, points: ov.map((r) => [r.len, r.len]) },
    ],
  }));

  await writeFile(path.join(DOCS, 'relay-throughput.svg'), barChart({
    title: 'Relay throughput over real WebSockets (localhost)',
    subtitle: 'Encrypted messages delivered per second, all clients in one process with the server',
    xLabel: 'Concurrent sender/receiver pairs', yLabel: 'Messages per second', color: C.s1,
    bars: bench.relay.map((r) => ({ x: String(r.pairs), v: r.msgsPerSec })),
  }));

  await writeFile(path.join(DOCS, 'relay-latency.svg'), lineChart({
    title: 'End-to-end latency under load',
    subtitle: 'Encrypt, send, relay, receive, decrypt, measured per message while all pairs send at once',
    xLabel: 'Concurrent sender/receiver pairs (log scale)', yLabel: 'Latency (ms)', xLog: true,
    xTicks: bench.relay.map((r) => r.pairs),
    series: [
      { name: 'p95', color: C.s2, label: 'p95', points: bench.relay.map((r) => [r.pairs, r.p95]) },
      { name: 'p50', color: C.s1, label: 'p50', points: bench.relay.map((r) => [r.pairs, r.p50]) },
    ],
  }));
  console.log('wrote docs/architecture.svg, protocol-flow.svg, skip-cost.svg, overhead.svg, relay-throughput.svg, relay-latency.svg');
}

main();
