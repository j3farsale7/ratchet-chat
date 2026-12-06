// HTTP + WebSocket front end: serves the static client and upgrades /ws to the
// relay protocol.

import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleUpgrade } from './ws.js';
import { Relay } from './relay.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MOUNTS = [
  ['/protocol/', path.join(ROOT, 'src', 'protocol')],
  ['/', path.join(ROOT, 'public')],
];
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

export const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

async function serveStatic(req, res) {
  let url;
  try { url = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { url = null; }
  if (!url || url.includes('\0')) { res.writeHead(400, SECURITY_HEADERS); return res.end(); }
  for (const [prefix, dir] of MOUNTS) {
    if (!url.startsWith(prefix)) continue;
    const rel = url.slice(prefix.length) || 'index.html';
    const file = path.resolve(dir, rel);
    if (!file.startsWith(dir + path.sep)) break;
    try {
      const s = await stat(file);
      if (!s.isFile()) break;
      const body = await readFile(file);
      res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      break;
    }
  }
  res.writeHead(404, SECURITY_HEADERS);
  return res.end('not found');
}

export function createServer({ relay = new Relay(), log = () => {} } = {}) {
  const server = http.createServer((req, res) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, SECURITY_HEADERS); return res.end(); }
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, online: relay.online.size, ...relay.stats }));
    }
    return serveStatic(req, res);
  });

  server.on('upgrade', (req, socket, head) => {
    if (new URL(req.url, 'http://x').pathname !== '/ws') {
      socket.end('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    const host = req.headers.host;
    const conn = handleUpgrade(req, socket, head, {
      // Browsers always send Origin; refuse cross-site pages. Non-browser
      // clients (tests, tools) may omit it.
      checkOrigin: (origin) => {
        if (!origin) return true;
        try { return new URL(origin).host === host; } catch { return false; }
      },
    });
    if (!conn) return;
    const client = { send: (o) => conn.send(JSON.stringify(o)), close: () => conn.close(4000, 'replaced') };
    const session = relay.connect(client);
    conn.on('message', (data) => {
      let msg;
      try { msg = JSON.parse(typeof data === 'string' ? data : ''); } catch { msg = null; }
      session.handle(msg).catch((e) => log('handler error', e));
    });
    conn.on('close', () => session.disconnect());
  });
  server.relay = relay;
  return server;
}
