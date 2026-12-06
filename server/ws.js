// Minimal WebSocket server (RFC 6455) on top of node:http, with no
// dependencies. Covers the opening handshake, framing, client masking,
// fragmentation, ping/pong, the close handshake and UTF-8 validation of text
// messages. Extensions and subprotocols are not negotiated.

import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export const OP = { CONT: 0x0, TEXT: 0x1, BINARY: 0x2, CLOSE: 0x8, PING: 0x9, PONG: 0xa };

export class WsError extends Error {
  constructor(code, message) {
    super(message);
    this.closeCode = code; // close status to send (1002 protocol, 1007 data, 1009 too big)
  }
}

export function acceptKey(key) {
  return createHash('sha1').update(key + GUID).digest('base64');
}

export function encodeFrame(opcode, payload, { fin = true, maskKey = null } = {}) {
  const data = Buffer.from(payload);
  const len = data.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = len;
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = (fin ? 0x80 : 0) | opcode;
  if (!maskKey) return Buffer.concat([head, data]);
  head[1] |= 0x80;
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = data[i] ^ maskKey[i & 3];
  return Buffer.concat([head, Buffer.from(maskKey), masked]);
}

// Incremental frame parser. Feed it arbitrary chunks of the TCP stream; it
// returns every complete frame found so far.
export class FrameParser {
  constructor({ requireMask = true, maxPayload = 64 * 1024 } = {}) {
    this.requireMask = requireMask;
    this.maxPayload = maxPayload;
    this.buf = Buffer.alloc(0);
  }

  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
    const frames = [];
    for (;;) {
      const f = this.next();
      if (!f) break;
      frames.push(f);
    }
    return frames;
  }

  next() {
    const b = this.buf;
    if (b.length < 2) return null;
    const fin = (b[0] & 0x80) !== 0;
    if (b[0] & 0x70) throw new WsError(1002, 'reserved bits set');
    const opcode = b[0] & 0x0f;
    if (![0, 1, 2, 8, 9, 10].includes(opcode)) throw new WsError(1002, 'unknown opcode');
    const masked = (b[1] & 0x80) !== 0;
    if (this.requireMask && !masked) throw new WsError(1002, 'client frame not masked');
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) {
      if (b.length < 4) return null;
      len = b.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (b.length < 10) return null;
      const big = b.readBigUInt64BE(2);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new WsError(1009, 'frame too large');
      len = Number(big);
      off = 10;
    }
    if (opcode >= 8 && (len > 125 || !fin)) throw new WsError(1002, 'bad control frame');
    if (len > this.maxPayload) throw new WsError(1009, 'frame too large');
    const maskOff = off;
    if (masked) off += 4;
    if (b.length < off + len) return null;
    const payload = Buffer.from(b.subarray(off, off + len));
    if (masked) {
      for (let i = 0; i < len; i++) payload[i] ^= b[maskOff + (i & 3)];
    }
    this.buf = b.subarray(off + len);
    return { fin, opcode, payload };
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

// One server-side connection. Events: 'message' (string | Buffer), 'close' (code, reason).
export class WsConnection extends EventEmitter {
  constructor(socket, { maxPayload = 64 * 1024 } = {}) {
    super();
    this.socket = socket;
    this.maxPayload = maxPayload;
    this.parser = new FrameParser({ requireMask: true, maxPayload });
    this.fragments = null; // { opcode, parts, size }
    this.closed = false;
    this.closeSent = false;
    if (socket.setNoDelay) socket.setNoDelay(true);
    socket.on('data', (d) => this.onData(d));
    socket.on('close', () => this.finish(1006, ''));
    socket.on('error', () => this.finish(1006, ''));
  }

  onData(d) {
    if (this.closed) return;
    try {
      for (const f of this.parser.push(d)) {
        if (this.closed) break;
        this.onFrame(f);
      }
    } catch (e) {
      this.fail(e instanceof WsError ? e.closeCode : 1011, e.message);
    }
  }

  onFrame({ fin, opcode, payload }) {
    if (opcode === OP.PING) return this.write(OP.PONG, payload);
    if (opcode === OP.PONG) return undefined;
    if (opcode === OP.CLOSE) {
      let code = 1005;
      let reason = '';
      if (payload.length === 1) throw new WsError(1002, 'bad close payload');
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
        try { reason = utf8.decode(payload.subarray(2)); } catch { throw new WsError(1007, 'bad close reason'); }
      }
      if (!this.closeSent) this.close(code === 1005 ? 1000 : code);
      this.socket.end();
      return this.finish(code, reason);
    }
    if (opcode === OP.CONT) {
      if (!this.fragments) throw new WsError(1002, 'continuation without start');
      this.fragments.parts.push(payload);
      this.fragments.size += payload.length;
      if (this.fragments.size > this.maxPayload) throw new WsError(1009, 'message too large');
      if (fin) {
        const { opcode: op, parts } = this.fragments;
        this.fragments = null;
        this.deliver(op, Buffer.concat(parts));
      }
      return undefined;
    }
    if (this.fragments) throw new WsError(1002, 'new message inside fragmented message');
    if (!fin) {
      this.fragments = { opcode, parts: [payload], size: payload.length };
      return undefined;
    }
    return this.deliver(opcode, payload);
  }

  deliver(opcode, data) {
    if (opcode === OP.TEXT) {
      let s;
      try { s = utf8.decode(data); } catch { throw new WsError(1007, 'invalid UTF-8'); }
      this.emit('message', s);
    } else {
      this.emit('message', data);
    }
  }

  write(opcode, payload) {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeFrame(opcode, payload));
  }

  send(data) {
    if (this.closeSent) return;
    if (typeof data === 'string') this.write(OP.TEXT, Buffer.from(data, 'utf8'));
    else this.write(OP.BINARY, data);
  }

  close(code = 1000, reason = '') {
    if (this.closeSent || this.closed) return;
    this.closeSent = true;
    const p = Buffer.alloc(2 + Buffer.byteLength(reason));
    p.writeUInt16BE(code, 0);
    p.write(reason, 2);
    this.write(OP.CLOSE, p);
    const t = setTimeout(() => this.socket.destroy(), 2000);
    if (t.unref) t.unref();
  }

  fail(code, reason) {
    this.close(code, reason.slice(0, 120));
    this.socket.end();
    this.finish(code, reason);
  }

  finish(code, reason) {
    if (this.closed) return;
    this.closed = true;
    this.emit('close', code, reason);
  }
}

// Validates an HTTP upgrade request and completes the handshake. Returns a
// WsConnection, or null after writing an HTTP error response.
export function handleUpgrade(req, socket, head, opts = {}) {
  const key = req.headers['sec-websocket-key'];
  const ok = req.method === 'GET'
    && (req.headers.upgrade || '').toLowerCase() === 'websocket'
    && /(^|,)\s*upgrade\s*(,|$)/i.test(req.headers.connection || '')
    && req.headers['sec-websocket-version'] === '13'
    && typeof key === 'string' && Buffer.from(key, 'base64').length === 16;
  if (!ok) {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    return null;
  }
  if (opts.checkOrigin && !opts.checkOrigin(req.headers.origin)) {
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    return null;
  }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
    + `Sec-WebSocket-Accept: ${acceptKey(key)}\r\n\r\n`);
  const conn = new WsConnection(socket, opts);
  if (head && head.length) conn.onData(head);
  return conn;
}
