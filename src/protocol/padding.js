// ISO/IEC 7816-4 padding: append 0x80, then zeros up to a multiple of the block
// size. This hides the exact message length inside a 64-byte bucket.

import { PAD_BLOCK } from './constants.js';
import { ProtocolError } from './errors.js';

export function pad(pt, block = PAD_BLOCK) {
  const len = (Math.floor(pt.length / block) + 1) * block;
  const out = new Uint8Array(len);
  out.set(pt);
  out[pt.length] = 0x80;
  return out;
}

export function unpad(p, block = PAD_BLOCK) {
  if (p.length === 0 || p.length % block) throw new ProtocolError('bad_padding');
  let i = p.length - 1;
  while (i >= 0 && p[i] === 0) i--;
  if (i < 0 || p[i] !== 0x80 || p.length - i > block) throw new ProtocolError('bad_padding');
  return p.slice(0, i);
}
