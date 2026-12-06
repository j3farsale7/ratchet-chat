// Protocol constants. Changing any of these changes the wire format, so the
// Python reference implementation in ref/ratchet_ref.py has its own copy and
// the interop tests fail if the two drift apart.

export const VERSION = 1;
export const LABEL = 'RatchetChat-v1';
export const INFO_X3DH = LABEL + ' X3DH';
export const INFO_ROOT = LABEL + ' Root';
export const INFO_MSG = LABEL + ' Message';
export const SPK_SIG_LABEL = LABEL + ' SPK';
export const SAFETY_LABEL = LABEL + ' Safety';

export const HEADER_LEN = 40;          // dh(32) || pn(4) || n(4)
export const PAD_BLOCK = 64;           // plaintext padded to a multiple of this
export const MAX_SKIP = 1000;          // most message keys skipped in one step
export const MAX_SKIPPED_TOTAL = 2000; // skipped keys kept per session
export const MAX_SESSIONS = 5;         // session records kept per peer
export const MAX_PLAINTEXT = 16 * 1024;
