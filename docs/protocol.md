# RatchetChat protocol, version 1

This is the specification that both implementations follow: the JavaScript one
in `src/protocol/` and the independent Python reference in `ref/ratchet_ref.py`.
The interop tests make the two talk to each other, so any detail written here
that one of them gets wrong shows up as a failed decryption.

The design follows Signal's published X3DH and Double Ratchet specifications,
with the changes listed at the end.

## Notation

* `||` is byte concatenation. `u32(n)` is a 4-byte big-endian integer.
* `DH(priv, pub)` is X25519 (RFC 7748). An all-zero output is rejected.
* `HKDF(ikm, salt, info, L)` is HKDF-SHA-256 (RFC 5869) producing `L` bytes.
* `HMAC(key, data)` is HMAC-SHA-256.
* `AEAD(key, iv, pt, aad)` is AES-256-GCM with a 96-bit IV and a 128-bit tag.
* `LABEL = "RatchetChat-v1"` (ASCII).
* All keys on the wire are raw 32-byte values, base64 encoded (RFC 4648, with padding).

## Keys held by each user

| Key | Type | Lifetime | Purpose |
|---|---|---|---|
| `IKs` | Ed25519 | long term | signs prekeys and server login challenges |
| `IKd` | X25519 | long term | identity DH key used in X3DH |
| `SPK` | X25519 | rotated, previous one kept | signed prekey, also Bob's first ratchet key |
| `OPK` | X25519 | single use | one-time prekeys, deleted after first use |

The signed prekey signature binds both identity keys and the prekey id:

    spk_sig = Ed25519.sign(IKs, LABEL || " SPK" || IKd.pub || u32(spk_id) || SPK.pub)

Because `IKd` is inside the signature, a server cannot pair Bob's signing key
with a DH identity key of its own choosing.

## Prekey bundle (what the relay hands out)

```json
{ "v": 1, "ik_sig": "...", "ik_dh": "...", "spk_id": 3, "spk": "...", "spk_sig": "...",
  "opk": { "id": 17, "pub": "..." } }
```

`opk` is `null` when the relay has run out of one-time prekeys.

## X3DH (Alice starts a session with Bob)

1. Alice verifies `spk_sig`. If it fails she stops.
2. She generates an ephemeral X25519 key `EK`.
3. She computes

       DH1 = DH(IKd_A, SPK_B)
       DH2 = DH(EK_A,  IKd_B)
       DH3 = DH(EK_A,  SPK_B)
       DH4 = DH(EK_A,  OPK_B)              only if an OPK was provided
       SK  = HKDF(0xFF * 32 || DH1 || DH2 || DH3 [|| DH4], salt = 0x00 * 32, info = LABEL || " X3DH", 32)
       AD  = LABEL || IKs_A || IKd_A || IKs_B || IKd_B

4. She deletes `EK.priv` once the ratchet is initialised (in this code it is
   simply never stored).

Bob repeats the same computation from his side with his private keys. He only
deletes the OPK and pins Alice's identity once the first message authenticates.

## Double Ratchet

State per session: `DHs` (own ratchet key pair), `DHr` (peer's ratchet public
key), root key `RK`, chain keys `CKs` and `CKr`, counters `Ns`, `Nr`, `PN`,
and a table of skipped message keys indexed by `(DHr, n)`.

    KDF_RK(rk, dh_out) = HKDF(dh_out, salt = rk, info = LABEL || " Root", 64)  split into (rk', ck)
    KDF_CK(ck)         = (HMAC(ck, 0x02), HMAC(ck, 0x01))                        gives (ck', mk)
    message keys       = HKDF(mk, salt = 0x00 * 32, info = LABEL || " Message", 44)   split into key(32) and iv(12)

Initialisation:

* Alice: `DHs` = new key pair, `DHr = SPK_B`, `(RK, CKs) = KDF_RK(SK, DH(DHs, SPK_B))`.
* Bob: `DHs = SPK_B` pair, `RK = SK`, no chains yet. He cannot send until he
  has received a message.

Encrypting:

    (CKs, mk) = KDF_CK(CKs)
    header    = DHs.pub || u32(PN) || u32(Ns)        40 bytes
    Ns       += 1
    ct        = AEAD(key, iv, pad(plaintext), AD || header)

Decrypting follows the reference algorithm: try the skipped-key table first; if
the header carries a new ratchet key, store the remaining keys of the current
receiving chain up to `PN`, then do a DH ratchet step (two `KDF_RK` calls with a
fresh `DHs`); store keys up to `n`; derive the message key and open.

Limits: at most 1000 keys skipped in one step (`MAX_SKIP`) and 2000 stored per
session (oldest dropped first). A message with `n` below the current counter
and no stored key is rejected as a replay.

All decryption is transactional: the work is done on a copy of the state and
committed only if AES-GCM authentication succeeds.

## Padding

Plaintext is padded with ISO/IEC 7816-4: one `0x80` byte, then zero bytes up to
the next multiple of 64. Every message therefore reveals only its length bucket.

## Envelope (what travels through the relay)

```json
{ "v": 1, "h": "<base64 header>", "c": "<base64 ciphertext>",
  "pre": { "ik_sig": "...", "ik_dh": "...", "ek": "...", "spk_id": 3, "opk_id": 17 } }
```

`pre` is attached by the initiator to every message until the first reply
arrives on that session. This means the session still gets established when the
very first message is lost or delayed. The receiver recognises a repeated `pre`
by its `ek` and reuses the session it already built.

## Sessions per contact

A client keeps up to five session records per contact, most recently used first.
Messages without `pre` are tried against each record (cheap, and safe because
decryption is transactional). This handles the case where both sides start a
session at the same moment: each side ends up with both sessions and the
conversation continues on whichever was used last.

## Identity pinning and safety numbers

The first identity seen for a username is pinned. A later bundle or `pre` with a
different identity for the same name is refused with `identity_changed`.

The safety number is the first 30 bytes of
`SHA-256(LABEL || " Safety" || min(idA, idB) || max(idA, idB))`, where
`id = IKs.pub || IKd.pub`, shown as six groups of five digits. Both users see the
same number. Comparing it out of band detects a key substitution by the server.

## Relay login

The server sends a random 32-byte nonce. The client answers with
`Ed25519.sign(IKs, LABEL || " Auth" || nonce || username)`. A username belongs to
the first key that logs in with it.

## Differences from Signal's specifications

* Separate Ed25519 and X25519 identity keys instead of one key used with XEdDSA.
  WebCrypto has no XEdDSA, and both keys are bound by the SPK signature.
* No header encryption. Headers reveal the ratchet public key and counters to
  the server.
* Fixed-size padding buckets added, which the base specifications leave to the
  application.
* Sessions and identities are keyed by username, not by device. One device per
  user.
