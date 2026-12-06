# RatchetChat

End-to-end encrypted chat in the browser, built from the protocol up.
Two users exchange messages through a Node.js relay that only ever sees
ciphertext. Session setup uses **X3DH** key agreement and every message is
protected by the **Double Ratchet**, the same design family as Signal, written
here on top of the browser's WebCrypto API. The WebSocket server (RFC 6455) is
also implemented from scratch, so the project has **zero npm dependencies**.

![Two users chatting, with the protocol inspector showing the ratchet state and the ciphertext the server sees](docs/screenshot.png)

| Headline result | Value |
|---|---|
| Automated tests | **56**, all passing, about 8 s |
| Independent reference implementation | Python (`cryptography` / OpenSSL), interoperates with the JavaScript code in both directions |
| Random adversarial conversations | 190 per run (150 JS to JS, 40 JS to Python): 8,790 messages, 4,032 delivered out of order, 1,002 dropped, 1,393 replays and 1,090 tampered messages, all handled correctly |
| Bug injection | **27 of 27** deliberate bugs caught by the tests |
| Cost per message | 0.22 ms encrypt, 0.23 ms decrypt, 0.93 ms for a reply that triggers a DH ratchet step |
| Relay throughput | about 2,900 encrypted messages per second on 4 cores, all clients and the server in one process |
| Wire overhead | 185 bytes for a short message (64-byte padding buckets) |

## Contents

* [Architecture](#architecture)
* [How it works](#how-it-works)
* [Design decisions and trade-offs](#design-decisions-and-trade-offs)
* [Verification](#verification)
* [Performance results](#performance-results)
* [Security properties and threat model](#security-properties-and-threat-model)
* [Limitations and future work](#limitations-and-future-work)
* [Running it yourself](#running-it-yourself)
* [Repository layout](#repository-layout)

## Architecture

![Architecture](docs/architecture.svg)

Everything secret lives in the two browsers. The server has three jobs: serve
the static client, run the WebSocket endpoint, and act as a relay that keeps a
directory of public prekey bundles, forwards envelopes, and queues them for
offline users. It is treated as untrusted in the threat model.

| Part | Where | What it does |
|---|---|---|
| Protocol library | `src/protocol/` | X3DH, Double Ratchet, padding, envelopes, safety numbers. Runs unchanged in browsers and Node. |
| Chat client | `src/protocol/client.js` | Relay protocol over WebSocket, login, bundle publishing, one-at-a-time queue for protocol operations. |
| Web UI | `public/` | Chat view plus a protocol inspector that shows the live ratchet state and the exact JSON the server receives. Keys persist in IndexedDB as non-extractable `CryptoKey` objects. |
| WebSocket server | `server/ws.js` | RFC 6455 handshake, framing, masking, fragmentation, ping/pong, close, UTF-8 checks, size limits. |
| Relay | `server/relay.js` | Challenge-response login, username ownership, prekey directory, routing, offline queue, rate limiting. |
| Reference model | `ref/ratchet_ref.py` | Independent Python implementation of the whole protocol, used by the interop tests. |

## How it works

![Session setup](docs/protocol-flow.svg)

1. **Keys.** Each user generates an Ed25519 signing identity key, an X25519 DH
   identity key, a signed prekey and 20 one-time prekeys. Private keys are
   created non-extractable, so page script can use them but never read them.
2. **Login.** The server sends a random nonce; the client signs it with its
   identity key. The first key to log in with a username owns that name.
3. **Publishing.** The client uploads its public bundle. The server checks the
   signed prekey signature before accepting it.
4. **X3DH.** To message Bob, Alice fetches his bundle (the server hands out each
   one-time prekey once), verifies the signature, and combines four X25519
   results into a shared secret with HKDF. Her first messages carry the public
   values Bob needs to compute the same secret.
5. **Double Ratchet.** Each message is encrypted with a fresh AES-256-GCM key
   from a symmetric hash ratchet. Every time the direction of the conversation
   changes, both sides mix a new X25519 exchange into the root key. Old keys are
   deleted, so a stolen device cannot read earlier messages (forward secrecy),
   and an attacker who stole the state is locked out again after one round trip
   (post-compromise security).
6. **Out-of-order delivery.** Each header carries the sender's ratchet key, the
   message number and the length of the previous chain, so the receiver can
   derive and store keys for messages that have not arrived yet, up to a limit.
7. **Safety numbers.** Both users see a 30-digit number derived from both
   identity keys. If it matches when compared in person or by phone, the server
   did not substitute keys.

The full byte-level specification is in [docs/protocol.md](docs/protocol.md).

## Design decisions and trade-offs

| Decision | Why | Cost |
|---|---|---|
| Use WebCrypto primitives only, implement no cryptographic algorithm | Hand-written crypto is where real systems break. The project's depth is in the protocol and its verification, not in reimplementing curves. | Needs a recent browser with X25519 and Ed25519 in WebCrypto. |
| Separate Ed25519 and X25519 identity keys instead of XEdDSA | WebCrypto has no XEdDSA. The signed prekey signature covers the DH identity key, so the two cannot be split apart. | 32 extra bytes in bundles and the X3DH header. |
| Transactional decryption (work on a copy, commit on success) | A forged message must never advance or corrupt a session. | One shallow copy of the state per message. |
| Repeat the X3DH header until the first reply | The session still gets set up if the first message is lost or reordered. | 193 extra bytes on early messages (see the overhead figure). |
| Several session records per contact | Two users who start a conversation at the same moment both end up with working sessions. | Trial decryption across up to five records for messages without an X3DH header. |
| 64-byte padding buckets | Hides exact message length from the server. | Up to 64 bytes per message. |
| Serialise all protocol operations in the client | Two sends started at once would otherwise read the same chain state and reuse a message number. A bug-injection test proves this matters. | Encryption is sequential per client. |
| WebSocket server written from scratch | No dependencies to trust or update, and it is a good protocol exercise. It is tested against the RFC examples and against Node's independent WebSocket client. | Fewer features than a mature library (no compression, no subprotocols). |
| Relay state in memory | Keeps the server small and easy to reason about. | A restart forgets usernames, bundles and queued messages. |
| Trust on first use with identity pinning | Same model as common messengers; a later key change is refused and shown as a warning. | First contact relies on users comparing safety numbers. |

## Verification

The bar for this project: every behaviour that matters is checked by a test that
can fail, the protocol is checked against an independent implementation, and
the test suite is itself checked by injecting bugs.

### Test suite

| File | Tests | What it checks |
|---|---|---|
| `vectors.test.js` | 6 | Known-answer vectors: X25519 (RFC 7748), Ed25519 (RFC 8032), HMAC (RFC 4231), HKDF (RFC 5869), AES-256-GCM (GCM spec test 16), small-order point rejection |
| `encoding.test.js` | 5 | Base64 against Node's `Buffer` as a reference on 2,000 random inputs, padding for every length 0 to 299, malformed input |
| `protocol.test.js` | 17 | X3DH agreement, forged bundles, OPK single use, out-of-order delivery across ratchet steps, replay, single-bit tampering of every 7th bit, AD binding, MAX_SKIP, forward secrecy, post-compromise security, identity pinning, simultaneous initiation, prekey rotation, wire format |
| `random.test.js` | 1 | 150 seeded random conversations between two JS parties |
| `interop.test.js` | 4 | JavaScript against the independent Python reference: both directions, with and without OPK, bad signatures, and 40 random conversations |
| `ws.test.js` | 7 | RFC 6455 handshake and frame examples, 300 rounds of random frames split at random byte boundaries, protocol violations, interop with Node's built-in WebSocket client, ping/pong and UTF-8 close |
| `relay.test.js` | 11 | Login proof, single-use challenge, name ownership, publish checks, OPK hand-out, sender spoofing, offline queue bound, size limits, rate limit, reconnect |
| `e2e.test.js` | 5 | Real server and clients over sockets: no plaintext reaches the server, offline delivery, 50 concurrent sends, impostor and server-injected messages, HTTP security headers and path traversal |

### Random adversarial conversations

`test/scenario.js` drives two endpoints through a hostile network. At each step
it randomly sends, delivers a random in-flight message (so out of order), drops
one, replays an already delivered one, or flips a random bit in one. The model
is simple and strict: everything delivered unmodified must decrypt to exactly
what was sent, and every replay or tampered message must be rejected without
damaging the session. At the end all remaining messages are delivered in random
order. Seeds are fixed (`SEED` overrides), so any failure can be replayed.

| Run (default size) | Scenarios | Messages sent | Delivered | Out of order | Dropped | Replays rejected | Tampered rejected | Direction changes |
|---|---|---|---|---|---|---|---|---|
| JS to JS | 150 | 6,942 | 6,161 | 3,173 | 781 | 1,081 | 879 | 3,441 |
| JS to Python reference | 40 | 1,848 | 1,627 | 859 | 221 | 312 | 211 | 888 |

`make test-long` runs ten times as many.

### Independent reference model

`ref/ratchet_ref.py` implements the same protocol from the specification in
`docs/protocol.md`, in Python, on a different crypto library binding. The interop
tests run it as a subprocess and make it hold real conversations with the
JavaScript code, in both roles. This catches a class of bug a single
implementation cannot see: a mistake that both sides of the same code make
consistently. Two of the injected bugs below (a wrong KDF constant and a wrong
label) pass all 52 JavaScript-only tests and are caught only by the interop
tests.

### Bug injection

`tools/mutate.mjs` copies the repository, plants one bug, runs the full suite,
and requires at least one test to fail. Results from `make mutate`
(`docs/results/mutation.json`):

| Mutant | Bug planted | Failing tests |
|---|---|---|
| `x3dh-skip-spk-verify` | Initiator skips the signed prekey signature check | 1 |
| `x3dh-drop-dh4` | Initiator leaves the one-time prekey out of the key derivation | 20 |
| `x3dh-ad-order` | Responder builds associated data in the wrong order | 22 |
| `dr-reuse-chain-key` | Sending chain key is not advanced (message key reuse) | 10 |
| `dr-header-not-in-aad` | Message header is not authenticated | 5 |
| `dr-keep-skipped-key` | Skipped message key is not deleted after use (replay) | 4 |
| `dr-not-transactional` | Decrypt mutates session state before authentication | 3 |
| `dr-no-max-skip` | No bound on skipped message keys (DoS) | 3 |
| `dr-pn-zero` | Previous chain length is not recorded on a ratchet step | 2 |
| `dr-mk-equals-next-ck` | Message key derived with the chain key constant | 3 |
| `dr-no-new-dh-key` | No fresh DH key pair on a ratchet step (no healing) | 10 |
| `const-root-label` | Root KDF label differs from the specification | 3 |
| `pad-no-check` | Unpadding accepts malformed padding | 1 |
| `session-keep-opk` | One-time prekey is not deleted after use | 2 |
| `session-no-pin-check` | Incoming session ignores a changed identity key | 1 |
| `session-keep-prekey-header` | X3DH header is never dropped after a reply | 1 |
| `ws-no-unmask` | Server does not unmask client frames | 4 |
| `ws-len16-off-by-one` | Off-by-one in the 16-bit length encoding | 5 |
| `ws-allow-unmasked` | Server accepts unmasked client frames | 1 |
| `ws-no-utf8-check` | Text frames are not checked for valid UTF-8 | 2 |
| `relay-trust-from` | Relay uses the sender name supplied by the client | 1 |
| `relay-skip-auth` | Relay ignores a bad login signature | 2 |
| `relay-allow-squat` | Relay lets a new key take over an existing name | 3 |
| `relay-reuse-opk` | Relay hands out the same one-time prekey repeatedly | 1 |
| `relay-skip-spk-verify` | Relay publishes bundles without checking the signature | 1 |
| `http-path-traversal` | Static file server allows path traversal | 2 |
| `client-no-lock` | Client does not serialise protocol operations | 2 |
| **Total** | | **27 of 27 killed** |

CI runs both the test suite (Node 22 and 24) and the full bug-injection run on every push.

### Checked in a real browser

The web UI was driven in headless Chrome 158 with two users (two tabs) through
the real server: messages flowed both ways, both tabs showed the same safety
number, and a message containing an HTML `<img onerror>` payload was displayed
as text. The screenshot at the top is from that run.

## Performance results

Measured with `make bench` on a 4-core Intel Xeon at 2.3 GHz, Node 22.23,
Linux. Raw numbers: `docs/results/bench.json`. Your numbers will differ; rerun
`make results` to regenerate the tables' data and every figure.

| Operation | Mean | p95 |
|---|---|---|
| Create a user (identity keys, signed prekey, 20 one-time prekeys) | 3.00 ms | 3.84 ms |
| Start a session (verify bundle, X3DH, first ratchet step) | 1.25 ms | 2.15 ms |
| Encrypt one 100-byte message (same chain) | 0.221 ms | 0.272 ms |
| Decrypt one 100-byte message (same chain) | 0.226 ms | 0.265 ms |
| Encrypt plus decrypt of a reply, including a DH ratchet step | 0.929 ms | 1.350 ms |

![Cost of decrypting a late message](docs/skip-cost.svg)

Skipping costs about 0.12 ms per missing message, linear as expected (one HMAC
pair per skipped key). `MAX_SKIP = 1000` therefore caps the work a malicious
sender can force on one message at about 120 ms.

![Message size on the wire](docs/overhead.svg)

A short message costs 185 bytes as JSON: 40-byte header, 64-byte padded block,
16-byte GCM tag, base64 and field names. Until the first reply, the X3DH header
adds 193 bytes.

### Relay under load

Each pair is a sender and a receiver; all pairs send 200 messages at once over
real localhost WebSockets. Latency is from the moment the sender starts
encrypting until the receiver has decrypted. Every client and the server share
one Node process, so this measures the whole system on one machine, crypto
included, rather than the relay alone.

| Pairs | Messages | Messages/s | p50 latency (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|---|
| 1 | 200 | 991 | 1.35 | 2.95 | 4.68 |
| 2 | 400 | 2157 | 1.29 | 3.02 | 4.83 |
| 4 | 800 | 1763 | 2.86 | 7.18 | 9.84 |
| 8 | 1600 | 2461 | 4.04 | 8.69 | 11.64 |
| 16 | 3200 | 2755 | 8.34 | 12.84 | 31.73 |
| 32 | 6400 | 2885 | 17.36 | 26.90 | 45.82 |

![Relay throughput](docs/relay-throughput.svg)
![Relay latency](docs/relay-latency.svg)

A single pair is limited by its own round trip, because each client waits for
the server's acknowledgement before the next message. Throughput levels off at
about 2,900 messages per second when the single Node event loop is saturated by
the crypto of 64 clients plus the relay; latency then grows with queueing, as
expected. In a real deployment the clients' crypto runs on their own machines.

## Security properties and threat model

The full threat model is in [docs/threat-model.md](docs/threat-model.md). In
short:

* **Protected:** message confidentiality and integrity against the network and
  against the server, replay, reordering, forward secrecy, post-compromise
  security, forged prekeys, server-injected messages, login and username
  takeover, sender spoofing, resource exhaustion, script injection in the UI
  (all text rendered with `textContent`, strict Content-Security-Policy).
* **Not protected:** key substitution on first contact unless users compare
  safety numbers; a server that serves malicious JavaScript (the basic limit of
  any web-delivered end-to-end encryption); metadata such as who talks to whom
  and when; a compromised device.

## Limitations and future work

* **Code delivery trust.** Ship the client as a browser extension or desktop
  app, or publish a hash of the client bundle that users can check.
* **Metadata.** Add header encryption (part of the Double Ratchet spec) and a
  sealed-sender scheme so the server does not learn the sender.
* **Persistence.** The relay keeps everything in memory. A small database would
  let it survive restarts.
* **Multi-device and groups.** One device per user, one-to-one chats only.
  Sender keys or MLS (RFC 9420) would be the next step for groups.
* **Prekey rotation schedule.** Rotation is implemented and tested, but the UI
  does not yet rotate the signed prekey on a timer.
* **Formal analysis.** The protocol is close to the analysed Signal design, but
  the variations (separate identity keys, the multi-session policy) are not
  formally verified. A ProVerif or Tamarin model would be a good extension.

## Running it yourself

Everything runs locally on a laptop with free tools. No accounts, no build step,
no `npm install`.

### 1. Install the tools

You need **Node.js 22 or newer**. Python 3 with the `cryptography` package is
optional; it is only used by the interop tests against the reference
implementation (they are skipped if it is missing). `make` is optional too.

**Windows (PowerShell):**

```powershell
winget install OpenJS.NodeJS.LTS
winget install Python.Python.3.12
python -m pip install cryptography
```

Close and reopen the terminal so `node` and `python` are on the PATH.

**Ubuntu or WSL:**

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs python3 python3-pip make
python3 -m pip install cryptography
```

**macOS (Homebrew):**

```bash
brew install node python
python3 -m pip install cryptography
```

Check with `node --version` (must print v22 or higher).

### 2. Get the code

```bash
git clone https://github.com/j3farsale7/ratchet-chat.git
cd ratchet-chat
```

### 3. Run the web app

```bash
make run            # or: node server/index.js
```

You should see:

```
ratchet-chat relay listening on http://127.0.0.1:8080
```

Open <http://127.0.0.1:8080> in Chrome, Edge, Firefox or Safari (a recent
version, with X25519 and Ed25519 in WebCrypto). To chat with yourself you need
two separate browser identities:

1. In the first window log in as `alice`.
2. Open a **private window** (Ctrl+Shift+N in Chrome or Edge) at the same
   address and log in as `bob`.
3. In Alice's window click `bob` in the user list and send a message.
4. Watch the **protocol inspector** on the right: the safety number (identical in
   both windows), the ratchet counters, and under "Last envelope" the exact JSON
   the server relayed. The "Sending X3DH header" row says `yes` until Bob
   replies, then `no`. Each change of direction shows a new sending ratchet key.

Identities and sessions are kept in the browser's IndexedDB, so a reload keeps
the conversation keys. The server forgets usernames when it restarts; if a name
is then refused, pick another or restart the server.

Options: `PORT=9000 make run` changes the port. `HOST=0.0.0.0` makes the server
reachable from other machines on your network (browsers only allow WebCrypto on
`localhost` or HTTPS, so use a TLS reverse proxy for anything beyond local tests).

### 4. Run the command-line demo

```bash
make demo           # or: node tools/demo.mjs
```

Sample output (keys and ciphertext differ on every run):

```
bob received from alice: "Hello Bob, this is end-to-end encrypted."
alice received from bob: "Hi Alice, the relay only sees ciphertext."
bob received from alice: "Each message uses a fresh key."
alice received from bob: "And a new DH ratchet step on every reply."

First envelope as the relay saw it:
{
  "v": 1,
  "h": "XpWv0rk2BkDsoNyzaLZGR+5A7+e6EgwNnNwUZiKYqwoAAAAAAAAAAA==",
  "c": "1lG0/KHgJ5mWSrEKYylgbaleC1Ra9msyzTd5DESZlsRY21Z0u+Nzp5S0DD6l+oma63PmMnhUdB2HIj5bB29p3AYJP+4r3umQSfaB9FuBei4=",
  "pre": {
    "ik_sig": "veCAQprSaLdxxxRFC0KgHs2vT0j3sJON2UxPYi3FS1M=",
    "ik_dh": "ZOOTc8rAv5H4fsm/6QtdncKBTW3wvraWXbd75hk+Fis=",
    "ek": "CTs65g76XnKx381FfrNx+fH8YAQRV8orZfg1k16Icnc=",
    "spk_id": 1,
    "opk_id": 1
  }
}

Safety number (alice view): 08306 25966 17741 66147 76530 04035
Safety number (bob view):   08306 25966 17741 66147 76530 04035

Relay stats: {"connections":2,"authenticated":2,"forwarded":4,"queued":0,"rejected":0,"bytes":933}
```

How to read it: `h` is the 40-byte header (sender's ratchet key, previous chain
length, message number; the trailing `AAAAAAAAAA==` is two zero counters for the
first message). `c` is the padded, encrypted message: 64 bytes of padded text
plus a 16-byte tag. `pre` is the X3DH information Bob needs to set up the
session; it disappears once Alice gets a reply. Both safety numbers match.

### 5. Run the tests

```bash
make test           # or: npm test
```

The interop tests look for `python3`. On Windows set the name first:
`$env:PYTHON = "python"` in PowerShell.

The end of the output looks like this:

```
ℹ STATS random-interop {"scenarios":40,"sent":1848,"delivered":1627,"outOfOrder":859,"dropped":221,"replays":312,"tampers":211,"ratchetTurns":888}
ℹ STATS random-js {"scenarios":150,"sent":6942,"delivered":6161,"outOfOrder":3173,"dropped":781,"replays":1081,"tampers":879,"ratchetTurns":3441}
ℹ tests 56
ℹ pass 56
ℹ fail 0
ℹ skipped 0
```

`STATS` lines summarise the random conversations. If Python or `cryptography`
is missing you will see `skipped 4` instead of 0; install it to run the interop
tests. Use `SEED=123 make test` to try other random seeds and
`make test-long` for ten times more scenarios.

### 6. Bug injection, benchmarks and figures

```bash
make mutate         # about 4 minutes on 4 cores; prints KILLED or SURVIVED per bug
make bench          # about 5 minutes; writes docs/results/bench.json
make figures        # redraws every SVG in docs/ from docs/results/
make results        # all three
```

`make mutate` ends with `27/27 mutants killed`. A `SURVIVED` line would mean a
bug the tests cannot see. Open the SVG files in `docs/` in any browser to view
the figures.

### 7. Extending it

* **Add a test:** put a `*.test.js` file in `test/`; it is picked up
  automatically. `test/scenario.js` can drive any pair of endpoints that offer
  `send`, `recv` and `canSend`.
* **Add a bug to inject:** append an entry to `MUTANTS` in `tools/mutate.mjs`
  with the file, the exact text to find and its replacement.
* **Change the protocol:** update `docs/protocol.md`, the JavaScript in
  `src/protocol/` and `ref/ratchet_ref.py` together; the interop tests fail until
  both sides agree.

## Repository layout

```
src/protocol/     protocol library shared by browser, server tests and tools
server/           HTTP and WebSocket server, relay
public/           web UI (HTML, CSS, JS, IndexedDB storage)
ref/              independent Python reference implementation
test/             test suite (node:test)
tools/            demo, bug injection, benchmarks, figure generator
docs/             protocol spec, threat model, figures, measured results
```

## License

MIT, see [LICENSE](LICENSE).
