# Threat model

## Assets

1. Message content.
2. The private keys that protect it (identity keys, prekeys, ratchet state).
3. Integrity of a conversation: who said what, and in what order.
4. Metadata: who talks to whom, when, and how much.

## Actors and what they are assumed to be able to do

| Actor | Capabilities assumed |
|---|---|
| Network attacker | Reads, drops, delays, reorders, replays and modifies all traffic between client and server (for example if TLS is not used, or is terminated somewhere hostile). |
| Malicious server operator | Everything the network attacker can do, plus: hands out any prekey bundle it likes, injects messages under any sender name, keeps every envelope forever, sees all metadata. |
| Other users | Register names, send arbitrary messages, try to exhaust resources. |
| Later compromise | Steals a device's complete state (all keys) at some point in time. |

## What the design guarantees, and the test that shows it

| Property | Mechanism | Test that checks it |
|---|---|---|
| Server cannot read messages | Keys exist only in clients; server stores public keys only | `e2e`: no plaintext in anything the relay handled |
| Modified messages are rejected | AES-GCM over padded plaintext, with AD and header as associated data | `protocol`: every 7th bit of header and ciphertext flipped; random tamper actions in 1,090 adversarial random tests |
| Replays are rejected | Message keys deleted after use; counters | `protocol` replay test; random replay actions |
| Reordering and loss are tolerated | Skipped-key table, `PN` in header, X3DH header repeated until a reply | `protocol` out-of-order test; random reorder and drop actions |
| Messages cannot be moved between sessions | AD binds both identity keys | `protocol` AD binding test |
| Forward secrecy | Chain keys move one way (HMAC); message keys deleted; DH ratchet | `protocol` forward secrecy test: a stolen later state fails on all earlier messages |
| Post-compromise security | Fresh DH key pair at each ratchet step | `protocol` test: a full copy of Bob's state stops working after one round trip |
| Forged bundles are rejected | SPK signature binds `IKd`, `spk_id` and `SPK` | `protocol` and `relay` signature tests |
| Server-injected messages fail | Sender has no session keys | `e2e` injection test |
| Login cannot be faked | Ed25519 challenge and response, single use | `relay` tests |
| Name cannot be taken over | First key owns the name | `relay` and `e2e` tests |
| Sender name cannot be spoofed via the server API | Relay sets `from` from the authenticated connection | `relay` test |
| Bounded resource use | MAX_SKIP, queue cap, envelope size cap, rate limit, frame size cap | `protocol`, `relay`, `ws` tests |
| Script injection in the UI | All text set with `textContent`; strict Content-Security-Policy with no inline script | `e2e` header test; code review |

## What it does not protect against

* **Key substitution on first contact.** A malicious server can hand Alice a
  bundle with its own keys the first time she talks to Bob (a man in the
  middle). Pinning stops a later switch, but the first contact relies on users
  comparing safety numbers. This is the same trust-on-first-use model as most
  messengers.
* **Malicious code delivery.** The server also serves the JavaScript. A server
  that wants to read messages can ship code that leaks keys. This is the
  fundamental limit of end-to-end encryption in a web page; native apps, browser
  extensions or code signing (for example Web Bundles or a pinned hash) would
  be needed to remove it.
* **Metadata.** The server sees usernames, timing, sizes (to the nearest 64
  bytes), online status, and the ratchet public keys and counters in headers.
  Sealed sender and header encryption are listed as future work.
* **Compromised endpoints.** Malware on the device sees what the user sees.
  Non-extractable WebCrypto keys stop script from copying the raw private key
  bytes, but injected script can still use the keys while the page is open.
* **Denial of service by the server.** It can drop everything.
* **Deniability analysis, multi-device and group chat.** Out of scope.
* **Side channels in the primitives.** The project relies on the browser's
  WebCrypto and on OpenSSL for constant-time implementations; no cryptographic
  primitive is implemented here.
