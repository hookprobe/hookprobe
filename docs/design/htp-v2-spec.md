<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HTP v2: the HookProbe Transport Protocol (specification baseline v0.1.0, 2026-12-12)

Status: **specification for review, not frozen.** Decided by ADR 0083 (operator, 2026-12-12): HTP v2 is the one
protocol for remote access, carried to user devices only by the HookProbe app (`hookprobe-client-app.md`). It
builds on ADR 0004 (HTP kept, its handshake hardened).

**Session layer built (2026-12-12), host-tested, outside the kernel:** `os/conductor/htp-wire` implements sections
4 to 7 (the outer header, records bound to it, the window, key epochs, the session table by index, roaming, the
tunnel contents) and the control messages of section 6 (`htp_wire::control`), sans-IO and no_std, with 12 tests
(`tests/session.rs`, `tests/control.rs`). HomePods built it for the device target on 2026-12-12 (compile only). The
kernel has not adopted it yet. Decided by the operator on 2026-12-13: the kernel's control channel moves onto the
outer header (the handshake and UDP 7654 unchanged). The work is HomePods'.

Each section says what is **built** (in `os/kernel/kernel/src/securechannel.rs` and `edge.rs`, QEMU-proven, not
yet on metal or on a real network) and what is **new** (specified here, not built).

## 1. Summary

| Attribute | v2 |
|---|---|
| Transport | UDP, one port: 7654 by default (the port of the built control channel, `controlplane.rs` `HS_PORT`), configurable |
| Handshake | Noise, IK-analog, hybrid X25519 + ML-KEM-768 at every key agreement (`Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256`) |
| Record protection | ChaCha20-Poly1305, explicit 64-bit sequence, RFC 6479 anti-replay window |
| Authentication | Mutual: the node by its static keys; the device by a signature over the handshake hash |
| Forward secrecy | Per session (ephemeral `ee`), and per key epoch (one-way rekey) |
| Carries | IP packets (the VPN), control messages, and HSP for storage |
| Not used | WireGuard, IKEv2/IPsec, QUIC-as-VPN (ADR 0004); V1's keyless identity, NSE and PSK-only handshake |

## 2. Roles and identities

- **Responder:** the HookProbe node (the home box), or a mesh relay acting for it (section 9).
  - Static keys: an X25519 key pair and an ML-KEM-768 key pair.
  - Held under heqk's key custody, outside the protocol service's address space (as ADR 0080 does for storage).
- **Initiator:** a device. Today that is a HookProbe node (control plane, fleet); with the app, a phone or computer.
  - Its identity is a signature key enrolled with the node.
- **Device signature suite (decided 2026-12-13, ADR 0083 amendment 1: P-256 in hardware).**
  - What is built: the handshake verifies Ed25519.
  - The gap: the hardware key stores of the app platforms do not all hold Ed25519 keys.
    - The Secure Enclave (iOS, macOS) holds only P-256.
    - TPMs (Windows, Linux) commonly hold P-256 and RSA.
    - Android StrongBox reliably holds P-256.
  - Decided: suite 2 = ECDSA P-256, the key created in the hardware key store and never exported, for user
    devices; Ed25519 (suite 1) stays for nodes. A device with no hardware key store is refused in v1.
  - On the wire: SHA-256 over the handshake hash, the public key in SEC 1 compressed form (33 bytes only), and the
    signature as 64 bytes `r ‖ s` with low S. The suite is named in the handshake payload and bound into the
    transcript, so a downgrade fails. Built on both sides on 2026-12-21 (section 8). ML-DSA-65 is the roadmap PQ
    signature leg (ADR 0004), added as a co-signature when the platforms' key stores support it.

## 3. Handshake (built)

Pre-message: the initiator knows the responder's static X25519 public key and ML-KEM-768 encapsulation key, from
pairing (section 8).

```
<- s                    responder static (X25519 + ML-KEM-768 ek), known from pairing
-> e, es, s, sig        msg1: initiator ephemerals; hybrid es to the responder static;
                        device identity and its signature over the handshake hash h
<- e, ee                msg2: responder ephemeral; hybrid ee (forward secrecy)
```

- **Hybrid steps.** Every `es` and `ee` is a pair:
  - an X25519 DH;
  - an ML-KEM-768 encapsulation.

  The two secrets are folded by `hybrid_combine` before one MixKey, so the key holds if either primitive holds.
- **Construction.** Noise revision 34 SymmetricState and CipherState, exactly. KEM-in-Noise follows
  "Post-Quantum Noise" (ePrint 2022/539).
- **Prologue.** `HTP2-hybrid-v1`. Both peers must agree on it. The tenant or enrollment binding goes here.
- **Sizes.** msg1 is about 2,480 bytes, larger than one datagram, so it is split into framed datagrams of at most
  1,024 bytes. Each carries a 4-byte header, `total_len u16 LE ‖ offset u16 LE`.
  - The reassembler fails closed at 4,096 bytes.
  - Noise's AEAD authenticates the reassembled message.
- **One implementation, both ends (2026-12-17).** The handshake and the record layer are the crate
  `os/kernel/htp-noise`. The kernel links it, and so does the device's side
  (`os/conductor/hsp-link`, module `connect`: the initiator). The framing of section 5 is in the crate too
  (`htp_hs`, types 1 and 2; `htp_rec`, type 4 on one key), one copy that both ends call.
  - `htp_rec::seal` and `open` work on one key and do not follow key epochs, so they are not for an HTP v2
    session (section 4: rekey is mandatory). A session's records use `htp_rec::seal_tx` / `open_rx`, the same
    framing over the crate's armed `RecordTx` and `RecordRx`; the device's `Channel` calls them (2026-12-18).
- **Flood guard (built, `edge.rs`).** Under load, a responder answers msg1 with a stateless cookie (the WireGuard
  and DTLS 1.3 pattern), with a token bucket. A forged or replayed msg1 costs it one keyed MAC, never an ML-KEM
  operation.
- **Failure.** Any tag that does not verify aborts the handshake. There is no fallback to a weaker mode, ever.

## 4. Records (built)

```
LE64 seq ‖ ciphertext ‖ tag(16)        nonce = 4 zero bytes ‖ LE64(seq)
seq = epoch (high 32 bits) ‖ index within the epoch (low 32 bits)
```

- Each direction has its own key from Noise Split(), with its own counter. No (key, nonce) pair is reused.
- **Anti-replay:** RFC 6479 redundant bitmap, 512 bits (448 records of reordering).
  - The window moves only after the tag verifies (RFC 4303 section 3.4.3).
  - An exact replay, or a record below the window, is refused.
  - **One window per session and direction, whatever the framing.** While a session carries records of the
    older built framing beside HTP records (the kernel's steps to HTP), both use the one send counter and open
    through the one window, so a sequence number is used once. The two framings have different associated data,
    so a record of one does not open as the other, and a failed open leaves the window as it was (HomePods,
    #1815, 2026-12-14 16:23Z).
- **Rekey:**
  - The sender moves to the next epoch after 2^20 records, 1 GiB or one hour, whichever comes first.
  - The next epoch's key is `REKEY(k) = ENCRYPT(k, 2^64-1, "", 0^32)[0..32]` (Noise section 11.3). It is one-way
    and needs no message.
  - The receiver follows up to 4 epochs ahead, and only on a verified tag. It keeps the previous epoch for 5 s.
  - **Rekey is mandatory on HTP v2, in both directions** (HomePods, #1815, 2026-12-17 17:10Z). A sender changes
    key from its first session on, with no capability to wait for. A receiver must use the record layer that
    follows epochs (`RecordRx` in `htp-noise`); one that stays on the first key loses the session at the
    first change.
  - The whole session is handshaken again every 24 hours.
    - The device's side (`hsp_link::connect::Channel`, 2026-12-17): from 23 hours on it says the next session
      is due; the old one works until the new one is open. At 24 hours it seals nothing more. It still opens
      what the node had on the way.

## 5. The outer header (new)

The built record has no session identifier: it was made for one channel to one control plane. A node serving
several devices, and devices that change address, need one.

```
type u8 ‖ reserved u8 (0) ‖ reserved u16 (0) ‖ receiver index u32 ‖ record (section 4)
```

| type | Meaning |
|---|---|
| 1 | Handshake initiation (msg1 fragments; carries the initiator's index) |
| 2 | Handshake response (msg2; carries both indices) |
| 3 | Cookie reply |
| 4 | Transport record |
| 5 | Key request (pairing, section 8): index 0, padded with zeros to the size of a key answer |
| 6 | Key answer (pairing): the node's static X25519 key and ML-KEM-768 encapsulation key, in the clear |
| 7 | Handshake initiation with device signature suites (msg1 under `PROTOCOL_NAME_SUITES`, section 8; framed as type 1, cookie flag included) |

- **The receiver index.** Each side picks a random 32-bit value per session and tells the peer in the handshake.
  An incoming record finds its session by index, never by source address.
- **The header is bound to the record.** The 8 header bytes are the AEAD associated data of every transport
  record, and nothing else is: what a record carries is named inside it (section 6).
- **Handshake datagrams (types 1 and 2).** The 4-byte fragment header of section 3 stays, after the outer header.
  The reserved bytes stay zero in every type.

  ```
  type 1:  header (index = the initiator's own) ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg1
  type 2:  header (index = the initiator's)     ‖ responder's index u32 LE ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg2
  ```

  - A type 1 datagram is at most 8 + 4 + 1,024 = 1,036 bytes; a type 2 datagram at most 1,040.
  - The responder reassembles msg1 by the initiator's index and source address; the initiator finds its
    handshake by its own index in type 2.
  - **The indices are not authenticated by the handshake.** One changed on the path makes the first transport
    record find no session, so the handshake fails; someone on the path can do that anyway by dropping
    datagrams. No key depends on an index, and every transport record authenticates its header.

- **Cookie reply (type 3) and the echo (2026-12-17).** Under load the responder answers a type 1 datagram with a
  cookie instead of reading it (section 3, flood guard):

  ```
  type 3:           header (index = the initiator's, from the type 1 it answers) ‖ cookie (16 bytes)
  type 1 + cookie:  header (reserved byte 1 = 0x01) ‖ cookie (16 bytes) ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg1
  ```

  - A cookie reply is 24 bytes, smaller than any datagram it answers, so it amplifies nothing.
  - The cookie is the first 16 bytes of HMAC-SHA256(cookie key, source address ‖ source port u16 BE ‖ initiator's
    index u32 LE). The source address is 4 or 16 bytes as received. The cookie key is random, never on the wire, and
    changes every 120 seconds; the responder accepts the current and the previous key.
  - On a cookie reply for a handshake in progress, the initiator sends the same msg1 again with the cookie in
    **every** datagram, so the responder checks it before it buffers any fragment. A datagram with the flag is at
    most 1,052 bytes. A cookie reply for an index the initiator is not waiting on is ignored, and the initiator
    retries at most once per second.
  - **The cookie reply is not authenticated.** A forged one makes the initiator retry with a cookie that does not
    verify; someone on the path can stop the handshake anyway by dropping datagrams. Nothing else depends on it.
  - A reader built before the flag refuses a type 1 datagram whose reserved byte is not zero, rather than misread
    it. The crate: `htp_hs::cookie_reply`, `htp_hs::chunk_cookie`, and `htp_hs::parse_any`, which reads every type.
  - **The device's side (`hsp_link::connect::Hello`, 2026-12-18).** A cookie reply sets `retry_at`; `resend`
    sends msg1 again with the cookie. A newer cookie replaces the older one. Once a fragment of msg2 has
    arrived, a cookie reply asks for nothing.
  - **Fragments of msg2 are kept for one sending of msg1 only** (2026-12-20). When the device sends msg1
    again it drops the fragments of msg2 it holds. The node answers a msg1 it sees again with a new msg2,
    and fragments of two answers do not fit together. Before this, one lost datagram of msg2 made every
    later answer to that handshake fail (found by a test on a lossy link: at 1 datagram in 16 lost, the
    slowest of 12 opens took 42 s; after the change, 1 s).
## 6. Inside the tunnel (new)

A transport record's plaintext starts with one byte that says what it carries.

| Byte | Payload |
|---|---|
| 0x00 | Keepalive (empty): sent after 25 s without traffic, to hold NAT bindings |
| 0x01 | An IPv4 or IPv6 packet |
| 0x02 | Control: deterministic CBOR (RFC 8949 section 4.2), the same encoding as HSP |
| 0x03 | Storage: one frame of an HSP exchange (`hsp-link`; HSP specification, section 3a). Not empty. This layer does not read it |
| 0x10 to 0x1f | One of the node's own streams to its control plane (below) |

**The node's streams (2026-12-13; answer to the kernel's question on #1815).** The kernel's channel to its
control plane carries several streams, and until now each sealed its records with its own label as associated
data. With the 8 header bytes as the associated data, the stream is named by this first byte instead.

| Byte | Stream |
|---|---|
| 0x10 | The export stream (`exportwire`) |
| 0x11 | A sealed evidence frame (`evidence_export::wire`) |
| 0x12 | An evidence acknowledgement |
| 0x13 | The G19 tunnel |
| 0x14 | Kept for the storage service's datagrams (HSP), when they move onto the channel. Nothing carries it yet |
| 0x15 | The reach policy: the device's request after the handshake, and the operator-signed answer |
| 0x16 | Renewed Shield lists (section 6a) |
| 0x17 to 0x1f | Not assigned |

- **The separation holds as before.** The byte is inside the sealed record: changing it fails the tag before
  anything is parsed, so a record of one stream cannot be made into a record of another. What follows the byte is
  the stream's own bytes, unchanged; this layer does not read them.
- **Why not the label in the associated data.** The receiver would have to know the stream before it can open
  the record, from something outside the record. With the byte inside, one open gives the stream. And the path
  sees the same header for every stream: it cannot tell an evidence frame from an export record (TLS 1.3 hides
  its record type the same way).
- **Cost:** one byte a record.
- **Only a session with the control plane carries these.** A session of a user device that sends one is closed.
- The old labels are not sent. A peer that still seals with a label as associated data fails the tag here, so
  the two formats cannot be confused.

**Control messages:**
- `CONFIG`: from the node. The device's tunnel addresses (IPv6 first, IPv4), the DNS servers (the node's own
  DNS filter), the routes, the MTU, and whether the tunnel is full or split.
- `PATH`: the device says its address changed. Nothing is needed for a change to take effect (section 7). This
  message only lets the node log it.
- `CLOSE`: either side ends the session. Its keys are wiped.
  - It is valid only as a sealed record of the session it ends, and it is answered with nothing.
  - **A device that renewed** sends it in the old session with reason 0, once the first command on the new
    session has been answered. It is a hint: a session that never sends one is ended by the node's quiet
    time (90 s) as before (HomePods, #1815, 2026-12-18 17:42Z and 19:50Z; built in `hsp_link::device`).
  - **A device that is sent one** acts on the reason (HomePods, #1815, 2026-12-20 10:22Z; built in
    `hsp_link::device`): on 1 it sends no handshake again until it is paired anew or its user asks; on 2 it
    handshakes again after its usual quiet time (8 s); on 3 at once.
  - **The node sends reason 1** in each live session of a device whose key is revoked, then drops them (to
    come with the kernel's pairing step).

- `WAIT` (2026-12-20): from the node, in a session it has opened but does not serve yet. Today there is one
  cause: the owner has not confirmed a newly paired device (section 8).
  - The node sends it once when such a session opens, and once for every storage frame it refuses. It sends
    nothing for a keepalive, so it never sends more than it receives.
  - The device ends the command under way at once and keeps the session. It learns that the waiting is over
    from the first command that is answered; no message says so.
  - For the owner's confirmation the bytes are `a2 00 04 01 00`.

**Encoding (built, `htp_wire::control`).** One map with small unsigned keys in ascending order, in deterministic
CBOR through `hsp-wire`'s strict profile (at most 4 KiB, nesting 3). Key 0 is the type.

| Type | Name | Keys |
|---|---|---|
| 1 | `CONFIG` | 1 IPv6 `[address, prefix]`; 2 IPv4 `[address, prefix]`; 3 DNS servers (at most 4); 4 routes, `[address, prefix]` each (at most 32); 5 MTU (1,280 to 9,000, required); 6 full tunnel (bool, required) |
| 2 | `PATH` | none |
| 3 | `CLOSE` | 1 reason: 0 normal, 1 revoked, 2 shutdown, 3 handshake again |
| 4 | `WAIT` | 1 what for: 0 the owner's confirmation |

- A `CONFIG` must give at least one address.
- The MTU and the full-tunnel flag are always sent. A list with no entry is sent by leaving its key out, never as
  an empty list. So one message has one encoding: what a reader accepts, written again, is the same bytes. (Until
  2026-12-28 the reader took a `CONFIG` without key 6 as a full tunnel, and took empty lists; no writer sent either.
  Found by `htp-wire/tests/mutate.rs`.)
- An address is 4 or 16 bytes, and its prefix must fit it.
- A key this version does not know is refused, not skipped: the protocol is not frozen.

**Priority.** V1's QoS classes are kept as a sending rule, not on the wire:
- realtime (voice, video);
- interactive (SSH, remote desktop);
- bulk (file transfers, storage);
- background.

The sender queues by class. The DSCP field of the inner packet is copied to the outer one only for realtime and
interactive.

**MTU.** The default inner MTU is 1,380 bytes on a 1,500-byte path. Inner IPv6 needs at least 1,280 bytes, so a
path that cannot carry that is reported, never silently fragmented.

## 6a. Renewed Shield lists (new; ADR 0093)

Formats and messages are built in `htp-wire` (`renew.rs`). No device and no server uses them yet. All numbers are
little-endian. What does not follow a rule below is refused whole.

**The statement** (145, 210 or 275 bytes; the same file for every device, over the stream or on a stick):

| Bytes | |
|---|---|
| 0 to 7 | `HQRNWS1`, 0 |
| 8 to 11 | the list's number: its day and a counter from 1, `2026122901`. The day must exist |
| 12 to 15 | the day the witnesses signed, `20261230`; not before the list's day |
| 16 to 47 | SHA-256 of `BLOCK.TXT` |
| 48 to 79 | SHA-256 of `ALLOW.TXT` |
| then one to three times 65 | the witness (1 to 3, ascending) and its Ed25519 signature over bytes 0 to 79 |

It is confirmed when the signatures of two different witnesses fit. One that does not fit is recorded and stops nobody.

**The record of a list key** (112 bytes): `HQRNWK1`, 0; a generation (8 bytes, from 1); the list key (32 bytes, all zero
withdraws it); the Ed25519 signature of the owner's configuration key over the 48 bytes before it. It is taken only if
its generation is higher than the one held and the key is not one the device uses for something else.

**The stream.** After the stream's byte `0x16`:

| Message | Bytes |
|---|---|
| `ASK` (device) | 1 ‖ file ‖ number (4) ‖ from (4) |
| `PART` (answer) | 2 ‖ file ‖ number (4) ‖ from (4) ‖ length of the whole file (4) ‖ bytes |
| `GONE` (answer) | 3 ‖ file ‖ number (4) |

- **File:** 0 the statement, 1 `BLOCK.SIG`, 2 `ALLOW.SIG`, 3 `BLOCK.TXT`, 4 `ALLOW.TXT`. At most 275 bytes, 512 for a
  signature file, 16 MiB for a list.
- **Number 0** in an `ASK` or `GONE` means the newest statement and is allowed for file 0 only.
- **`from`** is a multiple of 1,024. Every part is full except the last, so a server cannot stretch a file into
  millions of tiny answers. The longest record is 1,071 bytes and crosses any IPv6 path.
- **The device asks for one part at a time** and asks again when no answer comes. The other side keeps no state. A
  length that changes on the way, or `GONE`, starts the renewal again from the statement.
- **Nothing here is trusted because it came through the session.** The signatures decide, as they do for a stick.

## 7. Roaming and NAT (new)

- **The address follows the last verified record.** A transport record that verifies, from a new source address,
  moves the session there (as WireGuard does). A record that fails verification moves nothing.
- **Behind NAT, the device starts the handshake.** The node never needs to reach the device first.
- **A device moving from Wi-Fi to cellular keeps its session.** No new handshake is needed unless the 24-hour
  limit is reached.

## 8. Pairing (new; one pairing for VPN and storage)

1. **The QR code.** In Mission Control, the owner opens "Add a device". The node shows a QR code holding:
   - its address(es);
   - SHA-256 of its static public keys;
   - a one-time pairing code, valid 10 minutes.
2. **First contact.** The app scans it on the home network and sends a key request (type 5). The node answers
   with its static keys (type 6), only while a pairing window is open. The app keeps the keys only if they hash
   to the value in the code.
   - The 1,184-byte ML-KEM key is too large for a comfortable QR code. That is why only its hash is in the code.
   - The keys travel in the clear. That is safe because the hash decides: an attacker's keys do not match it.
   - A request must be exactly as long as the answer (1,224 bytes), so the node never sends more than it
     receives (QUIC's anti-amplification rule). With no window open, it does not answer at all.
3. **The device key.** The app creates its key in the platform's hardware key store. It sends the public key and
   the pairing code in the first handshake's payload.
   - The node accepts the code once.
   - It shows the owner the device's name for confirmation, then enrolls the key.
   - **Until the owner confirms, the session is open but pending** (agreed with HomePods, #1815,
     2026-12-20): the node refuses the device's storage commands and says `WAIT` (section 6). If the owner
     declines, or does not answer in 10 minutes, the node sends `CLOSE` with reason 1 and forgets the key.
4. **What enrollment grants.** The same enrolled key authenticates HTP v2 and HSP (`hsp-v1-spec.md` section 4).
   Revoking the device on the node ends both.

Pairing away from home (through the mesh) is not in v1.

**Built (2026-12-13, `htp_wire::pair`):**
- **The invite.** The QR code's contents in deterministic CBOR, about 100 bytes:
  `{0: 1, 1: SHA-256("HTP2-node-keys-v1" ‖ X25519 key ‖ ML-KEM key), 2: code (16 bytes), 3: [[address, port], ...]}`,
  with up to 4 addresses.
- **The key request and answer**, with the app's check of the keys against the hash (in constant time).
- **The node's window:** ten minutes, one use, closed after 5 wrong codes.
- **The enrollment payload:** `{0: code, 1: suite, 2: public key, 3: name}`.
  - Suites: 1 is Ed25519 (nodes); 2 is ECDSA P-256 in hardware (user devices; ADR 0083 amendment 1).
  - The name is at most 64 bytes, with no control characters, because it is shown to the owner.

Not here: verifying the device's signature, which belongs to the handshake, in the kernel.

**Built (2026-12-17, `hsp_link::pairing`): the device's side as one flow.** From the QR code's bytes to the
first handshake, with the enrollment payload in msg1. The node's keys can reach the handshake only through
the check against the QR code's hash.
- Tested against a node played in the test, on `pair::Window` and the responder of `htp-noise`.
- **What a node must do, from that test:** while a window is open, read msg1 with
  `responder_read_msg1_with`, and enroll only if the payload's key is the key that signed the handshake and
  the code redeems. The kernel has no such path yet.
- The device's key is Ed25519 (suite 1) here. Suite 2 (P-256 in hardware) needs the handshake to verify it.

**Suite 2 in the handshake: what the device's side needs (proposed 2026-12-20, not built).** HomePods
proposes that msg1's `s` token carry the suite and the public key, under a new protocol name so that today's
handshake keeps working. That suits the device. Four things follow from how phones keep such keys:
- **The private key cannot leave the hardware.** The handshake must take a signature from outside, in two
  steps: it gives the bytes to sign, the shell has the hardware sign them, and the handshake goes on with
  the signature. It cannot take a key pair as it does today.
- **What is signed is `h` itself, with ECDSA P-256 and SHA-256 as the signature's own hash.** Both platforms
  offer that directly. "ECDSA over SHA-256(h)" must mean this, and not a hash of a hash.
- **The signature on the wire is `r ‖ s`, 64 bytes, low S.** The platforms return DER and either S; the
  device's library converts.
- **The public key has one form: compressed, 33 bytes.** Two forms of one key would be two entries for one
  device in the node's enrollment.
- The key must be usable without the user present, since a session is renewed every 23 hours in the
  background.

**Suite 2: built in `htp-noise` (feature `suite2`, 2026-12-21), not yet in the node.**
- **Protocol name** `Noise_HTP2suites_25519+MLKEM768_ChaChaPoly_SHA256`; its msg1 goes out as outer type 7
  (`htp_hs::chunk_suites`, read by `parse_any` as `Hs::InitSuites`). A node without suites drops type 7.
  msg2 and the transport are unchanged.
- **`s` token:** `suite u8 ‖ key[33]` inside the AEAD. Suite 1 is the 32-byte Ed25519 key and one zero byte;
  suite 2 is the SEC 1 compressed key. Anything else is refused.
- **Signature token:** 64 bytes over `h` after `s`. Suite 1 is Ed25519. Suite 2 is ECDSA P-256 with SHA-256
  as its own hash over the 32 bytes of `h`, `r ‖ s`, low S; a high S is refused.
- **Initiator, two steps:** `initiator_begin_msg1(&DeviceId, ..)` → `Msg1ToSign::to_sign()` (32 bytes for the
  hardware) → `finish(&sig, payload)`, which checks the signature first, so a conversion fault fails on the
  device. `initiator_write_msg1_ed25519` does both steps for a key in memory.
- **Responder:** `responder_read_msg1_suites(resp, |&DeviceId| enrolled, msg)` returns the pending handshake
  and the `DeviceId`. `DeviceId::handle()` is a 32-byte table key (the key itself for suite 1,
  SHA-256(2 ‖ key) for suite 2).
- **Vector** (the crate's test seeds, payload `hello-from-device`; `[P-htp-suites]`): suite 2 key
  `022f2dc1f9e134bbe25aeaad41608de9b4347bb7c68c6da5583e83be0f17740557`, msg1 sha256
  `888dd7cd5e0380d6e9511fbbc9945e6f287c6b60d757992ebd26ec8a182ab159`, handshake hash
  `0ceb19be6c55563f8cb11d9e0cabda800b6343cc4d4176bd1fdade2bebfdee9d`.

**Suite 2 on the device: `hsp_link::suite2` (feature `suite2`, 2026-12-21).**
- **What the shell gives:** a `P256Signer`: `key()` (33 bytes, compressed) and `sign(h)` (one ECDSA P-256 /
  SHA-256 signature over the 32 bytes, as `r ‖ s`). `suite2::from_der` turns the platform's DER into that
  form; `low_s` is applied to every signature before it is used, so the shell cannot get it wrong.
- **Where it goes:** `connect::Identity::P256(&signer)` in place of `&KeyPair` for `Pairing::hello`,
  `Hello::new` and `Device::new`. Nothing else in the device's code differs. msg1 goes out as type 7.
- **How often the hardware is asked:** once for each session opened: at pairing, at each renewal (every
  23 hours), and after the node closed a session. Commands and keepalives ask nothing.
- **When the hardware refuses, or its signature does not verify under the key it named:**
  `connect::Error::Signer`, nothing is sent, and `Device` asks again after 8 seconds.
- **Enrollment:** `Enroll` carries suite 2 and the same 33 bytes. `htp_wire::pair` no longer takes the
  65-byte form (it did until 2026-12-21; the node never accepted it).
- Tested (`hsp-link/tests/suite2.rs`) against a node played in the test on `responder_read_msg1_suites`,
  with a P-256 key in memory that answers in DER with either `s`: pairing, sessions, a renewal, a key that
  refuses, a key that signs wrongly, another phone's key.
- **Not done:** no real key store was used (no Secure Enclave, StrongBox or TPM). `sign` is one blocking
  call of 50 to 100 ms inside `Device::send`; a shell that cannot block there has no two-step form on
  `Device` yet.

## 9. The mesh relay (new)

When the device cannot reach the node directly, a HookProbe relay forwards **records**, never plaintext.
- **The relay is not a party to the handshake.** It matches receiver indices and forwards datagrams.
- **The handshake and every record stay end to end** between the app and the node. The relay sees addresses,
  sizes and timing only.
- **The node keeps one HTP v2 session to the relay**, which the relay uses to reach it behind NAT.

This replaces V1's two segments: IKEv2 to the gateway, then HTP to the box, with plaintext at the gateway.

## 10. Kill-switch (built on the node; the app's is new)

- **On the node (built, `edge.rs`, row `[P19-edge]`):** an enrolled node whose tunnel is down cuts WAN egress.
  LAN, the local SOC and the reconnect path stay up. A never-enrolled or air-gapped node never arms it.
- **In the app (new):** with "always on", the platform's own VPN lock is used:
  - on-demand rules and "include all networks" on Apple platforms;
  - always-on VPN with "block connections without VPN" on Android;
  - the WFP filter on Windows;
  - nftables on Linux.

  The home network's LAN is exempt so storage keeps working at home.

## 11. Storage over HTP v2

Decided by the operator on 2026-12-16 (ADR 0078 amendment 1): HSP is carried inside HTP v2 and not over QUIC.

- **One path, at home and away.** An HSP command and its answer are records of type `0x03` in the device's
  session. The node has one UDP port in all and no port for storage.
- **Parts and loss.** A command with its bulk data is cut in parts and lost parts are sent again by `hsp-link`
  (HSP specification, section 3a).
- **The session says who the device is.** The handshake proves the device key that pairing enrolled. HSP's
  capabilities then say what that device may do.
- **The tunnel never replaces HSP's own security.** Files are end-to-end encrypted by the app before HSP sends
  them (ADR 0076): the node carries ciphertext only.
- **Priority.** Storage is the bulk class of section 6: it queues behind realtime and interactive packets.

## 12. Tests required before v2 is frozen

1. **Existing rows stay green:** `[P19-noise]`, `[P19-noise-over-udp]`, `[P19-edge]`, `[P-rekey]` (QEMU).
2. **The outer header:**
   - many sessions on one port;
   - a record with a wrong index or tampered header bytes is refused.
3. **Roaming:** an address change mid-transfer loses no inner packet beyond those in flight, and a forged record
   from a new address moves nothing.
4. **Interoperation:** the app core (Rust) against the node in QEMU, handshake and records byte for byte, in CI.
5. **Fuzzing:** every parser (handshake fragments, outer header, control CBOR), before any release. V1's HSG audit
   is the lesson: an unreviewed state machine skipped its authentication check.
6. **An external review** of the handshake and the device signature suite (ADR 0004 open question 1), before
   release.
