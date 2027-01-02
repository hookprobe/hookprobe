<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HSP v1: HookProbe Storage Protocol (specification baseline v0.1.0)

Status: specification for review, **not frozen** until the threat model (`threat-model.md`) has been reviewed.
Published: its security does not depend on secrecy. What exists: the control-message encoding (`os/conductor/hsp-wire`)
and the first slice of the transport-independent core (`os/conductor/hsp-core`, 2026-12-12, section 6a), and
how a command crosses an HTP v2 session (`os/conductor/hsp-link`, 2026-12-16, section 3a). No capabilities yet;
the kernel's storage service is not on a session yet.

**Transport (operator, 2026-12-16; ADR 0078 amendment 1): HSP is carried inside HTP v2, not over QUIC.** Where
this document still says QUIC or TLS in passing, read the device's HTP v2 session.

## 1. Summary

| Attribute | v1 |
|---|---|
| Transport | The device's HTP v2 session (ADR 0083), record type `0x03`; parts and resending by `hsp-link` (section 3a) |
| Port | The node's one HTP v2 port; none of its own |
| Encoding of control messages | Deterministic CBOR (RFC 8949, section 4.2) |
| Object model | Encrypted immutable objects in namespaces |
| Authentication | Device public-key identity, both ways |
| Authorisation | Capabilities issued by the owner |
| Transfer | Resumable chunk streams |
| Protocol version | 1.0 |

HSP has five layers: control (sessions, namespaces, devices, permissions), data (object transfer), security
(identity, capabilities, the end-to-end layer), the HTP v2 session, and IP over any interface. The session
encrypts the connection.
It does not protect data from the storage node; the end-to-end layer does that, and the node carries only
ciphertext (ADR 0076).

## 2. Identities

- **The node** has an identity key pair. A client must verify the node it enrolled with; a discovery
  announcement is never an authentication.
- **Each device** has a UUID, an identity public key with a key version, an owner authorisation record, its
  namespace grants, a status and a revocation state.
- The node's identity private key is held under heqk's key custody rules; it is not in the protocol server's
  address space (ADR 0080).

## 3. Connection

1. The client finds a node (local discovery, or a stored address).
2. It makes the HTP v2 handshake (HTP v2 specification, section 3). The handshake proves the node's identity
   to the device and the device's enrolled key to the node. The first connection ever is the pairing of section 4
   and nothing else.
3. The node checks the device's status and loads its capabilities. The device is the session's: no message
   says who it is.
4. Operations are accepted, each checked against a capability.

## 3a. An exchange: one command and its answer across the session (`hsp-link`, 2026-12-16; not frozen)

A command is a control message and its bulk data; its answer is a message and bulk data. Neither fits one
record, and records are lost, repeated and reordered. An exchange carries one command and its answer.

```text
device                                   node
  REQUEST parts  ───────────────────────▶   message ‖ bulk data, in parts of 1,360 bytes
  ◀─────────────────────── REQUEST_ACK      the parts it holds, as bits
                                             the node runs the command
  ◀──────────────────────── ANSWER parts    message ‖ bulk data
  ANSWER_ACK     ───────────────────────▶
```

A frame is the plaintext of one HTP v2 record after the type byte `0x03`:

| Frame | Bytes |
|---|---|
| Part (kind 1 request, 3 answer) | kind u8, exchange u32 LE, index u8, count u8, message length u16 LE, then the part |
| Acknowledgement (kind 2 of a request, 4 of an answer) | kind u8, exchange u32 LE, parts held u64 LE (bit i is part i) |

- **Parts.** Every part but the last is 1,360 bytes; the last is 1 to 1,360. At most 64 parts: a message with
  its bulk data is at most 87,040 bytes, which holds a 1,400-byte message and 16 blocks. The message is the
  first `message length` bytes of the whole.
- **One at a time.** A session runs one exchange at a time, numbered from 1 upward by the device. A part of a
  higher number ends the one before it; a part of a lower one is dropped.
- **Loss.** The receiver acknowledges every part with the set it holds. The sender keeps at most a window of
  parts unacknowledged. When nothing was acknowledged for the wait it sends the unacknowledged parts again, and
  doubles the wait each time up to 4 s. After 8 waits in a row it gives up.
  - **A part known to be lost is sent again at once** (2026-12-20). The acknowledgement names every part
    held. A part that is not held while 3 parts sent after it are held goes out again without the wait, once
    per wait. The window is not halved for it; only a wait that runs out does that. Nothing changes on the
    wire or at the receiver.
- **The path.** Each end keeps, for a session, what the path showed:
  - the window starts at 16 parts and is at most all 64. It grows by 8 with every message that crossed
    without a wait running out, and by 1 with every acknowledgement that brought news (2026-12-21). It
    falls by 1 for a part seen to be lost and sent again at once, and halves when a wait runs out (never
    below 4: see below);
  - the wait starts at 250 ms. Once a first acknowledgement was timed it is the smoothed time plus four times
    its variation (RFC 6298), never under 100 ms. A time is taken once a message, and never from a message that
    had a part sent again.
- **Turns** (2026-12-28). A node may have one buffer for the requests and answers of all its sessions, and then
  takes one exchange at a time. To a device whose turn it is not, it sends nothing.
  - **The call.** A request's acknowledgement that names no part (parts held 0) says "I hold nothing of this
    request, send it now". The device then sends every part from the first, at once, at most 8 times for one
    request. A node sends it to the device that has waited longest when the buffer is free. It is no new frame;
    before 2026-12-28 a device ignored it, and such a device goes on with its timer.
  - **The end of a turn**, only while another device waits: 2 s without a new part or acknowledgement, 10 s in
    all without the time the command ran, or a newer exchange of the same session. A session whose turn was
    taken away, or that left a request unfinished for a newer one, comes after the others for 10 s: it gets
    the buffer only when nobody had it for 250 ms.
  - While a command runs, parts of a newer exchange of its session are dropped and not acknowledged.
  - The rules are `hsp_link::desk`. The kernel's storage service has its own simpler rule and does not use
    them yet.
- **Repeats.** A part already held is acknowledged and not written again. A request that is whole is
  acknowledged again and never run twice.
- **An answer that never comes.** Once the request is whole at the node, the answer is the node's to send,
  and to send again. A device that then hears nothing of the exchange for 30 s gives up on it
  (`hsp_link::remote::ANSWER_WAIT_MS`, 2026-12-20). A part of the answer starts the 30 s again.
- **Giving up.** A device that gives up on an exchange sends the command again in a new exchange, with the same
  HSP request number. HSP answers a repeated request as section 7 says.
- **An answer is sent only when it is true.** The service gives an answer to this layer once the commit it names
  is on the disk (section 8).
- **What this layer does not do.** Secrecy, authenticity and replay are the record's. Its window is a simple
  rule and not a studied congestion control: it has run on one quiet real link (below) and not beside other traffic.
- **What the window is worth (simulated, 5 ms each way, no loss):** 1 MiB up takes 660 ms with the window held
  at 16 and 230 ms with it grown to 64. A 16-block part of a chunk then crosses in one round trip, and its
  answer in another.

- **What a link that takes time costs** (`hsp-link/tests/wire.rs`, simulated, mean of 8 runs, 1 MB up
  through `Device` and `hsp-client`; delays are one way; a link keeps order except 1 datagram in 16):

  | Link | Before 2026-12-20 | Parts sent again at once | And a smallest window of 4 | And the window follows the acknowledgements |
  |---|---|---|---|---|
  | wired, 1 ms, no loss | 0.05 s | 0.05 s | 0.05 s | 0.04 s |
  | Wi-Fi, 3 to 8 ms, 1 in 16 lost | 8.1 s | 2.0 s | 1.9 s | 1.4 s |
  | mobile, 40 to 90 ms, 1 in 16 lost | 60 s | 14 s | 11.5 s | 8.2 s |
  | bad mobile, 150 to 400 ms, 1 in 8 lost | 235 s | 235 s | 128 s | 62 s |

  - **The smallest window is 4, not 2** (2026-12-20). A lost part is seen from the acknowledgements only when
    3 later parts are held. With a window of 2 that can never happen, so every loss waited for the timer and
    halved the window again: the window stayed at 2 on a bad link.
  - **The window follows the acknowledgements** (2026-12-21). Before, it grew only with a message that
    crossed with no wait running out, and at 1 loss in 8 few do: the window stayed near 4. Now each
    acknowledgement with news adds one part and each part seen to be lost takes one away.
    - Three rules were measured: one more per acknowledgement (53 s on the last row); one more per whole
      window acknowledged (109 s); one more per acknowledgement and one fewer per loss seen (62 s). The
      third is the one built, because it is the only one of the fast two that answers to loss.
    - Tried on 2026-12-20 and not kept, because they changed nothing measurable or slowed the other rows:
      taking a time from each part sent once; keeping the doubled wait until a part is timed; two ways to
      lengthen the path's wait after a wait ran out.
  - **A link that is full, alone and shared** (2026-12-21, `hsp-link/tests/shared.rs`, simulated: the way
    up carries a fixed rate, holds a short queue and drops what does not fit; 1 MB up; "best" is every
    datagram once at the link's rate).

    | Way up | Best | Alone, before | Alone, paced | Dropped, before | Dropped, paced | Two together, paced |
    |---|---|---|---|---|---|---|
    | 10 Mbit/s, 64 kB queue, 10 ms | 0.85 s | 2.0 s | 1.3 s | 18 of 781 | 0 | 2.0 and 2.1 s |
    | 10 Mbit/s, 16 kB queue, 10 ms | 0.85 s | 3.6 s | 3.7 s | 479 of 1,292 | 133 of 896 | 3.6 and 3.5 s |
    | 1 Mbit/s, 32 kB queue, 20 ms | 8.5 s | 11.6 s | 11.2 s | 176 of 939 | 227 of 990 | 21.0 and 17.7 s |

    - **What was wrong:** every command began by sending its whole window at once, up to 87 kB, into a
      queue that holds less. The lost tail then waited for a timer.
    - **Pacing** (built): on a path whose round trip is 16 ms or more, no more parts leave in one
      millisecond than the window divided by the round trip. Under 16 ms the path is taken for a local
      network and nothing changes (1 MiB at a 10 ms round trip: 190 ms).
    - **Its cost:** the simulated mobile row above, which loses at random and has no queue, is 9.5 s
      (was 8.2 s). The other three rows are unchanged within the runs' spread.
    - **Sharing:** two devices that start together, or one that starts when the other is a third of the
      way, finish within a fifth of each other, and no command times out.
    - **The window is held to the link's rate** (2026-12-22). The round trip is timed at a command's
      start, when the queue is empty, so the window alone kept growing into a full queue. Now the path
      keeps a rate: the parts a whole command had acknowledged, over the time from its first
      acknowledgement to its last. The highest rate seen is kept and let down by a sixteenth with each
      command that needed no timer. On round trips of 16 ms or more the window is at most what that rate
      delivers in one and a half round trips.

      | Way up | Best | Paced only | With the rate | Dropped, paced only | Dropped, with the rate |
      |---|---|---|---|---|---|
      | 10 Mbit/s, 64 kB queue, 10 ms | 0.85 s | 1.3 s | 1.3 s | 0 | 0 |
      | 10 Mbit/s, 16 kB queue, 10 ms | 0.85 s | 3.7 s | 2.3 s | 133 of 896 | 59 of 822 |
      | 1 Mbit/s, 32 kB queue, 20 ms | 8.5 s | 11.2 s | 9.3 s | 227 of 990 | 10 of 773 |
      | 1 Mbit/s, two together | 17 s | 21.0 and 17.7 s | 17.1 and 17.2 s | 743 of 2,511 | 57 of 1,629 |
      | 10 Mbit/s, 16 kB, two together | 1.7 s | 3.6 and 3.5 s | 2.4 and 2.3 s | 348 of 1,874 | 189 of 1,715 |

    - **Its cost:** the simulated mobile row above (random loss, no queue) is 11.2 s; it was 9.5 s
      with pacing only and 8.2 s before pacing. A command slowed by a loss reads as a slower path. Two
      round trips in place of one and a half gave 10.5 s there and 91 dropped on the small queue; not
      kept. Wired, Wi-Fi and bad mobile are unchanged (0.04 s, 1.4 s, 62 s).
    - **What is still wrong:** on the 16 kB queue 7 % of the datagrams still fall out alone and 11 %
      with two devices, and 1 MB takes 2.7 times the link's best. Four stronger answers to a loss seen
      (two fewer, an eighth, a quarter, a half of the window) were measured on 2026-12-21 with and
      without pacing and changed nothing beyond the runs' spread.
  - **A real link, first figures (2026-12-22, `hsp-measure`):** 1 MiB went up in 0.50 to 0.73 s (11 to 17 Mbit/s) and came back in 0.27 to 0.38 s (22 to 31 Mbit/s), three runs, nothing sent again, a round trip of 3 to 4 ms (HomePods, 2026-12-22: bench CM5, store on its eMMC, the device a Pi 4 on the CM5's own 5 GHz Wi-Fi with no other traffic). The upload is slower than the
    download because the node writes the eMMC, not because of the link. One quiet link, three runs: a
    first reading. **16 MiB (2026-12-23, chunks of 512 kB):** up at 29 Mbit/s and down at 28 to 31, two runs; beside a 60 Mbit/s flow
    through the same access point and radio, 23 up and 21 down, one run. Nothing sent again in any run; the
    node's storage turn took 12 ms at worst. With changes held (the service's default since #2769) the same:
    27 to 29 up, 25 to 28 down.
    **Why 1 MiB went up slower than 16 MiB:** the chunk size, not the object's start. Those 1 MiB runs
    used chunks of 64 kB and changes were not held: the engine then writes 2.10 blocks for every block of
    data, against 1.25 with chunks of 512 kB (`hpsf/tests/writes.rs`), a ratio of 1.68 where the rates
    measured differ by 1.65. With changes held the two are 1.22 and 1.04, so small chunks should now cost
    little. **Measured with changes held (HomePods, 2026-12-23, three boots, two runs each):** 1 MiB in
    chunks of 64 kB went up at 20.9 to 28.9 Mbit/s (27.4 and 28.3 on main with #2770) against 17.7 to 18.0
    without, 1.55 to 1.60 times where the counts say 1.72; a command's median fell from 24 ms to 16 or
    17 ms. 16 MiB again at 28.5 to 29.1 each way, and beside 60 Mbit/s of UDP through the access point
    26.1 up and 18.2 down. The first run after each boot was the slower one (20.9 to 24.7 up) on the two images
    without #2770. With #2770, and `hsp-measure --runs 3` as two programs right after a boot (21:38Z),
    there was none: 27.0, 26.3 and 27.4 up, then 27.9, 27.9 and 24.4, and the first command of the first
    upload took 9 ms against 1 to 2 ms in the others. Two boots against two, so #2770 is not shown to be
    the reason. **Not measured:** a first run after a format, a mobile link.
  - **A slow node.** A node that needs longer for every datagram, or stops for 100 ms at a time, is not
    sent its parts again. A node that stops for a whole second at a time is: the wait is 100 ms on a fast
    path and doubles, so the window goes out again while the node sleeps, and 1 MiB sends about three
    times its bytes (seen under QEMU with a debug kernel, and with a stalling node on loopback). Sending
    one part as a probe after a wait ran out was tried: it saved a third of those bytes and made two
    devices share a full link unevenly, and was not kept. The kernel's node on the CM5 took 10.5 ms for
    its worst turn. The window is 64 parts (87 kB) at most, as before.

Tested (`hsp-link/tests/link.rs`): objects up and down through `hsp-client`, HTP v2 records and `hsp-core` on
a link that loses one datagram in five, repeats one in ten and reorders them; two devices on one port; a device
that changes address mid-transfer; no input makes either end panic.

## 4. Pairing

1. The owner opens Mission Control on the node and asks to add a device.
2. Mission Control shows a short-lived pairing challenge as a QR code: the node's address, the fingerprint of its
   identity key, and a one-time secret. It must not contain a long-lived private key or a storage credential.
3. The device scans it, generates its own key pair, connects, and proves possession of its private key together
   with knowledge of the one-time secret (`ENROLL_DEVICE`).
4. The owner approves the named device in Mission Control. This authorises its **session** at the node only.
5. On an **already enrolled device**, the user compares a short code derived from the new device's public key with
   the code the new device shows, and confirms. That device signs the new roster entry (threat model E1, E2).
6. A device that has verified the roster wraps the namespace key to the new device's public key; the node stores
   the envelope (`key-management.md`). The node never sees the namespace key and cannot add a roster entry.
7. The device is authorised.

The first device of a new node signs its own roster entry at set-up, bound to the node identity in the QR code.
Every roster change is announced to every enrolled device and to the owner.

A pairing challenge is valid for minutes, for one use.

## 5. Messages

A control message is one deterministic CBOR map on a bidirectional stream:

```
protocol_version, message_type, request_id, namespace_id, capability_reference, payload, extensions
```

A receiver must:
- reject duplicate map keys and any encoding that is not deterministic;
- enforce a maximum control message of 64 KiB and a nesting limit;
- reject an unknown extension that is marked critical;
- never size a buffer from a length field before checking it against a limit.

Every request has an id; every response is a result or a structured error with a code and no secret in it.

**Management and data are separate.** Enrolment, revocation, roster changes, retention and recovery need an
owner-class capability; a data capability (read, write, delete) can never perform them, and the browser interface
reaches management only.

**Limits per source** (threat model E6): connections, streams, in-flight data and request rates per device; pairing
attempts and connection attempts per unauthenticated address; memory bounded for any input.

## 6. Commands

| Command | Does | Needs |
|---|---|---|
| `HELLO` | Version and suite negotiation | An authenticated connection |
| `AUTH_DEVICE` | Device authentication | Challenge and response |
| `ENROLL_DEVICE` | Registers a device | Owner approval |
| `REVOKE_DEVICE` | Revokes a device | Owner capability |
| `LIST_NAMESPACE`, `CREATE_NAMESPACE` | Namespaces | Namespace or owner capability |
| `LIST_OBJECTS` | Lists a namespace's encrypted manifests since a root generation | Read capability |
| `BEGIN_PUT`, `PUT_CHUNK`, `COMMIT_OBJECT` | Uploads an object | Write capability |
| `RESUME_TRANSFER` | Returns the chunk ranges still missing | A valid transfer token |
| `ABORT_TRANSFER` | Gives a transfer up: its staged chunks are forgotten and its place is free | A valid transfer token |
| `GET_OBJECT` | Retrieves an object or a range of its chunks | Read capability |
| `VERIFY_OBJECT` | Has the node re-read and check an object's ciphertext | Read capability |
| `DELETE_OBJECT` | Removes an object from the current root | Delete capability |
| `CREATE_SNAPSHOT`, `RESTORE_SNAPSHOT` | Snapshots | Snapshot, owner or write capability |
| `GET_STORAGE_STATUS` | Health, capacity, replication state | Status capability |
| `REPLICATE_OBJECT` | Copies ciphertext to another volume or node | Replication capability |
| `GET_CHECKPOINT`, `PUT_CHECKPOINT` | Owner-signed root checkpoints (section 9) | Read; owner |

## 6a. Draft wire schema (`hsp-core`, first slice, 2026-12-12; not frozen)

Every map has integer keys, in the strict deterministic CBOR of `hsp-wire`. Unknown keys are refused, not ignored;
new fields come as extensions.

**Envelope (request):**

| Key | Field | Notes |
|---|---|---|
| 0 | protocol version | 1 |
| 1 | message type | below |
| 2 | request id | echoed in the answer |
| 3 | namespace | 1 to 255 |
| 4 | capability reference | bytes, optional; resolved by the session layer |
| 5 | payload | a map, per command |
| 6 | extensions | optional; a map of id to `[critical, value]`. A critical one the node does not know is refused |

**Answer:** keys 0, 1 and 2 as asked, then either 5 (the result) or 7 (an error: `{0: code, 1: detail}`). The
detail is a generation or an index, never a secret.

**Commands of the first slice:**

| Type | Command | Payload | Result |
|---|---|---|---|
| 0x10 | `LIST_OBJECTS` | 0 cursor, 1 limit (at most 8), 2 snapshot number (optional: the namespace as that snapshot holds it) | 0 `[[id, generation, chunks, manifest]…]`, 1 next cursor or null, 2 root generation |
| 0x20 | `BEGIN_PUT` | 0 object, 1 chunks, 2 base generation | 0 transfer, 1 token (16 bytes) |
| 0x21 | `PUT_CHUNK` | 0 transfer, 1 token, 2 index; the chunk as bulk data. In parts: also 3 the chunk's length in blocks, 4 the block this part starts at | 0 index, 1 SHA-256 (the chunk is staged), or 0 index, 2 the block the next part starts at |
| 0x22 | `COMMIT_OBJECT` | 0 transfer, 1 token, 2 chunk hashes, 3 manifest, 4 object, 5 base generation | 0 object, 1 generation, 2 state (1: primary), 3 root generation |
| 0x23 | `RESUME_TRANSFER` | 0 transfer, 1 token | 0 missing ranges `[[from, to)…]` (at most 128), 1 more |
| 0x24 | `ABORT_TRANSFER` | 0 transfer, 1 token | (empty) |
| 0x30 | `GET_OBJECT` | 0 object, 1 chunk index (optional). A part: also 2 the block it starts at, 3 blocks at most (optional). 4 snapshot number (optional: the object as that snapshot holds it) | without index: 0 generation, 1 chunks, 2 manifest, 3 Merkle root; with: 0 generation, 1 index, 2 hash, and the chunk as bulk data. A part: also 3 the chunk's length in blocks, 4 the block the part starts at, and the part as bulk data |
| 0x31 | `DELETE_OBJECT` | 0 object, 1 base generation | 0 root generation |
| 0x32 | `VERIFY_OBJECT` | 0 object, 1 first chunk (default 0) | 0 generation, 1 next chunk or null (done), 2 damaged chunk or null |
| 0x40 | `GET_STORAGE_STATUS` | (empty) | 0 root generation, 1 blocks, 2 blocks used, 3 secondary (0: absent); of the envelope's namespace: 4 blocks live, 5 blocks only snapshots hold (both absent when the volume is not counted), 6 limit in blocks (0: none); the node's own snapshots, absent when it takes none: 7 period in seconds, 8 kept, 9 locked for (seconds), 10 when the owner set it and 11 how many times (both absent if the owner set none), 12 = 1 when the last period went without a snapshot; 13 the number the node knows the asking device by (what `REMOVE_DEVICE` names) |
| 0x41 | `SET_QUOTA` | 0 limit in blocks (0: none) | 0 root generation, 1 limit. The owner only; the limit of the envelope's namespace (`namespace-quota.md`) |
| 0x42 | `SET_SCHEDULE` | 0 period in seconds, 1 kept, 2 locked for (seconds) | 0 root generation. The owner only; the node's own snapshots (`snapshot-schedule.md`, "As built"). `BAD_SCHEDULE` (22) outside the ranges or below the floor, with the least lock for that period as detail |
| 0x43 | `REMOVE_DEVICE` | 0 the device's number (as status field 13 gives each device its own) | 0 the number. The owner only, and never the asking device's own number (`DENIED`). The node closes every session of that device and forgets its key, as when the owner removes it at the node; it pairs again to come back. `NOT_FOUND`: no such device, also for one removed before. `UNKNOWN_COMMAND`: a node whose session layer does not take the request. Nothing of the volume changes (`revoked-device-access.md`). **Link objects:** in every namespace the objects `0xFFFE0000` to `0xFFFEFFFF` hold a device's own statement of its number, one device each. `BEGIN_PUT`, `PUT_CHUNK` and `DELETE_OBJECT` on one are `DENIED` unless the object's low 16 bits are those of the sender's number, the object is one chunk of one block sent whole, and its bytes 40 to 47 are the sender's number (big endian). This is the one place where the node reads what a client stores |
| 0x50 | `CREATE_SNAPSHOT` | 0 number (0 to 63), 1 locked until (seconds; 0 none), 2 label (encrypted) | 0 number, 1 generation it names, 2 root generation |
| 0x51 | `RESTORE_SNAPSHOT` | 0 number | 0 root generation |
| 0x52 | `LIST_SNAPSHOTS` | 0 cursor | 0 `[[number, generation, locked until, label]…]` (at most 8), 1 next cursor or null |
| 0x53 | `DELETE_SNAPSHOT` | 0 number | 0 root generation |

**Error codes:**
- 1 bad message, 2 unsupported version, 3 unknown command, 4 unsupported extension;
- 5 denied, 6 not found, 7 conflict (detail: the generation the object is at), 8 too many transfers;
- 9 bad transfer, 10 incomplete, 11 mismatch, 12 too large;
- 13 full (the node has already reclaimed once for this command), 14 damaged, 15 unavailable (send again),
  16 busy (send again);
- 17 exists (another snapshot has that number), 18 locked (detail: the time it is locked until);
- 20 out of order: a part of a chunk that is not the next one (detail: the block the node takes next for that
  chunk; 0 means begin again).
- 19 no clock: the node does not know the time yet, so it cannot say whether the lock has run out (detail: the
  time it is locked until). Send again later.
- 21 quota: the namespace would hold more than the limit its owner set, counting what snapshots keep of what it
  deleted or replaced and what its unfinished uploads hold (detail: the limit, in blocks). The node has
  counted anew before it answers this, unless it did so in the last 15 minutes and no device has removed a snapshot since. Deleting frees room only once
  no snapshot holds what was deleted.

**The rules it enforces:**
- **Concurrent modification.** A commit or a delete names the generation the client last saw (0 for none). If
  the object is at another one, nothing changes and the answer is a conflict with the generation it is at.
  `BEGIN_PUT` checks it too, so a stale upload fails before any chunk is sent.
- **Duplicate transaction.**
  - A commit sent again gets the same answer: kept with the transfer while the node knows it.
  - After the node forgot the transfer, the object it made is compared with what the client sends (chunk count,
    Merkle root, manifest), and the same generation is answered if they agree.
  - A delete of an object already gone succeeds.
- **A list fits the answer the transport can carry.** The node ends a page of `LIST_OBJECTS` or `LIST_SNAPSHOTS`
  where its answer buffer ends, and the cursor names the first entry left out. So a page may hold fewer than 8
  entries. `RESUME_TRANSFER` gives as many ranges as fit and sets `more`. One entry always fits a 1,400-byte answer
  (a manifest is at most 1,024 bytes, a label 512).
- **`VERIFY_OBJECT` reads an object's chunks again and checks each against its hash.** Nothing of the object is
  sent.
  - One command reads about 16 MiB (4,096 blocks; a chunk begun is finished), then answers with the chunk to carry
    on from. So a large object does not hold the node's one command for long.
  - It stops at the first damaged chunk and names it: a failed hash, or a block the device cannot read. The
    client may ask again from the chunk after it.
  - It does not repair. Repair from the secondary is the node's own work (`hpsf::replica::repair`).
- **A list page is built in the bulk buffer.** `LIST_OBJECTS` and `LIST_SNAPSHOTS` send no bulk data, and the core
  keeps the page's manifests or labels in the caller's `data_out` while it builds the answer. A page holds as
  many entries as that buffer does (it needs 1,024 bytes for one).
- **A chunk in parts (2026-12-13).** A chunk is up to 4 MiB; a link or a node buffer may hold less (the kernel's
  service takes 16 blocks, 64 KiB, of bulk data a command). Either side of a chunk can then go in parts of whole
  blocks.
  - **Up:** `PUT_CHUNK` with field 3 (the chunk's length in blocks) and field 4 (the block this part starts at).
    Parts come in order. The node reserves the chunk's whole run at the first part, so a chunk that will not fit
    is refused then. Each part but the last answers the block the next part starts at; the last answers the
    chunk's hash, as a whole chunk does.
  - A part sent again (its answer was lost) gets the same answer. Any other part that is not the next one is
    refused with code 20 and the block the node takes next.
  - A chunk begins again from block 0 at any time. It must after a node restart, or once the transfer has been
    idle: the node keeps the hash so far in memory only.
  - **Down:** `GET_OBJECT` with fields 1 (index) and 2 (the block the part starts at), and 3 (blocks at most).
    The answer carries the chunk's hash and length with every part.
  - **The node does not check a part against the chunk's hash**, which covers the whole chunk. The client checks
    once it has all the parts. A whole-chunk read is still checked by the node, and `VERIFY_OBJECT` is the node's
    own check of every chunk.
- **`ABORT_TRANSFER` (2026-12-13).** A client whose upload fails (the volume is full, the user cancelled) gives
  the transfer up. Without it the transfer kept its place (64 on a node) and its staged chunks kept their space
  until it had been idle for the idle time.
  - No such transfer of this device: an empty answer, as if it had just been given up (the request sent again).
  - A wrong token, or a transfer that has committed: `BAD_TRANSFER`.
  - **The node may hold every chunk, and only the commit is missing.** Then the client still has to make the manifest from the chunks it
    reads again. Until 2027-01-02 this client sent the commit without one: the node stored the file, `push` said so, and nobody could
    open it. The library now refuses a commit without a manifest (`Error::NoManifest`), and a test cuts an upload after
    every datagram (`hsp-sync/tests/power.rs`).
  - The space comes back at a reclaim, once no root in the ring names the chunks.
- **The node takes its own snapshots on a schedule** (threat model E3; `hsp_core::Schedule`, off until the
  service sets it). The operator's limits (2026-12-13): one a day, 30 kept, each locked for 30 days.
  - Each period the node removes the scheduled snapshots that are 30 periods old and unlocked, takes one, locks it,
    and reclaims once. That reclaim is the day's walk (`snapshot-aware-reclaim.md`, option 0).
  - Scheduled snapshots use numbers 32 to 63. A device cannot create a snapshot there (`DENIED`), so it cannot
    stand in the schedule's way; devices use 0 to 31.
  - A scheduled snapshot's label is `hp-schd2` and the time it was taken (`hp-sched` and the day number
    before 2026-12-27, still read). It is not encrypted: the node wrote it.
  - **A snapshot is read without restoring it** (2026-12-27): `GET_OBJECT` and `LIST_OBJECTS` take a
    snapshot number and answer what that snapshot holds, an older version or an object since deleted. The
    read right is enough, as for any read, and the namespace of the envelope bounds it as always. Nothing on
    the volume changes. `NOT_FOUND` if there is no such snapshot, or the object is not in it. What only a
    snapshot holds goes with the snapshot.
  - **The owner may set another schedule** (`SET_SCHEDULE`, 2026-12-27): a period of 6 hours to 7 days, 2 to
    31 kept, each locked for at least the period and 7 days and at most 30 days. It cannot be turned off.
    It is a record on the volume, read at the node's start, and goes before the service's schedule.
    Snapshots already taken keep their locks. The reclaim walk stays at once in 24 hours.
  - **Two clocks.** A lock is a date, so locks and the schedule run on the wall clock (seconds since 1970), which
    the service gives the core only once the node's time is set from the network (`Core::set_wall_clock`). Idle
    transfers run on the other clock, seconds since the node started.
  - **While the node does not know the time** (after a start with no network): no scheduled snapshot is taken,
    none is removed, and no locked snapshot is deleted (code 19). A snapshot that was never locked can be deleted.
  - Limit: whoever can set the node's clock forward can run a lock out early. The time comes from SNTP, which is
    not authenticated. The kernel refuses a re-sync that steps by more than one hour, so after the first sync a
    lock is shortened by at most one hour for each accepted step; the first sync can step by any amount.
  - A period whose snapshot is there already (taken before a restart) takes nothing and does not reclaim again.
- **Snapshots are of the whole volume**, every namespace.
  - Taking or deleting one needs the snapshot right.
  - Restoring needs the owner's right, because it changes every namespace.
  - A lock holds against every device: removing a locked snapshot needs the owner's signed recovery request and a
    notice period (threat model E3), which this slice does not take.
  - A snapshot request sent again is answered again if the snapshot it made is there (same number, lock and
    label). A delete of one already gone succeeds.
- **Answers after durability.** An answer that reports a commit is released only once the device has confirmed
  that commit (section 8).
- **Transfers.**
  - At most 8 under way per device and 64 on the node; one idle for the idle time is dropped with its
    chunks. The idle time is 60 s unless the node's service sets another, between 60 s and a day
    (`Core::set_idle`). Any command of the transfer counts as use, `RESUME_TRANSFER` included. What unfinished
    uploads hold meanwhile is counted in the core's memory (`Core::staged`, 2026-12-24: the uploads that
    have not committed and the blocks of their staged chunks, a chunk under way counted whole). It is the
    service's to show; it is not a field of any message.
  - Transfers are held in memory: a restart of the node ends them all, whatever the idle time.
  - The token is an HMAC of the transfer, device, namespace and object under a node secret from the DRBG (K9).
    Another device's transfer is refused, even with its token.

**Limits of this slice:**
- A chunk is a whole number of 4 KiB blocks, up to 4 MiB (the engine's largest). The section 7 table says 16 MiB.
- One commit names as many chunks as fit one 64 KiB message, about 1,900. The engine takes 7,990.
- Transfers do not survive a restart: the node forgets them at start, and a client begins again.
- Object generations count per object, so a deleted and recreated object starts again at 1.
- `LIST_OBJECTS` does not filter by root generation.
- One command runs at a time.

## 7. Transfer

Upload: `BEGIN_PUT` returns a transfer identifier and token; chunks go on unidirectional streams (`PUT_CHUNK`,
each chunk authenticated ciphertext); `COMMIT_OBJECT` carries the encrypted manifest. The node checks that every
chunk the manifest names is present and matches the manifest's ciphertext hashes, commits an HPSF transaction,
and only then answers. **An object is visible only after its commit; a partial upload never is.**

| Parameter | Initial value (a starting point for measurement, not a constant of the protocol) |
|---|---|
| Default chunk | 4 MiB |
| Largest chunk | 16 MiB |
| Concurrent uploads per device | 8 |
| Idle time-out | 60 s (the service may set up to a day) |
| Data in flight | Per hardware profile |

Interruption: the node keeps the staged chunks and their indices. The client carries on in its session (HTP v2
roaming where the path allows, otherwise a new handshake), presents the transfer token, receives the missing
ranges and sends only those. A transfer token is short-lived, for one object, and bound to the device and the
namespace.

## 8. Durability and replication in responses

A `COMMIT_OBJECT` result says which state it reports: `primary` (the transaction is durable on the primary) or
`replicated` (also verified on the secondary). The node must not answer `primary` before HPSF confirms the commit
(ADR 0082). A client may ask for `replicated` and then waits for it. `GET_STORAGE_STATUS` never reports an
absent secondary as healthy.

## 9. Rollback protection

The node could serve an older root. Clients therefore keep the highest root generation they have seen per
namespace and refuse a lower one. The owner's devices sign checkpoints (namespace, root generation, root hash);
the node stores them append-only and serves them to other devices, so a device that was offline can tell a
rollback from a restore the owner made.

**Built (2026-12-14):** the client's half of the first sentence only, `hsp_client::Newest`. A restore makes a
higher root generation, so it is never mistaken for a rollback by this check. The signed checkpoints are not
built: they need the devices' keys. **Kept between sessions (2026-12-24):** `hsp_client::index::Index` holds
that generation and each object's for one namespace of one node as a file's bytes, checked by a hash when
read. The hash finds a damaged file, not an older one put back on the device.

## 9a. Execution model: a sans-IO core

The HSP core never performs I/O itself. It is a state machine driven by events (a datagram arrived, a block
request completed, the deadline it asked for passed) that returns actions (datagrams to send, block requests,
its next deadline). On the node the kernel drives it as an event loop on core 0, with bulk data in pinned pages and
packet rings that never pass through a call (`kernel-interface-requirements.md` section 4). On a host a test driver
drives the same core. Any QUIC implementation chosen (section 10) must fit this shape: it may not own a socket or
a clock.

## 10. Implementation of QUIC: withdrawn

Withdrawn on 2026-12-16 (ADR 0078 amendment 1): HSP is carried inside HTP v2 (section 3a) and no QUIC
implementation is chosen or needed. The rule this section ended with still holds for what replaced it: the
resend layer of section 3a must not ship without an external review.

## 11. Browser

A browser cannot open raw QUIC. The management interface is a restricted HSP binding over HTTPS served by Mission
Control; a WebTransport binding is a later, separately qualified option. Neither is a second storage protocol.

## 12. Failure behaviour

| Failure | Behaviour |
|---|---|
| Wi-Fi or Ethernet lost | The transfer stays resumable; the client reconnects over another interface |
| The client application dies | The staged transfer remains until its token expires |
| The node dies before a commit | The previous root is the state |
| Power lost during a commit | The last acknowledged commit, or the one in flight if its root was written |
| A corrupted object | Verification fails and an integrity error is reported; nothing is served as good |
| A lost device | Revoked; the namespace key epoch is rotated |
| The node is compromised | Ciphertext stays confidential; deletion, withholding and rollback are possible and detected as far as section 9 allows |
| A client is compromised | Everything that client could read is exposed |
