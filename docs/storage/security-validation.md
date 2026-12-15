<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: security validation programme and status report (2026-12-13)

## 1. The programme

| Test | Method | Required result | Guarantee | Evidence today |
|---|---|---|---|---|
| Server disk inspection | Store a known corpus; image the disk; search for any plaintext, name or key | Nothing found | G1 | **Partial, a simulated disk** (`hsp-client/tests/disk.rs`): 24 files in 32 versions (1.8 MB of text, tables and bytes like a photo's) go up sealed, a snapshot is taken, 8 are replaced and 4 deleted. The whole 16 MiB image is then searched for any 12 bytes in a row of any file's contents or name, of the namespace key and of the 32 object keys: nothing found. The search is checked: the same corpus stored unsealed is found, every kept file and name, and most deleted ones (the node wipes nothing it frees). Not a real drive; keys from a fixed seed; the sealing is a draft without a cryptographic review |
| Network capture | Capture every packet of uploads, downloads and enrolment | No plaintext contents or names | G1 | **Not a capture**: the same test searches every message and data block the client handed to the node (what a transport would carry) and finds nothing of the corpus or the keys. There is no session layer under it and no enrolment to capture |
| Server compromise simulation | A modified protocol server tries to read, alter, roll back, and insert a roster key | Reads fail; alterations and rollbacks detected; no device wraps a key to the inserted entry | G1, G5 | None |
| Enrolment without device confirmation | Approve a device in Mission Control only | Session allowed, no namespace key obtained | G2 | None |
| Device revocation | Revoke device A | A cannot connect or obtain the new epoch; B keeps working | G2 | None |
| Isolation | From the protocol server, attempt block ranges, devices and services it has no capability for | Every attempt refused by the kernel | G3 | None |
| Ransomware simulation | A client rewrites and deletes everything it can; then tries to delete and shorten locks | History intact; lock changes refused without the recovery key | G4 | **Partial, node logic only** (`hsp-client/tests/ransom.rs`): a device with every right a device has rewrites 120 objects, deletes half and keeps rewriting for three days. It cannot delete the node's locked snapshot (`LOCKED`; `NO_CLOCK` without a clock), take its number or restore over it (`DENIED`), and the node names the device from its counts (`Core::mass_change`). The rights come from a test identity: no real client, no session layer, no signed recovery request |
| Snapshot recovery | Restore a snapshot from before a simulated attack | Every file restored, verified by hash | G4 | **Partial**: after that run the owner restores the scheduled snapshot from before it and all 120 objects come back byte for byte, with nothing else listed (`hsp-client/tests/ransom.rs`); snapshot and restore of the engine in `hpsf/tests/objects.rs`. Unencrypted test objects of three blocks, in memory; not a real corpus on a disk |
| Storage tampering | Alter bytes of stored chunks and metadata | Detected on read and by scrub | G5 | **Partial**: the HPSF slices detect a damaged block or chunk and refuse it, read a damaged tree node from its second copy, and **scrub** finds every damaged block a root names. Scrub repairs metadata from its good copy and reports a damaged chunk or data block as lost (`hpsf/tests/scrub.rs`). Not yet: alerting the owner (the product's job), and tampering that keeps the sums consistent, which needs a key: the client's AEAD and the signed roots of ADR 0076 cover that, and no client exists |
| Rollback attempt | Serve an older root | Detected by clients | G5 | **Partial, client library only** (`hsp-client/tests/node.rs`): a node put back on an older disk answers a lower root generation and is refused (`Newest`); a node on an older disk whose root generation was made to grow passes that check and is refused at the object, by the generation the client's index holds (`Download::at_least`, `not_older`); `Audit` checks a whole listing against the index in one pass, with no download, and also names objects the index holds that the node no longer lists. Not caught: an object only another device has seen, and a first contact; both need the owner's signed checkpoints. No client application stores these values yet |
| Power interruption | Fault injection on a simulated device; then physical power cuts on real drives | The documented commit guarantee | (durability) | **Simulated, commit machinery only**: 584 sequences, 18,185 cuts, 669,589 disks, every one a whole commit. Physical: none |
| Malicious client | A client exceeds its capability in every command | Refused | G2, G3 | **Partial**: read, write, delete and volume rights, transfer tokens and another device's transfers are refused in the command core (`rights_tokens_and_devices_are_enforced`). The rights come from a test identity: no capabilities, no session layer |
| Abuse and resource limits | Floods of connections, streams, pairing attempts and malformed messages | Bounded memory and CPU; no crash | G3 | None |
| Protocol fuzzing | Coverage-guided fuzzing of every parser reachable before authentication | No crash, no unbounded allocation | G3 | **Not fuzzing**: malformed, cut and random messages are refused and never panic (`malformed_messages_are_refused_and_never_panic`, `hsp-wire/tests/wire.rs`). No coverage-guided fuzzer |
| Cryptographic vectors | RFC test vectors for every primitive and HPKE; interoperability | Exact match | G1 | None |
| Mobile clients | OWASP MASVS assessment | Assessed controls documented | G1, G2 | None |
| Reproducible builds | Two independent builds of node and clients | Bit-identical | G6 | None for storage |
| Independent review | Penetration test; cryptographic review | Findings published with their fixes | G6 | None |

## 2. Status report (as of 2026-12-13)

Everything below runs on a simulated device on a build machine, or in QEMU. **Nothing has run on a real drive, and
no personal data should be put on it.** Physical power-cut qualification is a separate release gate.

### Implemented and tested
- **HPSF, the storage engine** (`os/conductor/hpsf`, format version 2):
  - crash consistency on a simulated device: every power cut leaves a whole commit (the randomised harness);
  - a damaged block is detected; a damaged tree node is read from its second copy; no silent step back;
  - objects of chunks with manifests; uploads that resume; snapshots with locks, restore and delete;
  - scrub, which finds every damaged block a root names and repairs metadata from its good copy;
  - a second volume: a pass that copies, and a repair of a damaged chunk from the other volume;
  - the allocation map and ledger on disk, so mount and reclaim do not read every tree (except with snapshots:
    one walk a day, `snapshot-aware-reclaim.md`);
  - the same results through an event loop that never waits for the device, with every failed operation undone.
- **The HSP command core** (`os/conductor/hsp-core`, `hsp-wire`): the data commands, snapshots, verify, abort,
  chunks in parts, paged lists; rights and transfer tokens enforced; a lock is a date on a wall clock, and holds
  while the node has none; the node's own snapshots on a schedule (daily, 30 kept, each locked 30 days).
- **The kernel's storage service** (HomePods, `os/kernel/el0-stor`, bench feature `storsvc`): the engine and the
  command core in an isolated service, in QEMU, behind its gates. The snapshot schedule is not turned on there.

### Implemented but not independently audited
- Everything in the section above. Nothing in HookProbe Storage has had an independent review.

### Designed but not implemented
- **End-to-end encryption and the key hierarchy.** A draft of the object encryption exists as a client library
  (`hsp-client`, feature `seal`: suite 1 of ADR 0081, tested through the node, no cryptographic review). The key
  hierarchy above the namespace key does not: no device gets a key from another, and no client application
  exists. The node code stores the bytes it is given.
- The device roster and two-approval enrolment; revocation and key epochs; owner-signed checkpoints; the owner's
  signed recovery request for a locked snapshot.
- The session layer under HSP (HTP v2, ADR 0083, is being built by another session), authentication,
  capabilities and rate limits. The command core takes its rights from a test identity.
- A command for the owner to change the snapshot schedule.
- The alert on mass change or deletion. The count exists (`hsp_core::Core::activity`, `mass_change`: objects
  created, replaced and deleted per device in the current hour, and how many different objects that was, in
  memory). One object saved many times counts once (`hsp-client/tests/ransom.rs`). The storage service has to
  ask after each command or tick and tell the owner (HomePods is building that as an event), and the threshold
  (100 different objects replaced or deleted by one device in an hour) is a starting value that no home's
  normal use has been measured against. The count of different objects is from a table of 512 bits per device
  and runs a little short (89 of 99 in the test), never over.
- All clients and their platform integrations; reproducible builds for storage components.

### Known limitations (by design)
- The node can delete, withhold or roll back data; rollback is detected, deletion is not prevented.
- Metadata visible to the node: sizes to the chunk, counts, timing, per-device activity.
- Revocation does not protect older objects against an attacker who holds both the old key and their ciphertext.
- Losing every device and the recovery key loses the data.
- Client software sees plaintext; trust in it rests on verifiability.

### Outstanding risks
- No transport under HSP yet (HTP v2, ADR 0083, in progress).
- The kernel's block and datagram interface for the service exists on the bench only (QEMU), not on a device.
- **Nothing measured on a real drive**: the time of a walk, how full a volume gets, commit cost. All figures in
  these documents are from a simulated device.
- Whoever can set the node's clock forward can run a snapshot lock out early; the time comes from SNTP, which is
  not authenticated.
- A part of a chunk read in parts is not checked by the node; the client must check the whole chunk.
- heqk's sealing root key is synthetic until the hardware root exists.
- No physical power-cut qualification of any drive.
- No reproducible build or independent review yet.
