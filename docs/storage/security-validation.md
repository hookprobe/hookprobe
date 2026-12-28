<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: security validation programme and status report (2026-12-24)

## 1. The programme

| Test | Method | Required result | Guarantee | Evidence today |
|---|---|---|---|---|
| Server disk inspection | Store a known corpus; image the disk; search for any plaintext, name or key | Nothing found | G1 | **Partial, a simulated disk** (`hsp-client/tests/disk.rs`): 24 files in 32 versions (1.8 MB of text, tables and bytes like a photo's) go up sealed, a snapshot is taken, 8 are replaced and 4 deleted. The whole 16 MiB image is then searched for any 12 bytes in a row of any file's contents or name, of the namespace key and of the 32 object keys: nothing found. The search is checked: the same corpus stored unsealed is found, every kept file and name, and most deleted ones (the node wipes nothing it frees). Not a real drive; keys from a fixed seed; the sealing is a draft without a cryptographic review |
| Network capture | Capture every packet of uploads, downloads and enrolment | No plaintext contents or names | G1 | **Partial, loopback** (2026-12-28, `hsp-sync/tests/lying.rs`): every datagram both ways while one device stores and enrols, a second is admitted, joins, fetches and stores. Searched for any 12 bytes in a row of the contents, the names, the namespace key, both devices' secrets and the recovery key: nothing on the wire, nothing at the node. Nothing the node reads (commands, answers, sealed chunks) is seen on the wire either. The search is checked: it finds the public keys the node does hold. Not in it: the first pairing of a device with the node, and a real network |
| Server compromise simulation | A modified protocol server tries to read, alter, roll back, and insert a roster key | Reads fail; alterations and rollbacks detected; no device wraps a key to the inserted entry | G1, G5 | **Partial, client library only** (`hsp-client/tests/keys.rs`): a roster entry written by anyone but a member is refused, with every bit of every entry changed; an envelope the node makes with a key of its own is refused; a roster cut short before a revocation is refused by a device that kept the longer head. In the reference shell on loopback (`hsp-sync/tests/sync.rs`), a revoked device that still has its session writes over the envelopes, the links and the roster, as the node could: the others take no key from it, refuse the roster and stop, and a member's `repair` brings every record back. **A lying node was run 2026-12-28** (`hsp-sync/tests/lying.rs`): it sees every command and answers what it likes, over real sockets, against the whole shell. It serves one object for another, an old version under the newest generation, hides an object, says "stored" and stores nothing, lists a deleted object again, makes up object numbers and chunk counts: no wrong byte is written, and each is refused or named. And 700 random lives with a lie in one answer of 2 to 13, the hashes beside the data made to fit: no byte nobody stored, no crash (24 on every run, `HEQK_LIES` for more; two faults made on purpose were each found within the first 24). **It found four faults in the shell, fixed the same day:** (1) an upload cut and taken up again after its file was changed and changed back put two texts under one key, whose difference the node can take; (2) a deleted object listed again was written over the newer file of its name; (3) a made-up object number pushed the next new file among the shell's own records, where nothing looks for it; (4) a file said to have no chunks crashed `read`. Not found by it, because no device can: see "Known limitations" |
| Enrolment without device confirmation | Approve a device in Mission Control only | Session allowed, no namespace key obtained | G2 | **Partial, reference shell on loopback** (`hsp-sync/tests/sync.rs`): a device that drew its keys and was not admitted by an enrolled device is not on the roster, finds no envelope and holds no key; admitted under another device's fingerprint, nothing is added. The session's own approval (Mission Control) is not part of the test |
| Device revocation | Revoke device A | A cannot connect or obtain the new epoch; B keeps working | G2 | **Partial, reference shell on loopback**: after a revocation the next file is sealed under a new epoch; B takes the new key at its next run and reads everything; A's runs stop, and the key A holds opens nothing stored since. Since 2026-12-27 `revoke` first asks the node to end A's access (`REMOVE_DEVICE`), after which A opens no session, against the test node; since 2026-12-28 also when A wrote over everything that names it. **Not met on a device:** the kernel's node does not take the request yet (its own approval), so there the owner removes A in Mission Control |
| Isolation | From the protocol server, attempt block ranges, devices and services it has no capability for | Every attempt refused by the kernel | G3 | None |
| Ransomware simulation | A client rewrites and deletes everything it can; then tries to delete and shorten locks | History intact; lock changes refused without the recovery key | G4 | **Partial, reference shell on loopback** (2026-12-28, `hsp-sync/tests/hostile_device.rs`): one of three enrolled devices turns. With its own keys and the whole client it writes over 62 sealed files on three days, deletes every other object, takes all 32 snapshot numbers a device can take, writes over the roster, the envelopes, the links, the checkpoints and its own number, and fills the volume. It cannot delete or replace the node's snapshot, restore, change the schedule or the limit, or remove a device. Not tested: the signed recovery request, a real computer, a device. **It found four faults in the shell, fixed the same day:** (1) with the roster written over, or an entry that revokes the owner's device, the owner could neither see what was wrong nor put the device out (`check`, `members` and `revoke` stopped); (2) `repair` could not put back a record that was deleted; (3) `restore` stopped because files were missing; (4) one object under the last file number kept everybody from storing new files. Before, node logic only (`hsp-client/tests/ransom.rs`): a device with every right a device has rewrites 120 objects, deletes half and keeps rewriting for three days. It cannot delete the node's locked snapshot (`LOCKED`; `NO_CLOCK` without a clock), take its number or restore over it (`DENIED`), and the node names the device from its counts (`Core::mass_change`). The rights come from a test identity: no real client, no session layer, no signed recovery request |
| Snapshot recovery | Restore a snapshot from before a simulated attack | Every file restored, verified by hash | G4 | **Partial**: after that run the owner restores the scheduled snapshot from before it and all 120 objects come back byte for byte, with nothing else listed (`hsp-client/tests/ransom.rs`); snapshot and restore of the engine in `hpsf/tests/objects.rs`. Unencrypted test objects of three blocks, in memory; not a real corpus on a disk. Since 2026-12-25 also through the reference shell with sealed files, two devices and a revocation after the snapshot (`hsp-sync/tests/sync.rs`): one case, on loopback, in memory. **Since 2026-12-28 after the ransomware run of the row above**, on a volume filled to the last block: all 62 files, the largest 700 kB, byte for byte on the owner's device and on the second one, and the next file stored and read |
| Storage tampering | Alter bytes of stored chunks and metadata | Detected on read and by scrub | G5 | **Partial**: the HPSF slices detect a damaged block or chunk and refuse it, read a damaged tree node from its second copy, and **scrub** finds every damaged block a root names. Scrub repairs metadata from its good copy and reports a damaged chunk or data block as lost (`hpsf/tests/scrub.rs`). Not yet: alerting the owner (the product's job), and tampering that keeps the sums consistent, which needs a key: the client's AEAD and the signed roots of ADR 0076 cover that, and no client exists. **A disk forged with every sum right is survived, not detected** (2026-12-26, `hsp-core/tests/forged.rs`): the sums have no key, so a person holding the disk can change metadata and make every sum above it fit. 25,500 such disks (a changed metadata block or root: bytes, a word, a pointer sent elsewhere, another block's bytes; seven seeds) were mounted both ways and used through the command core: no panic, no run past 7,000 block reads against 4,491 on the volume as written, every answer a well-formed message; about a third answered otherwise than the clean volume, so the forged bytes were read and used. Limits: one small volume in memory, changes by rule and not guided by coverage, and what the answers say is not checked |
| Rollback attempt | Serve an older root | Detected by clients | G5 | **Partial, client library only** (`hsp-client/tests/node.rs`): a node put back on an older disk answers a lower root generation and is refused (`Newest`); a node on an older disk whose root generation was made to grow passes that check and is refused at the object, by the generation the client's index holds (`Download::at_least`, `not_older`); `Audit` checks a whole listing against the index in one pass, with no download, and also names objects the index holds that the node no longer lists. Not caught: an object only another device has seen, and a first contact; both need the owner's signed checkpoints. No client application stores these values yet |
| Power interruption | Fault injection on a simulated device; then physical power cuts on real drives | The documented commit guarantee | (durability) | **Simulated, commit machinery only**: 584 sequences, 18,185 cuts, 669,589 disks, every one a whole commit. **Since 2026-12-28 the whole way to the client** (`hsp-sync/tests/power.rs`, `killed.rs`, loopback): the node loses power in 283 places of its disk work and after 575 datagrams, and the client is killed, or its computer loses its power, in 337 changes to its files; what was reported stored is there and the same commands finish the rest. It found five faults in the client, fixed the same day: a device kept a dead session until its renewal, a stored file could be stored twice, or be taken for another device's and refuse later changes, a finished removal or put-back could not be run again, and `init` could leave an empty key file. Physical: none |
| Malicious client | A client exceeds its capability in every command | Refused | G2, G3 | **Partial**: read, write, delete and volume rights, transfer tokens and another device's transfers are refused in the command core (`rights_tokens_and_devices_are_enforced`). **Since 2026-12-28 over real sessions** (`hsp-sync/tests/hostile_device.rs`): all 17 commands under all 64 sets of rights, against a table written from the specification: refused exactly where the right is missing, with nothing else in the answer and nothing changed. And 4,000 random commands each (60,000 in one run by hand) from a device with every right in one namespace and none in another, and from one that may only read: the other namespace is unchanged, and nothing of its contents, manifests or hashes is in an answer. Random commands rarely finish an upload. The rights are given by the test node: no capabilities |
| Abuse and resource limits | Floods of connections, streams, pairing attempts and malformed messages | Bounded memory and CPU; no crash | G3 | **Partial, node logic only**: a device holds at most 8 unfinished uploads and the node 64, an idle one is dropped with its chunks, and what unfinished uploads hold is counted (`hsp-core/tests/core.rs`). **Space is bounded only where the owner set a limit** (the quota, 2026-12-26). Without one, one device with the right to write fills the volume, and what it wrote before a locked snapshot stays held after it is deleted (test `a_device_that_fills_the_volume_is_seen_and_a_locked_snapshot_keeps_what_it_wrote`: 60 objects deleted, 53 fit where about 113 would). The node sees which device did it (`Core::mass_write`, 2026-12-26); it stops nothing. **Since 2026-12-28 the work a device can ask for on a full volume is bounded** (`hsp-core/tests/flood.rs`, disk reads counted): one delete and one refused upload a second had the node walk the whole volume 400 times in 400 s for the uploads, now 4 (and 30 times for the deletes on that 64 MiB volume, whose reserve is small); three devices with every upload open leave a fourth its own; and a volume filled with small files can be emptied again, which it could not without a restart (`snapshot-aware-reclaim.md`). **One buffer for all sessions** (`hsp-link/tests/turns.rs`, simulated, 2026-12-28): with the rule the bench service has today, a paired device that sends one part every 4 s keeps every other device out, and so does an honest one that uploads without a pause: the second device finished no request in 60 s. With `hsp_link::desk`, tested and not yet in the service, two uploading devices have equal shares, and the devices that stand in the way as tested cost the others about half their requests at worst and 11 s of waiting. The first version of these rules had a gap that the test with real sessions showed: a device that begins a request and drops it for a newer one every 300 ms left two others a tenth of their requests; now they keep nineteen of twenty (`Restarts` in the same test). A device that makes a new session for every try is not held back by these rules, only by the limit on handshakes; not measured. With seven of eight sessions in the way the eighth waits up to 15 s and is served. Not bounded: how many commands a device sends, and a long run of deletes on a full volume with snapshots walks each time the reserve is used up. Floods of connections and pairing attempts are the session layer's and are not tested here |
| Protocol fuzzing | Coverage-guided fuzzing of every parser reachable before authentication | No crash, no unbounded allocation | G3 | **Partial**: malformed, cut and random messages are refused and never panic (`malformed_messages_are_refused_and_never_panic`, `hsp-wire/tests/wire.rs`). The disk as an input: `hsp-core/tests/forged.rs` (the row above). Since 2026-12-28 also damaged copies of valid messages, the same on every run (`os/conductor/testkit/mutate.rs`, 20,000 a target in CI, `HEQK_MUTATE_ROUNDS` for more): `htp-wire/tests/mutate.rs` (control messages, the invite, the enrollment, the key exchange in the clear, a record's contents, a receiver), `hsp-wire/tests/mutate.rs` (the strict reader under four sets of limits), `hsp-link/tests/mutate.rs` (frames into both ends), `hsp-link/tests/mutate_open.rs` (the node's handshake answer into a device that is opening a session, the parser reached before anything is authenticated: a session opens only on the node's own answer, a dropped datagram leaves the handshake standing; 100,000 handshakes, nothing found), `hsp-link/tests/mutate_session.rs` (a session's records into the device's end, the kernel's record layer read against `htp-wire`'s: only a record the node sealed is taken, and only once), `hsp-core/tests/mutate.rs` (every command, on a real volume, from a device without rights in one namespace), `hsp-client/tests/keys_mutate.rs` (the key records as the node could alter them: what a device accepts is byte for byte what a key holder made), `hsp-client/tests/index_mutate.rs` (the index file a device keeps, damaged and then given a right hash, since the hash has no key: one that is read is sound, in order, and this node's). Each holds to a rule beyond not panicking: one encoding, a refusal changes nothing, a whole message is made only of the parts taken for it, another device's namespace does not change, the volume scrubs clean. At 3,000,000 rounds a target on the Mac it found one fault, fixed the same day: the reader took a `CONFIG` without the full-tunnel key as a full tunnel, and took empty lists, so one message had several encodings. These start from valid messages and do not learn which branches they reached. A coverage-guided fuzzer runs since 2026-12-28 (`os/conductor/fuzz`, libFuzzer, eight targets; by hand, not in CI): nothing found in 484,000 runs of `hsp_command` (four processes, ten minutes) and 15 to 147 million of each other target. Each target was first shown to find a fault made on purpose (`os/conductor/fuzz/README.md`). Its CBOR targets change a message's items and not only its bytes: with the `CONFIG` fault put back in a copy, byte changes alone did not find it in 29 million runs, and the item changes found it in fewer than 3,000. Not fuzzed: sealed records, signed key records and the handshake, where a fuzzer cannot make a right tag |
| Cryptographic vectors | RFC test vectors for every primitive and HPKE; interoperability | Exact match | G1 | **Partial**: HPKE against RFC 9180 appendix A.2.1 (encap, decap, key schedule, the first encryption); the object encryption against a vector a separate script computes from RFC 5869 and RFC 8439, and a whole object in `hsp-vectors.md`; the Merkle tree against Certificate Transparency's published roots. The primitives are their crates' and are not tested again here. Since 2026-12-28 the roster's entries, the recovery record, a checkpoint, a binding, an epoch link and an envelope are checked byte for byte against the separate script, which has its own Ed25519, X25519 and HPKE written from the RFCs (`hsp-vectors.md` section 4): all agreed on the first run. That script is the second HPKE implementation run against this one; it has the same author, so it is not the interoperability test with someone else's |
| Mobile clients | OWASP MASVS assessment | Assessed controls documented | G1, G2 | None |
| Reproducible builds | Two independent builds of node and clients | Bit-identical | G6 | None for storage |
| Independent review | Penetration test; cryptographic review | Findings published with their fixes | G6 | None |

## 2. Status report (as of 2026-12-24)

Everything below runs on a simulated device on a build machine, in QEMU, or on the bench CM5. **No personal
data should be put on it.** Physical power-cut qualification is a separate release gate. Nothing here has had
an independent review.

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
  while the node has none; the node's own snapshots on a schedule (daily, 30 kept, each locked 30 days); an
  idle transfer dropped after a time the service sets (60 s, or 15 minutes once #2835 is in).
- **The client library** (`os/conductor/hsp-client`): uploads and downloads that resume; rollback seen by the
  generation the client holds; the index a device keeps between sessions.
- **End-to-end encryption, a draft** (`hsp_client::seal`, suite 1 of ADR 0081): a file sealed on the client and
  opened on the client; the node's disk and every message searched for the owner's bytes and names.
- **The key hierarchy above the namespace key, a draft** (`hsp_client::keys`, `key-management.md` section 5a):
  HPKE envelopes, the signed roster, epochs with links, the recovery key, signed checkpoints.
- **The transport** (`hsp-link`, `htp-wire`, HomePods' `htp-noise`): HSP inside an HTP v2 session, with the
  resend layer; tested on a simulated link and measured on the bench CM5's Wi-Fi (`STATUS.md` 7.3).
- **A reference shell** (`os/conductor/hsp-sync`, a build-host program, not a product): a folder stored and
  fetched; a second device joined, a device revoked, a device recovered. Loopback only.
- **The kernel's storage service** (HomePods, `os/kernel/el0-stor`, bench feature `storsvc`): the engine and the
  command core in an isolated service behind its gates, in QEMU and on the bench CM5. Not in the shipping image.

### Implemented but not independently audited
- Everything in the section above.

### Designed but not implemented
- **Two-approval enrolment as one flow.** The roster half exists (an enrolled device signs the new one in);
  the session half is Mission Control's, and nothing ties the two together.
- **Ending a revoked device's session at the node**, and the owner's signed recovery request for a locked
  snapshot.
- **A separate owner.** Every member of the roster may add and revoke.
- **A new device's first contact**: a node could hand a device that had seen no roster one it made up,
  with a key it knows. Closed in the reference shell 2026-12-27 by a head the person carries
  (`hsp-sync join --roster`; `key-management.md` section 5a, "A new device's first contact"). Not audited.
  Not built: the same in the client application and in Mission Control's pairing.
- **Recovery's first contact**: the recovery key alone did not tell a new device which household the node
  serves (its public half is in the roster; a node could build a roster around it). Closed in the reference
  shell 2026-12-27 by a roster head kept with the key (`hsp-sync recover --roster`; `key-management.md`
  section 5a). Since the operator's decision of 2026-12-27 the recovery key signs, once, where the roster
  stood when the key was made, and `hsp-sync recover` needs the key alone (`recovery-key-binds-roster.md`).
  Not audited; it does not cover entries added after that day (section 3, question 9).
- **A revocation hidden from a device that was away**: the roster put back as it was before a revocation
  is accepted by a device that had not run since, which then seals under the old key (shown in a test).
  Since 2026-12-27 a device that holds a member's checkpoint naming a longer roster refuses it; carried by
  hand after a `revoke`, that closes it for the devices that were handed one, and for no others.
- **A revoked device's access at the node**: `REMOVE_DEVICE` and the link from a roster member to the
  node's number for it are built in the command core and the reference shell (2026-12-27, loopback tests);
  the kernel's service does not pass the request on yet. Not audited. The node lets a device write only its own link, naming
  itself (the command core reads eight bytes of that block; loopback tests). **For the review:** that rule,
  and that a node which is not honest can still serve a link that lies.
- **Checkpoints that reach a device by a way the node does not control**: built in the reference shell
  2026-12-27 as text one device writes and another takes (`hsp-sync carry-checkpoints`, `take-checkpoints`;
  `key-management.md` section 5a, "Checkpoints carried by hand"). Not audited. Not built: any way that
  needs nobody to carry it (a second node, devices that meet), and the same in the client application.
- **A commitment exchange in pairing**, without which the code two people compare must be long (80 bits).
- Capabilities and rate limits under real identities. The command core takes its rights from what the
  service says of the session's device.
- A command for the owner to change the snapshot schedule.
- The alert on mass change or deletion. The count exists (`hsp_core::Core::activity`, `mass_change`) and the
  kernel raises an event from it on the bench (rule 149). The threshold (100 different objects replaced or
  deleted by one device in an hour) is a starting value that no home's normal use has been measured against.
- All clients and their platform integrations, with keys in a platform key store; reproducible builds for
  storage components.

### Known limitations (by design)
- The node can delete, withhold or roll back data; rollback is detected, deletion is not prevented.
- **The node can bring a deleted file back.** It keeps the sealed object and lists it again, and it opens,
  because a member did store it. A device takes it for another device's new file. It is not written over a
  newer file of the same name (2026-12-28), and a device that meets only the old one cannot tell.
- **A device that turns before the owner's device looked once cannot be named by it.** Its number at the node is
  read by `check`, `push`, `pull` and `members`, and it can take its own statement away. The owner then removes it
  in Mission Control.
- **What a hostile device locked stays for its time.** Its snapshots (32, locked 30 days at most) keep its junk on
  the disk after it was put out; until then the volume can be short of space.
- **Any member can revoke any other,** the owner's device included. The owner puts it out at the node all the
  same and restores. A device that read the roster in between refuses the restored one and is enrolled again.
- **One lie can shut a device out for good.** A root generation or an object's generation the node makes up
  very high is kept as a floor, and every honest answer after it reads as older. Nothing is lost or
  disclosed; a node can refuse service anyway. The way back is `check --accept-restored` for objects, and a
  new state for the root.
- Metadata visible to the node: sizes to the chunk, counts, timing, per-device activity.
- Revocation does not protect older objects against an attacker who holds both the old key and their ciphertext.
- Losing every device and the recovery key loses the data.
- Client software sees plaintext; trust in it rests on verifiability.

### Outstanding risks
- **No cryptographic review** of `seal` or `keys`. Section 3 is the brief for one.
- The transport and the storage service run on the bench only; neither is in the shipping image.
- **Little measured on a real drive**: transfer rates and the node's storage turn on the bench CM5's eMMC
  (`STATUS.md` 7.3). Not measured: the time of a walk, how full a volume gets, commit cost on the 2 TB disk.
- Keys in the reference shell are files on the build host's disk.
- A device on first contact cannot tell a roster that was cut short.
- Whoever can set the node's clock forward can run a snapshot lock out early; the time comes from SNTP, which is
  not authenticated.
- A part of a chunk read in parts is not checked by the node; the client must check the whole chunk.
- heqk's sealing root key is synthetic until the hardware root exists.
- **The quota is in force on the bench only.** Each namespace's blocks are counted on disk,
  with what snapshots hold of it, and a namespace past the limit its owner set is refused
  (`namespace-quota.md`, "As built"; ADR 0079 amendment 2). The kernel's bench storage service counts since
  2026-12-28 (HomePods, #3086); it is not in the shipping image. Two things are still true:
  - there is no limit until the owner sets one (`hsp-sync limit`, 2026-12-27);
  - a limit bounds one namespace. The limits of all namespaces can add up to more than the volume.
- **A snapshot's objects can be read by any device with the read right** (2026-12-27), not only brought back
  by the owner's restore. So a file a member deleted stays readable to the other members of the namespace
  for as long as a snapshot holds it: for 30 days under the default schedule. It was stored under a key they
  hold, and a restore would have shown it to them too; a device revoked into a new key epoch has no session.
  A snapshot is not signed: that an old file is from the snapshot's date rests on the node.
- **That a snapshot can bring files back is checked by reading it** (`hsp-sync verify --number N`,
  2026-12-27): every chunk of every file, or of a sample, opened with the key, nothing written. The other
  checks (`check`, `schedule`) read the list of snapshots only, so a node that lists thirty days of
  snapshots and can serve none of their files passed them. A sample finds a fault in one file only with the
  chance of drawing it. It does not show the snapshot's age.
- **The owner can change the node's snapshot schedule** (2026-12-27; `snapshot-schedule.md`, "As built").
  - A stolen device with the owner's right can weaken it to the floor: one snapshot a week, two kept, each
    locked 14 days. It cannot turn it off or shorten a lock that exists. Every other device's `check` says
    once that the schedule was set.
  - What the node answers as its schedule is its word. `check` and `schedule` hold it against the listing:
    no snapshot of the node's own, the newest older than a period, or locked for less than it says
    (2026-12-27). A snapshot dated after this device saw a root and holding an older one is found too. Not
    found: a node that writes a false time and a false generation on a snapshot.
- No physical power-cut qualification of any drive.
- No reproducible build or independent review yet.

## 3. For the cryptographic review

What a reviewer is asked to look at, in the order of what would hurt most if it were wrong. The code is
`os/conductor/hsp-client/src/seal.rs` and `keys.rs`; the tests are `tests/seal.rs`, `tests/keys.rs` and
`tests/disk.rs`; the vectors are `hsp-vectors.md`.

| # | Question | Where |
|---|---|---|
| 1 | **A fixed nonce with a key used once.** Every chunk key, manifest key and wrapping key is derived for one place and one use, and the nonce is zero. The caller must never seal two texts under one object key; an upload taken up again keeps its key only if the file's hash is unchanged. Is the caller's duty acceptable, or should each chunk draw a nonce? | `seal.rs`, the module's head; `hsp-sync`, `pending` |
| 2 | **The derivation input.** A fixed 40-byte `info`: label, suite, format, use, namespace, object, generation, chunk index. Is anything missing that two different uses could share? | `seal.rs` |
| 3 | **Wrapping an object key** with ChaCha20-Poly1305 under a key derived from the namespace key, a fresh 32-byte salt and the place. Not AES-KW and not HPKE. | `seal.rs`, `Wrap` |
| 4 | **HPKE as composed here.** Base mode, one message a context, from `x25519-dalek`, `hkdf` and `chacha20poly1305`; checked against RFC 9180 A.2.1 only. The all-zero Diffie-Hellman result is refused. | `keys.rs`, `hpke` |
| 5 | **Sender authentication by a signature over the envelope**, because base mode has none. Signed: head, recipient, `enc`, ciphertext and tag. Is that enough, or should HPKE's auth mode or a bound key be used? | `keys.rs`, `envelope` |
| 6 | **Two keys from one device secret** by HKDF with two labels (an Ed25519 seed, an X25519 secret), and the same for the recovery key. | `keys.rs`, `Keys` |
| 7 | **Epoch links.** The new epoch's key seals the old one, so a member given the newest key reads every older epoch. A device revoked at epoch N keeps keys 1 to N. Is the chain the right trade against wrapping every object key again? | `keys.rs`, `link`; `key-management.md` section 5a |
| 8 | **The roster's rules.** The first entry is self-signed and bound to the node; any member may add or revoke; the last device cannot be revoked; one key is one member. What a fork looks like to a device with and without a kept head. | `keys.rs`, `Roster::take` |
| 9 | **The recovery key as a member** that signs and receives, written as base32 with a 16-bit check. Since 2026-12-27 it also signs one record of where the roster stood when it was made (`HPSA`: node, namespace, the roster's length and head), and a device signed in by the key alone takes the node's roster only if it passes through that point. Is one signed point enough, given that it says nothing of later entries, and is anything missing from what is signed? | `keys.rs`, `recovery_text`, `anchor`; `recovery-key-binds-roster.md` |
| 10 | **Two envelopes for one epoch with different keys.** A member can make them; a device keeps the first it opens, so two devices can hold different keys for one epoch. No epoch above the roster's length is taken, and nothing else binds an epoch's key to the roster. Since 2026-12-25 a device handed both stores nothing while that epoch is the newest, and after a revocation keeps the key the new epoch links back to; a device handed only the wrong key notices nothing. Should the entry that begins an epoch commit to its key? | `hsp-sync`, `take_keys`; `keys.rs`, `envelope` |
| 11 | **The chunk length is little-endian** where the rest of the format is big-endian. Harmless, but it is in the vectors. | `hsp-vectors.md` section 3 |

Known and not asked: no post-quantum key distribution (ADR 0081 leaves room for ML-KEM as a new suite); keys
are wiped on drop by their crates and that is not tested; nothing here is constant-time beyond what the
crates give.

