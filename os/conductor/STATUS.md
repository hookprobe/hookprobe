# Models and storage on the device: what is done, what is partial, what is missing (audit of 2026-12-07, storage added 2026-12-15)

Read at `main` @ `f1934492`. Three sources, checked against each other: the Conductor's own tree and tests
(269 tests pass on the build host, none ignored), the kernel's plans, gate rows and metal-evidence notes
(read only; `os/kernel` is HomePods'), and Neuro's own list (asked the same morning). Where a line names a
file under `os/kernel` it is a pointer for the owner, not a change made here.

"Bench" means a bench feature on the CM5 that no shipping image carries. "QEMU" means a gate row under
emulation with no metal row yet.

## 1. Done

| Piece | Evidence |
|---|---|
| Integer engine, `Q4_K_M` and `Q8_0`, packed layout, NEON kernels, tokenizer, GGUF reader, evidence-closed decoding, tool-call automaton | `README.md`; fidelity runs in `FIDELITY.md`; Neuro doc 59 |
| Signed model container, one load path, in-place verified load, role and product under the signature | `neuro-hnx`; KR-6, KR-7, KR-10; CM5 `[P-model-real]`, `[P-model-two]`, `[P-model-product]` |
| The engine on A76 worker cores with FP/SIMD on those cores only | KR-1 / ADR 0072 accepted 2026-11-30; KR-4; metal notes of 2026-11-30 to 2026-12-03 |
| One job on up to three cores; helpers may leave, return or be lost in the middle of a job | KR-5; CM5 notes `m12-three-cores`, `helper-lost`, `m24c-shed-midjob` (all bench) |
| Two models resident in one arena, taking turns | KR-6; CM5 `m15-two-models`, `m15b-signed-roles` (bench) |
| Reference job on the CM5: explainer 74.1 s, investigation 58.0 s, answers byte-identical to the build host | HomePods #2051 |
| Harness, verifier, capability format, hash-chained ledger, sealed counter and epoch, pairing, quotes, reference worker, lease filter: as tested libraries | `conductor-core`, `conductor-worker`, `conductor-mock` tests; fuzzing |
| Card builder, guards A, E and G, grounding checks, rule R0: Rust mirrors of Neuro's references with drift gates | `neuro-contract`; Neuro confirms byte-equal cards and its severities for grounding |
| Explainer and investigation models chosen and closed | ftFg and ftM, `Q4_K_M`; Neuro docs 59, 76, 81, 84 |
| Gaps G2, G4, G5 of the outside review measured and closed | Neuro docs 81, 77, 80 |
| Release signing of a model on the build host (hybrid, model line, version) | KR-9 Conductor side; `tok_build::release` |

## 2. Partial

| Piece | What exists | What is missing | Whose next step |
|---|---|---|---|
| Delegation signer, counter, epoch in the kernel (KR-3 items 1 to 4) | QEMU rows `[P-cond-ctr]`, `[P-cond-durable]`, `[P-cond-sign]`; on the CM5 signatures for the device's own worker across two reboots through the committed image (bench, #2117 and HomePods' note of 18:33Z, 2026-12-07: counter 0 to 1 to 2, the chain read as whole at first use); one signature inside a job on the CM5 (bench image `apjoin`, #2135, 2026-12-08) | the G46 review | HomePods, operator |
| Ledger in the kernel (KR-3 item 6) | QEMU rows `[P-cond-ledger]`, `[P-cond-ledger-boot]`; on the CM5 the event log has its lock and its mount keeps the ledger's records (#2117: `chain=ok`, two entries, found again by a fresh mount) | the harness's own ledger records are counted by the join, not stored | HomePods |
| Runtime workload loader (KR-2) | store, load, refuse, update, degrade in QEMU; on the CM5 the engine is admitted from the signed store before the worker cores start (#2089, kind 2) | kind 1 on metal; update, refusal and rollback on metal; install and remove at run time; the shipping flavour dropping the built-ins | HomePods, operator |
| The model's name in a job (KR-8) | agreed; `Loader::model_digest` | done on the CM5 for the access point bench image (#2136, 2026-12-08): the job is named with the loaded model's signed header digest. Other images still give the issuer a constant in its self-test | HomePods |
| Release trust for models on the device (KR-9) | policy and tooling on the build host | the kernel still verifies the test key for the file's release signature; no release channel, no floor table. The install lock (`HQMSIG1`) has a model key of its own on CM5 builds since 2026-12-24 (HomePods #2850; on the bench CM5 a package under it was admitted and one under the boot root refused, #2853). **Decided by the operator 2026-12-24 (posted by HomePods on #2856): one pair for now, the model key also signs the release signature inside a model file.** The two release requests exist since 2026-12-24 (`KERNEL_REQUESTS.md`, KR-9: explainer ftFg and investigation ftN, version 3, unsigned). A golden-answer job on both passes on the build host (2026-12-25, copies under the bench key: the explainer byte-identical to the golden, the investigation's two answers the golden's and the bench ftN file's), and both notices carry intel-data's data notice (#2892, #2896). Not done: the ceremony, and a device run of the signed files | operator (key, ceremony), then HomePods |
| Explainer quality on attacks behind the generic alert (G1) | measured: size does not fix it (doc 78), count rules do not (docs 82, 85) | a fine-tune at another size or a new card signal | operator's decision, then Neuro |
| Packet path while a job runs (G6) | Wi-Fi with a spinning or helping core measured | wired tail latency during a real job; no image has the access point and an engine job together. The reason was image size; with the engine out of the image (#2089, 339,968 B smaller) it becomes possible, and it is HomePods' next block | HomePods |
| 15-bit attention scores (`attn15`) | closed: 3.3 % on the CM5 (#2092), dropped as a product, kept as a bench feature | nothing | nobody |
| SMP in the shipping access-point image (M2.1) | metal note of 2026-12-04 | the shipping change; the image is about 11 KB over 5 MiB with the model features | operator |

## 3. Missing

| Piece | State | Whose |
|---|---|---|
| **One whole job through the kernel's own path** (detection → window → cards → harness → capability → worker → verifier → ledger) | joined under emulation on 2026-12-07 (KR-11, #2096 and #2098, gate row `[P-join]`): remote execution off, no pairing, `CMD_LOAD2`, session for provider 6, the signer's capability, one worker job on a worker core, three frames, `Finished`. The gate's tiny model is not an explainer, so the verdict there is rejected (schema), as expected. On the CM5 since 2026-12-08 (#2135, bench image `apjoin`): one job joined from the access point loop, the harness in EL0 admitted from the store, the signer's capability, `Worker::begin`, the call on a worker core, `Worker::finish`, `Finished`; 4 loop passes, the longest 3.9 ms. **A verified answer on the CM5 the same day (#2136, bench image `apmodel`):** the explainer model read from the eMMC while the access point served a client (27 s to ready), then the fixture job on one worker core: a signed FINAL, `Finished`, outcome verified, 96 s, the loop's longest pass 3.9 ms. The same image answered the golden window through a direct engine job with the build host's 586 bytes (HomePods' note of 2026-12-08 07:03Z; one core, 235 ms per token). **The same answer through a Conductor job (HomePods, `[AP-GOLDJOB]`, #2160):** the joined job carried the golden window as its context, the harness built the prompt and made one signed call to the node, and the verified answer is the build host's 586 bytes (181 s on one core). The node's replay record now lives in the data volume and survives a reboot on the CM5 (#2156), and the full shipping line with the model image fits the slot (#2155). Still missing: two or three cores on the call; the image with the whole shipping line (no `neuro` or `ari` in it for size; HomePods is freeing the room); a real detection as the job; the replay record in its own region; a call cut at the harness's deadline; the harness's ledger records are counted, not stored; the gate's session binding is a fixed test value | HomePods |
| **A shipping job dispatcher** (who starts a job, takes cores from the budget, follows the temperature) | bench only. For it, the node's call exists in two parts since 2026-12-07 (`Worker::begin` / `finish`, KR-11), so core 0 need not wait while the model runs; the kernel's join is a state machine stepped from the loop since #2131 and ran so on the CM5 (#2135). What starts a job, the core budget and the temperature are still not built | HomePods |
| **The answer shown to the owner** (ADR 0071 C4) | the bytes exist since 2026-12-07: the answer and an investigation's steps leave the harness with the job's end, and `conductor_core::view::render` writes the object the UI's contract reads (`hnx-lm job` prints it for a real model). The page exists since 2026-12-08: the incident view's card "Explained on this device" (`os/mission-control`, `DeviceExplanation.tsx`), built and tested against objects the harness wrote (`conductor-mock/tests/ui_fixtures.rs` keeps the UI's fixtures equal to `view::render`). HomePods serves the route next (note of 2026-12-08 13:26Z): one job at a time, the issuer's explainer job for the incident's newest detection with the device's live flows, and only as an owner write with the session's CSRF token, which the page sends since #2170. Still missing until then: the kernel keeping the object for the incident, saying in `/api/planner/status` that the device's model can run, and serving the route (`POST /api/planner/incidents/:id/explain`, with `{"pending": true}` and a `GET` of the same path for a job that takes a minute) | the page: the Conductor (operator, 2026-12-08); the route: HomePods |
| **The investigation tools** (`RunTool`: reputation, flows, DNS, exposure) | the harness parses and authorises the call; nothing answers it on the device. The wording and the typed outcome exist since 2026-12-07: Neuro's doc 87 passed on device-written results (doc 86 had failed with one rule the other way) and doc 91 passed with the operator's rulings typed (results88) and the stop rule scoped by sign; `neuro_contract::results` mirrors results88 with a drift gate on 1,639 vectors. The scoped stop rule is in the harness too (`neuro_contract::stop`, 130 vectors, #2128); the tables must not be filled on an image whose harness is older. Missing: the facts themselves (reputation lists, flow baseline and the owner's registered jobs, DNS counts, the exposure table with the device's class and product) and the host answering `RunTool` with them. The investigation model is still weak after a result (Neuro's caveat) | kernel data and the host's `RunTool`, HomePods |
| **The rule that starts an investigation** | not decided; Neuro doc 68 has the rates | operator and HomePods |
| **Network leases for a remote worker** (KR-3 item 5) | the filter is a tested library; the kernel ignores `StartLease` / `EndLease`; ADR 0071 has leases "not decided" | operator, then HomePods |
| **A remote heqk worker node** (C2 on metal) | worker library and its compute binding exist; no node wiring, block device or key | after KR-3 item 5 |
| **Model transparency log** (G3) | nothing | operator and HomePods |
| **`CONTEXT` lines** (a device's role, an owner's note) | Neuro's card builder writes none and the job has no place for them | not planned; needs a source of truth on the device first |
| **Qwen3 Apache-2.0 notice beside a shipped model** | built 2026-12-07: the packer writes `FILE.NOTICE` and keeps no release file without a complete one. The licence text itself is supplied at the ceremony | operator, at the ceremony |
| **Engine job in a shipping flavour** | every model feature is bench-only in the shipping guard; no plan row takes one into a shipping image | operator and HomePods |

## 4. What the Conductor built after this audit (2026-12-07), and what is left on its side

All four items this section first listed are built and merged, with what they turned up:

| Item | Built | What it found |
|---|---|---|
| A. The answer's rendering | `conductor_core::view::render`, `abi::decode_shown`, `abi::decode_steps`; fuzzed; `hnx-lm job` prints the object for the real models (#2080, #2095, #2097) | neither the answer nor an investigation's steps left the harness at all; an investigation cut short lost its steps |
| B. A reference for the whole job | `Tier::P0`, its policy, placement and signer rule; `CMD_LOAD2`; the engine on P0 in a test; KR-11 with the join as a table (#2083, #2094, #2095) | the device's own model had no provider number: a standalone device could run no job through the capability path |
| C. Tool results as a contract | `neuro_contract::results::exposure_text`, byte-equal to Neuro's script (#2093) | Neuro's model never saw that sentence; device-written results fail its gate (doc 86) |
| D. The licence notice | `tok_build::notice`, `hnx-lm pack` and `attach-sig` (#2081) | nothing |

Left on the Conductor's side, none of it startable today:
- Neuro's result tables are mirrored as results88 (doc 91 passed): `neuro_contract::results`, 1,639 vectors.
  The stop rule scoped by sign is in `harness::inv_result` (#2128, 130 vectors).
- Neuro's doc 93 (2026-12-08, passed) is mirrored: the exposure sentence names the class's count of
  weaknesses CISA marks as exploitable automatically (`Exposure::automatable`, 110 vectors), and the harness
  takes a tool result of up to 640 bytes.
- ftN (the investigation model doc 91 passed with) is packed, runs through the harness on the build host and
  is FAITHFUL against llama.cpp on the spent set (`FIDELITY.md`, 2026-12-07). Until a device run, ftM is the
  investigation model on the device.
- "Mixed" is an outcome of its own since 2026-12-08 (`Investigation::Mixed`, value 6): an investigation that ended without the stop rule after at least one result typed `clears`. Neuro counts the same thing under the same name (doc 91); HomePods confirmed that nothing in the kernel reads the set of values.
- The answer decoder writes only what the reader accepts (#2109, merged; the kernel's `[P-join]` takes the
  test model's verdict either way since #2110).
- KR-11 steps 5 and 6 ran in the kernel (#2098). They showed one error in the Conductor's table: it listed a
  `CloseSession` at the job's end, which the harness never sends. Corrected in `KERNEL_REQUESTS.md`; no code change.
- Release files: packed detached on 2026-12-24, version 3 of both lines, and rehearsed with the bench key; the ceremony signs two 59-byte requests (KR-9 has them; the kernel's model key for the install lock exists since 2026-12-24). Bench models signed under the boot root no longer load on a CM5 image built from main with the model loader: they are signed again with the model key by whoever holds it.

## 5. Decisions that wait for the operator

1. The vendor model-signing key pair and the ceremony (blocks release files, KR-9 on the device, G3). A model key for the install lock is in the kernel since 2026-12-24 (#2850). Decided 2026-12-24: one pair for now, the same key signs the release files; a second pair can be made later. Open: the ceremony.
2. Whether to fine-tune at another model size (the only lever left for G1).
3. The rule that starts an investigation.
4. Whether network leases are part of C1 or follow it.
5. Three engine cores against the Wi-Fi server on a core of its own.
6. Decided 2026-12-08: the Conductor builds the page for the answer in Mission Control; the route is the kernel's.
7. Decided 2026-12-07: the owner's internet provider clears a reputation result that no feed lists (ruling R3,
   in results88, gated by doc 91).

## 6. Corrections this audit made to other files

- `NEURO_ALIGNMENT.md` said the grounding checks were not built; they are (`neuro_contract::grounding`).
- `EXTERNAL_REVIEW.md` said who calls the card builder was open; the kernel's job issuer calls it at EL1
  (`kernel/src/jobissue.rs`). The earlier text (R12) said the harness would. As built is recorded here; nobody
  has objected to it and the harness still applies guard A to every card.
- `README.md` called evidence-closed decoding "not built yet" in one older section; it is built.
- Stale and not the Conductor's to edit: `docs/design/heqk-neuro-status.yaml` and `heqk-neuro-integration.md`
  (2026-11-22), ADR 0071's note that the guard G mirror is not built, and the `[P-harness]` row's "signer not
  built".

## 7. Since the audit: storage on the device, and the engine (added 2026-12-15)

Read at `main` @ `f5cb3ab4e`. Sections 1 to 6 are the audit of 2026-12-07 and were not re-read for this
section. On the build host (aarch64, release) 474 tests of this workspace pass, none fail and 11 are ignored.

The operator's direction for storage (2026-12-08): one 2 TB disk, end-to-end encrypted, reached only through
HSP, on the HPSF format. Nothing below has run on a real disk or a device.

### 7.1 Storage: done as tested libraries

| Piece | Evidence |
|---|---|
| HPSF, the on-disk format (v2): copy-on-write trees, chunks, the allocation map on disk, snapshots, scrub, a USB secondary with replication, repair and restore | `hpsf`; `docs/storage/hpsf-v1-spec.md`; ADR 0079 with amendment 1 |
| Crash consistency of the commit machinery, simulated: 584 sequences, 18,185 cuts, 669,589 disks, every one a whole commit | `hpsf` tests; `docs/storage/security-validation.md`, row "Power interruption" |
| Every HPSF operation in bounded steps for an event loop (a cache of 32 blocks at any volume size) | `hpsf` sans-IO form (#2202 to #2277) |
| Changes to the tree held and written a path at a time, not a path for every change: 48 small puts 73 block writes (625); 16 MiB uploaded in 64 kB chunks 4,979 (8,591), in 4 MiB chunks 4,131 (4,239), for 4,096 blocks of data. Changes under two bottom nodes are held at once, so an object's commit in steps writes 274 blocks for 256 chunks (898 with one). Simulated here; the kernel's bench build (`storhold`, HomePods #2739) measured one-block puts on the CM5's eMMC: 48 puts and their commit in about 35 ms (356). The service's default since 2026-12-23 (HomePods #2769), after the eMMC row passed across a power cut. | `hpsf/tests/writes.rs`; the whole `hpsf` suite with `--features hold`; `hsp-core` with `--features hpsf/hold`: all pass (2026-12-22) |
| A small volume is filled with objects: 113 of the 124 that fit on 8,192 blocks (89 before; with changes held 114, 69 before). Two faults fixed: a key removed alone left empty tree nodes behind (four blocks for every transfer ever made), and object records were taken among short-lived tree nodes | `hpsf/tests/space.rs` (2026-12-22) |
| A block the device does not answer for no longer stops an operation that reads it twice (the cache answered once, and an event loop whose device stayed away was asked without end; reachable on main before, with or without held changes) | `hpsf/tests/sansio.rs` (2026-12-22) |
| HSP, the node's command core: objects up and down in parts, resume, abort, lists, delete, status, verify, snapshots, rights and tokens | `hsp-core`; `docs/storage/hsp-v1-spec.md` |
| The node's own snapshots on a schedule (daily, 30 kept, locked 30 days) and reclaim as one walk a day | `hsp-core` (#2346, #2347); operator 2026-12-13 |
| What each device changes, counted per hour; a device that changes many different objects is named | `hsp-core` `Activity`, `mass_change` (#2479, #2486) |
| The command core on a small stack: `Core` is 15,968 bytes against a bound of 16,384. It had grown to 16,992 by 2026-12-26 without the test saying so: the test is built on aarch64 release only, CI's host is x86-64, and the Conductor's own runs on the Mac were debug builds. Trimmed 2026-12-27 (the open-upload table no longer repeats the transfer and chunk; the staged count is 32 bits). The Conductor runs the suite in release on the Mac before a push since then | `the_core_runs_on_a_small_stack` (aarch64, release) |
| The client's side of HSP: transfers, resume, lists, snapshots, verify | `hsp-client` |
| The client refuses a node that goes back: the whole volume (`Newest`), one object (`Download::at_least`), a whole listing (`Audit`) | `hsp-client/tests/node.rs` (#2445, #2489, #2493) |
| HTP v2 wire forms: session layer, control messages, pairing, stream numbers, byte-level vectors | `htp-wire`; ADR 0083 |
| Byte-level vectors for a command across a session, for a stored object and, since 2026-12-28, for the roster and the five records beside it (recovery record, checkpoint, binding, epoch link, envelope), from a script that uses none of this code or its libraries | `docs/storage/hsp-vectors.md` and `.py` (2026-12-17, section 4 2026-12-28); `hsp-link/tests/vectors.rs`, `hsp-client/tests/seal.rs`, `hsp-client/tests/keys.rs` |
| The device opens the session: the HTP v2 handshake as the initiator on the kernel's `htp-noise`, then storage commands on its record layer. Tested against the same crate's responder, the node's records by `htp-wire` | `hsp_link::connect` (2026-12-17); `hsp-link/tests/connect.rs` |
| A device's sessions kept for a shell: open, send the handshake again, answer a cookie, renew an hour before the end, move between two commands, close the old session at the node (`CLOSE`, 2026-12-20), end a session the node closed, stop for good when revoked (2026-12-20). A newly paired device waits for the owner (`WAIT`, 2026-12-20). On a link losing 1 datagram in 8 every command is answered once and a session opens within 3 s (simulated, 2026-12-20) | `hsp_link::device::Device` (2026-12-18); `hsp-link/tests/device.rs` |
| A backup on a bad link, driven as a shell would: 1 MB up and back through `Device` and `hsp-client`, 1 datagram in 8 lost each way, the node unreachable for 25 s, a renewal on the way. Committed once, read back the same | `hsp-link/tests/backup.rs` (2026-12-20); simulated link, test node |
| The same backup over links that take time (delay, jitter, loss, duplicates, 1 in 16 out of order): 1 MB up in 0.04 s wired, 1.4 s on lossy Wi-Fi, 11 s on mobile, 62 s on bad mobile. A lost part is sent again at once, the window never falls below 4 and follows the acknowledgements (was 8 s, 60 s and 235 s) | `hsp-link/tests/wire.rs` (2026-12-21); HSP specification 3a |
| A device identity held in hardware (suite 2, ECDSA P-256): the shell gives a signer, the device pairs, opens and renews with one signature a session; DER and either `s` converted; a refusing or wrong key sends nothing | `hsp-link/src/suite2.rs`, `tests/suite2.rs` (2026-12-21), against a test node; no real key store. HTP v2 specification 8 |
| The shell against a node that lies, and a capture of every datagram: a man in the middle of the node's own command core, targeted lies and random ones. No wrong byte written, nothing of the owner's on the wire. Four faults in the shell found and fixed; the sharpest was two texts under one key when a cut upload was taken up again after its file had changed and changed back | `hsp-sync/tests/lying.rs` (2026-12-28), loopback; `docs/storage/security-validation.md` |
| The node and the owner against a device that turns on them: ransomware with a member's keys and the whole client; every command under every set of rights; random commands from a device let into one namespace. All 62 files came back from a full volume. Four faults in the shell found and fixed; the sharpest: a device that wrote over the member list could not be put out | `hsp-sync/tests/hostile_device.rs` (2026-12-28), loopback; `docs/storage/security-validation.md` |
| A full volume, and one device that floods it: a volume of small files refused every delete until a restart (found by the test, with the allocation map on); it holds more than twice as many now and can be emptied. Walks a device can force by refused uploads: 4 at once, then one in ten minutes (was one for each). The floor of the quota's counting walk held for one snapshot removal only; fixed | `hsp-core/tests/flood.rs` (2026-12-28), 327 disks after a power cut; `docs/storage/snapshot-aware-reclaim.md` |
| Several devices at a node with one buffer take turns: the one that waited longest is called and sends at once; a turn ends early only while another waits (no progress for 2 s, 10 s in all, or a newer request). With the bench service's rule of today one uploading device kept a second out altogether (0 of its requests in 60 s, simulated); now both have the same share. While a command runs its session's next request stays out of the buffer. A library for the service; the service does not use it yet, that step is HomePods' | `hsp_link::desk`, `hsp-link/tests/turns.rs` (2026-12-28), simulated; HSP specification 3a |
| Several devices that store at the same moment, with the whole client: before, of three devices one stored half its files and two ended with an error; nothing was lost. Now four devices that meet at every file store all 48, two changes to one file never write over each other, and a device goes on beside one that stores without a pause or that never finishes a request. The last showed a gap in the turns above (72 s for two films, now under 1 s), closed | `hsp-sync/tests/together.rs` (2026-12-28), loopback; `docs/storage/client-integration.md` |
| The commands that change the member list, cut off after every datagram, and two members at once: before, a revocation cut off at one point left the revoking device storing files only it could read, and at another the rest storing under a key the revoked device has. Now a new key is kept only when the node holds it for every member, the roster shows which epoch is due, and the same command run again finishes it. A `push` under way when a device is revoked takes the new key before its next commit (it sealed all of its 400 files under the old one before, 21 now, those committed before the revocation) | `hsp-sync/tests/cut_off.rs` (2026-12-28), loopback; `docs/storage/key-management.md` 5a |
| The node loses power, or the client is killed, at any moment: 858 cuts at the node (283 in its writes and flushes, 575 after a datagram) and 337 in the client's own file changes, each as a kill and as a loss of power on the client's computer. What was reported stored is there, no key is lost, each file is stored once, and the same command finishes the rest. Found and fixed: a device kept using a dead session for up to 23 hours after the node restarted; an upload whose answer was lost was stored twice or taken for another device's. Added 2027-01-01: after an upload whose answer got lost, `check`, `pull`, `verify` and `remove` called the device's own version another device's; they look first now (60 cuts, each followed by all four) | `hsp-sync/tests/power.rs`, `killed.rs`, `hsp-link/tests/device.rs` (2026-12-28), loopback, a simulated disk; physical power cuts stay a release gate of their own |
| An upload cut off between its last chunk and its commit. Before: the next `push` took it up, committed it without its record and said "stored", and nobody could open the file. Found by HomePods in a power test that failed once (2027-01-02); the fault was there since uploads are taken up again. Now the library refuses such a commit, and an upload is cut after every one of its datagrams (59 places, 49 uploads taken up, every file opens). A file stored so before is named by `pull` and `verify`, with what to do | `hsp-sync/tests/power.rs`, `hsp-client/tests/node.rs` (2027-01-02), loopback |
| Two devices take turns at one file; a `pull` keeps a change that was not stored; one program at a time on a state folder; a state folder from an old backup writes over nothing newer | `hsp-sync/tests/state.rs` (2026-12-28), loopback |
| An ordinary week of two devices. Before: two files of one name made on two devices ended with one silently written over the other in the folder; a renamed file came back under its old name; a fetched file could not be removed. Now both files are kept, one as `name (object N)`; a rename is the same object on every device, though its bytes go up again; a fetched file can be removed; names a disk takes for one are both written | `hsp-sync/tests/week.rs`, `killed.rs` (2026-12-28), loopback |
| A folder of many files: a run wrote its whole index and table again for each file (342 MB of state for 2,500 small files stored), now one record each (3.9 MB), and the index holds 1,048,576 objects, 65,536 before | `hsp-sync/tests/large.rs` (2026-12-28), loopback, up to 2,500 files |
| Files that nothing says have changed are not read: a disk that does not record a date set back (exFAT) is found by a trial and read in full, each file is read again after 30 days, and a file whose bytes alone changed is named and not stored | `hsp-sync/src/reading.rs`, `tests/unread.rs` (2026-12-29), loopback; `docs/storage/finding-changed-files.md` |
| What a `push` does not store is named: links, pipes, a folder that cannot be read, which before stopped the whole run | `hsp-sync/tests/left_out.rs` (2026-12-29), loopback |
| A file keeps the date it was last changed through `push` and every way back; a new date alone sends nothing | `hsp-sync/tests/dates.rs`, `tests/killed.rs` (2026-12-29), loopback; one run on an exFAT disk image by hand |
| One device's whole way in one test: pairing, a session, an upload that crosses the session's 24 hours, the next session on the kept keys, the upload taken up again, the file read back | `hsp-link/tests/journey.rs` (2026-12-18); the node is test code from the node's own pieces |
| HSP across an HTP v2 session: a command and its answer in parts, lost parts sent again. Objects up and down through client, records, link layer and command core on a link losing one datagram in five | `hsp-link` (2026-12-16); HSP specification 3a |

### 7.2 Storage: partial

| Piece | What exists | What is missing | Whose next step |
|---|---|---|---|
| End-to-end encryption of objects | `hsp_client::seal`, suite 1 of ADR 0081: a file sealed as it goes up and opened as it comes down, names in sealed manifests. A simulated disk and everything handed to the node searched after 24 files in 32 versions: nothing of the owner's found | a cryptographic review. Key distribution, the roster, revocation, recovery and checkpoints are a tested library since 2026-12-24 (`hsp_client::keys`, HPKE against RFC 9180's vectors; `key-management.md` section 5a) and `hsp-sync` lets a second device join with its own keys, revokes a device into a new key epoch, recovers with the recovery key, signs and compares checkpoints, keeps the ones it has read so that a node serving older ones later hides nothing (2026-12-25), stores nothing while two different keys are handed out for the newest epoch and keeps the one the next epoch links back to (2026-12-25), and repairs the records after a device with a session wrote over them (loopback); ending a revoked device's session at the node is built on the device's side and in the command core since 2026-12-27 (`REMOVE_DEVICE`, loopback; `docs/storage/revoked-device-access.md`) and waits for the kernel's service and for a paired device with the owner's right; not built: a separate owner, a platform key store | operator (review) |
| Rollback seen by the client | the three checks of 7.1 | an object only another device has seen, and a first contact: both need signed checkpoints. For the first, a device's signed checkpoint can be carried to another by hand since 2026-12-27 (`hsp-sync carry-checkpoints` / `take-checkpoints`, no node asked; the next `check` then reports a node that answers an older root, also to a device that never saw the newer one; loopback test). A first contact: a new device took whatever roster the node served, a made-up one with a key the node knows included (shown in a test); since 2026-12-27 `join --roster` takes it only if it passes through the head the enrolled device showed, carried by the person (loopback test, not audited). A device away during a revocation accepts the roster as it was before and goes on under the old key (shown in a test); one that holds a member's checkpoint, carried by hand, refuses it since 2026-12-27. Recovery had the same hole (a roster built around the recovery key's public half, shown in a test) and `recover --roster` closes it with a head kept beside the recovery key; since 2026-12-27 the recovery key signs that point itself when it is made and `recover` needs the key alone (section 7.5 item 8; loopback test). The index a device keeps between sessions is a library since 2026-12-24 (`hsp_client::index`: the newest root and every object's generation as a file's bytes; a file cut short, damaged or another node's is refused; `index::Refresh` takes a listing into it in one pass and keeps every floor a node on an old disk would drop). A build-host reference shell writes that file since 2026-12-24 (`hsp-sync`: a folder sealed and stored, fetched back with the key alone; `hsp-sync/tests/sync.rs`, loopback: a node back on an empty disk is refused by the next run of check, push and pull, a damaged or foreign index file is refused, another device's newer generation is not written over; `remove` deletes one object by name and its number is not used again; a file is read a chunk at a time, and one written while it goes up is aborted at the node and not committed; a second `pull` fetches only what changed; `read` fetches a part of one file, only the chunks its bytes are in, each opened as the chunk it was stored as (2026-12-25; a part is not checked as a whole file); `verify` reads everything, one file or a random sample back and checks it whole, writing nothing (2026-12-25, loopback); an upload or a download the link ended is taken up again by the next run (first run against the bench CM5 by HomePods, 2026-12-24: four files stored and read back the same, a killed upload taken up again after 20 s, and after 2 minutes on the 15-minute image; a killed download was not taken up again because objects under other keys came before it, fixed the same day: the object a download stopped in is fetched first); an upload only within the node's idle time, 60 s unless the service sets more with `Core::set_idle`; the operator chose 15 minutes on 2026-12-24, set by HomePods' service in #2835; what unfinished uploads hold in that time is counted by the core since 2026-12-24, `Core::staged`, for the service to show). Its namespace key is a file; no platform shell exists | operator (keys), then the Conductor |
| One file back from a snapshot | `hsp-sync pull-snapshot` fetches the files a snapshot holds into a folder of their own, an old version or a deleted file, and restores nothing; `snapshot-files` lists what a snapshot holds against now (older, deleted, the same) from the listings alone, and `verify --number` reads a snapshot's files back whole and writes nothing; `put-back` writes one old file into the folder and stores it as the newest version, and stops at a file with changes the device has not stored; `GET_OBJECT` and `LIST_OBJECTS` take a snapshot number (2026-12-27; `hsp-core/tests/core.rs` through the event loop with the map and the ledger, `hsp-sync/tests/sync.rs` on loopback) | a device; the same in Mission Control and in the client application | HomePods take the engine; operator |
| Ransomware | a test run: 120 objects rewritten, half deleted, three days; the locked snapshot cannot be deleted and brings all 120 back; the reference shell takes, lists, deletes and restores snapshots, and a second device takes a restore only on its owner's word (2026-12-25, loopback); the shell's `push` stores nothing when 100 or more files the node holds have changed in the folder, until the owner says the change is theirs (2026-12-26, loopback) | a measured bound for the alert (100 is a first value); a real disk | the Conductor, with bench data |
| The storage service in the kernel | `storsvc` runs `hsp-core`; 8 `[P-stor-*]` gates in QEMU; rule 149 fires once per device and hour on different objects, event only, bench (#2498) | a real disk; the switch to `Core::idle` and `start`; rows for chunks of 1,024 blocks in parts | HomePods |
| The snapshot schedule | defaults set by the service; the owner changes it within a floor (`hsp-sync schedule`, 2026-12-27, section 7.5 item 10). A volume with every snapshot it can have (32 of devices, the node's 30) answers every snapshot command through the event loop, also with the allocation map and the ledger; half a year of the schedule on an idle volume takes no more space (302 blocks of 8,192 with thirty snapshots, about ten a snapshot; `hsp-core/tests/core.rs`, 2026-12-27) | the service starts it on the device; a real disk; the page in Mission Control. The shell finds a node that does not keep it (`check`, `schedule`: none, late, a short lock, or a new date on an old state; 2026-12-27, loopback), not one that writes a false time and a false generation. A volume with all 64 snapshots is replicated, brought up to date and recovered onto a replacement through the event loop with 32 cache blocks (`hpsf/tests/replica_loop.rs`, 2026-12-27) | HomePods; operator |

### 7.3 Storage: missing

- The transport on a device: `hsp-link` and `htp-wire` carry HSP between two ends in a test, on a simulated
  link. The device's end is library code (`hsp_link::remote::Remote`, 2026-12-16): it takes the session's
  keys and reads and writes datagrams. The handshake is one crate both ends link (`htp-noise`, HomePods, #2583) and the device's
  side opens a session with it (`hsp_link::connect`, 2026-12-17). The framing of the handshake's datagrams is the crate's
  `htp_hs` on both ends since 2026-12-17 (HomePods #2595), and the kernel's `htp_rec` and the device's channel
  open each other's records in the first key epoch. Key changes are mandatory at both ends (agreed 2026-12-17, specification
  section 4), and the device's session ends after 24 hours and says an hour before that the next is due. The device's
  records are the crate's `htp_rec::seal_tx` / `open_rx` and it answers a busy node's cookie (2026-12-18, HomePods #2619). Not there:
  pairing on the node (the device's side is one flow since 2026-12-17,
  `hsp_link::pairing`, tested against a node played in the test), a real link, an external review. The kernel's storage service runs on a session as a bench feature in QEMU, with `Device` unmodified as the client (HomePods #2659, #2662, 2026-12-20); not in the shipping image. The window and the wait follow the path since
  2026-12-16 (1 MiB up in 230 ms against 660 on a simulated 10 ms round trip); the rule is simple and not
  measured beside other traffic.
- The link layer on a link that is full: measured since 2026-12-21 (`hsp-link/tests/shared.rs`, simulated;
  HSP specification 3a). Two devices share such a link evenly and no command times out. The window now
  leaves at the path's pace on round trips of 16 ms or more, and since 2026-12-22 it is held to the rate
  the acknowledgements show. 1 MB alone: 1.3 s on 10 Mbit/s (best 0.85 s), 9.3 s on 1 Mbit/s (best
  8.5 s), 2.3 s on 10 Mbit/s with a 16 kB queue. Datagrams dropped at the queue: 0 to 7 % alone, up to
  13 % for one of two devices on the small queue (were 15 to 30 %). The cost: the simulated mobile link
  that loses at random and has no queue takes 11.2 s for 1 MB (8.2 s before both changes). Not measured:
  a real link, which is what says whether that cost is paid in practice. The Conductor's. The tool for it
  exists since 2026-12-22: `hsp-measure` (a build-host program) stores an object through `Device`,
  `Upload` and `Download` over a UDP socket, reads it back, compares every byte and prints the times, the
  datagrams and what the link layer learnt of the path. It reads the key file `htp-probe` writes. Tested on
  loopback only (`hsp-measure/tests/loopback.rs`, one datagram in eight lost in one test), against the node
  the link tests play. **First figures on a real link (HomePods, 2026-12-22 21:14Z, image `htpstorcm5`):**
  1 MiB went up in 0.50 to 0.73 s (11 to 17 Mbit/s) and came back in 0.27 to 0.38 s (22 to 31 Mbit/s), three runs, nothing sent again, a round trip of 3 to 4 ms; bench CM5, store on its eMMC, the device a Pi 4 on the CM5's own 5 GHz Wi-Fi with no other traffic. The node's storage turn took 269 µs on average and 10.5 ms at
  worst of a 200 ms budget, no frame dropped. The rate rule does not act
  on a round trip under 16 ms, so this link says nothing of the cost named above. **16 MiB (2026-12-23, chunks of 512 kB):** up at 29 Mbit/s and down at 28 to 31, two runs; beside a 60 Mbit/s flow
  through the same access point and radio, 23 up and 21 down, one run. Nothing sent again in any run; the
  node's storage turn took 12 ms at worst. With changes held (the service's default since #2769) the same:
  27 to 29 up, 25 to 28 down.
  The 1 MiB runs were slower going up because of their 64 kB chunks with changes not held (2.10 block
  writes for a block of data against 1.25 at 512 kB; HSP specification 3a). Measured with changes held (HomePods,
  2026-12-23, three boots): 1 MiB in chunks of 64 kB up at 21 to 29 Mbit/s against 17.7 to 18.0 without,
  the 16 MiB rate. The first run after a boot was the slower one on the two images without #2770 and not
  on the two with it (`hsp-measure --runs 3`, 21:38Z: 27.0 Mbit/s first, 26.3 and 27.4 after); two boots
  against two, so the reason is not shown. Still not measured: a mobile link, a first run after a format. A node that stalls for a second at a time is sent about three times the
  bytes (HSP specification 3a, "A slow node"); not seen on the CM5.
- A client application (ADR 0083): blocked on the operator's decisions for the app.
- Enrolment, device revocation, isolation between namespaces under real capabilities. (Revocation, as it stands 2026-12-27: the protocol command `REMOVE_DEVICE`, the link from a roster member to the node's number for it, the node's check of that link and the shell's `revoke` that asks the node first are built and tested in loopback, `docs/storage/revoked-device-access.md`. Not there: the kernel's service passing the request on, and a paired device with the owner's right; both HomePods' and the operator's. `hsp-sync members` shows beforehand which devices the node can be asked to remove.)
- Physical power-loss qualification, which is a release gate of its own.
- The command core's stack on the kernel's own builds: the host builds are measured (aarch64 20 KiB, x86-64
  40 KiB, 2026-12-24, `hsp-core/tests/core.rs`, bounded at 32 and 48 in every CI run); what the storage
  service needs on the device is HomePods' to measure.
- Reproducible builds, an independent review, and the coverage-guided fuzzer in CI (built 2026-12-28, `os/conductor/fuzz`, eight targets, run by hand; a CI job is a workflow change and the operator's to merge). (Reproducible builds, as it stands 2026-12-27: the nightly gate g4r builds the shipping kernel twice and compares, `tools/ci/repro.sh`; the storage service is a bench feature and not in the shipping flavour, so no storage code is in that image yet. It comes under g4r the day HomePods ship it. Model files pack to the same bytes every time, `tok-build/tests`. The build-host tools are not checked and are not shipped.) A disk forged with every sum right (the sums have no key) is mounted and used without a panic or endless work: 25,500 disks, `hsp-core/tests/forged.rs`, 2026-12-26; by rule, not guided by coverage. Another 20,000 disks from a new seed on 2026-12-28 (`HSP_FORGED_SEED=20261228`): 39,717 of 40,000 mounts taken, no panic, at most 6,992 reads in a run. Damaged copies of valid messages go through the parsers of `htp-wire`, `hsp-wire`, `hsp-link`, the command core and the key records since 2026-12-28 (`testkit/mutate.rs`, one fault found and fixed in the `CONFIG` reader); also by rule, not guided by coverage. The coverage-guided run of 2026-12-28: nothing found in 484,000 runs of the command target and 15 to 147 million of each other one; each target first found a fault made on purpose. The command target is the weak one, about 200 runs a second. (`seal` has vectors for a whole object
  since 2026-12-17; they found that a chunk's length is little-endian where the rest of the format is
  big-endian, which is now written down and listed for the review.)

### 7.4 The engine

- A reference job on the CM5 under the `kqf` kernels, three cores: about 71 s for the explainer and 58 s for
  an investigation, about 125 ms per answer token (before #2475).
- #2475 (2026-12-15) puts an answer token's attention on every serving core, exact. Expected on the CM5:
  attention about 20 ms per answer token (from 27.4), an answer token about 118 ms. **Measured 2026-12-16
  (HomePods, `[P-model-prof]`, three cores, HRL model, answer byte-identical): not met.** Attention 32.5 ms
  per answer token, an answer token 146.7 ms, the job 93.1 s. Every stage is slower than the row of
  2026-12-08 (the matrix stages 98.6 ms against 87.6, a prompt pass 918.5 ms against 669), so the two rows
  were not taken under the same conditions and this one cannot show what #2475 did. Open: the job's flags and
  the image's load (asked of HomePods), then one-core and three-core rows in one image.
- **A model job while the storage service walks the disk: measured on the CM5 2026-12-16** (HomePods,
  `[P-model-walk]`, #2577; three cores, answer phase, eMMC volume of 1,500 blocks, a reclaim plus a scrub):
  the job 34.5 s against 33.4 and 34.2 s idle (+2.0 %); one walk 1,113 ms against 822 ms (+35 %). Every answer
  golden, every block read back. One volume size, eMMC not the 2 TB disk, the walk on core 0.
- The slower rows of 2026-12-16 are not heat: 46 to 53 °C at 2,400 MHz, and the first prompt pass still took
  936 ms. HomePods looks at where the weights sit (loaded from eMMC into RAM) next.
- Model files are packed and accepted under the HRL label only (#2449, #2455, #2461).
- **Cores without SDOT (Cortex-A72, A53: the Pi 4 and both NanoPi profiles) have a kernel set of their own since 2027-01-01.**
  The same answer bytes; on the build Mac the whole job takes 27.8 s against 130.9 s with the scalar set those cores ran before,
  and 22.1 s with SDOT. Proven on emulated A72 and A53 with no operating system. On a real A72 (Raspberry Pi 4,
  2027-01-02) a job takes 585.8 s on one core, 1,398.8 s with the scalar set; the cheaper product has loops of its own for these cores,
  because an A72 has one vector multiplier where the Mac has four (README). The kernel's side (KR-17) is built by HomePods (#3529).
  Open: a time on an A53.
- **x86-64 has an AVX2 set since 2027-01-02** (`path::AVX2`, chosen by `path::for_x86`), for processors such as the N100 and for cloud
  machines. It covers the cheaper matrix product and the long loops of attention; everything else, the exact product included, still runs
  the scalar form there. Identical to the scalar reference on emulated processors with no operating system (`avx-proof`), and a processor
  without AVX2 gets the scalar set. **No time has been measured on a real x86 processor**, and heqk's x86-64 side has no engine worker yet
  (KR-18).

### 7.5 Decisions that wait for the operator, added since section 5

8. Key distribution for storage: decided 2026-12-24 (five choices, `key-management.md` section 5a; two depart
   from the accepted text and are marked there). Open: a commitment exchange if pairing is to use a short code; and, found 2026-12-27, whether the recovery key should bind the roster itself (today the owner keeps a ROSTER line beside it, `key-management.md` section 5a); approved by the operator 2026-12-27, all three decisions, and **built** (`docs/storage/recovery-key-binds-roster.md`, "As built"): the recovery key signs once where the roster stood when it was made, `recover` asks for the key alone, and `--roster` stays as the second way. Loopback tests only; it says nothing of entries added after that day. Ending a revoked device's access at the node in the same action: approved by the operator 2026-12-27, all four decisions (`docs/storage/revoked-device-access.md`); `REMOVE_DEVICE`, the link record and the new `hsp-sync revoke` are built (loopback tests), the kernel's service does not pass the request on yet (HomePods).
9. A cryptographic review of `seal` and, since 2026-12-24, `keys`. The brief for it is
   `docs/storage/security-validation.md` section 3 (eleven questions).
10. An owner command to change the snapshot schedule: approved by the operator 2026-12-27 and **built**
    (ADR 0079 amendment 3; `docs/storage/snapshot-schedule.md`, "As built"). `hsp-sync schedule` shows and
    sets it; the node refuses anything below the floor and it cannot be turned off. Two engine faults found
    and fixed on the way (removing the newest snapshot, and a restore, never finished through an event loop
    with thirty snapshots on the volume). Tested on the Mac only. The kernel's bench storage service starts
    the default schedule (`[P-stor-hsp]`, the node's own snapshots; label fixed by #3086). Open: the same in Mission Control (waits for the operator); below the floor or off
    (not approved; belongs with the recovery key).
14. A quota for each namespace: approved by the operator 2026-12-26 and **built** (ADR 0079 amendment 2;
    `docs/storage/namespace-quota.md`, "As built"). Root version 3. In force in the kernel's bench storage service since 2026-12-28 (HomePods, #3086: `Fs::keep_use` at every mount, QEMU row `[P-stor-quota]`; `storsvc` is a bench feature, not in the shipping image). Open: the same
    in Mission Control (waits for the operator); a run on the bench disk. The owner's command is in `hsp-sync`
    since 2026-12-27: `usage` prints a namespace's numbers, `limit --mb M` sets its limit (loopback test
    `the_owner_sets_a_limit_and_a_push_past_it_is_skipped_until_the_limit_is_raised`). A snapshot a device
    removes now ends the node's wait before it counts again (found with the shell the same day).
11. The decisions the client application waits for (ADR 0083).
12. Decided 2026-12-16: a device may lock a snapshot it takes for at most 30 days from the node's clock
    (`hsp_core::DEVICE_LOCK_MAX`, #2527), the lock of a scheduled snapshot.
13. Decided 2026-12-16: HSP is carried inside HTP v2, not over QUIC (ADR 0078 amendment 1).
16. Decided 2026-12-28, all four: the client takes a file as unchanged without reading it, by its size, date, change
    time and number, and reads each again within 30 days (`docs/storage/finding-changed-files.md`; built 2026-12-29).
15. Decided 2026-12-29, all three, and **built** the same day: the client stores the date a file was last changed,
    sealed with its name, and gives it back; a new date alone sends nothing; creation date, rights, owner and tags are
    not kept (`docs/storage/file-dates.md`, "As built"). Tested on the Mac only.
17. Decided 2026-12-29, all five: a renewed Shield list reaches a device over HTP v2 or on a stick and loads only with
    the owner's list signature and the statements of two of three witnesses (ADR 0093). **Built:** the formats and the
    stream's messages (`htp-wire/src/renew.rs`), tested on the Mac only. Not built: the device's side (kernel, needs the
    operator's yes there), the server, the witnesses. Open for the operator: the three places, who makes and holds the
    keys, who runs the server, and which session wires the weekly job.

## 8. The event store HSDE (added 2026-12-29)

Design accepted by the operator 2026-12-29: `docs/design/hsde-architecture-2026-12-29.md`.

| Phase | State |
|---|---|
| 1b, packing and speed test | `hsde-store` built and tested on the build host. **Measured on a CM5 by the kernel session (KR-13, 2026-12-29):** no wrong answer in 36 rows; the interleaved layout is 3.5 to 5.6 times as fast to unpack on a worker core, so it stays |
| 2, the way in for events | `hsde-store::intake` built and tested on the build host (2026-12-29): checks, a lane for each kind, every loss counted, nothing let go before it is saved. The 64-byte record is a proposal; the kernel session has answered KR-15. **A limit for each device (2026-12-29):** a quarter of a lane; what is above it is counted and named by device and kind, and an answer says so. 30 deliberate faults: 28 noticed, the other 2 only make it slower (above the limit: 135 ns an event in place of 490, on the Mac). **A share of the kept year for each device (2026-12-30, `chapter::Loud`):** a device that fills much of a chapter lies apart and goes first for want of room; what goes is counted in the answer. Made-up year with a device that writes 5 times what the home does: 301 days of the others left in place of 75. 62 deliberate faults, all noticed. Open: many devices with a little each |
| 2, saving the newest events, the start after a cut | `hsde-store::log` built and tested on the build host (2026-12-29), power cut after every write on a simulated disk. Its layout is a lasting one since 2026-12-30. Nothing is kept on a device before the kernel seals it |
| 2, the lasting layout and the lookup | **Built 2026-12-30** on the build host: layouts that every later version reads (sample bytes are kept with the tests), a newer version's data is told apart from damage, and chapters have room for later parts. The lookup reads only the columns it needs: one device 0.8 ms in place of 4.8, all connections 6.6 in place of 11.2 (Mac, 200,000 made-up events). 258 deliberate faults: 250 fail a test, 4 make it run without end, 4 only make it slower. **Sealing, HSDE's side, built 2026-12-30:** 64 bytes of every page belong to the seal, each page is sealed under its own name, and one that does not open is damage. Tested with a real cipher in place of the kernel; 38 deliberate faults, 36 fail a test, 2 change nothing. **Next: the keys.** A proposal is in section 4 of the design (KR-16), not decided. Amendment A6 of ADR 0089: the kernel session agrees (2026-12-29); K-NIR agrees too (2026-12-29). Starts with detections, the only records that exist today |
| 2, taking a person out for good | **Keys approved by the operator 2026-12-30** (KR-16). The store's half is built and tested on the build host (`hsde-store::round`): a round changes the keys, writes the chapters anew without those who go, waits for a clean log and lets the old keys go. It can be cut off at any write. **From the moment the owner asks, the devices are in no answer (2026-12-31),** and K-NIR's test runs the table of numbers, the graph and the round together. Sealing a page takes 44.5 µs on a CM5, opening it 19.4 (kernel session). The kernel's half is on `main` since 2026-12-31 (#3399), as a bench feature with a self-test in QEMU; no image has it. **One part decides when to save, seal, let go and run a round (`hsde-store::keeper`, 2026-12-31),** tested on the build host through made-up years and with the power cut at every write. **A year of a home costs 5.0 MB of memory and 151 MB of disk, and a question over it 1.1 MB more** (counted on the build host with made-up events; also with up to eight homes on one device). **No step writes more than 17 pages (2027-01-01):** the list of chapters is written in pieces too; it was up to 97 pages at once with four homes. *Waits for:* a caller on a device, and the operator's word for the image |
| 3, questions | `hsde-query` built and tested on the build host (2026-12-29), over the newest events only: groups by up to three fields, or a list; each answer says what may be missing. 9,000 random questions equal a separate plain counter. Added the same day: seen or concluded as a field, the exact number of different values, and "A, then B from the same device" (1,800 random questions equal a plain search). **A segment is built in memory (2026-12-29):** 8.2 bytes an event in place of 80 on generated data, skipping by time, device and address, one device can be taken out; 44 deliberate faults noticed. **Questions read segments (2026-12-29),** in memory: the same answer as from the whole log in 21,600 random questions, losses and restarts included; 7 to 60 times faster on the Mac. **A catalogue keeps and ages them (2026-12-29),** on a simulated disk, cut after every single write; **Chapters are loaded one after another (2026-12-30),** those outside the time asked for not at all, and **sealed pages of the log can be cleared** when a person is erased. 161 deliberate faults in log, chapters, catalogue and questions: 157 fail a test, 4 make it run without end. **What the numbers in events stand for is kept with them (2026-12-30):** addresses and names go into the log with their events and into the chapters that use them, and go when these go; about 14 bytes each on made-up data. **A flood of alerts cannot cover a rare one (2026-12-30):** the first and the last of a loud device's 16 rarest sorts stay in the main chapter. **A count that does not fit its memory runs in several passes (2026-12-31),** exact, and refused beforehand when it would read too much. **Small tables of the caller (2026-12-31)** say what a number stands for, so a question can ask by the kind of a device or by a list of places. **Only the needed parts of a chapter are read (2027-01-01):** a count over a made-up year reads 12,581 pages in place of 28,372, and one lost page no longer costs the whole chapter. **Several pages with one request (2027-01-02, `hsde-store::ahead`):** of a chapter and, since later that day, of the log too: over that year 787 requests to the disk in place of 12,581, and 22 in place of 689 for the last day, with 128 KiB more memory and the same layout. 24 deliberate faults, all noticed. Counted on the build host; a CM5 and a real disk are not measured. Nothing of it runs in heqk |
| 4, trust | **The door is built (2027-01-02, `hsde-trust`, build host):** the tenant comes from the sign-in, each role sees the kinds that a table opens for it, and nobody gets a right without a record of who asked; 35 deliberate faults, all noticed. **Which role may see what: approved by the operator 2027-01-02** (section 7 of the design). **A forged time can no longer delete the year (2027-01-02, `keeper`):** a clock that does not fit what was known needs a word from a second source or from the owner, however long it goes on (the first version believed it after 20 hours, which one wrong answer after a start would have passed); 25 deliberate faults, all noticed. Each row of section 7 now names its test; one is open, the rights of a service that was taken over, which is the kernel's gate. Nothing of it runs in heqk |
| 5, service on heqk | **Its library is built (2027-01-02, `hsde-serve`, build host):** all parts in one thread; saving goes before asking, a question begins again when somebody is erased under it, and the store recovers by itself when the disk fails for a while. Tested with a real cipher against a plain list through made-up months; 46 deliberate faults, all noticed. Joining the parts showed a fault in the door of the same day, repaired: one lost record of a question would have stopped the sealing for good. **The messages between a program and the service have a proposed form** (section 6b): who asks is not in them, and the rest of a long answer is not given out when somebody was erased in between. Nothing of it runs in heqk. *Waits for:* the operator's word and the kernel session **The whole store has run on HPSF since 2027-01-02** (`hsde-store/tests/onfs.rs`, build host): 400 made-up days on a volume that is full again and again, and 250 power cuts; until then only the log had. `hsde_store::place` fixes which page lies where; `hpsf` got `next_key` and `delete_keys`, without a new format. 17 deliberate faults, all noticed. |
| 6 and 7 | Not started |

## 9. Programs that users install (added 2026-12-29)

| Part | State |
|---|---|
| What a program may do | ADR 0095, **accepted by the operator 2026-12-29**. The kernel session has reviewed it: no rule changes, two sentences added |
| Reader and writer of the rights | `app-rights`, built and tested on the build host, fuzzed. The kernel's `hal::apps` reads it. **A sixth right, `Memory` (64 KiB to 2 MiB beside the program), accepted by the operator 2026-12-30:** built on `agent/app-rights-memory`; it lands with the kernel's half |
| Enforcing the rights, installing without a restart | Not started. The kernel session creates `feat/apps` with the operator's yes (2026-12-29): the rights check and giving memory back first, installing at run time after both (KR-14) |
| A kit to write programs, with an example | Not started. Waits for the exchange memory's layout |

## 10. Capacity: from the figures of a machine to an answer (added 2027-01-02)

For the growth plan (ADR 0100, **proposed**, in hookprobe#3575). The plan has three steps: count, recommend, and a person
acts. This is the arithmetic of the second step. Nothing reads it, and it is in no image.

| Part | State |
|---|---|
| The answer: hold, look, or more room is needed | `capacity`, built and tested on the build host (2027-01-02). The caller brings the readings and the limits. Every answer names its rule and the figures it read. No model, no floating point, no memory taken |
| A figure that is not known | Missing, too old, read with a clock that is not set, or without a measured limit: "hold: not known", never 0 |
| "More room is needed" | Only from what was measured, and only when it lasted: enough readings over at least half of the time. One high reading gives "look" |
| A line through the last readings | Least squares in whole numbers. It gives "look" when it reaches the limit before the horizon, never "more room" |
| A counter, such as visitors turned away | Judged by how fast it rises. After a start of the machine the rise is a lower bound, and the answer says so |
| Tests | 12, with 40,000 random series. 66 deliberate faults, one at a time: all noticed |
| The limits | **None is in the code.** Nobody has measured what a cloud machine holds, so nothing can be judged yet |
| Where the readings come from, and where they are kept | Open. The list of figures is hookprobe#3575; the place for their history is the operator's to decide |
