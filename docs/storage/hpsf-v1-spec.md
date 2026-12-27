<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HPSF v1: HookProbe Persistent Storage Format (specification baseline v0.1.0)

Status: specification for review. Five slices exist (`os/conductor/hpsf`): the commit machinery (sections 3, 4,
7, 8), the object layer (sections 5 and 9, with the limits in 5a), the sans-IO form (11a), scrub (section 6) and
replication to the secondary volume and recovery from it, snapshots included (section 10). Format version 2
(2026-12-12, ADR 0079 amendment 1 and ADR 0081): domain-separated sums (section 4) and the allocation map on disk
(sections 3, 7, 8). No kernel driver exists for either device yet.

## 1. Principles

1. Committed data is never overwritten.
2. A transaction becomes the volume's state by one atomic publication of a root.
3. Every block is verified against a checksum held by the block that names it.
4. All metadata is stored twice.
5. Nothing is acknowledged before it is durable (ADR 0082).
6. A damaged newer state is never silently replaced by an older one.
7. The format is testable without heqk: the same code runs on an ordinary computer.

## 2. Structures

| Structure | Holds |
|---|---|
| Root ring | The last eight roots: generation, the metadata tree's top pointer, the volume's size and identity |
| Metadata tree | Copy-on-write; maps keys to pointers |
| Object index | Opaque object identifiers to object records, per namespace |
| Object record | Generation, the encrypted manifest's location, the chunk list, the object's ciphertext Merkle root |
| Chunks | Authenticated ciphertext written by clients, stored as it arrived |
| Snapshot index | Named roots that do not expire |
| Allocation state | Which blocks are free. Kept on disk in every commit and read at mount; checked against the trees by scrub and in every test (ADR 0079 amendment 1, 2026-12-12; `hpsf::map`) |

The allocation unit is 4 KiB. Chunks are larger (HSP's default is 4 MiB) and occupy runs of blocks.

**Where blocks are taken (2026-12-13; not part of the format).** A chunk needs one run of free blocks. Metadata
(tree nodes, records, map leaves) is single blocks, rewritten at every commit and freed by the next reclaim.
- Chunks are taken from the bottom of the volume upwards; metadata is taken from the highest free block downwards.
- With one search position for both, the holes that freed metadata left lay between the chunks and were too small
  for a chunk. Measured (`hsp-core`, an 8,192-block volume, objects of one 64-block chunk, about 77 blocks of
  metadata per upload): the volume answered full at 58 objects (45% of it), with no free run above 52 blocks. With
  the two areas it is full at 91 objects (71%).
- What it does not fix: a volume that is never reclaimed until it is full. Its metadata has by then spread down to
  the chunks, and the newest metadata lies scattered through that area. A reclaim before the two areas meet (the
  daily one) keeps the metadata area small.
- **How full a volume gets** (`hsp-core`, `measure_fill_under_churn`; a 1 GiB volume in memory; objects of one
  chunk of 0.5 to 4 MiB, one in ten of one to four 4 MiB chunks). "Full" is three uploads in a row refused. Then
  ten rounds: a tenth of the objects deleted at random, and filled again.

  | Share of the volume holding data when full | First fill | After 10 rounds | Lowest round |
  |---|---:|---:|---:|
  | Reclaim only when full | 91.5% | 84.3% | 83.0% |
  | A reclaim every 50 uploads | 97.9% | 91.0% | 88.3% |

  The rest is free space in pieces shorter than the chunk asked for: a chunk is one run. A volume of small chunks
  loses less. Not measured: a volume of real size, where the pieces are the same size but a smaller share.
- **Tried, not adopted: best fit** (a chunk takes the shortest free run that holds it, where now it takes the first
  one after the last chunk). One run of the same measurement, after 10 rounds: 88.2% where the table has 84.3%,
  and 94.0% where it has 91.0%. Not adopted because:
  - it is one run with one set of random sizes;
  - best fit searches the whole map for every chunk: about 8 ms on the Mac at 2 TiB with the search by words
    (below), more on the CM5, for every chunk and not only on a full volume.
  To be decided with the bench-disk measurement.
- **The search for a chunk's run goes by words of the bitmap** (2026-12-13): a word wholly in use is stepped over,
  and a wholly free one while the run is still more than a word short. It finds the same run as before.
  Measured on the Mac (M5 Pro), one 1,024-block run on a 2 TiB volume that is full but for one place at its far
  end: 168 ms block by block, 8.3 ms by words. Not measured on the CM5.
- The cost: a commit touches the top and the bottom of the volume, so two map leaves where it could be one, and
  on a hard disk a longer seek. Not measured on a hard disk.

**The server sees no plaintext.** Names, hierarchy, types and labels are inside manifests encrypted by clients
(`key-management.md`). The format stores opaque identifiers, sizes in chunks, and ciphertext.

## 3. The root ring (as built)

The first eight blocks of a volume are root slots. Generation `g` is written to slot `g mod 8`. A slot counts only
if its magic, its position and its checksum are right, so a root torn by a loss of power is simply absent.

The baseline described two alternating superblocks. The ring is the same rule with eight slots: the newest root
never overwrites the one before it, and seven earlier states stay whole for a drive that loses its last writes.

**A root, format version 2** (magic `HPSF\0\0\0\x02`; a version 1 root is not a root to this engine, since
version 1 volumes were test volumes only). In order, little-endian:
- the magic, the generation, and the volume's size in blocks;
- the key tree's top pointer;
- the identity: the volume, the primary it mirrors (zero for a primary), and the generation it mirrors;
- the suite (ADR 0081; 1 is SHA-256, domain-separated);
- the allocation map's top pointer (none: no map, and a mount walks);
- the dead list's pointer, and whether it holds every run that waits;
- the sweep: the first map leaf not refreshed since a walk (section 8).

**Format version 3** (magic `HPSF\0\0\0\x03`, 2026-12-26, ADR 0079 amendment 2) adds the count of each
namespace's blocks, in bytes that version 2 left zero (`namespace-quota.md`, "As built"):
- at byte 171: whether the volume is counted, the newest snapshot's number, the generation counting began at,
  and the generation of the last restore (0: none since counting began);
- from byte 192: for each namespace 1 to 255, six bytes of blocks live, then six bytes of blocks only
  snapshots hold.

A version 2 root is still read, as a volume that is not counted. This engine writes version 3 only, so a
version 2 volume is version 3 from its first commit, and an older engine does not open it after that.
The limits are one record (`HPSFLIM1`) under a reserved raw key; the top 16 keys of the raw table are refused
to `put`, `get` and `delete`. The snapshot schedule the owner set is one more record (`HPSFSCH1`, key
`2^40 - 2`, 2026-12-27; no new format version). A snapshot's record carries the live numbers of the tree it names.

The root's own sum, over everything before it, fills its last 16 bytes.

## 4. Pointers and checksums (as built)

A pointer is two block numbers and a checksum: the block, its second copy (or none for a chunk), and the first 16
bytes of a SHA-256. A read takes the first copy; if it does not match, the second. If neither matches the read
fails with an integrity error.

**Domain separation (ADR 0081, suite 1; built 2026-12-12).** The sum is SHA-256 over one domain byte and then the
block, as RFC 9162 separates leaves from nodes:
- 0x00 for data (a raw block a client stored);
- 0x01 for metadata (tree nodes, records, extent lists, map and dead-list blocks);
- 0x02 for a root's own sum.

The copies say which: metadata is always stored twice and data once (principle 4), so a pointer with a second copy
names metadata. A data block can therefore never pass for metadata with the same sum, nor the other way.

## 5. Objects

An object is an opaque random UUID with generations. Each generation is immutable:

```
object record:  uuid, generation, manifest pointer, chunk pointers[], ciphertext Merkle root
manifest (encrypted by the client):  name, parent, content type, logical size, chunk descriptors, plaintext Merkle root
chunk:  ciphertext with its authentication tag, as the client sent it
```

The node checks at commit that the chunks present are the ones the record names, by their ciphertext hashes. It
cannot check plaintext and does not try.

## 5a. As built (second slice)

- The tree's key space is four tables by the key's top two bits: raw blocks, object records, snapshot records,
  staged chunks.
- A chunk is an **extent**: contiguous blocks written once, named by start, length and the SHA-256 of its contents.
- **Staging:** each chunk of an upload is written and recorded under (transfer, index); it is invisible as an
  object. Once any commit has made it durable, it survives a restart of the node, so an upload resumes after one.
- **Commit of an object:** every staged chunk must be present and hash to the value the client declares, or
  nothing changes. The record (stored twice) holds the id, the generation, the encrypted manifest, the chunk
  extents and the RFC 9162 Merkle root over the chunk hashes. An existing id gets its next generation.
- **Object ids are 40 bits chosen at random by the client**; a collision is detected before staging and answered by
  choosing another id.
- **Reading a chunk** checks its SHA-256 against the record; a mismatch is an error, never data.
- **Large objects.** A record holds up to 62 extents itself. A larger object's record (`HPSFREC2`) names up to 94
  extent lists instead: metadata blocks of 85 extents each, stored twice like every record. The survey and scrub
  walk them (scrub repairs a damaged copy), and replication compares records by their Merkle root, which commits
  to every chunk hash. A record is built in one pass in fixed memory; its Merkle root is accumulated as it goes.
- **Limits of this slice:** 7,990 chunks per object (about 31 GiB at 4 MiB a chunk; more needs a deeper extent
  tree); manifests up to 1,024 bytes; 64 snapshots.

## 6. Integrity

Two domains: the object's Merkle tree over its chunks (SHA-256, domain-separated as in RFC 9162), and the
volume's metadata tree whose top hash is in the root. A scrub reads every block a root names and compares; what
is stored twice is repaired from its good copy, what is stored once is reported.

As built (`hpsf::scrub`, `Fs::scrub`):
- **What it reads.** Every root in the ring, and through them every tree node, record, raw data block and chunk,
  each block once even when several roots share it. Snapshot trees are reached through their records.
- **Repair.** A damaged copy of a node or record is rewritten **in place** with the bytes its parent's sum names.
  That changes no state: the block holds what every root naming it already says. A loss of power during the
  write leaves that copy damaged and the other whole. A flush follows the last repair.
- **Report.** `ScrubReport` gives:
  - `checked`: blocks now good, including repaired ones;
  - `repaired`;
  - `lost`: a damaged data block or chunk, or a node or record with no good copy;
  - `first_lost`.
  Under a node with no good copy, nothing can be read, and nothing is counted.
  On a secondary, a lost chunk is copied again from the primary by a repair (section 10).
- **A read the device fails** is damage only when the device says the block cannot be read (`IoError::Device`).
  A device that did not answer (`IoError::Unavailable`: a timeout, bus errors after the driver's retries, a
  removed device) tells nothing about the block. The scrub then stops with that error and keeps its progress; run
  again, it reads the block anew. A repair stops with the error too, and copies nothing. So a bus glitch never
  starts a repair, and a driver must answer `Device` only when the medium is at fault (kernel requirements,
  section 2).
- **A plain read** (a key, a record, a tree node) answers the same way. Each copy is tried in turn: `Corrupt` only
  when no copy is good and every copy is known bad (the medium cannot read it, or it reads with the wrong sum);
  `Unavailable` when no copy is good and one did not answer. A survey (mount, or a reclaim's walk) that meets a
  tree that did not answer fails with `Unavailable` and starts again at the next run: it does not open an older
  root, since nothing is known to be damaged. (Before 2026-12-11 every failed plain read was `Corrupt`; HomePods'
  note on #1815.)
- **The allocation map** (format version 2). Scrub also checks each root's map and dead list, and repairs their
  copies. A block of either with no good copy is counted in `map_damaged`, not as lost data. Then every block the
  ring names must be in use in the store's map. One that is not is an engine fault, never a disk fault:
  - it is marked in use at once, and the next commit writes the corrected map;
  - it is counted in `map_missing`, with the first such block, for the owner to be told.

  Proposed product rule: a volume mounted from its map is not reported as verified until a scrub has run since.
- **In steps.** Like a survey, it keeps what it has checked in a bitmap the caller gives, and under the event loop
  it resumes where the device stopped it, mid-chunk included, since the hash state is kept.
  - Other operations may run between its steps.
  - A reclaim may not (`FsError::Busy`), because it would free blocks the scrub has yet to read.
  - A survey forced by an overflowed undo log restarts the scrub.
- **When.** How often to scrub, and what the owner is told about a loss, are product rules, not format rules.
  Neither is decided yet: no record covers them (ADR 0079 holds the format).

## 7. Commit (as built for the key tree; the same order holds for objects)

1. **Prepare.** New chunks and new metadata nodes are written to free blocks. Each changed node is written in two
   copies, bottom up, to the top of the tree. With a map kept, the map's changed leaves and the nodes above them
   are written too, and then the dead list (section 8), all in two copies.
2. **Persist.** The device is flushed.
3. **Publish.** The new root is written into the next slot of the ring.
4. **Persist.** The device is flushed again. Only now is the commit acknowledged.
5. **Retire.** Blocks that only older roots name stay untouched until those roots have left the ring. They are
   then freed from the ledger's dead list, or found by walking the ring, and discarded with TRIM some commits
   later, never at once.

If power is lost before step 4 completes, the volume holds either this commit or the previous one, whole.

### 7a. What a change writes, and changes held (2026-12-22)

A change to the tree writes its path: six nodes in two copies, twelve blocks, at once. A put of one block is
therefore 13 block writes, and the eleven nodes a later change under the same path replaces were written for
nothing. On the CM5's eMMC a block write takes about 4 ms (the kernel's `[P-stor-lat]`, 2026-12-21), so a
one-block put took 52 ms.

With `Fs::keep_changes` the store holds changes whose keys lie under one bottom node of the tree (128 keys)
and writes their path once. Since 2026-12-22 it holds changes under two bottom nodes at once, each with its
own path, because an object's commit in steps changes two in turn (below). A node's path is written:

- when a change under a third bottom node comes (the node changed longest ago is written), or the memory
  given is full (since 2026-12-23: the other node than the one this change is under, if it holds a quarter
  of the memory, since keys written in order have left it; otherwise the node with the most changes);
- before the tree is read as a whole (a listing, a range cleared, a snapshot, a replication pass);
- in every commit, before step 1's flush.

A read of one key sees a held change. The twelve blocks of a path are taken when the first change under its
node is held,
so a full volume says so at the change and a commit never asks for them. If an operation is undone
(`Fs::run`), the held changes are put back as they were. A survey of an open store keeps what held changes
name. Nothing on the device differs in form: a volume written with changes held is read by a store without.

No change writes more blocks than before: it writes at most one held path, where it wrote its own. An
operation that only read the tree as a whole, and a commit, may write the paths held (twelve blocks each,
two at most).

**Where blocks are taken, and what stays behind (2026-12-22).** Running the command core with changes held
showed that a small volume held fewer objects than before: 8,192 blocks, objects of one 64-block chunk,
reclaimed only when full, 89 objects with a path for every change and 69 with changes held. Holding was not
the cause. Two faults were, both older:

- **A key removed alone left its tree nodes behind, empty.** A range removal dropped a node left without an
  entry; the removal of one key wrote it. A transfer's keys have a bottom node and the node above it to
  themselves, so each transfer ever made kept four blocks for good: 40 objects stored and deleted left 178
  blocks in use that nothing named for a reader. Now a node left without an entry is not written and its
  parent names nothing there. No format change: a reader always took an absent entry for "no key here".
- **An object's record and its lists of chunks were taken where tree nodes are**, at the top of the volume.
  Nodes die at the next change and a record lives as long as its chunks, so after a reclaim a live pair of
  blocks stood every so many free ones (every 98 with a path for every change, every 52 with changes held),
  and no chunk longer than that fitted there again. Now the two copies of such a block are taken where
  chunks are, beside the chunks they name (`write_kept`), and are freed with them. Tree nodes, staged-chunk
  records, the build block of a commit in steps, snapshot records and map leaves are taken from the top as
  before.

With both, the same volume holds 113 objects, 114 with changes held; 124 fit if nothing else is written
(`hpsf/tests/space.rs`). The eight newest commits' paths stay in use by design (the ring names them).

Counted on a simulated disk (`hpsf/tests/writes.rs`), chunks staged the way the command core stages them (a
chunk of up to 16 blocks in one call, a larger one begun and filled in steps):

| | A path for every change | Changes held |
|---|---|---|
| 48 one-block puts under one node, and their commit | 625 writes | 73 |
| 1 MiB as 16 chunks of 64 kB, the object's commit, the commit | 549 writes | 315 |
| 16 MiB (4,096 blocks) in chunks of 64 kB | 8,591 | 4,979 |
| 16 MiB in chunks of 256 kB | 6,123 | 4,455 |
| 16 MiB in chunks of 4 MiB | 4,239 | 4,131 |

(Corrected 2026-12-22: the first figures for 1 MiB, 783 and 399, began each 64 kB chunk and filled it in a
second call, which the command core does only for chunks over 16 blocks.)

What is left with changes held, for 16 MiB in 64 kB chunks: 512 writes are the chunks' records (one for each
chunk, in two copies), 96 are paths while staging, and 274 are the object's commit (64 of them its build
block, written each step). That commit takes eight chunks a step and changes two bottom nodes each step, the
staged entries it removes and its build block. While one node was held it wrote both paths every step, 898
writes; with two held, and the step's removals held as changes like any other, it writes a path when the
memory is full. The whole upload is 22% over its data in 64 kB chunks, 9% in 256 kB, 1% in 4 MiB. Simulated;
the kernel's bench build has measured held changes on the CM5's eMMC for one-block puts only (HomePods,
2026-12-22: 48 puts and their commit in about 35 ms where they took 356).

## 8. Mount and recovery

1. Read every root slot; keep those that are whole.
2. **From the map** (format version 2, `hpsf::map`). If the newest root has a map, read it instead of the trees:
   - the leaves (32,768 bits each; one not stored is all free), with the map's own blocks and the dead list's;
   - the dead list, into the ledger, so the runs that waited are freed as before.

   The map at a commit holds every bit the in-memory map held when its leaves were written: everything any root
   in the ring names, every snapshot, every run not yet freed. It is published by the same root write as the
   tree, so no root names a map that was not whole.
   - **It stays a superset, never less.** A walk frees blocks without rewriting the leaves that hold them; those
     leaves are refreshed eight per commit afterwards. A mount from a map whose refresh had not finished keeps
     blocks that are free, and its next reclaim walks once to free them.
   - **When the mount walks instead:** the root has no map; a block of the map has no good copy (the map is
     derived state, so this costs time, never data); or it is a recovery mount (step 4).
3. **Otherwise, walk** every root's metadata tree (both copies available to every read). The volume's state is the
   newest root. If its tree cannot be read, mounting **fails with a damage report**; it does not fall back.
   - With the map, damage in the newest tree is found by the read that meets it, or by scrub (section 6), not at
     mount. The rule does not change: a read that meets damage fails, and nothing falls back silently.
4. Recovery is an explicit action: it always walks (an older root's map does not know what newer roots took), opens
   the newest root whose tree is whole, records which generation was lost, and raises an event the owner sees. Diagnostic evidence (the unreadable root and the failing blocks) is
   kept.
5. Incomplete transactions have no root and are ignored; their blocks are free.

## 9. Snapshots

As built: a snapshot record (stored twice) names the objects of a committed tree, with a lock time and an
encrypted label. The survey walks every snapshot's tree, so nothing it names is reused. Deleting a snapshot
before its lock is refused; the early removal path exists only for the protocol layer after the owner's signed
request and notice period (threat model E3). Restoring replaces the objects with the snapshot's, leaves no
staged chunk, and leaves the set of snapshots as it is.

- **A snapshot's tree holds the object table only** (since 2026-12-26). It is the committed tree with the
  tables of snapshots and of staged chunks cleared, two range removals.
  - Before, a snapshot's tree named every snapshot that existed when it was taken. Each snapshot so held the
    one before it, and removing a snapshot freed nothing while any later one lived. Under a daily schedule
    nothing deleted was ever free again. Test: `a_removed_snapshot_frees_its_blocks_while_a_later_one_lives`
    (574 blocks held where 137 are).
  - A chunk staged when the snapshot was taken was held for the length of the lock, although no one had
    committed it.
  - Nothing read either table from a snapshot's tree: a restore carries the current table of snapshots over,
    and the node keeps no upload across one.
  - A snapshot taken before this change keeps what it named until it is removed. No format change: the tree
    is the same form with fewer keys.

A snapshot is a root kept out of the ring's expiry, with an encrypted label. Creating one costs one metadata
update. Deleting one frees only what no other root names. A retention lock (a snapshot that cannot be deleted
before a date, even by an enrolled device) is the defence against a compromised client deleting history; its
exact rule is open.

## 10. The secondary volume (ADR 0077)

The USB secondary is a separate HPSF volume with its own identity and its own ring. Replication copies object
records, manifests and chunks (all ciphertext) and then publishes a root on the secondary that names the primary
generation it corresponds to. A replica counts only after it has been read back and verified.

As built (`hpsf::replica`, `replicate`):
- **Identity.** Every root carries the volume's 16-byte identity (random, chosen at format by the pool manager,
  `Fs::format_volume`). A secondary's roots also carry the primary's identity and the primary generation it
  mirrors. `replicate` refuses volumes that do not belong together (`Foreign`). It also refuses a secondary that
  mirrors a newer generation than the primary holds (`Stale`), for example a reformatted primary: it never steps
  a replica back.
- **What is copied.** The primary's last commit, never its uncommitted changes. An object is copied when the
  secondary's record differs in generation, Merkle root, chunks or manifest; the generation alone is not enough,
  because restoring a snapshot can reuse a generation number. Records keep the primary's generation.
- **Copy.** Chunks go into the secondary's staging table, read from the primary with their hashes checked. The
  secondary commits every 16 chunks. Staged chunks are invisible as objects, so each of those commits leaves the
  previous replica whole. A pass cut short resumes: a chunk already staged with the right hash is read back and
  not copied again; one that fails its read-back is copied again.
- **Publish.** One transaction: the new records, removals, the staging table emptied, the new `mirrors`; one commit.
- **Read back.** Each batch of chunks is read again from the secondary after the commit that made it durable;
  after the publishing commit, every record is read again and must equal the primary's, and the secondary must hold
  no other object. Only then does `replicate` return the report. The root's `mirrors` records what was published;
  the pool manager treats a replica as current only after `replicate` has returned.
- **Reconnection.** A scrub of the secondary (section 6), then a pass; a repair if the scrub reported a loss.
- **Repair** (`repair`, `Pass::repair`). A pass trusts the records the secondary holds: an object whose record
  equals the primary's is not read, so a chunk the secondary lost (bit rot, a sector it can no longer read) would
  stay lost. A repair is a pass that also reads back, on the secondary, every chunk of the objects it holds, 16
  blocks a step with the hash state kept. A chunk that fails its hash, or that the drive cannot read, makes its
  object damaged: the whole object is copied again from the primary and published like a changed one, its record
  the same, its chunks on fresh blocks. A reclaim frees the damaged blocks once no root names them. As in a scrub,
  a block the drive cannot read is damage, not an error.
  - At most 16 objects (`REPAIR_MAX`) per repair, because the publish must know them; `unrepaired` counts the
    rest, and the next repair takes them.
  - A loss of power during a repair leaves the damaged replica or the repaired one, with the same records and
    `mirrors` either way; a repair run again ends whole.
  - Not repaired: damage to an older version that only a snapshot holds on the secondary.
- **Recovery** (`restore`). The same pass the other way round, onto a replacement primary formatted with the lost
  primary's identity. The replacement must hold nothing yet (`Exists` otherwise); clients wait until it returns.
  Cut short, it resumes: the primary shows no object until the publishing commit, then all of them. Its
  generation becomes at least the replica's `mirrors`, so the pair replicates again without a `Stale` refusal.
  What the primary committed after the last pass is lost; its snapshots and their locks come back.
- **Snapshots.** A snapshot is (re)built on the secondary when its record there (generation, lock, label) differs
  or is missing; one the primary no longer has is removed. Its tree is a difference from the secondary's copy of
  the snapshot numbered just below it (the current objects, for the lowest). Its records are reused where the
  secondary holds an identical one (the current objects, or that previous snapshot); only other versions are
  copied. Everything is published by the same single commit, and each snapshot built is read back object by
  object.
- **A pass in bounded steps** (`hpsf::replica::Pass`). The copy, the publish and the read-back are one state
  machine that the caller keeps (about 3 KiB). Each step runs on one volume only, inside that volume's `Fs::run`, so the event loop
  drives it like any operation:
  - a source step only reads: a record, an extent, up to 16 chunk blocks into the caller's buffer, or up to 8 chunk
    hashes;
  - a destination step writes from what the source step read (the stepped upload, section 11a; a record build step,
    as in the stepped commit), or reads back;
  - the pass changes only when a step completes, so an undone step runs again unchanged.

  **Pin.** The first step pins the source's last commit. A reclaim marks the pinned tree as it marks the ring's
  roots, so clients may commit, delete and reuse space on the primary while the pass runs (`Pass::release` unpins).

  **Read-back reads the medium.** After each landing commit, the destination drops its cache (`BlockDev::forget`).
  The chunks are then read again from the device, not from the cache that wrote them.

  **Publish is still one transaction.** Its steps fill the destination's working tree in order, and only the last
  step commits:
  - each copied record is built from the staged chunks, 8 hashes from the source per step, keeping the source's
    generation;
  - objects the source lacks are removed, one per step;
  - each snapshot to build gets its tree object by object: from the copy of the snapshot below, or from the current
    objects with the snapshot and staging tables cleared (one range removal each);
  - the last step empties the staging table, records `mirrors` (or the generation floor) and commits.

  A loss of power during a publish leaves the previous replica. Out of space, the destination drops the transaction,
  reclaims, and publishes again once.

  **Read-back of the records** follows the publishing commit, from the medium (the cache is dropped again), one
  object per step pair: every source object must be held identically by the destination and every destination
  object by the source; then each snapshot record must match, and each snapshot built this pass is compared object
  by object, both ways. Any difference fails the pass with `Corrupt`. `replicate` and `restore` run the same steps
  on volumes that answer at once: there is no synchronous part left.

  Measured (`tests/replica_loop.rs`, ignored test `measure_the_cache_a_pass_needs`; 44 chunks including a 4 MiB one
  and a snapshot's older version, copied, published and read back): **a 32-entry queue and 24 cache blocks** on each volume,
  inside K11's 32-block cache. A repair of the same replica, with damage in the 4 MiB chunk and a small one, needs
  the same (`measure_the_cache_a_repair_needs`).
- **Not yet:**
  - a chunk shared by two versions of an object is copied once per version;
  - repairing an older version that only a snapshot holds on the secondary;
  - the pool manager itself (discovery, health, safe detach).

## 11. What the format does not hide

Volume usage; the number of objects per namespace; object sizes to the chunk; which objects change and when.
These are stated in the product (ADR 0076). Global deduplication across namespaces is off because equality of
ciphertext or of chunk hashes would reveal shared content.

## 11a. Execution model

On the node the engine is sans-IO like HSP's core: block reads and writes are requests it returns and completions
it is given, never calls it makes. Built (`hpsf::sansio`), with no change to any on-disk rule:

- **An operation that fails is undone** (`Fs::run`, 2026-12-13), not only one that waits for the device. Before,
  an operation that found the volume full half-way left its half in memory and the next commit wrote it. The one
  failure kept is one after a commit inside the operation: what is on the device stands.
- The engine runs on `CacheDev`, a block cache and a request queue in memory the caller gives (nothing allocated).
  A write goes into the cache and onto the queue; a flush is a barrier on the queue.
- A read that misses the cache records the block and answers `Pending`. `Fs::run` then undoes the whole operation
  (tree, dirty set, blocks taken from the allocator through an undo log, queued writes, cache slots it wrote) and
  returns `Pending`; the event loop completes the queue in order, reads the missing blocks, and runs the
  operation again. A missing block the device fails to read is reported with `CacheDev::fail`, and the next read
  of it answers what the device said in place of `Pending`. `Device` is answered until the block is written,
  read or forgotten, so every run of the operation sees the same damage. `Unavailable` is answered once, so a
  later run asks the device again. An operation is therefore all or nothing in memory as well as on disk. If the undo log
  overflows, the allocator is rebuilt by a survey before the next operation, which must find the same commit or
  the engine reports damage.
- **Read-ahead (2026-12-12).** Where an operation will read blocks that do not depend on one another, it hints them
  first (`BlockDev::want`). `CacheDev` puts them on the missing list next to the block the operation stops at, at
  most 16, so one round of the event loop brings them all. A hint reads nothing and changes nothing; a plain
  device ignores it.
  - **Where:** the blocks of a chunk read in steps (`Fs::read_chunk_blocks`); the records under a tree's bottom
    node, which a walk reads one per object; and the path down to where a walk stopped.
  - **Measured** (`tests/sansio.rs`; 1,500 objects; 32 slots): rounds without and with hints:
    - a walking mount: 1,609 and 262;
    - a walking reclaim: 1,602 and 255;
    - a 4 MiB chunk read in steps of 16 blocks: 1,088 and 128.

    The device's writes are the same either way.
  - **Scrub (2026-12-13).** A scrub hints the blocks of the chunk it is hashing, both copies of a block stored
    twice, the next records under a bottom node, and the first block of each small chunk those records name
    (`BlockDev::peek` reads a record already in the cache). Run again after a wait, it reads one copy of each node
    on its path and does not check both again. A hint for a block already in the cache marks it as used, so the
    blocks a round brings do not push out the path.
    - **Measured** (`tests/sansio.rs`; 600 one-block objects and three 4 MiB chunks, one damaged; 32 slots):
      5,049 rounds without hints, 589 with. The report, the blocks seen and the device's writes are the same.
  - **Replication (2026-12-13).** A pass hints the blocks of each step of a chunk it copies, reads back or
    checks on the secondary.
    - **Measured** (`tests/replica_loop.rs`; 42 objects, one 4 MiB chunk, a snapshot; 32 slots and a queue of 32
      on each volume), rounds of both event loops without and with hints: a pass 4,050 and 1,868; a repair 3,978
      and 1,030. Both volumes hold the same blocks either way.
    - Most of the rounds left are on the secondary, which writes. They are not reads that hints can join.
- The flush that confirms a commit carries its generation; `CacheDev::durable` advances only when the event loop
  reports that flush done. A commit is acknowledged to a client at that point, not when `commit` returns (ADR 0082).
- **Surveys resume.** The survey that opens a store (`Fs::attach`, the event-loop form of `mount`) and the one a
  reclaim makes only read. What they have marked stays marked, and a subtree already walked is not walked again.
  So when one needs a block the device does not have, it stops there and carries on at the next run. It does not
  start over. Nothing else runs until it is done. A reclaim's commit stands: only its survey waits.
- **The cache holds what one operation reads, not the trees.** A block the operation wrote may be evicted while
  the queue still holds it, and a read of it is answered from the queue. Such a block is evicted first, so an
  operation's writes do not push out the blocks the event loop just read in for it. Before this rule, an operation
  that wrote many blocks before reading them could miss the same blocks on every run. What the cache must hold is the path being
  walked plus the blocks one operation reads, independent of the volume's size:
  - 32 blocks (128 KiB) complete every operation of the test scripts;
  - 24 do not.
  - A store with 3,302 blocks in use (three snapshots) is surveyed twice through those 32 blocks, with about
    one miss per tree node.
- **An object commit is bounded: it runs in steps.** An operation's reads must fit the cache and its writes the
  request queue, since the queue drains only between runs. Committing an object in one operation grew with its
  size (about 13 queued writes and one cache block per chunk: 1,024 queue entries for 62 chunks). So the commit runs
  in steps (`Fs::commit_object_step`), one operation each:
  - each step takes up to 8 staged chunks, checks them against the declared hashes, writes their extents into the
    extent lists of a **build block** kept under the transfer (chunk index 65,535, never a chunk's), and removes
    their staged entries with one range removal (`tree::clear_range`, which writes each changed node once);
  - the build block keeps the chunk count, the chunks done, the Merkle stack (at most 16 entries) and the lists, in
    the same place as a large record, so the survey and scrub walk it like one and keep its chunks;
  - the last step writes the record (inline when it has at most 62 chunks), sets the object and drops the build.

  Measured (`tests/big.rs`, ignored test `measure_the_cache_a_commit_needs`; the smallest queue, then the
  smallest cache, every step completes with):

  | Chunks | Queue entries | Cache blocks |
  |---|---|---|
  | 1 | 32 | 12 |
  | 8 | 32 | 16 |
  | 62 | 32 | 20 |
  | 200 | 32 | 20 |

  The figures no longer grow with the object. A build that was committed survives a restart and goes on; a
  different chunk count while it is under way is refused; `abandon_transfer` drops it. `commit_object` runs the
  steps to the end, so the direct engine and the crash harness use the same path.
- **Staging a chunk is bounded too: it runs in steps.** `stage_chunk` writes a whole chunk in one operation (a 4 MiB
  chunk is 1,024 queued writes), so under the event loop an upload uses `Fs::stage_begin` and `Fs::stage_part`:
  - `stage_begin` reserves the chunk's contiguous blocks and records a **partial descriptor** (`HPSFSTP1`: the
    extent, no hash) under the chunk's key, so the survey, a reclaim and a scrub keep its blocks;
  - each `stage_part` writes up to 16 blocks after those already written and carries the SHA-256 state forward in
    the caller's `Upload` handle (no metadata changes); the handle changes only when the step completes, so a step
    undone by a miss runs again unchanged;
  - the last part writes the staged descriptor (`HPSFSTG1`, with the hash), as `stage_chunk` does;
  - each step first checks that the tree still names the handle's extent: a handle whose upload was begun again
    (`Mismatch`) or abandoned (`Missing`) writes nothing.

  Until the last part the chunk is not staged (`staged` answers none, a commit finds it missing). The hash state is
  only in memory: an upload a restart cut short starts over (at most one chunk, 4 MiB), and the blocks the old
  reservation held are freed once no root names them. A scrub accounts for a partial chunk's blocks without checking
  them (there is no hash yet).

  Measured (`tests/upload.rs`, ignored test `measure_the_cache_an_upload_needs`; two chunks uploaded and committed,
  one step per operation):

  | Chunk | Queue entries | Cache blocks |
  |---|---|---|
  | 1 block | 28 | 12 |
  | 16 blocks | 32 | 12 |
  | 1,024 blocks (4 MiB) | 32 | 12 |

  So every operation of an upload and a commit, at any size, completes with a 32-entry queue and 20 cache blocks.
  Writing the data from the receive buffer outside the queue would save the copy into the queue; it is an
  optimisation now, not a bound.

## 11b. A block the device does not answer for (2026-12-22)

The cache answers `Unavailable` for a block the event loop could not read, and the engine reads the block's
second copy. Until 2026-12-22 the cache gave that answer once. An operation that read the same block again
later (a change reads its path, then each node again to copy it) was then told to wait for the first copy;
the event loop asked the device, the device stayed away, and the operation was run without end. The answer
now holds for every read of the operation that first got it and is forgotten when the next operation starts,
so a later run asks the device again. `hpsf/tests/sansio.rs` has the case; it fails on the cache as it was,
with or without changes held.

## 12. Open

- How often to scrub, and how the owner is told of a loss (section 6).
- The on-disk form of the allocation state at scale. Mount and every reclaim rebuild a bitmap by walking every
  tree in the ring: about one block read per object. Measured in `allocation-at-scale.md`: a 2 TiB photo library
  (about 700,000 objects) costs about 720,000 reads per mount and per reclaim, an hour or more on a USB hard disk.
  The options are set out there. The incremental reclaim (engine only) is built: `hpsf::ledger`. A reclaim then
  costs what changed, measured at 131 reads against 67,027 on a 64,000-object volume. Mount still walks; a
  persistent, verified map changes that: approved by the operator on 2026-12-12 (ADR 0079 amendment 1, with
  ADR 0081's hashing as one format break) and built (`hpsf::map`, format version 2). A mount of a
  64,000-object volume reads 146 blocks against 66,964 for the walk. Design and results:
  `persistent-allocation-map.md`.
- Partitioning: GPT for volumes of 2 TiB and above; the kernel's guard accepts only MBR today.
- The retention-lock rule; compaction of sparse tree nodes; the size of the root ring on a volume with snapshots.
