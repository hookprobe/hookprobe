<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# A persistent allocation map: proposal for decision (2026-12-11)

Status: **approved by the operator on 2026-12-12, both questions** (ADR 0079 amendment 1), and **built** (format
version 2, `os/conductor/hpsf/src/map.rs`; see "As built" at the end). Was: proposal; the operator decided. The measurements behind it are in `allocation-at-scale.md`, which calls this "option 2".

## The decision asked for

1. **Should a volume keep its allocation map on disk, named and summed from the root?**
   - The spec's rule (section 2) is that the allocation state is "derived from the roots, never trusted on its
     own". This proposal changes that rule: mount would trust the map, and scrub would check it.
2. **If yes, should this format change land together with the ADR 0081 hashing change?** That change already
   breaks the format before any volume is kept (spec section 4), so both could ship as one break.

**Recommendation: yes to both.** The reasons are under "Why now" below.

## The problem it solves

Since #2304 a reclaim costs what changed, but **mount still reads every tree in the ring.** On a 2 TiB photo
library (about 700,000 one-chunk objects) that is about 720,000 random reads:

| Device | Random 4 KiB reads per second (estimate) | Mount today |
|---|---:|---:|
| NVMe, queue depth 1 | about 10,000 | a little over a minute |
| USB hard disk | 100 to 200 | one to two hours |

Mount happens at every boot, and every time the USB secondary is attached (ADR 0077). Under the operator's
storage direction (NVMe primary, USB secondary, 2026-12-08), the secondary is very likely a hard disk. So every
attach would mean an hour or more of reads before replication could write anything.

## The design

### What is on disk

- **Map leaves.** A leaf is one block holding 32,768 bits, one per block of the volume, so one leaf covers
  128 MiB. A 2 TiB volume needs 16,384 leaves.
  - A leaf whose blocks are all free is not stored: its pointer is `NONE`. A volume that is mostly empty has a
    small map.
- **Map nodes.** These hold leaf pointers in the format's existing 32-byte form: two copies and a sum. That gives
  128 per node, so 2 TiB is two levels (128 nodes and one top).
- **Like all metadata,** leaves and nodes are stored twice, and each is checked against the sum held by its parent.
- **Dead list.** The ledger's waiting runs (start, length, generation) in one or more blocks, stored twice. It has
  a flag for "incomplete" (the ledger was off or had overflowed).
- **Root.** The root gains the map's top pointer, the dead list's pointer and that flag. The root block has room:
  96 of its 4,080 bytes are used today. The magic moves to version 2.

### What the map at generation `g` says

**The map at `g` is exactly the engine's in-memory bitmap at commit `g`, minus the map's own nodes and leaves at
`g`.**
- It is written within commit `g`: the dirty leaves and their path are written copy-on-write, before the flush
  that comes before the root (spec section 7, step 1). So it is published by the same atomic root write as the
  tree. It cannot disagree with its own root after a power cut, because no root names a half-written map.
- **The map leaves out its own blocks.** Writing a leaf takes blocks, which changes bits, which would dirty more
  leaves. Leaving the map's own blocks out avoids that loop. A mount marks them as it reads them, so after mount
  the bitmap is again exactly what it was at commit `g`.
- **The in-memory bitmap already holds everything that must survive:**
  - every block any root in the ring names, the map trees of older roots included (they are ordinary metadata to
    those roots);
  - every block a snapshot names;
  - every dead run the ledger has not yet released.

  So the map is the same superset of "in use" that the engine already trusts in memory, and no more.

### Mount

1. Read the ring and pick the newest root, as today.
2. Read its map: about 16,500 reads for a full 2 TiB volume, fewer for a sparse one. Mark the map's own blocks.
3. Load the dead list into the ledger. The ledger is then on and caught up: it missed nothing.
4. **The trees are not walked.**

| Volume | Mount reads today | Mount reads with the map |
|---|---:|---:|
| 2 TiB photo library, 700,000 objects | about 720,000 | about 16,500 |
| Same library on a USB hard disk | one to two hours | about 1.5 to 3 minutes at queue depth 1 |

Copy-on-write scatters the leaves over time, so these reads count as random. Queued reads (the kernel queue holds
32) would shorten the hard-disk time. That is not counted above.

**When mount still walks:**
- **The root has no map:** a volume formatted before this change, or one whose map was left out after a fallback.
  The walk builds the bitmap, and the next commit writes the whole map.
- **No good copy of a map block.** The map is derived state, so a damaged map is never a reason to refuse a mount.
  The walk is only slower.
- **A recovery mount** (spec section 8, step 4). The map of an older root does not know what newer roots took.
  Trusting it would overwrite the newer, damaged trees that recovery keeps as evidence.
- **The dead list is flagged incomplete.** The map is still used; the ledger starts off, and the next reclaim
  walks, as it does today.

### Commit cost

Each commit also writes its dirty leaves and their path, two copies each:
- **An upload.** The allocator hands out blocks in order, so an upload dirties one or two leaves: about 6 to 10
  more block writes per commit, plus the dead list's block when it changed.
- **A reclaim that freed runs** across the volume dirties one leaf per 128 MiB region touched. After a full walk,
  that can be every leaf (32,768 writes for a full 2 TiB). That happens only after a walk, which is itself rarer
  than ever since the ledger.

On NVMe this is small. On a USB hard disk, about 10 random writes adds about 0.1 s per commit. A replication pass
commits once per batch, so that is acceptable. It should still be measured on the bench disk before release.

**Memory:** unchanged. The 64 MiB bitmap per 2 TiB volume stays, plus a 2 KiB record of which leaves are dirty.

## The risk, and how it is held

**The risk is a wrong map.** Today a bug in the bitmap lasts until the next walk, which a reclaim often does. With
a persistent map, a missing bit lasts across reboots. The engine would then reuse a block a root still names. That
is silent loss of committed data, which is the one thing HPSF must never do.

What holds it:
1. **The invariant is tested, not assumed.** At every mount in every test, the map must hold every block a full
   walk of the ring marks. After the ledger releases what has died, the two must be equal. This is the same oracle
   the ledger used: it found three real bugs before #2304 merged.
2. **The crash harness at every cut.** For every short sequence and every write it cuts after (93,695 disk images
   today), the mounted map must pass that check. The harness then must reach the same state as with a walk.
3. **The event loop.** With the map on, the 40 sans-IO scripts must give the device the same writes as the direct
   engine.
4. **Scrub compares.**
   - A scrub already reads every block every root names. It would also check each one against the map.
   - A block that is named but marked free is marked used at once. The owner sees an event that names it as an
     engine fault.
   - No data is lost in that case unless the block was already reused. The event says whether it was.
5. **Damage is detected, not trusted.** A torn or damaged map block fails its sum and mount walks. A map that is
   whole but wrong is the case points 1 to 4 exist for.

**What changes for the owner:**
- **Damage in the newest tree is found later.** Today mount reads every tree, so it finds damage before the volume
  opens. With the map, damage is found by the read that meets it, or by the next scrub.
- **Rule 6 still holds.** A damaged newer state is never replaced silently by an older one. A read that meets
  damage fails; it never falls back. Only detection moves.
- **This makes the scrub schedule matter more.** That schedule is still open (spec section 12). The proposal is
  that a volume mounted from its map is not reported as "verified" until a scrub has run since it was attached.

## Why now

- **No volume is kept yet.** A format change now costs nothing. Once owners have data, it needs a migration
  (reading every tree once to build the first map), and an engine that reads both formats.
- **The format breaks once anyway,** for ADR 0081's domain-separated hashing (spec section 4). Two breaks cost more
  than one.
- **The ledger made it a small step.** The dead list it keeps is the part of the state that a map alone would not
  carry. Without the ledger, a mounted map would leak every block that died before the reboot, until the next walk.

## What it does not do

- It does not shrink the memory: still 64 MiB per 2 TiB volume. A map of runs, or a bitmap paged from disk, is a
  further step, and only worth it if the CM5's memory budget asks for it.
- It does not make the walk go away. The walk stays the fallback and the oracle.
- It does not change snapshots, replication or the object layer.

## Alternatives considered

- **Keep walking, but faster:**
  - The walk issues one read at a time. Queued reads with sorted addresses would help NVMe a lot, and a hard disk
    perhaps two or three times. An hour would still be tens of minutes.
  - This is engine-only, and worth doing whatever is decided, since the walk stays.
- **Open for reading at once, walk in the background:**
  - The tree is checked per read, so reads need no map. Only allocation does.
  - This hides mount time for the primary. It does not help the secondary, whose whole purpose on attach is to be
    written.
  - Also engine-only, and also worth doing.
- **A journal of takes per commit, with the map written only now and then:**
  - It writes less per commit, but has a harder recovery rule. A dead run released after the last checkpoint and
    taken again before the crash would be released a second time. That is the double free the ledger's oracle
    found.
  - Writing the map in every commit avoids that class of bug entirely, for about 10 writes.
- **Smaller records (option 3 in `allocation-at-scale.md`):** a smaller gain (3 records per block at the largest manifest, more with smaller ones), and a larger
  change to the format.

## If approved: the steps

1. **Amend ADR 0079 and spec sections 2, 3, 8 and 12:**
   - the root, version 2;
   - the map and dead list;
   - the mount rule;
   - the changed principle in section 2.

   This lands with the ADR 0081 hash change, as one format break.
2. **Build the engine part:**
   - dirty leaves;
   - writing the map within the commit;
   - mount from the map;
   - the fallbacks;
   - the dead list in and out.
3. **Tests:**
   - the oracle at every mount;
   - the crash harness with the map;
   - sans-IO equality;
   - scrub's comparison, including a map broken on purpose;
   - `tests/scale.rs` measuring mount reads.
4. **Measure on the bench hard disk:**
   - commit cost;
   - attach time with a 700,000-object library.
5. **HomePods:**
   - storsvc keeps its memory sizes, so nothing changes in its interface;
   - the kernel's queue and cache bounds (spec 11a) are checked again with the map's writes.

## As built (2026-12-12)

Steps 1 to 3 are done; steps 4 and 5 are open.

**What differs from the proposal:**
- **The dead list is a node of up to 128 blocks** (26,112 runs), not one block: on a busy volume more than one
  block's worth of runs waits at once, and a ledger that could not write them all would walk at every mount.
- **The root carries a `sweep` position.** A walk frees blocks without dirtying their leaves, so the map on disk
  stays a superset; the leaves are then refreshed eight per commit. A mount from a root whose refresh had not
  finished walks once at its next reclaim, so nothing stays kept that a walk frees.
- **Ledger events carry the operation that made them.** Under the event loop, a commit settles events before
  writes that may wait; an undo must then drop only its own operation's events. Found by the sans-IO equality test.

**Results (`os/conductor/hpsf`):**

| Test | Result |
|---|---|
| `tests/map.rs`, the oracle | 24 mounts on a 2-level map, each compared with a fresh walk: 23 from the map, 23 ledgers resumed, never a block a root names held free; after the sweep and one reclaim, nothing kept that the walk frees |
| `tests/map.rs`, damage | a map block with no good copy: the mount walks; a recovery mount always walks |
| `tests/map.rs`, scrub | a map whose sums agree but that misses a block a tree names (an engine fault made by hand): scrub reports it in `map_missing` and marks it in use |
| `tests/crash.rs` | the harness with the map and ledger on a full ring: 3,231 cuts, 112,179 disks, every map mount checked against the walk |
| `tests/sansio.rs` | 40 scripts with map and ledger: the device sees exactly the direct engine's writes, 5,164 undone runs, the ledger on at the end of all 40 |
| `tests/format.rs` | the three hash domains differ; a version 1 root is not a root |

**Measured** (`tests/scale.rs`, ignored; 2 TiB sparse device; one-chunk objects; Mac M5 Pro, release build):

| Objects | Mount by walk: reads, ms | Mount from the map: reads, ms | Writes per round, without / with the map |
|---|---|---|---|
| 1,000 | 1,286, 9 | 140, 1 | 78 / 90 |
| 16,000 | 17,347, 121 | 141, 1 | 78 / 90 |
| 64,000 | 66,964, 491 | 146, 1 | 78 / 94 |

A round is one upload, one delete, a commit and a reclaim. The map costs about 12 to 16 writes per round (two
copies of a leaf and its parents, and the dead list); the mount stops growing with the volume.

**Memory the caller gives** (`Fs::keep_map`): `map::words(blocks)` words for the dirty bits (4 KiB for 2 TiB) and
`map::buffers(blocks)` blocks (3 for 2 TiB). Without the call, commits write no map and a mount walks, as before.
