# The allocation state at scale: measured (2026-12-11)

Spec section 12 lists "the allocation state at scale" as open. Mount and every reclaim rebuild the map of blocks in
use by walking every tree the ring's roots name. This note measures that walk and sets out what would change it.
**One of the two changes is a format change, so it waits for a decision** (ADR 0079 holds the format). The other
changes only the engine.

**Update, same day: option 1 is built** (`hpsf::ledger`; section "Option 1 as built" below). With it, a reclaim on a
64,000-object volume reads a median of 131 blocks for a round of one upload, one delete and a commit, against
67,027 for the walk. Mount still walks; that is option 2's part.

## What was measured

`os/conductor/hpsf/tests/scale.rs` (ignored test `measure_the_walk_against_the_number_of_objects_and_chunks`).
- **Device:** it says it holds 2 TiB (2^29 blocks of 4 KiB). It keeps only what was written, and equal contents
  share memory, so the volume's metadata is real while chunk contents cost nothing.
- **Volumes:** many one-chunk objects (the shape of a photo library), and a few objects of thousands of chunks (the
  shape of videos and disk images). They are built the way clients would: commits, and a reclaim every 256 objects.
- **Measured on each volume:**
  - the blocks a mount reads;
  - the blocks a reclaim reads after one small change;
  - the time of each, on the Mac with the disk in memory (so CPU only, no device time).

| Objects | Chunks each | Mount: blocks read | Mount: ms | Reclaim: blocks read | Reclaim: ms |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 1 | 1,118 | 8 | 1,131 | 8 |
| 4,000 | 1 | 4,406 | 31 | 4,380 | 31 |
| 16,000 | 1 | 17,252 | 124 | 17,132 | 124 |
| 64,000 | 1 | 65,959 | 482 | 65,846 | 478 |
| 16 | 1,000 | 253 | 5 | 266 | 2 |
| 64 | 1,000 | 925 | 6 | 938 | 7 |
| 16 | 4,000 | 829 | 6 | 842 | 6 |

What the table shows:
- **About one block read per object.** One copy of each record, plus the tree nodes above the records. The chunks
  themselves are not read: an extent is marked as a run.
- **Large objects are cheap.** An extent list holds 85 extents, so 64,000 chunks in 64 objects cost 925 reads.
- **A reclaim costs what a mount costs, every time.** It rebuilds the whole map even after a one-block change.
- **The map itself is one bit per block:** 64 MiB of memory for a 2 TiB volume, for each volume mounted (a primary
  and its secondary: twice).

## What that means for a 2 TiB NAS

Block counts follow from the table; device times are estimates, stated as such.

| Library | Objects | Reads per mount, and per reclaim |
|---|---:|---:|
| Photos of about 3 MB, one chunk each | about 700,000 | about 720,000 |
| Videos and images in 4 MiB chunks | a few thousand, 512,000 chunks | about 10,000 |

- **The engine walks one block at a time.** At roughly 10,000 random 4 KiB reads a second (an NVMe drive at queue
  depth 1), 720,000 reads take a little over a minute. On a USB hard disk, at roughly 100 to 200 random reads a
  second, they take one to two hours.
- **A reclaim runs whenever space is needed back:** after uploads, when staging fills the volume, and in every
  replication pass that runs short of space. So for a photo library on a hard disk, reclaim as built is not
  usable, and attaching the secondary (a mount) takes an hour.
- **For large files it is fine at any size here.**

## What would change it

1. **An incremental reclaim from dead lists (engine only; no format change).** The engine knows, at each change,
   which blocks it stops naming:
   - the old nodes of a tree path it rewrites;
   - a record it replaces or removes, and that record's extents and extent lists.

   It notes them in memory, with the generation of the commit that stopped naming them. A block is dead once no
   root in the ring names it, so a reclaim frees the blocks whose last naming root has left the ring. That costs
   what changed since the last reclaim, not the size of the volume.
   - **Why comparing two roots' trees is not enough.** Two things defeat it:
     - A transaction can write a node and replace it before it commits. No root ever names that node, so no
       comparison of roots finds it, and it would leak. The full walk frees it today.
     - A snapshot shares subtrees and records with the current tree by pointer, so one block can be reached by
       several paths, and a skipped subtree says nothing about a block reached another way.
   - **Snapshots.** Before a block of the current tree is noted dead, it is looked up at the same position in each
     snapshot tree (at most 64, one path each). A block a snapshot still names is not dead; it dies with the
     snapshot, whose tree is walked once when the snapshot is deleted.
   - **What still takes a full walk:**
     - the mount (the dead lists live in memory);
     - a reclaim after an undo that could not be exact;
     - a reclaim while a replication pass holds a pin, since the pinned tree may be older than the ring;
     - a reclaim after the dead lists overflow their memory.

     The full walk stays the fallback, and it is the test oracle. In every test, including every state the crash
     harness reaches, the map after an incremental reclaim must equal the map a full walk builds.
2. **A persistent allocation map (a format change: needs ADR 0079 amended, so it waits for the operator).**
   - **The idea:** the map is written to the volume, checkpointed at a commit, and named and summed from the root.
     A mount reads the map instead of walking the trees: for 2 TiB, 16,384 blocks read in order, against 720,000
     at random. Changes after the checkpoint are carried by option 1's dead lists, so option 2 builds on it.
   - **Why it must be verified:** the map is then something the volume trusts that the trees do not prove. A
     damaged or stale map would free blocks still in use. So it must be checked: by its sum from the root, and by
     a full walk at a scrub, which compares the map with the trees.
   - **What it does not change:** the map still costs 64 MiB of memory per 2 TiB volume. Making that smaller (a map
     of runs, or one paged from disk) is a further step.
3. **Smaller records (a format change, smaller gain).** A one-chunk object's record holds its manifest (up to
   1 KiB) and takes a whole block, stored twice. Packing several small records into one block would divide the walk
   by the number per block: a one-chunk record is 112 bytes plus its manifest, so 3 per block at the largest
   manifest (1 KiB), more with smaller ones. It is a smaller gain than option 2 and a larger change
   to the format.

## Option 1 as built (2026-12-11)

`os/conductor/hpsf/src/ledger.rs`, enabled by `Fs::keep_ledger(events, dead, scratch)`. The memory is the caller's.
Without it the engine behaves as before.

- **Counts, not lookups.** The design above checked each dead block against every snapshot. As built, the ledger
  counts instead. Every run of blocks a change links into the working tree, unlinks from it, or takes from the
  allocator is an event:
  - tree nodes on a rewritten path;
  - a value set or removed, with everything it names, exactly as the full walk marks it;
  - whole subtrees a range removal drops.

  At a commit the events are summed per run. A run the transaction took starts at 0; any other run starts at 1,
  since the last commit named it. A run that ends at 0 is dead:
  - one the transaction took was never named by a root, and is free at the next reclaim;
  - one the last commit named is free once every root older than that commit has left the ring.

  Counting is what makes ownership moves right. A staged chunk that becomes an object's is unlinked by the staging
  table and linked by the record within one commit, so it stays at 1.
- **What turns it off until the next walk**, so the next reclaim walks (the walk is always correct, and the ledger
  only makes it rarer):
  - any snapshot on the volume (a count above 1);
  - a change to a tree other than the working one (a replication pass writing its own tree);
  - a restore;
  - a dropped transaction, or a change that failed half way;
  - a full buffer;
  - a value with more than 8 extent lists (an object of more than 680 chunks, about 2.7 GB in 4 MiB chunks);
  - a range removal that would read more than 16 blocks to name what it drops.
- **What still walks:**
  - mount;
  - the first reclaim after the ledger is given (it turns it on);
  - one catch-up walk once the ring has moved past the point the ledger came on, which frees what died before it
    came on;
  - a reclaim while a replication pass holds a pin;
  - a reclaim after an undo that could not be exact, including one that had already given blocks back.
- **Undo under the event loop.** Settling moves no event, so an operation that `Fs::run` undoes puts the ledger's
  counters back. A full buffer is first folded: each run's events from the running operation are summed. Nothing is
  judged dead in a fold, since a run unlinked may be linked again before the commit.
- **After a walk**, a dead run leaves the list unless the walk kept all its blocks. Without this, a block the walk
  freed could be freed again from the list after it was taken again. The oracle found exactly that before the rule
  was added.

### Tests

- `tests/ledger.rs`, the oracle:
  - 400 rounds of random changes on 8,192 blocks: raw blocks, small and large objects with extent lists, deletes,
    abandoned transfers. After every reclaim, a fresh mount of the same device (the full walk) is the truth.
  - The store never hands out a block the walk keeps.
  - Once the ring has moved past every death, it keeps nothing the walk frees.
  - 194 of 200 reclaims freed without walking.
  - Two more tests: snapshots, and a ledger too small (falls back to the walk, still safe).
- `tests/sansio.rs`: with a ledger on both sides, the 40 event-loop scripts give the device exactly the writes and
  flushes of the direct engine. That is through 4,121 undone runs, with the ledger on at the end of all 40.
- `tests/crash.rs`: the crash harness again with the ledger, on a store whose ring is full. It covers 93,695 disk
  images, each mounted at the right generation with the right keys.

### Measured

`tests/scale.rs`, ignored test `measure_the_ledger_against_the_walk`. Each round is one new one-chunk object, one
deleted, a commit, then a reclaim. It counts every block the round reads, 24 rounds per volume.

| Objects | Walk: reads per round (median) | Ledger: reads per round (median) | Ledger: rounds that walked |
|---:|---:|---:|---:|
| 1,000 | 1,348 | 131 | 1 of 24 (the catch-up walk) |
| 16,000 | 17,410 | 131 | 1 of 24 |
| 64,000 | 67,027 | 131 | 1 of 24 |

The round's cost no longer grows with the volume. The 131 reads are the round's own: the upload, the delete
(reading the record it drops) and the commit. On a 700,000-object photo library, a reclaim goes from about 720,000
reads (an hour or two on a USB hard disk) to about the cost of the change.

### With one snapshot (measured 2026-12-12)

`tests/scale.rs`, ignored test `measure_the_ledger_with_a_snapshot`: the same rounds, with the ledger kept and one
snapshot taken before them.

| Objects | Ledger, no snapshot: reads per round (median) | Ledger, one snapshot: reads per round (median) | Rounds that walked |
|---:|---:|---:|---:|
| 1,000 | 131 | 1,402 | 24 of 24 |
| 16,000 | 131 | 17,582 | 24 of 24 |
| 64,000 | 131 | 67,322 | 24 of 24 |

**One snapshot puts every reclaim back to the full walk.** A snapshot's tree shares blocks with the working tree,
so the ledger cannot tell whether a block the working tree drops is still named by a snapshot, and turns itself
off. The product keeps snapshots as its protection against ransomware (locked, taken daily), so this is the
normal state of a home NAS, not an edge case.

**What would fix it, for the operator's decision (a format change).** Each snapshot keeps the allocation map of
the commit it names: one pointer, since the map is copy-on-write and already on disk. The rule then follows:
- A block named by any live snapshot was in use when the newest snapshot was taken. The blocks of older snapshots
  are never freed while those snapshots live, so they were still in use then.
- So a block the ledger finds dead is freed only if it is not set in the newest snapshot's map, or if it died
  before that snapshot was taken.
- Deleting a snapshot (rare, and done by the owner's schedule) runs one walk, which frees what only it held.

What it costs:
- a format change: a map pointer in the snapshot record;
- about one map-leaf read per reclaim round;
- a bounded leak until the next walk (blocks in use at snapshot time that no snapshot names, such as the map's
  own blocks).

It is not built: the format is ADR 0079's, and the decision is the operator's.

**Written up for decision on 2026-12-13: `snapshot-aware-reclaim.md`.** Writing it out changed the proposal. This
sketch still walks once per snapshot deleted, so on a daily schedule it does not remove the daily walk. The
write-up recommends a scheduled walk and no format change for now.

## Proposed order

- **Option 1: built** (above). Still open in it:
  - snapshots: they turn it off, and every reclaim walks (measured above, 67,322 reads per round at 64,000
    objects). Snapshots are the normal state of the product, so this is the next step, with a format change for the
    operator to decide (sketched above);
  - objects above 680 chunks;
  - the secondary's writes during a replication pass.
- **Option 2 is for the operator to decide**, after option 1. It is the only one of the three that makes attaching
  a large secondary fast, and it changes the format. Written up in `persistent-allocation-map.md` (2026-12-11);
  approved 2026-12-12 with ADR 0081's hashing as one format break, being built.
- **Option 3 waits** until measurements on real libraries ask for it.
