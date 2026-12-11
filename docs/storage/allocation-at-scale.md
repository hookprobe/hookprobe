# The allocation state at scale: measured (2026-12-11)

Spec section 12 lists "the allocation state at scale" as open. Mount and every reclaim rebuild the map of blocks in
use by walking every tree the ring's roots name. This note measures that walk and sets out what would change it.
**One of the two changes is a format change, so it waits for a decision** (ADR 0079 holds the format). The other
changes only the engine.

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

## Proposed order

- **Option 1 next, as an engine change.** Its oracle: in every test and every state the crash harness reaches,
  the map after an incremental reclaim equals the map a full walk builds. It is the larger engine change of the
  two engine-side items so far, so it lands in steps: the dead lists and the oracle first, then the reclaim that
  uses them.
- **Option 2 is for the operator to decide**, after option 1. It is the only one of the three that makes attaching
  a large secondary fast, and it changes the format.
- **Option 3 waits** until measurements on real libraries ask for it.
