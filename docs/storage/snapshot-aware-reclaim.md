<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Reclaim on a volume with snapshots: proposal for decision (2026-12-13)

Status: **decided by the operator on 2026-12-13: option 0** (one scheduled walk a day; no format change). A1 and
A2 are not built; they come back only if the bench-disk measurement asks for them. See "As decided" at the end.
The measurement behind the proposal is in `allocation-at-scale.md`, "With one snapshot".

## The decision asked for

1. **Is one walk of the volume per day acceptable on a volume with snapshots?** If yes, nothing in the format
   changes, and the walk is scheduled (option 0 below).
2. **If no: may the snapshot record gain two fields**, a map pointer and a kept-list pointer (options A1 and A2)?
   That is a format change under ADR 0079.

**Recommendation: yes to 1, and measure on the bench disk before deciding 2.** Writing the design out changed my
first proposal (2026-12-12, "each snapshot keeps its map"). That change alone still walks once for every snapshot
deleted, and a schedule that takes one snapshot a day deletes one a day. So it does not remove the daily walk. It
only makes the reclaims between two walks cheap, and a home NAS rarely needs those.

## The problem

Since #2304 the engine keeps a ledger of what each commit allocated and dropped. A reclaim then costs what
changed, not the size of the volume.

**One snapshot turns the ledger off.** A snapshot's tree shares blocks with the working tree. When the working
tree drops a block, the ledger cannot tell whether a snapshot still names it. So it stops, and every reclaim
walks every tree.

Measured (`tests/scale.rs`, `measure_the_ledger_with_a_snapshot`; one upload, one delete, a commit and a reclaim
per round):

| Objects | Reads per round, no snapshot | Reads per round, one snapshot | Rounds that walked |
|---:|---:|---:|---:|
| 1,000 | 131 | 1,402 | 24 of 24 |
| 16,000 | 131 | 17,582 | 24 of 24 |
| 64,000 | 131 | 67,322 | 24 of 24 |

Locked snapshots on a schedule are the product's protection against ransomware (threat model E3). So a volume
with snapshots is the normal volume.

**What a walk costs** (estimates from `allocation-at-scale.md`; the bench disk has not been measured):

| Volume | Reads for one walk | NVMe, queue depth 1 | USB hard disk |
|---|---:|---:|---:|
| 2 TiB photo library, 700,000 objects, one snapshot | about 720,000 | a little over a minute | one to two hours |

- More snapshots add only the blocks they do not share with one another.
- Read-ahead (#2314) and the batched read (#2318) lower the number of calls, not the number of reads.

**What does not walk, with or without snapshots:** mount (it reads the map, #2309), uploads, reads, commits.
Only a reclaim walks.

## When a reclaim is needed

A reclaim gives back the blocks that deletes and overwrites dropped. Nothing else needs it.
- A volume with free space works without one. Dropped blocks stay taken until the next reclaim.
- Today a reclaim runs when the service asks for one, and inside a replication pass on the secondary.

So the number that matters is **walks per day**, not reads per reclaim. The measurement above runs a reclaim
after every commit, which no deployment has to do.

## Option 0: no format change; one scheduled walk

- The node reclaims once a day, after it has taken the day's snapshot and deleted the one that expired.
- It also reclaims when an upload finds the volume full. That reclaim walks.

| | |
|---|---|
| Format | unchanged |
| Engine | unchanged; the schedule is the service's |
| Walks | one a day, plus one each time the volume runs full |
| Space | blocks dropped during the day come back at night |
| Risk | none new: the walk is the ground truth the engine already trusts |

**Where it is weak:**
- **A nearly full volume with churn.** Each time space runs out, an upload waits for a walk: about a minute on
  NVMe.
- **The USB secondary, if it is a hard disk.** Its daily walk is one to two hours of reads. The disk has to be
  attached and awake for it. A replication pass that runs out of space waits for a walk as well.

## Option A1: each snapshot keeps the map of its commit

This is the first proposal, written out.

**On disk.** The snapshot record gains one pointer: the allocation map of the commit the snapshot was recorded
after. The map is copy-on-write and already on disk (#2309), so recording it writes nothing more.

**The rule.** A block the working tree dropped is freed only if its bit is clear in the newest snapshot's map.

**Why the rule is safe:**
1. A block a live snapshot names is never freed, so it has been in use since that snapshot was taken.
2. So every block that any live snapshot names was in use when the newest snapshot was recorded.
3. The map of that commit is the engine's bitmap at that commit, so it has the bit of every such block.
4. So a block with a clear bit there is named by no snapshot.

The rule errs on the side of keeping. A block in use at that commit that no snapshot names, and that is dropped
later, is kept until the next walk. Those are the blocks that were waiting to be freed when the snapshot was
taken: about the churn of the last 8 commits (the root ring).

**What still walks:**
- **Deleting a snapshot.** The rule does not say which blocks only that snapshot held. One walk frees them.
- **Restoring a snapshot.** The working tree is replaced; the ledger stops until a walk, as today.
- **A damaged snapshot map.** The ledger stops and the reclaim walks. A map is never a reason to refuse anything.

**The map's own blocks.** A map does not hold the bits of its own blocks. Today the ledger never frees a map
block the working map dropped; a walk does. That stays, and the walk marks the map of every live snapshot.

**The secondary.** Replication records a snapshot on the secondary once the snapshot's tree is there, and the
secondary stores its own map. The same four steps hold. The build has to check that the tree is committed before
the record is written.

| | |
|---|---|
| Format | one pointer in the snapshot record; a root written by this version must be refused by an older engine, whose walk would free the snapshot maps |
| Reclaim | the round's own reads, plus about one map leaf per 128 MiB region where blocks died (estimate; not measured) |
| Memory | unchanged: the snapshot's map is read through the block cache |
| Walks | one for every snapshot deleted: one a day on a daily schedule |
| Leak until the next walk | the blocks waiting at snapshot time, and dropped map blocks |

**So A1 alone gives the same number of walks as option 0 on a daily schedule.** It helps only between walks: a
full volume gets space back without waiting for one.

## Option A2: each snapshot also keeps a list of what it holds back

A2 removes the walk from a snapshot delete. It needs A1.

**On disk.** Each snapshot has a kept list: the blocks the rule kept while that snapshot was the newest. It is
stored like the dead list of #2309 (runs of start and length, two copies, summed).

**Deleting snapshot `k`.** For each block in its kept list:
- if the bit is set in the map of the snapshot before `k`, the block moves to that snapshot's list;
- if not, or if `k` was the oldest, the block is freed.

No tree is read. The maps answer the one question that a walk answered: was this block already there at the
snapshot before?

**What it adds:**
- a second pointer in the snapshot record, and list blocks on disk. The size follows the churn between two
  snapshots: a day in which 10 GiB is rewritten kept about 2.6 million blocks, stored as runs;
- a delete that reads and rewrites lists, where today it writes one tree entry;
- a restore marks every kept list incomplete, because the working tree takes back blocks that are on them. A
  delete with an incomplete list walks. Restore is rare and the owner's;
- the map blocks of the deleted snapshot are freed by comparing its map with its neighbours' maps, place by
  place.

This is a sketch. It needs its own design and proof before any build, at about the size of the persistent map
(#2309).

| | Option 0 | A1 | A1 + A2 |
|---|---|---|---|
| Format change | none | one pointer | two pointers, lists on disk |
| Reclaim between walks | walks | cheap | cheap |
| Snapshot delete | walks (with the reclaim) | walks | cheap |
| Walks per day, daily snapshots | 1 | 1 | 0 |
| Walks after a restore | 1 | 1 | 1 |
| New way to lose data | none | a wrong rule or map frees a snapshot's block | the same, and a wrong list |

## The risk of A1 and A2, and how it would be held

**The risk is freeing a block that a locked snapshot names.** That is silent loss in the copy that exists to
survive ransomware. Today it cannot happen this way: with a snapshot present, only a walk frees blocks.

What would hold it:
- **The rule only keeps more, never less,** when in doubt: a missing or damaged map turns it off.
- **A model test.** After every reclaim in the randomised crash harness, the bitmap must contain everything a
  walk marks. Snapshots are created, deleted and restored in the script, and power is cut at every write.
- **Scrub checks the invariant** it already walks past: every block a snapshot's tree names is set in the newest
  snapshot's map. A miss is reported like `first_missing` and turns the rule off.
- **The walk stays,** on demand and after any doubt, and a walk's result replaces the rule's.

## Not proposed

- **A copy of the bitmap in memory at each snapshot.** No format change, but 64 MiB more per 2 TiB volume, and
  it is lost at restart: every boot and every attach of the secondary would need a walk before space comes back.
- **Birth generations in every pointer** (as ZFS has). It answers the question directly, but it changes every
  node and record of the format.

## Proposed order

1. **Option 0 now.** The schedule is the service's; the engine has what it needs.
2. **Measure on the bench disk** (already open as step 4 of the persistent-map plan): one walk of a 700,000
   object library with snapshots, on NVMe and on a USB hard disk.
3. **Decide A1 + A2 on that number.** If the daily walk on the secondary is too long, the answer is both
   together, as one format step. A1 alone is not worth a format change.

## As decided (2026-12-13): option 0

**Built with the decision** (`hsp-core`):
- **A command that finds the volume full has the store reclaim once, then carries on from where it stopped.** If
  it finds the volume full again, it answers `FULL`. So space that deletes and overwrites gave back is used without
  anyone asking for a reclaim. On a volume with snapshots that reclaim is a walk, and the command waits for it.
- **How often such a walk may be asked for, since 2026-12-28.** There was no limit: a device that deleted one
  small object and sent an upload that did not fit, once a second, had the node walk 400 times in 400 seconds.
  Now four walks at once, then one in ten minutes (`FULL_WALKS`, `FULL_WALK_EVERY`): the refused uploads walked 4 times in the same test, and the
  deletes 30 times, once in 13, because that 64 MiB volume has a reserve of 256 blocks (next point). An
  upload refused meanwhile is answered `FULL` with no walk. Not counted: a reclaim the ledger answers without a
  walk, a walk that gave back 1/32 of the volume or more, and a walk for a delete. First values, until a walk of
  the 2 TB disk has been timed.
- **A full volume can be emptied, since 2026-12-28.** With the allocation map on, as the device runs it, small
  files left so much old metadata that a volume of 16,384 blocks was full at 2,224 files of one block, with
  6,672 blocks live, and then **refused every delete until the node was restarted**: a delete writes new blocks
  before old ones are given back, and so does the commit a reclaim begins with. Now chunks leave a reserve
  (`Space::reserve`: 1/64 of a small volume, 8 MiB from 512 MiB on, 1/1024 from 8 GiB on: 2 GiB of 2 TiB); what
  the ledger holds dead is given back before the commit; and with no room even for that commit, the walk goes
  without it. The same volume now takes 5,288 such files, and with files of two blocks 3,971 (303 before).
  With snapshots only a walk gives back what a delete leaves behind, so a long run of deletes on a full volume
  still walks each time the reserve is used up: about 20 blocks for a delete in that test, so by estimate every
  26,000 deletes on 2 TiB. Tests: `hsp-core/tests/flood.rs`, with 327 disks as a power cut
  could leave them. Nothing in the format changed.
- **Chunks and metadata are taken from opposite ends of the volume** (`hpsf-v1-spec.md`, section 2). Found while
  testing the point above: with a reclaim only at "full", a volume of small chunks was full at 45% of its size,
  because freed metadata had left only holes too small for a chunk.

**Still to do:**
- **The daily reclaim** now runs inside the schedule above, so the service has only to turn the schedule on and
  call `Core::tick`, which it does before every command. With no command for a day, nothing ticks: the service
  needs a timer for that.
- **The snapshot schedule: built in `hsp-core`** (operator's limits, 2026-12-13: one a day, 30 kept, each locked
  for 30 days). `Core::tick` removes the expired ones, takes the day's, and runs the day's reclaim. It is off
  until the service sets it, and it needs a wall-clock time from the service. Letting the owner change the limits
  is a management command, not built.
- **The bench-disk measurement** of one walk, on NVMe and on a USB hard disk.

**Why the daily reclaim matters more than it looked.** An upload of one small object leaves about 77 blocks
(300 KiB) of rewritten metadata behind until a reclaim. A day of 1,000 uploads is about 300 MiB held until the
night's reclaim. That is acceptable; a volume left without a reclaim for long is not.
