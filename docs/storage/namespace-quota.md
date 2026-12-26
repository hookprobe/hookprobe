<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# A quota for each namespace: proposal for decision (2026-12-26)

Status: **approved by the operator on 2026-12-26, all four questions as recommended.** Being built; ADR 0079
amendment 2 records it with the build. Was: proposal; the operator decides. Nothing here is built. It changes the format, so it needs the
operator's approval under ADR 0079. The finding behind it is in `security-validation.md` (Outstanding risks, "No
quota") and the test `a_device_that_fills_the_volume_is_seen_and_a_locked_snapshot_keeps_what_it_wrote` (#2948).

## The decisions asked for

1. **Should the volume count each namespace's blocks on disk and refuse a write that would pass the
   namespace's limit?** This adds three records to the tree and makes the root version 3.
2. **Is the namespace the right unit**, not the device?
3. **What holds when the owner has set no limit:** no limit (as today), or a default?
4. **Who sets a limit:** only a device with the owner's right?

**Recommendation: yes; the namespace; no limit until the owner sets one, and the status says so; the owner
only.** The reasons are under each heading below.

## The problem

- One device with the right to write can fill the volume. Nothing bounds it today except the size of the disk.
- Deleting does not give the space back while a locked snapshot names the blocks. The daily snapshot is locked
  for 30 days.
- So a quota that counts only what a namespace holds *now* is not a bound. A program writes its limit, waits
  for the daily snapshot, deletes, and writes again. After 30 days it holds 30 times its limit.
- The count must therefore include what snapshots still hold for the namespace.

## What is counted

For each namespace `n` (1 to 255) the volume keeps two numbers, in blocks:

| Number | Meaning | Changes when |
|---|---|---|
| `live(n)` | Blocks of the namespace's objects in the current tree | An object is committed, replaced or deleted |
| `held(n)` | Blocks of objects that left the current tree while a snapshot still named them | See below |

An object is charged its chunk data, its record (stored twice) and its extent lists (stored twice). An object
with no data still costs two blocks, so a flood of empty objects is bounded too.

**The rule: `live(n) + held(n) + staged(n) + the new blocks` must not pass `limit(n)`**, or the node answers a
new refusal code, `QUOTA`, with the three numbers as its detail. `staged(n)` is what the namespace's unfinished
uploads hold; the node's core already counts it in memory for each transfer.

### How `held` grows, exactly

A record is never changed: a new version of an object is a new record at a new place. So when an object is
replaced or deleted, the node looks its id up in the newest snapshot's tree and compares the two pointers:

- the snapshot names the same record: its blocks move from `live(n)` to `held(n)`;
- it names another record or none: no snapshot holds this one. Its blocks leave `live(n)` and are free.

That is one lookup, a few reads down a tree whose top is usually in the cache. On a volume with no snapshot
there is none. It is exact, because an object that an older snapshot names and that is still there unchanged
is in every newer snapshot too.

One case breaks that reasoning: after a restore the current tree is an old one, and the newest snapshot need
not name what an older one does. So from a restore until the next walk, every object replaced or deleted
counts as held. That can be too high, never too low.

### How `held` shrinks

Only by the walk the volume already does. Since the operator's option 0 (2026-12-13) a volume with snapshots is
walked once a day, right after the expired snapshots are removed. That walk visits every object in every tree,
in key order, so it can count the blocks each namespace really holds. It then sets
`held(n) = counted(n) - live(n)`.

- Between walks `held` can only be too high, never too low. The bound is never missed.
- Space that a removed snapshot gives back is credited at that day's walk. The same step that removes the
  snapshot runs the walk.
- A `QUOTA` refusal runs one walk before it stands, as `FULL` does today. A namespace is not refused on a count
  that a walk would lower.
- A restore (owner only) adds the whole old `live(n)` to `held(n)`, and sets the mark that makes every later
  replace or delete count as held. Both are too high until the next walk, and never too low.

The other design, a count for each snapshot and namespace, gives the space back without a walk. It needs
about 130 KiB of records and more code. With a walk every day already, it buys little.

## Where it is stored

Three records in the key tree, under object ids of namespace 0. No client can name namespace 0: the node
refuses the envelope.

| Record | Holds | Rewritten by |
|---|---|---|
| `HPSFUSE1` | `live(n)` for 255 namespaces | Every commit, replace and delete |
| `HPSFHLD1` | `held(n)` | A replace or delete of an object a snapshot names; the walk |
| `HPSFLIM1` | `limit(n)`; 0 means none | The owner's command |

Each is one block of 8-byte numbers, stored twice and summed from the tree like every record.

- **They change in the same commit as the objects they count.** A power cut leaves both or neither. No separate
  step can tear.
- **Each snapshot carries the counts of its own tree.** A restore brings back the right `live` with no work.
  The held counts and the limits belong to the volume, not to a tree, so a restore carries them over as it
  does the snapshot table.
- **Root version 3.** A version 2 engine would read the three records as damaged objects. It must refuse the
  volume cleanly, so the root's version changes.
- **A version 2 volume is brought up in place** by one walk at its first mount, which writes the three
  records. No data is copied. As far as I know the only version 2 volumes are bench volumes; HomePods confirm.

## How it is checked

The same way as the allocation map (ADR 0079 amendment 1):

- every mount in every test compares the counts with a full walk, the crash harness included;
- scrub compares them with the trees and reports a difference as an engine fault;
- the forged-disk test (#2945) gets the three records as targets: a forged count must not panic, loop or let a
  namespace pass its limit by more than the forgery says.

A new test repeats the attack of #2948 against a limit: fill, snapshot, delete, fill again. The second fill
must be refused with `QUOTA`, and another namespace must still be able to write.

## Decision 2: the namespace, not the device

- Rights are given by namespace, and a namespace's objects are what one key can read. It is the unit the
  volume already keeps apart.
- A device comes and goes. Its objects stay, and another device of the same namespace may replace them. A
  count by device has no clear owner for such blocks.
- The node already names the device that wrote the most in the hour (`Core::mass_write`). The quota bounds the
  damage; that count says who did it.

What this means: two devices that share a namespace share its limit. One can use up the other's room. If
that matters, they get separate namespaces.

## Decision 3: with no limit set

- **Recommended: no limit, as today.** I have no figures for a home's use, and a default chosen without them
  would refuse honest uploads. `GET_STORAGE_STATUS` gains the caller's `live`, `held` and `limit`, so the app
  can show "no limit set" as a warning.
- The other choice: a default share, for example the volume divided by the namespaces in use. It protects a
  volume whose owner never opens the setting, and it will be wrong for the household with one large library.

Either way, the limits may add up to more than the disk. `FULL` stays as it is.

## Decision 4: who sets it

A new command, `SET_QUOTA`, for a device with the owner's right over the volume. A limit below what the
namespace holds is accepted: it refuses new writes and deletes nothing.

This depends on a decision that is still open: which device is the volume's owner.

## What the owner will notice

- **History counts.** A namespace that rewrites 1 GiB a day, with 30 daily snapshots, holds about 30 GiB of
  history beside its live data. Its limit must allow for that. The status shows `live` and `held` apart, so
  the owner sees which it is.
- **A program that encrypts a whole library is stopped at about twice the library's size**, if the limit is
  set near that. Before it is stopped, the snapshots already hold the originals.
- **A refused namespace can still read and delete.** Deleting what a snapshot names frees no quota until the
  snapshot ends.

## Cost

- Every commit that changes an object writes one more record, twice: two more block writes. A replace or
  delete of an object in a snapshot writes four, after one lookup in the snapshot's tree. Not measured; the
  build measures it on the bench disk.
- The walk counts in 2 KiB of memory that the caller gives, like the ledger's. Nothing on the stack (the
  storage service's stack is small).
- No more reads at mount.

## What it does not bound

- The tree's own nodes. They grow with the number of objects, which the two blocks an object costs bounds.
- The last eight roots hold replaced blocks for a few commits. That is small and passes.
- A device with the owner's right. It can lift any limit.
- The secondary volume. It counts for itself and enforces nothing; replication copies what the primary took.

## Not asked for here: a cap on speed

A cap on the blocks a device may write in an hour would need no format change: the count is in memory since
#2948, and the bound would be the service's setting. It does not bound the total, only how fast the volume
fills, which gives the owner time to act on the alert. It could come before the quota. It is HomePods' call
with the operator, because the bound and the refusal live in the service.

## If approved

1. ADR 0079 amendment 2 records the decision.
2. The engine: the three records, the counts in commit, replace, delete and restore, the walk's count, scrub,
   root version 3 and the upgrade walk.
3. The core: the check at each staged chunk and at commit, `QUOTA`, `SET_QUOTA`, the status fields.
4. The clients: `hsp-sync` shows the refusal and the three numbers.
5. Tests as above. Then HomePods' bench disk, in their window.
