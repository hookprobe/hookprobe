<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# A quota for each namespace: proposal for decision (2026-12-26)

Status: **approved by the operator on 2026-12-26, all four questions as recommended, and built** (ADR 0079
amendment 2). The text below is the proposal as it was decided. Where the build differs, the section
"As built" at the end is what holds. Enforcement needs one call from the kernel's storage service
(`Fs::keep_use`); the bench service makes it at every mount since 2026-12-28 (#3086, QEMU row `[P-stor-quota]`).
That service is a bench feature: it is not in the shipping image, and no run on a real disk has been made.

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

## As built (2026-12-26)

What was decided is built: live and held blocks are counted for each namespace on disk, a namespace past its
limit is refused, there is no limit until the owner sets one, and only the owner sets it. Four things differ
from the proposal above.

1. **The numbers are in the root block, not in tree records.** A tree record would have cost about 14 more
   block writes in every object commit. The root has the room: six bytes for each of 255 namespaces, live and
   held, summed with the rest of the root. A commit writes nothing more than before. Root version 3.
   - The limits are one tree record, under a reserved raw key. The top 16 raw keys are now refused to
     `put`, `get` and `delete`.
   - A snapshot's record carries the live numbers of the tree it names, so a restore knows them.
2. **The numbers live in memory the caller gives** (`Fs::keep_use`, a `quota::Usage`, about 12 KiB). The engine
   keeps no such array itself, by the small-stack rule. **A store opened without it stops counting at its first
   commit**, and says so in the root: no number rather than a wrong one. A later walk with the memory counts it
   again.
3. **Scrub does not check the numbers.** The walk that counts does: it compares what it finds live with what
   the root said, and a difference is reported (`Fs::count_faults`) and corrected.
4. **Held after a restore.** The rule "ask the newest snapshot" under-counts after a restore (found by the
   random test: held 0, the walk found 16). After a restore every snapshot is asked, until no snapshot from
   before the restore is left.

What is not counted, and so has no limit enforced:

- a version 2 volume until its first walk with the memory (it is then written as version 3; an older engine
  does not open it again);
- a secondary volume, and a volume while it is the target of a replication;
- a volume after a range of object keys was cleared, or after a restore of a snapshot taken before counting
  began, until the next walk.

How held comes down: only by a walk. The daily reclaim on a volume with snapshots is such a walk. An upload
refused for the limit has the node walk once first (`Fs::recount`), at most once in 15 minutes
(`RECOUNT_EVERY`), so a refusal is never made on a count that is too high by more than that.

In the node (`hsp-core`):

- `QUOTA` (21), with the limit as detail. Checked before each chunk is staged and before the commit, counting
  live, held and what the namespace's unfinished uploads hold.
- `SET_QUOTA` (0x41), from the owner only: the limit of the envelope's namespace, in blocks; 0 is none. A limit
  below what is held removes nothing.
- `GET_STORAGE_STATUS` adds 4 live, 5 held (both absent when the volume is not counted) and 6 the limit.

Tested: the engine against a model over 3,000 random histories with restarts
(`random_histories_keep_the_count_right_through_restarts`); the attack of #2948 against a limit, directly and
through the event loop (`a_namespace_at_its_limit_is_refused_whatever_it_deletes_and_the_others_are_not`); the
client (`a_namespace_limit_is_set_read_and_names_itself_in_the_refusal`). Not tested: on a device.

The owner's command, since 2026-12-27, in the build-host shell: `hsp-sync usage` prints the namespace's two
numbers, its limit and what is left; `hsp-sync limit --mb M` sets the limit (0: none; a megabyte is 256
blocks). `limit` first reads the numbers and sets nothing on a node that does not count, so a limit is never
set where it would not be enforced. A `push` asks for the namespace's numbers before it sends a file: one whose
bytes do not fit beside the namespace's files is skipped and nothing of it is sent; one the node then refuses
is skipped and its upload given up, so it holds no room. The shell leaves what snapshots hold out of that
sum: the number can be too high, and the node counts it again only when a write comes up against the limit.
What is stored stays readable (`the_owner_sets_a_limit_and_a_push_past_it_is_skipped_until_the_limit_is_raised`, loopback).

Found with the shell on 2026-12-27 and changed in the node: after a device removed a snapshot, a write was
still refused for up to a quarter of an hour, because the node walks for a namespace at its limit once in
that time (`RECOUNT_EVERY`) and an earlier refusal had used the walk. A device's removal of a snapshot now
shortens that wait to one minute after the node's last such walk (`RECOUNT_FLOOR`; the floor is HomePods'
request of 2026-12-27, so a push in the first minute after `drop-snapshot` can still be refused) (`what_a_snapshot_holds_of_a_removed_file_counts_until_the_snapshot_is_gone`). The removal
takes the volume's snapshot right, so a device at its limit alone gains no walk by it; a device with that
right can have the node walk once a minute at most by taking and removing snapshots. `Core::recount_wait` gives the
service the time the wait ends. (Corrected 2026-12-28: the floor held for one removal only. Each further
removal took the difference off the wait again, so two in a row allowed a walk at once. It holds for any number
now, `removing_many_snapshots_does_not_pass_the_floor`.)

Still open: the kernel's service gives the memory (HomePods); the same command in Mission Control (waits for
the operator); the cap on speed below.
