<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# An owner command for the snapshot schedule (proposed and approved 2026-12-27, built)

Status: **approved by the operator on 2026-12-27, all four decisions, and built** (ADR 0079 amendment 3). What
was built, and where it differs from the proposal, is in the last section, "As built". It is tested on the
Mac only; nothing has run on a device. The text from here to "As built" is the proposal as it was decided.

It asked the operator for four decisions, because it adds a stored record to the volume (ADR 0079 gives new stored fields to the operator) and
because the schedule is the product's protection against ransomware (threat model E3).

## The decisions asked for

1. **Should the owner be able to change the schedule**, with the change stored on the volume as one record
   under a reserved key? No new root version.
2. **Within which ranges:** a snapshot every 6 hours to 7 days, 2 to 31 kept, each locked for at most 30 days?
3. **Is there a floor the command cannot go below:** the schedule cannot be turned off, and every snapshot is
   locked for at least one period plus 7 days?
4. **Who may change it and who sees it:** only a device with the owner's right, and every device reads the
   schedule in force and when it last changed?

**Recommendation: yes to all four.** The reasons are under each heading below. Decision 3 is the one that
matters for security; the other three follow from it.

## What exists today

- The node takes its own snapshots: one a day, 30 kept, each locked for 30 days (operator, 2026-12-13;
  `hsp_core::Schedule::DEFAULT`).
- The schedule is not stored. The kernel's storage service gives it to the command core at every start
  (`Core::set_schedule`). No device can read it or change it.
- Scheduled snapshots use numbers 32 to 63, so there are 32 of them at most. A period's snapshot uses number
  `32 + period mod 32`, and its label holds the period's number (the time divided by the period's length).
- Each period the node removes the scheduled snapshots that are old enough and no longer locked, takes one, and
  runs the day's reclaim walk (`snapshot-aware-reclaim.md`, option 0).

## Why an owner would change it

- **Space.** With the quota, what locked snapshots hold of deleted files counts against a namespace for 30
  days. An owner with a small disk may want 14 days.
- **A closer recovery point.** A day's work can be lost between two daily snapshots. An owner may want one
  every 6 hours.
- **A longer history.** A weekly snapshot kept for half a year, for a volume that changes little.

## Decision 1: stored as one record, no new root version

- The volume already refuses the top 16 keys of its raw table to every device (root version 3, the quota's
  limits are one of them). The schedule becomes a second record there, marked `HPSFSCH1`.
- It holds: the period in seconds, the number kept, the lock in seconds, the time of the change, the device
  that made it, and a count of changes.
- **No record: the service's defaults hold, as today.** A volume that never saw the command is unchanged.
- **An older image** does not read the record and uses its defaults. That is the safe direction for the
  default (daily, 30 days): it keeps at least as much as any allowed setting locks. It does take daily
  snapshots where the owner chose weekly.
- The command core reads the record when it starts and after the command; the kernel's service keeps calling
  `Core::set_schedule` with its defaults, and the record wins if there is one. One line changes in the service,
  or none: to be agreed with HomePods.

## Decision 2: the ranges

| Setting | Today | Proposed range | Why this bound |
|---|---|---|---|
| Period | 1 day | 6 hours to 7 days | 32 numbers must hold every locked snapshot: see below |
| Kept | 30 | 2 to 31 | One number stays free for the period being taken |
| Lock | 30 days | the floor of decision 3, up to 30 days | 30 days is the longest lock today; a lock cannot be taken back, so a longer one pins space for longer than anyone has agreed to |

Two rules tie them together, and the node refuses a setting that breaks either:

- **The lock is at most period × kept.** A snapshot locked for longer than it is kept would stand in the way
  of a later one.
- **Lock ÷ period is at most 31.** Every locked snapshot holds a number, and there are 32.

What this allows, as examples:

| Period | Kept | Lock | History |
|---|---|---|---|
| 6 hours | 31 | 7 days 6 hours | under 8 days, a point every 6 hours |
| 1 day | 14 | 14 days | 14 days (half the space held of today) |
| 1 day | 30 | 30 days | today's setting |
| 7 days | 26 | 30 days | half a year; the newest 4 or 5 locked, the rest removable by a device with the snapshot right |

An hourly snapshot is not possible in this proposal: with the floor of decision 3 it would need more than 32
numbers. It would take a second tier of snapshots, which is a larger change and not asked for here.

## Decision 3: the floor

This is the security question. The schedule exists so that a program holding a device's keys cannot destroy
history (threat model E3: "No device capability can delete a locked snapshot or shorten a lock").

**What an attacker with the owner's device could do with an unbounded command:**

- It cannot touch snapshots already locked. A lock is a date on the snapshot and nothing takes it back.
- It can set the lock to nothing, or turn the schedule off, and wait. After 30 days no locked snapshot is
  left. Then it encrypts the files and deletes the snapshots, and nothing brings the files back.
- So an unbounded command turns "the owner's device is compromised" into "history can be destroyed by anyone
  patient". Today that takes the owner's recovery key.

**The floor that closes it:**

- **The command cannot turn the schedule off.**
- **The lock is at least one period plus 7 days.** At any moment the newest snapshot is less than one period
  old, so it stays locked for at least 7 more days. Whatever the setting, the owner has a week to notice an
  attack and restore.
- **Going below the floor is not part of this command.** It belongs with removing a locked snapshot: a request
  signed with the owner's recovery key, taking effect after a notice period in which every device is told
  (E3). That request is not built and this proposal does not add it.

**The alternatives, and why not:**

| Alternative | What it costs |
|---|---|
| No floor: the owner decides freely | The attack above. The owner's device becomes enough to destroy history |
| A weaker setting takes effect only after a delay | Works, but needs a pending state on disk, a way to cancel it, and a way to tell every device. More to build and more to get wrong than a floor; it can be added later for the recovery-key request |
| 7 days is the wrong number | 7 days is a first value, not a measured one. A shorter floor allows shorter periods (3 days would allow a 3-hour period); a longer one protects an owner who is away for longer. The operator may name another |

## Decision 4: who changes it, who sees it

- **Changing:** a device with the owner's right over the volume, the same right that restores a snapshot and
  sets a namespace's limit. A device with only the snapshot right cannot.
- **Seeing:** the storage status answers the schedule in force, the time it last changed and how often it has
  changed, to every device that can read its namespace. The reference shell shows it and says when it differs
  from what the device saw last, so a change made from another device does not pass unseen.
- The node counts a change as an event for its service to show, as it does for a device that changes many
  objects. Showing it in Mission Control is the kernel's and the operator's, not part of this proposal.

## Three things in today's schedule that must change to make this work

These are faults a change of period would expose. They are not visible today because the period never changes.

1. **Expiry counts periods, and a period's length would change.**
   - A label holds the period's number. Going from 1 day to 6 hours makes every period number four times
     larger: all older snapshots look expired at once. Going the other way they look like the future and are
     never removed.
   - Fix: a new snapshot's label holds the time it was taken. A snapshot is old when its age is more than
     period × kept. An old label is read as its period times one day, which is what it meant.
2. **A period's number is fixed, and a locked snapshot can be sitting on it.**
   - Today a period whose number is held by a locked snapshot gets no snapshot at all. After a change of
     period, the locked snapshots of the old schedule sit on numbers the new one wants, for up to 30 days.
   - Fix: the node takes the first free number of the 32. It finds "this period has its snapshot already" by
     reading the labels, 32 small reads once a period.
   - While old locked snapshots and new ones together need more than 32 numbers, a period is skipped, and the
     status says so. The node refuses a change that would skip periods for longer than the old lock lasts;
     the exact rule is a detail of the build.
3. **The day's reclaim walk runs once a period.**
   - A 6-hour period would mean four walks of every tree a day. The operator's decision of 2026-12-13 was one
     walk a day, and on the 2 TB disk a walk is the expensive part.
   - Fix: the walk stays once a day whatever the period. With a 7-day period it also stays once a day, so
     space still comes back the day after a snapshot is removed.

## What the owner will notice

- Nothing, until the command is used.
- A shorter lock frees space sooner, but only for snapshots taken after the change. The ones already locked
  keep their date. An owner who changes from 30 days to 14 gets the space back over the following 30 days,
  not at once.
- More snapshots a day cost little on disk (a snapshot is a record and what later changes), and more of the
  32 numbers.
- A node that does not know the time takes no snapshot, as today, and refuses the command.

## Cost

- One raw record on the volume. No new root version, no change to a snapshot's record.
- One new command (`SET_SCHEDULE`), three more keys in the storage status, one new refusal detail.
- In the command core: the three fixes above, and reading the record at the start.
- In the client library and the reference shell: the command and the status keys.
- For HomePods: at most one line in the storage service. To be agreed before the build.
- Tests: the ranges and both rules; a change of period in each direction with locked snapshots in place,
  through the event loop; an older label read after the change; a device without the owner's right; the
  attack above stopped at the floor.

## What it does not do

- It does not remove or shorten a lock that exists.
- It does not let the schedule be turned off or go below the floor (decision 3).
- It does not add a second tier, so no hourly snapshots.
- It does not change the snapshots a device takes itself (numbers 0 to 31, locked for at most 30 days).
- It does not put the command in Mission Control. That waits for the operator.

## If approved

One change to `hsp-core`, `hsp-client` and `hsp-sync`, with an amendment to ADR 0079 and the two
specifications, built and tested on the Mac. Nothing runs on a device until HomePods take the engine and the
bench disk is free.

## As built (2026-12-27)

Approved as proposed: stored as one record with no new root version; a period of 6 hours to 7 days, 2 to 31
kept, a lock of at most 30 days; the floor (never off, a lock of at least one period and 7 days); the owner's
right only, read by every device.

- **The record** is `HPSFSCH1` under the reserved raw key `2^40 - 2`: period, kept, lock, when it was set
  (wall clock), the device that set it, and how many times it has been set. A restore of a snapshot does not
  bring an older schedule back, as with the limits.
- **`SET_SCHEDULE` (0x42)**, from a device with the owner's right: fields 0 period, 1 kept, 2 lock, all in
  seconds or a count. Stored and committed in one step, so it is in force when it is answered.
  - Refused with `BAD_SCHEDULE` (22) outside the ranges or below the floor; the detail is the least lock for
    that period. Also refused when the lock is longer than the snapshots are kept (period times kept).
  - Refused with `NO_CLOCK` while the node does not know the time.
  - Locks that exist are not changed. Nothing in the command turns the schedule off.
- **The core reads the record** at its first tick after a start. A record that is not within the ranges is
  ignored and the service's schedule stays (`Core::set_schedule`), as HomePods preferred. The owner's record
  goes before the service's, a service that set none included.
- **`GET_STORAGE_STATUS`** answers the schedule in force (keys 7, 8, 9), when the owner set it and how many
  times (10, 11; absent if never), and 12 = 1 when the last period went without a snapshot.
- **`hsp-sync schedule`** prints it; with `--every-hours H --keep K --lock-hours L` the owner sets it.
  `check` says once when the schedule was set since this device last looked, and exits 1 that time.

The three faults the proposal listed are fixed:

1. A scheduled snapshot's label is now `hp-schd2` and the time it was taken; one expires by its age (kept
   times the period) once its lock has run out. Labels of the old form (`hp-sched` and a day number) are
   still read. So a change of period neither removes snapshots early nor keeps them for ever.
2. A new snapshot takes a free number of the 32, the one its period points at if that is free. If every number
   holds a locked snapshot the period is skipped and the status says so (key 12); it is taken again when the
   oldest lock runs out. No schedule within the ranges can reach that by itself: it happens only after the
   owner shortened the period while long locks were standing.
3. The reclaim walk runs once in 24 hours whatever the period (`WALK_EVERY`, `Core::set_walk_every`).

Two faults found while building it, both in the engine and both only through an event loop (on a device),
with the node's thirty snapshots on the volume:

- **Removing the newest snapshot never finished.** The engine then looks for the next newest and reads every
  snapshot's record; an operation that has to wait is run again from its start, and those reads are more
  blocks than the event loop's cache keeps. What a look at every snapshot learnt is now kept across the wait.
- **Restoring a snapshot never finished** when the snapshot table had changed much since: the restore wrote
  one path of the tree for every snapshot that differed, hundreds of blocks in one operation. It now writes
  them as one path.

Neither was reachable before the schedule existed in practice: the tests had at most a few snapshots. The
test `every_snapshot_is_looked_at_through_the_event_loop_with_thirty_on_the_volume` holds both.

Not built, as decided: going below the floor or turning the schedule off (that belongs with the recovery key),
an hourly tier, and the Mission Control page.

Limits that stay:

- The schedule is what the node says. Since 2026-12-27 the shell holds it against the listing (next
  section); a node that writes false times on its snapshots is still not found.
- A device with the owner's right can set the weakest schedule the floor allows: one snapshot a week, two
  kept, locked 14 days. Every device's `check` reports the change once.
- The kernel's storage service still has to start the schedule on the device (HomePods).

## The device checks that the schedule is kept (2026-12-27)

The schedule protects only if the node takes the snapshots. A node that was off, has lost the time (it takes
none without it) or has stopped says the same schedule as before. So `hsp-sync check` and `schedule` now list
the node's own snapshots and say:

- **late**: the newest is older than a period and a slack (an eighth of the period, at least two hours), by
  this computer's clock;
- **none**: the node has a schedule and lists no snapshot of its own;
- **short lock**: the newest is locked for less than the schedule says. Not held against a snapshot taken
  before the schedule was last set: it has the lock of its day.

`check` exits 1 while any of these holds, every time, not once. Only numbers 32 and above count, which no
device can create, so a device's snapshot with the node's label does not stand in.

What it does not find:

- A node that writes a false time and a false generation on a snapshot, or lists a snapshot that holds
  nothing. What a snapshot holds is found by restoring from it. (A false time alone is found since the same
  day: next paragraph.)
- A computer whose own clock is wrong reports a late snapshot that is not, or misses one.
- It looks only when the owner runs `check` or `schedule`. Nothing runs by itself on a device yet.

Tested on loopback (`a_node_that_does_not_take_its_snapshots_is_found_by_check`). No change to the node, the
protocol or the format.

**A new date on an old state (2026-12-27).** A snapshot holds the root generation of the commit it was taken
at, and root generations only grow. The shell keeps the newest root it has seen with the time it first saw
it (the state's `roots` file, the last 64). `check` and `schedule` hold each of the node's snapshots to it:
one dated two hours or more after this device saw a root must hold that root or a newer one, or it is
reported as stale and `check` exits 1. The two hours are what the two clocks may be apart. Nothing is known
of the time before the device first looked. Tested as a rule and against a real node on loopback, where it
is quiet; no test has a node that lies.
