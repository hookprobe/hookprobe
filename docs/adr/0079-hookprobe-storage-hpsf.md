<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0079 — HookProbe Storage: HPSF, copy-on-write transactional storage

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0075; that number was taken, so it is 0079 here. A first slice exists as a library (`os/conductor/hpsf`, PR #2181).

## Context

A protocol defect can be fixed by an update. A storage format that corrupts committed data destroys the owner's
only copy. The research found that 24 of 26 known crash-consistency bugs need three or fewer operations and occur
right after a point where data was supposed to be safe, which makes exhaustive crash testing of short sequences
practical; and that designs which never overwrite live metadata and publish new state with one small checksummed
write are the ones with a demonstrated record.

## Decision

HPSF is an object-oriented, copy-on-write format (`docs/storage/hpsf-v1-spec.md`):

- Committed objects are immutable; an edit is a new object generation.
- Metadata is versioned and never modified in place.
- A transaction becomes the device's state by **one atomic publication of a new root**, after everything it names
  is on stable storage.
- Every record is checksummed; integrity trees cover objects (inside the encrypted manifest) and the volume's
  metadata (from the root).
- All metadata is stored twice on the device. On one device checksums always detect; only what is stored twice
  can be repaired.
- Earlier roots stay valid for a defined window, and freed space is not reused or discarded until they have
  expired. Snapshots are named roots that do not expire.
- **A newer state that is damaged is never replaced silently by an older one.** Mounting reports it; opening the
  older state is an explicit recovery action that records what was lost.
- The format is developed and tested outside heqk. The same code builds on an ordinary computer, which gives the
  crash harness and a recovery tool for a disk taken out of a dead node.

**Suitability for personal data is a gate, not an assumption** (operator, 2026-12-08): HPSF must demonstrate crash
consistency before it holds personal data, and physical power-loss qualification on real drives is a separate
release gate (0082).

## Consequences

- What exists: the commit machinery (a ring of eight roots, a copy-on-write key tree, checksums in the parent's
  pointer, metadata twice, no reuse while a root in the ring names a block, no silent step back) with a harness
  that cuts the power after every write of every short operation sequence. Measured results are in PR #2181 and
  in `docs/storage/testing-and-acceptance.md`.
- What does not exist: objects, chunks, manifests, snapshots, the secondary's replication, and any run on a device.
- The implemented ring of eight roots is the general form of the baseline's two alternating superblocks; the
  specification states the ring and why.

## Amendment 1: a persistent allocation map (operator, 2026-12-12)

Approved from `docs/storage/persistent-allocation-map.md` (#2305), both questions:

- **The volume keeps its allocation map on disk.** The map is written in every commit, copy-on-write, stored
  twice and summed from the root. It is published by the same root write as the tree. The ledger's dead list is
  stored beside it.
  - Mount reads the map instead of walking every tree.
  - Mount still walks when the root has no map, when no copy of a map block is good, and on a recovery mount.
- **This replaces the earlier rule** that the allocation state is "derived from the roots, never trusted on its
  own". The map is now trusted at mount, and checked:
  - against a full walk at every mount in every test, the crash harness included;
  - by scrub, which compares it with the trees and reports any difference as an engine fault.
- **What it means for the owner.** Damage in the newest tree is found by the read that meets it, or by scrub,
  rather than at mount.
  - The rule that a damaged newer state is never replaced silently by an older one is unchanged.
  - A volume mounted from its map is not reported as verified until a scrub has run since it was attached.
- **One format break.** The map lands with ADR 0081's domain-separated hashing, as root version 2, before any
  volume is kept. Volumes of version 1 are test volumes only, and are not migrated.

## Amendment 2: a quota for each namespace (operator, 2026-12-26)

Approved from `docs/storage/namespace-quota.md` (#2958), all four questions:

- **The volume counts each namespace's blocks on disk**: what its objects take now, and what only snapshots
  still hold of what it deleted or replaced. A write that would take the namespace past its limit is refused.
  - This is a format break: root version 3. A version 2 volume is read, and written as version 3 from its
    first commit.
- **The unit is the namespace**, not the device.
- **There is no limit until the owner sets one.**
- **Only a device with the owner's right sets a limit.**

As built, the numbers are in the root block and the limits in one record; the reasons and the cases that are
not counted are in that document, section "As built". Enforcement on a device needs the storage service to
give the engine the memory for the numbers.

## Amendment 3: the owner sets the snapshot schedule (operator, 2026-12-27)

Approved from `docs/storage/snapshot-schedule.md` (#2979), all four questions:

- **The schedule is one stored record** (`HPSFSCH1`) under a reserved raw key. No new root version: a volume
  without the record runs the node's own schedule, and an older engine does not see the record.
- **Ranges:** a period of 6 hours to 7 days, 2 to 31 snapshots kept, each locked for at most 30 days.
- **A floor the command cannot go below:** the schedule cannot be turned off, and a lock is at least one
  period and 7 days.
- **Only a device with the owner's right sets it; every device reads it.**

Not approved, and not built: going below the floor or turning the schedule off, an hourly tier, and the page
in Mission Control. As built: that document, section "As built".
