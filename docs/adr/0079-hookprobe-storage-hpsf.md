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
