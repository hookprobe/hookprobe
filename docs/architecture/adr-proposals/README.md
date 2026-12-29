<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR drafts awaiting the operator

These are **drafts, not ADRs**. `docs/adr/` is a protected path that needs a person-authored change
(`tools/ci/heal/protected-paths.txt`), so they are kept here until the operator decides whether to adopt them. The
numbers are the next free ones at `dbe43b8` and may change. Adopting one means moving it to `docs/adr/`, adding
its row to `docs/adr/README.md`, and merging: an ADR is in force when the operator merges it.

| Draft | Title | Existing ADRs it builds on |
|---|---|---|
| [0090](draft-0090-core-and-full-profiles.md) | One system, two deployment profiles: `heqk-only` and `hookprobe-full` | 0003, 0044, 0047, 0058, 0074 |
| [0091](draft-0091-receive-only-rf-sensing.md) | Receive-only RF sensing, network-attached first | 0042 (retired), 0064, 0073, 0084 |
| [0092](draft-0092-time-with-uncertainty.md) | Evidence time carries its uncertainty | 0066, 0089 |
| [0093](draft-0093-device-secrets-and-attestation-key.md) | No shared attestation key now; device secrets tied to the release version after a verified first stage | 0046, 0070 |
| [0089-A3](draft-0089-A3-rf-vocabulary.md) | Amendment: RF records in the evidence graph, and how they may alert | 0089, 0023 |

The operator gave four decisions on 2026-12-24. They, the existing ADR text they conflict with, and the order of
the proposed changes are in [`RATIFICATION_2026-12-24.md`](RATIFICATION_2026-12-24.md). The drafts above were
revised to match.
