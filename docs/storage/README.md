<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: the STORAGE-00 specification package (baseline v0.1.0, 2026-12-08)

The operator approved this architecture on 2026-12-08: end-to-end encryption mandatory, NVMe primary with a USB
secondary, HSP as the only application protocol, HPSF as the storage format. These files are the specification
baseline for review. **They are specifications, not implemented code**, except where a file says what exists.

| File | What it specifies |
|---|---|
| `hsp-v1-spec.md` | HSP, the HookProbe Storage Protocol |
| `hsp-vectors.md`, `hsp-vectors.py` | Byte-level test vectors: a command across a session, a stored object; the script that computes them |
| `hpsf-v1-spec.md` | HPSF, the HookProbe Persistent Storage Format |
| `key-management.md` | The key hierarchy, enrolment, revocation, recovery |
| `client-integration.md` | Finder, Files and Explorer through native client extensions |
| `threat-model.md` | The formal threat model: the governing principle, eight adversaries, what holds, what does not, how it is tested. **HSP is not frozen until it is reviewed** |
| `security-guarantees.md` | The six guarantees, their qualifications, and how they may be stated to customers |
| `security-validation.md` | The security validation programme and the status report |
| `kernel-interface-requirements.md` | What storage asks of the heqk kernel, for its owners' review |
| `testing-and-acceptance.md` | The acceptance criteria, with the evidence that exists for each |
| `allocation-at-scale.md` | What mount and reclaim cost as a volume grows (measured 2026-12-11), and the options |
| `persistent-allocation-map.md` | Proposal for decision: keep the allocation map on disk so mount stops walking every tree (a format change) |
| `namespace-quota.md` | Proposal for decision: count each namespace's blocks, with what snapshots hold, and refuse past a limit (a format change) |
| `finding-changed-files.md` | Approved and built 2026-12-28/29, client only: files that have not changed are not read, and each is read again within 30 days |
| `file-dates.md` | Proposal for decision: keep the date a file was last changed, sealed with its name (client only) |
| `snapshot-aware-reclaim.md` | Proposal for decision: reclaim on a volume with snapshots; a scheduled walk now, a format change only if the bench disk asks for it |

Decisions: `docs/adr/0075` to `0082`. Research: `docs/research/heqk-nas-research-2026-12-08.md`.

Words used as in a standard: **must** is a requirement of v1; **should** is expected unless a stated reason
prevents it; **open** marks a question this baseline does not settle.
