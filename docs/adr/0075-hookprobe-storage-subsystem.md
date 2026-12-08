<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0075 — HookProbe Storage: storage as a first-class heqk subsystem

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0071; that number was taken, so it is 0075 here. **This number held another text for a few hours:** a proposed record for an SMB-first NAS (`0075-heqk-file-serving-nas.md`, merged in #2177, never accepted). The operator overruled it the same day and directed that the storage records be 0075 to 0082; that first text is in the repository's history and its research stays in `docs/research/`. No accepted decision is overwritten. Kernel interfaces named here are requirements submitted to the kernel's owners for review (`docs/storage/kernel-interface-requirements.md`); this record does not decide them.

## Context

The operator's mission for heqk includes storage for a household's own data with no Linux, POSIX layer or Python
underneath. Until today the repository had no decision on it. The research of 2026-12-08
(`docs/research/heqk-nas-research-2026-12-08.md`) found that every layer has precedent in Rust but that nobody has
published the assembled system, and that the exploited record of consumer NAS devices is command injection, path
traversal and missing authentication in web and add-on code, not memory corruption.

The operator then set the architecture: not a computer that shares folders, but **a secure storage node that makes
personal data available to authenticated devices however they connect**. This record is the umbrella; 0076 to 0082
are its parts.

| Record | Decides |
|---|---|
| 0075 (this) | Storage is a native heqk subsystem; scope, names, order of work |
| 0076 | End-to-end encryption is mandatory |
| 0077 | Hybrid storage: NVMe primary, USB secondary |
| 0078 | HSP is the only application protocol; desktop and phone file managers through native client integrations |
| 0079 | HPSF: copy-on-write transactional storage |
| 0080 | The protocol server and the storage engine run as isolated services |
| 0081 | Cryptographic agility and versioned formats |
| 0082 | No acknowledgement before durability |

## Decision

### D0 — The governing security principle (operator, 2026-12-08)

> Build a storage system where neither the storage hardware, its administrator, nor a compromised network service
> automatically becomes trusted with the user's private data.

HookProbe Storage is a **personal data vault**, not a network file server: the owner controls the keys, the
identity of every device, authorisation and recovery. Security is the reason to choose it, and it must be
understandable, demonstrable and independently verifiable. Six guarantees follow (end-to-end encryption, device
identity, isolation, ransomware resilience, integrity, verifiable security), defined with their qualifications in
`docs/storage/security-guarantees.md`. They are objectives, not claims: none is stated publicly before its test in
`docs/storage/security-validation.md` passes. **The formal threat model (`docs/storage/threat-model.md`) is reviewed
before the HSP specification is frozen.**

### D1 — What it is

**HookProbe Storage** is a module of HookProbe OS on heqk, written in Rust, capability-gated by the Platform
Manifest like every other module: a board without qualified storage does not show it. It is standalone by
default (no account, no cloud). Its two specifications are **HSP**, the HookProbe Storage Protocol
(`docs/storage/hsp-v1-spec.md`), and **HPSF**, the HookProbe Persistent Storage Format
(`docs/storage/hpsf-v1-spec.md`). The name HFS is not used: it is Apple's.

### D2 — Who owns what

- heqk owns hardware, isolation and enforcement.
- HPSF owns persistent data and transactional consistency.
- HSP owns communication and storage operations.
- Clients own the encryption keys and the plaintext.
- The owner controls which devices are enrolled and what they may reach.

### D3 — Hardware independence

Storage code reaches hardware only through the interfaces of `docs/storage/kernel-interface-requirements.md`
(block, datagram, time, entropy). The first hardware is the CM5 with 8 GB; the N100 and other heqk boards follow
without change to the storage code. The shared crates build and are tested on an ordinary computer.

### D4 — Not in v1

Time Machine compatibility (explicitly excluded by the operator). SMB, NFS, WebDAV and SFTP servers (0078). RAID.
Server-side indexing, previews or malware scanning of content (the server holds ciphertext, 0076). Global
deduplication across namespaces. Distributed multi-node storage beyond the local secondary (a later milestone).

### D5 — Order of work

| Milestone | Work | Gate |
|---|---|---|
| STORAGE-00 | These eight records, the two specifications, the formal threat model, the security validation programme, the kernel requirements | Threat-model review, then specification freeze |
| STORAGE-01 | HPSF on a host: objects, chunks, transactions, snapshots, recovery | Crash-consistency tests |
| STORAGE-02 | HSP: QUIC, device identity, capabilities, transfer, resumption | Protocol interoperability and fuzzing |
| STORAGE-03 | First client (macOS) with Finder integration | End-to-end encryption verified |
| STORAGE-04 | heqk block integration: NVMe, USB, the service boundary | Physical storage qualification |
| STORAGE-05 | CM5 appliance | 72-hour soak and power-cut qualification |
| STORAGE-06 | iOS, Windows, Android clients | Multi-device qualification |
| STORAGE-07 | Remote nodes, encrypted replication | Distributed consistency tests |

HPSF is not considered suitable for personal data until it has demonstrated crash consistency (STORAGE-01), and
physical power-loss qualification is a separate release gate (STORAGE-05).

### D6 — What this record does not touch

Secure-boot fuses, root-key custody and every existing heqk decision stay as they are. In particular the
DataVolume, its artifact store and evidence log (ADR 0055, 0056, 0066), the signed workload loader (ADR 0074), the
x86-64 port (ADR 0068) and the hardware programme (ADR 0064) are unchanged: HPSF volumes are separate volumes and
never a region of the DataVolume.

## Consequences

- heqk gains its first general store of user data and its first network service that is not Mission Control. Both
  are new attack surface and new places where a defect loses data; records 0079, 0080 and 0082 are the price of
  admission.
- Where the code lives: the first HPSF slice is `os/conductor/hpsf` (PR #2181), in the Conductor's workspace
  because that workspace is already tested by gate g1. The storage crates move to a workspace of their own
  (`os/storage`) when the gate is wired for it; that move changes no interface.
- The kernel work this needs is not scheduled and competes with the gaps its owners are closing now.
