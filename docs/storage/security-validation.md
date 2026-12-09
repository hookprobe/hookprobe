<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: security validation programme and status report (2026-12-08)

## 1. The programme

| Test | Method | Required result | Guarantee | Evidence today |
|---|---|---|---|---|
| Server disk inspection | Store a known corpus; image the disk; search for any plaintext, name or key | Nothing found | G1 | None |
| Network capture | Capture every packet of uploads, downloads and enrolment | No plaintext contents or names | G1 | None |
| Server compromise simulation | A modified protocol server tries to read, alter, roll back, and insert a roster key | Reads fail; alterations and rollbacks detected; no device wraps a key to the inserted entry | G1, G5 | None |
| Enrolment without device confirmation | Approve a device in Mission Control only | Session allowed, no namespace key obtained | G2 | None |
| Device revocation | Revoke device A | A cannot connect or obtain the new epoch; B keeps working | G2 | None |
| Isolation | From the protocol server, attempt block ranges, devices and services it has no capability for | Every attempt refused by the kernel | G3 | None |
| Ransomware simulation | A client rewrites and deletes everything it can; then tries to delete and shorten locks | History intact; lock changes refused without the recovery key | G4 | None |
| Snapshot recovery | Restore a snapshot from before a simulated attack | Every file restored, verified by hash | G4 | None |
| Storage tampering | Alter bytes of stored chunks and metadata | Detected on read and by scrub | G5 | **Partial**: the HPSF slices detect a damaged block or chunk and refuse it, read a damaged tree node from its second copy, and **scrub** finds every damaged block a root names. Scrub repairs metadata from its good copy and reports a damaged chunk or data block as lost (`hpsf/tests/scrub.rs`). Not yet: alerting the owner (the product's job), and tampering that keeps the sums consistent, which needs a key: the client's AEAD and the signed roots of ADR 0076 cover that, and no client exists |
| Rollback attempt | Serve an older root | Detected by clients | G5 | None |
| Power interruption | Fault injection on a simulated device; then physical power cuts on real drives | The documented commit guarantee | (durability) | **Simulated, commit machinery only**: 584 sequences, 18,185 cuts, 669,589 disks, every one a whole commit. Physical: none |
| Malicious client | A client exceeds its capability in every command | Refused | G2, G3 | None |
| Abuse and resource limits | Floods of connections, streams, pairing attempts and malformed messages | Bounded memory and CPU; no crash | G3 | None |
| Protocol fuzzing | Coverage-guided fuzzing of every parser reachable before authentication | No crash, no unbounded allocation | G3 | None |
| Cryptographic vectors | RFC test vectors for every primitive and HPKE; interoperability | Exact match | G1 | None |
| Mobile clients | OWASP MASVS assessment | Assessed controls documented | G1, G2 | None |
| Reproducible builds | Two independent builds of node and clients | Bit-identical | G6 | None for storage |
| Independent review | Penetration test; cryptographic review | Findings published with their fixes | G6 | None |

## 2. Status report (as of 2026-12-08)

### Implemented and tested
- HPSF commit machinery (`os/conductor/hpsf`): crash consistency on a simulated device, as above; detection of a
  damaged block; second-copy read of a damaged tree node; no silent step back to an older state.

### Implemented but not independently audited
- Everything in the row above. Nothing in HookProbe Storage has had an independent review.

### Designed but not implemented
- End-to-end encryption and the key hierarchy; the device roster and two-approval enrolment; revocation and key
  epochs; locked snapshots; owner-signed checkpoints; verification on read; HSP and its rate limits; objects,
  chunks and manifests in HPSF; the secondary volume; the isolated services and their kernel interfaces; all
  clients and their platform integrations; reproducible builds for storage components.

### Known limitations (by design)
- The node can delete, withhold or roll back data; rollback is detected, deletion is not prevented.
- Metadata visible to the node: sizes to the chunk, counts, timing, per-device activity.
- Revocation does not protect older objects against an attacker who holds both the old key and their ciphertext.
- Losing every device and the recovery key loses the data.
- Client software sees plaintext; trust in it rests on verifiability.

### Outstanding risks
- No QUIC implementation chosen or evaluated for heqk.
- No kernel interface for blocks or datagrams for an isolated service.
- heqk's sealing root key is synthetic until the hardware root exists.
- No physical power-cut qualification of any drive.
- No reproducible build or independent review yet.
