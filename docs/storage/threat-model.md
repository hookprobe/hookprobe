<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: formal threat model (baseline v0.2.0, 2026-12-08)

Status: for review. **The HSP specification is not frozen until this threat model has been reviewed** (operator,
2026-12-08). Nothing described here is implemented except where section 9 says so.

## 1. Governing principle

> Build a storage system where neither the storage hardware, its administrator, nor a compromised network service
> automatically becomes trusted with the user's private data.

HookProbe Storage is a **personal data vault**, not a network file server: the owner controls the keys, the
identity of every device, authorisation and recovery. Every design decision in HSP, HPSF and the heqk storage
subsystem is checked against this sentence.

## 2. Assets

| Asset | Property that matters |
|---|---|
| File contents and names | Confidentiality, integrity |
| Version history and snapshots | Availability, integrity |
| Namespace keys, object keys | Confidentiality (held only by enrolled devices) |
| The owner's recovery key | Confidentiality, and that it exists at all |
| The device roster (which public keys are enrolled) | Integrity: who may receive keys |
| The node's identity key | Integrity: clients connect to the node they paired with |
| The node's availability | Availability (not protected against the node itself) |

## 3. Trust boundaries

1. **Client device**: plaintext and keys exist here. Trusted while it is enrolled and not compromised.
2. **The network**: trusted for nothing.
3. **The storage node** (heqk, the protocol server, the engine, the disks): **trusted for availability only**.
   It is never trusted with confidentiality, and integrity is verified by clients, not assumed.
4. **The vendor's software supply** (node images, client applications): see section 6.7; this is the trust the
   design cannot remove and must make verifiable.

## 4. Design elements the threats below rely on

These are added to the specifications by this threat model:

- **E1. A device roster signed by devices, not by the node.** Each enrolled device's public key is an entry signed
  by an already enrolled device (the first device signs its own at set-up, bound to the node identity it paired
  with). Clients keep the roster and verify every change. **A device wraps a namespace key only to a public key on
  a roster it has verified.** The node stores and serves the roster and cannot add an entry.
- **E2. Two approvals to enrol.** Mission Control approval authorises the new device's *session* at the node.
  *Key access* additionally needs confirmation on an already enrolled device, where the user compares a short code
  derived from the new device's public key, shown on both screens. Node-side approval alone gives no key.
- **E3. Locked recovery points.** The node takes snapshots on a schedule; each is locked for a retention period.
  No device capability can delete a locked snapshot or shorten a lock; only a request signed with the owner's
  recovery key can, and it takes effect after a delay during which every enrolled device is told. A full disk
  refuses new writes rather than dropping a locked snapshot, and the owner is warned before that point.
- **E4. Owner-signed checkpoints** (HSP section 9) and the highest root generation remembered per client, to
  detect rollback.
- **E5. Verification on read.** A client verifies every chunk (AEAD) and the object's Merkle root before it hands
  data to the system. It never trusts the node to have returned the right bytes.
- **E6. Bounded resources per source.** Rate limits per device and per unauthenticated address; pairing attempts
  limited; memory bounded under any input (HSP section 5).
- **E7. Management separate from data.** Enrolment, revocation, retention and recovery are management operations
  needing an owner-class capability; a data capability can never perform them.

## 5. Adversaries and what each can do

| # | Adversary | Capabilities assumed |
|---|---|---|
| A1 | Malicious or compromised storage server | Full control of the node and its disks; the protocol server's code is theirs |
| A2 | Stolen device | Physical possession of an enrolled phone or laptop, locked or unlocked |
| A3 | Compromised client | Code running on an enrolled device with that device's keys and capabilities |
| A4 | Ransomware | A compromised client (A3) whose goal is to encrypt or destroy data and its history |
| A5 | Malicious administrator | Anyone who controls Mission Control or the node physically; also a malicious vendor update to the node |
| A6 | Physical disk theft | The NVMe or USB drive, or the powered-off node |
| A7 | Recovery-key loss | Not an attacker: the owner loses the recovery key, with or without remaining devices |
| A8 | Network attacker | Anything on the network path: listen, inject, replay, impersonate a node, flood |

## 6. Each adversary: what holds, what does not, how it is tested

### 6.1 A1, malicious or compromised storage server

| Holds | Because |
|---|---|
| Cannot read contents or names | E2EE: the node never holds namespace, object or recovery keys (ADR 0076) |
| Cannot get keys by inserting its own public key | E1: devices wrap keys only to roster entries signed by devices |
| Serving altered data is detected | E5: AEAD per chunk and the Merkle root in the encrypted manifest |
| Serving an older state is detected | E4: clients refuse a generation lower than one they have seen; checkpoints |

| Does not hold | Stated to the owner as |
|---|---|
| Deleting or withholding data | The node can destroy what it stores; the secondary and a remote copy are the answer |
| Ignoring a revocation | A revoked device gets no new key epoch (that is client-side); but a malicious node may still serve it old ciphertext |
| Metadata | Sizes to the chunk, counts, timing, which device writes when (HPSF section 11) |
| A client that was never online since a rollback | It cannot tell a rollback it never saw beyond the checkpoints it can fetch |

Tests: server disk inspection (no plaintext); a modified protocol server that tries to read, alter, roll back and
insert a roster key; all must fail or be detected.

### 6.2 A2, stolen device

| Holds | Because |
|---|---|
| Keys cannot be copied off the device | The device identity key lives in the platform's hardware-backed key store where one exists |
| Using keys needs the owner present | Key use requires the platform's user authentication (biometric or passcode) |
| The device loses access | Revocation: the node rejects its sessions; a new namespace key epoch is given only to remaining devices |
| Future objects are safe | They use the new epoch |

| Does not hold | Stated as |
|---|---|
| What the device already holds | Cached plaintext, and the old epoch's key: any ciphertext of older objects the thief can obtain elsewhere (for example a stolen disk, A6) can be decrypted |
| Full protection of old objects | Needs re-encrypting their contents under new keys; offered as an explicit, costly re-key operation, not done by revocation |

Tests: revoke device A, device B keeps working; device A cannot connect, cannot obtain epoch N+1, cannot decrypt
an object created after revocation.

### 6.3 A3, compromised client

| Holds | Because |
|---|---|
| It cannot exceed its capabilities | Capabilities are per device and checked by the node on every operation |
| It cannot destroy history | E3: locked snapshots; objects are immutable generations |
| It cannot perform management operations with a data capability | E7 |

| Does not hold | Stated as |
|---|---|
| Everything that device could read | Exposed. E2EE does not protect against the endpoint |
| A malicious enrolment | A compromised enrolled device can approve a new device (E2). Every roster change is announced to all devices and the owner; requiring two devices to approve is an open policy choice |

Tests: a client with a read-only capability tries every write and management command; a data capability tries
enrolment, revocation, retention change.

### 6.4 A4, ransomware

| Holds | Because |
|---|---|
| Previous versions survive | Encrypting a file creates a new generation; the old one stays in locked snapshots (E3) |
| Mass deletion does not erase history | Deletion removes from the current root only |
| Mass change is visible without plaintext | The node sees the rate of new generations and deletions per device and can alert the owner (the count is built, `hsp_core::Core::mass_change`; telling the owner is not) |
| Recovery is possible from a clean device | Restore a snapshot from before the attack |

| Does not hold | Stated as |
|---|---|
| Ransomware that waits out the retention period | Retention length is a trade-off with disk space; the owner sets it within limits |
| A compromised node | E3 is enforced by the node; if the node is compromised (A1), availability is lost; the secondary and a remote copy are the answer |

Tests: a simulated ransomware client rewrites and deletes everything it can; a snapshot from before restores every
file, verified by hash; an attempt to delete or shorten a lock without the recovery key fails.

### 6.5 A5, malicious administrator

For a home product the administrator is whoever controls Mission Control or holds the node, and, through updates,
the vendor.

| Holds | Because |
|---|---|
| Approving a device in Mission Control gives no keys | E2: key access needs confirmation on an enrolled device |
| A malicious node update cannot read data | It makes the node malicious (A1), which E2EE answers |
| Retention cannot be removed from Mission Control alone | E3: needs the owner's recovery key |

| Does not hold | Stated as |
|---|---|
| Availability | The administrator can wipe the node |
| **A malicious client update** | **The irreducible trust.** Client software sees plaintext and keys. The answer is verifiability, not prevention: published source (source-available, ADR 0086), reproducible client builds, signed releases, and independent review (section 8). Until reproducible builds exist this is an open risk and is stated as one |

### 6.6 A6, physical disk theft

| Holds | Because |
|---|---|
| No plaintext on the disk | Everything HPSF stores is client ciphertext, wrapped keys and opaque identifiers |
| The node's identity key is not on the storage disk | It is under heqk key custody, not in an HPSF volume |

| Does not hold | Stated as |
|---|---|
| Metadata | Sizes, counts, structure of the tree |
| Theft of the whole node | Today heqk's sealing root key is synthetic until the hardware root exists (repository survey); a thief with the node may obtain its identity and impersonate it, which makes it A1, not a reader |
| Theft of the disk together with a stolen device's old keys | See A2 |

Tests: image the disk after storing a known corpus; search for any plaintext, file name or key.

### 6.7 A7, recovery-key loss

| Situation | Outcome |
|---|---|
| Recovery key lost, at least one device left | Recoverable: an enrolled device creates a new recovery key and re-wraps the root; the old one is invalidated |
| All devices lost, recovery key kept | Recoverable from the recovery key alone, on a new device |
| All devices and the recovery key lost | **The data is lost.** Nobody, including the vendor, can recover it. This is the consequence of the owner holding the keys and is stated at set-up |

Mitigations: set-up is not complete until a recovery has been rehearsed; the product periodically asks the owner
to confirm they still hold the recovery key (by proving knowledge, not by uploading it); splitting the recovery key
among trusted people with an established secret-sharing scheme is an open option, to be chosen and reviewed
separately, never designed here.

### 6.8 A8, network attacker

| Holds | Because |
|---|---|
| Nothing readable on the wire | The HTP v2 session's records (ADR 0078 amendment 1; QUIC/TLS 1.3 before 2026-12-16), and inside them ciphertext only |
| No impersonation of the node | Clients pin the node's identity at pairing; a discovery announcement is never trusted |
| No replay | AUTH_DEVICE is bound to the TLS exporter of the connection; requests carry ids |
| Floods are bounded | E6 |

| Does not hold | Stated as |
|---|---|
| Traffic analysis | Volume and timing are visible |
| Denial of service by volume | Bounded in cost to the node, not prevented |

## 7. Removed by construction

There is no shell, interpreter or add-on application on the node, so the command-injection and web-script families
that dominate the exploited record of consumer NAS devices have nothing to act on. This removes a class, not the
need to test this product's own authentication, capability checks and parsers.

## 8. What makes the claims verifiable

- The HSP specification is published; security does not depend on it being secret.
- Primitives and constructions are established ones with RFC test vectors; none is invented (ADR 0081).
- Node and client source is published under HRL-1.0; reproducible builds are a requirement for both (not yet
  established for any storage component).
- Independent penetration testing and a cryptographic review before release.
- Crash-recovery tests published with their results.
- A security status report (`security-validation.md`) that separates implemented and tested, implemented but not
  independently audited, designed but not implemented, known limitations and outstanding risks.

## 9. What exists today

As of 2026-12-13, on a simulated device and in QEMU only: the HPSF engine, the HSP command core and the kernel's
bench storage service. `security-validation.md`, section 2, lists what each does and what is tested.

**No client application exists. Enrolment, revocation and checkpoints are designed, not implemented; of
end-to-end encryption there is a draft of the object encryption as a library (`hsp-client`, feature `seal`, no
cryptographic review), and a search of a simulated disk that finds nothing of a sealed corpus
(`hsp-client/tests/disk.rs`).** Of the protections in this document, the ones the node code has today are: crash consistency,
detection of damaged blocks and chunks, scrub and repair from a second volume, and locked snapshots on a
schedule (E3, without the owner's recovery request).
