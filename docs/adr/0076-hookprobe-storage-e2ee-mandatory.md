<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0076 — HookProbe Storage: end-to-end encryption is mandatory

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0072; that number was taken, so it is 0076 here.

## Context

A storage node on the home network is a target. The research found that eleven of the twenty NAS-vendor entries in
CISA's catalogue of exploited vulnerabilities are tied to ransomware. A design in which the node can read the data
makes every compromise of the node a compromise of the data.

## Decision

### D1 — One mode

End-to-end encryption is the default and the only data-protection mode of HSP v1. There is no mode in which the
node stores plaintext, and no server-side master key.

- File contents are encrypted on the client before they leave it; the node stores and serves ciphertext.
- File names, directory names and structure, content types, tags and snapshot labels are inside encrypted
  manifests. Logical sizes are hidden where practical.
- Enrolling a device gives it cryptographic access (the namespace key, wrapped to its public key); the node only
  stores the wrapped envelopes.
- Revoking a device rejects its sessions and rotates the namespace key epoch (`docs/storage/key-management.md`).

### D1a — The node cannot obtain keys by impersonating a device

Devices wrap keys only to public keys on a roster signed by devices, and a new device's key access needs
confirmation on an already enrolled device (`docs/storage/threat-model.md`, E1 and E2). Approval in Mission
Control authorises a session, never key access.

### D2 — Recovery is the owner's

The owner receives an offline recovery key at first set-up, and the set-up is not complete until a recovery has
been rehearsed. **Losing every enrolled device and the recovery key loses the data.** Nobody, the vendor included,
can replace a lost recovery key.

### D3 — What it does not protect, stated in the product

- The node can still delete, withhold, replay or roll back ciphertext. Clients keep the last trusted root
  generation and verify owner-signed checkpoints (HSP specification, section 9) so that a rollback is detected.
- Revocation cannot erase plaintext or keys a device already copied.
- Volume usage, object counts, object sizes rounded to chunks, and timing are visible to the node. The
  specification lists these leaks; the product does not claim metadata privacy beyond them.

## Consequences

- No server-side search, previews, thumbnails or content scanning: those are client features or do not exist.
- Deduplication is per namespace at most; global content-based deduplication is off because equality reveals who
  holds the same file.
- Key management becomes the most serious risk in the product and gets its own specification and tests.
- The primitives are in the tree already for other uses (ChaCha20-Poly1305, X25519, HKDF-SHA-256, ML-KEM-768);
  HPKE is not, and is implemented against RFC 9180 with its test vectors (0081).
