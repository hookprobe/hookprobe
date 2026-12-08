<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0081 — HookProbe Storage: cryptographic agility and versioned formats

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0077; that number was taken, so it is 0081 here.

## Context

Stored data outlives algorithms. heqk is crypto-agile by policy (ADR 0002) and already ships hybrid post-quantum
key exchange elsewhere. A storage format that fixes its algorithms cannot be migrated without rewriting everything
it holds.

## Decision

- HSP and HPSF carry explicit versions and suite identifiers, negotiated or recorded in every structure that
  depends on them. No algorithm is substituted without a versioned migration.
- **Suite 1** (the initial candidate; not a claim of completed cryptographic review):

  | Purpose | Algorithm |
  |---|---|
  | Integrity trees and checksums | SHA-256, with domain-separated leaf and node hashing (as RFC 9162) |
  | Key derivation | HKDF-SHA-256 |
  | Key agreement | X25519 |
  | Distribution of namespace keys | HPKE (RFC 9180): X25519, HKDF-SHA-256, ChaCha20-Poly1305 |
  | Authenticated encryption | ChaCha20-Poly1305 |

- No primitive is invented. Each construction is implemented against its RFC and that RFC's test vectors.
- The formats leave room for a standardised post-quantum key encapsulation (ML-KEM) in the key-distribution
  step, as a new suite with a defined migration for existing envelopes. No custom hybrid is designed here.

## Consequences

- ChaCha20-Poly1305, X25519, HKDF-SHA-256 and ML-KEM-768 are already dependencies of the kernel workspace; HPKE
  is new code and gets the RFC's vectors and an interoperability test.
- Because the node never decrypts user data (0076), the bulk cipher runs on clients. The node's own cryptography
  is QUIC's and its checksums.
