<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0078 — HookProbe Storage: HSP is the only application protocol; file managers through native client integrations

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0074; that number was taken, so it is 0078 here. The operator's approval of 2026-12-08 added D3.

## Context

The research of 2026-12-08 recommended an SMB 3 subset because it is the one protocol Finder, Explorer and the
iPhone's Files app speak with nothing installed. The operator overruled that: SMB exposes filesystem operations to
a server that must see plaintext names and contents, it rests on a password scheme Microsoft intends to switch off
by default, and it cannot carry the product's model of enrolled devices, capabilities and end-to-end encryption.

## Decision

### D1 — One protocol

HSP is the only application-level storage protocol in v1. Excluded: an SMB server, an NFS server, WebDAV, SFTP, any
dependency on Samba, and any legacy NAS compatibility mode.

### D1a — Our own protocol is not a security claim (operator, 2026-12-08)

HSP-only reduces attack surface only if HSP is small, precisely specified, published and independently tested.
Therefore: the specification is published; its security never depends on secrecy; it uses only established
cryptography; management operations are separate from data operations; every device has narrowly scoped
permissions; revocation is immediate; security events are visible to the owner. The specification is frozen only
after the threat model is reviewed.

### D2 — Transport

HSP runs over QUIC v1 (RFC 9000, with TLS 1.3 per RFC 9001), UDP port 7443 by default. QUIC is used, not
reinvented. It gives encrypted transport, independent streams and migration of a connection between networks.
QUIC protects the connection; it is not the end-to-end encryption, which is the application layer's (0076).

### D3 — Finder, Files and Explorer are client-side integrations

A user reaches the storage from the operating system's own file manager through that system's native extension
point, implemented by the HookProbe client on the device. **These are HSP clients, not additional protocols**: the
node speaks only HSP.

| Platform | Integration | What the user sees |
|---|---|---|
| macOS | File Provider extension | A location in Finder; files appear on demand |
| iOS and iPadOS | File Provider extension | A location in the Files app |
| Windows | Cloud Files API (a sync root with placeholders) | A folder in Explorer; files hydrate on open |
| Android | Documents provider (Storage Access Framework) | A source in the system file picker |
| Browser | A restricted management interface over HTTPS | Device and storage management, not a second protocol |

Encryption and decryption happen inside the client extension; keys stay in the platform's key store. The design is
`docs/storage/client-integration.md`.

### D4 — Time Machine

Time Machine compatibility is explicitly excluded from v1. Backups are a feature of the HookProbe clients.

## Consequences

- Every platform needs a HookProbe client before it can use the storage at all. That is four client applications
  with platform-specific extensions, signing and distribution; it is the largest piece of work outside the device.
- A device with no client has no access. There is no guest path and nothing to fall back to.
- The node needs UDP for an isolated service and a QUIC implementation that runs in heqk's event model; neither
  exists. The choice of implementation is open (HSP specification, section 10) and is made only after
  interoperability and security testing.
