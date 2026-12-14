<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: the six security guarantees and how they may be stated (baseline v0.1.0)

Status: product direction (operator, 2026-12-08). **These are architectural objectives, not claims about the
current implementation.** A guarantee may be stated publicly only when its test in `security-validation.md` is in
the "implemented and tested" category, and with its qualification.

## 1. The six guarantees

| # | Guarantee | Qualification that always goes with it | Threat-model sections |
|---|---|---|---|
| G1 | **End-to-end encryption.** Files are encrypted on your device; the storage node stores ciphertext and holds no key that can read it | A compromised device exposes what it can read; sizes and timing are visible to the node | 6.1, 6.6 |
| G2 | **Device identity.** Every device has its own key and must be enrolled; you can revoke one device without changing the others | Revocation cannot make a device forget what it already read | 6.2, 6.5 |
| G3 | **Isolation.** The network-facing storage service has no unrestricted access to disks, root keys or other heqk services | Isolation limits what a flaw reaches; it does not remove the flaw | 6.1, ADR 0080 |
| G4 | **Ransomware resilience.** Recovery points are locked; a compromised device cannot erase them | Within the retention period you choose; not if the node itself is compromised | 6.4 |
| G5 | **Integrity.** Your devices verify every piece of data they receive; tampering and rollback are detected | Detection, not prevention: a node can still delete or withhold | 6.1, 6.8 |
| G6 | **Verifiable security.** Published protocol, published source, reproducible builds, independent testing, a status report that states limits | Only as far as each item is actually done, and the report says which | 8 |

## 2. The sentence customers can understand

> Even if someone compromises your storage node, they do not gain access to the files on it.

With: a compromised phone or laptop can expose files while they are open; sizes, timing and traffic patterns may
leak information; a malicious node can still withhold or delete data. End-to-end encryption is not a substitute
for securing your devices or for a second copy.

## 3. Approved statements (once their tests pass)

- Your files are encrypted before they leave your device. Your HookProbe Storage node stores encrypted data
  without holding the keys needed to read it.
- Each device must be authorised. You can revoke access.
- Your data is protected by integrity verification and recoverable snapshots.
- Your storage infrastructure does not need to be trusted with the contents of your private files.
- Your storage. Your keys. Your control.

## 4. Words not used

"Unhackable", "military-grade", "100 % ransomware proof", "zero-knowledge" (unless defined and demonstrated), "bank-
level", "secure" without saying against what, and any claim of security because the protocol is our own.

## 5. Why HSP-only is not by itself a security claim

A protocol of our own reduces attack surface only if it is small, precisely specified, published and independently
tested; an undocumented or unreviewed protocol is a risk, not a feature. HSP is therefore published, uses only
established cryptography, keeps management operations separate from data operations, gives every device narrow
permissions, and makes security events visible to the owner.

## 6. Keys on client devices

| Platform | Where the device key lives |
|---|---|
| iPhone, iPad | Keychain, with the Secure Enclave where available |
| macOS | Keychain, with the Secure Enclave where the Mac has one |
| Android | Android Keystore, hardware-backed where available |
| Windows | The platform's protected key storage, with the TPM where available |

Clients are assessed against OWASP MASVS (mobile) and the authorisation design against NIST SP 800-207's
principles.
