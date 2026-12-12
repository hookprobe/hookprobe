<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0083 — Remote access is HTP v2 only, through the HookProbe app

**Status:** **Accepted (operator, 2026-12-12):** "HTP v2 all native hookprobe via the app". The handshake, records,
anti-replay and rekeying are built in heqk and QEMU-proven. The outer header, the tunnel contents, roaming,
pairing, the relay and the app are specified, not built.
**Date:** 2026-12-12 · **Deciders:** operator
**Relates to:**
- [ADR 0004](0004-secure-edge-transport.md): HTP kept, handshake hardened. This record extends its scope from node
  to node to user devices, and answers its open question 1.
- [ADR 0078](0078-hookprobe-storage-hsp-only.md): HSP only, with client integrations.
- [ADR 0076](0076-hookprobe-storage-e2ee-mandatory.md): end-to-end encryption.

**Specifications:**
- [`docs/design/htp-v2-spec.md`](../design/htp-v2-spec.md): the protocol.
- [`docs/design/hookprobe-client-app.md`](../design/hookprobe-client-app.md): the app.

## Context

The VPN tested with V1 had two segments:
1. **Phone to the mesh gateway:** standard IKEv2/IPsec, the phone's built-in VPN with no app. First strongSwan
   (`legacy/v1/products/nexus/vpn`), then HSG, an IKEv2/ESP responder in Zig (`hookprobe-com/hsg`).
2. **Gateway to the home box:** HTP (`legacy/v1/core/htp`, Python).

This design had three problems:
- **No post-quantum protection on the phone segment.** iOS's built-in IKEv2 supports neither RFC 9370 nor ML-KEM.
- **Plaintext at the gateway**, between the two segments.
- **HSG's audit (2026-03-30) found critical defects:**
  - the IKE_AUTH check was skipped;
  - the server's private key was built into the binary;
  - any first proposal was accepted, NULL encryption included.

heqk already ships HTP v2's handshake (ADR 0004): `securechannel.rs`,
`Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256`, with rows `[P19-noise]`, `[P19-noise-over-udp]`, `[P19-edge]`
and `[P-rekey]`. The HookProbe app is needed anyway for storage (ADR 0078 D3). Once the app exists, it can do its
own cryptography.

## Decision

1. **HTP v2 is the one remote-access protocol.**
   - It covers the app to the node, the node to the mesh relay, and node to node.
   - Its handshake is the built Noise IK-analog, with X25519 + ML-KEM-768 at every key agreement. This settles
     ADR 0004 open question 1: IK, not XX, because the device knows the node's static keys from pairing.
2. **User devices use it only through the HookProbe app**, on Windows, macOS, Linux, Android, iOS and iPadOS.
   - **No IKEv2/IPsec path.** strongSwan and HSG are retired, not repaired.
   - A device without the app has no remote access.
3. **End to end, phone to node, post-quantum.**
   - A mesh relay forwards records by receiver index and never holds a session key.
   - This replaces V1's plaintext hop at the gateway.
4. **Dropped from V1:** the keyless identity (keys derived from sensor and neural state, PoSF), NSE as
   encryption, the PSK-only handshake, and any fallback to a weaker mode (ADR 0004).
5. **One pairing, one device key, for VPN and storage.**
   - The node shows a QR code. The app creates its key in the platform's hardware key store, and the node
     enrolls it once.
   - The same key authenticates HTP v2 and HSP. Revocation ends both.
6. **Storage when away runs inside HTP v2.** The node exposes one UDP port. HSP keeps its own authentication, and
   files stay end-to-end encrypted by the app (ADR 0076).

## Consequences

- **The app becomes required for remote access.** Its quality and its store presence are product-critical.
- **The mesh gateway moves to HTP v2 as well.** V1's gateway (`htp_gateway.py`) and HSG are not carried forward.
- **New work, specified in `htp-v2-spec.md`:**
  - the outer header with receiver indices;
  - the tunnel contents (IP packets, CBOR control);
  - roaming by last verified address;
  - pairing;
  - the relay;
  - the app's kill-switch.
- **The device signature suite needs a decision.** The handshake verifies Ed25519 today. The Secure Enclave
  (Apple), common TPMs and Android StrongBox hold P-256. The proposal is ECDSA P-256 for hardware-held device
  keys, Ed25519 for nodes, and ML-DSA-65 as a co-signature later (ADR 0004 roadmap).
- **Before release:**
  - every parser is fuzzed;
  - the handshake and the device suite are reviewed externally;
  - the app core interoperates with the node byte for byte in CI.

  HSG's audit is the reason: an unreviewed state machine skipped its authentication check.

## Open

1. The device signature suite (above).
2. Store accounts and signing keys (App Store, Play Store, Windows code signing, Linux packages): operator steps.
3. Whether the App Store builds need the commercial licence (`LICENSING.md`), since the code is HRL-1.0.
