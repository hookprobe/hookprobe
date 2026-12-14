<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The HookProbe app: VPN and NAS in one client (design baseline v0.1.0, 2026-12-12)

Status: **design for review.** Decided by the operator on 2026-12-12: **HTP v2, all native HookProbe, through the
app** (section 7, questions 1 and 2). No client is built. It extends
`docs/storage/client-integration.md` (the NAS side, ADR 0078 D3) to a single app that also carries the VPN, on
six platforms: Windows, macOS, Linux, Android, iOS and iPadOS.

## 1. The idea

One HookProbe app on each device. The user pairs it with the box once, and it gives them two things:
- **the VPN:** a secure tunnel home (to the box) from anywhere, with a kill-switch;
- **the NAS:** the box's encrypted storage, shown inside the system's own file manager like any other drive.

Everything is encrypted on the user's device. The box never holds a key that can read their files.

For the investor: *"One HookProbe app on every device: it connects you safely to home and shows your private,
encrypted storage as a normal drive."*

## 2. The VPN today: the HookProbe protocol (HTP)

The tested VPN is two segments, checked in `legacy/v1` and in `hookprobe-com` (2026-12-12):

| Segment | Today | Code |
|---|---|---|
| Phone or laptop to the mesh gateway | Standard **IKEv2/IPsec**: the phone's built-in VPN, set up by a `.mobileconfig`, no app | strongSwan (`legacy/v1/products/nexus/vpn`), then HSG, an IKEv2/ESP responder in Zig (`hookprobe-com/hsg`) |
| Mesh gateway to the home box | **HTP**, the HookProbe Transport Protocol: UDP, NAT/CGNAT-friendly keepalives, IP packets carried with QoS classes, and a file-transfer extension | `legacy/v1/core/htp/transport/htp.py`, `htp_vpn.py`, `htp_file.py`; `shared/mesh/htp_gateway.py` (Python) |

What this means for the app:
- **Keep from HTP:** UDP transport, NAT and CGNAT traversal, keepalives, IP packet carriage, QoS classes
  (realtime, interactive, bulk, background). These are the right shape for a phone VPN.
- **Do not carry over:**
  - HTP's "keyless" identity (keys derived from sensor entropy and neural state, PoSF) and its optional
    encryption. Neither is a reviewed key exchange.
  - V1's fallback to an all-zero Kyber key (`docs/design/heqk-parity-gaps.md`: never fall back silently).
  - HSG as it stands. Its audit of 2026-03-30 found the IKE_AUTH check skipped, the server's private key built
    into the binary, and any first proposal accepted (NULL encryption included).
- **What the native app changes.** iOS's built-in IKEv2 cannot do post-quantum key exchange; that is why only
  the gateway-to-box segment was meant to be post-quantum. An app does its own cryptography, so with the app
  **the whole path, phone to box, can be post-quantum**. The gateway in the middle also becomes optional: the app
  can reach the box directly, using the mesh only to get through NAT.

**Proposal: HTP v2.** HTP's transport (above), keyed by the handshake heqk already ships and has tested:
- Noise IK with ML-KEM-768 + X25519 (`os/kernel/kernel/src/securechannel.rs`);
- the RFC 6479 anti-replay window, the stateless-cookie guard against handshake floods, and the WAN kill-switch
  (`os/kernel/kernel/src/edge.rs`, row `[P19-edge]`).

One protocol then serves three uses: the app to the box, the box to the mesh, and HSP for storage inside it.

## 3. One core, thin shells

| Part | Language | What it holds |
|---|---|---|
| **Core** (shared) | Rust, the same code on every platform | Pairing and the device identity; the VPN tunnel protocol; HSP (`docs/storage/hsp-v1-spec.md`); the end-to-end layer (`docs/storage/key-management.md`); the local index; transfers with resumption; conflict detection |
| **Shell** (per platform) | The platform's own language (Swift, Kotlin, C#/C++, Rust on Linux) | The system extensions the OS loads; pairing and settings screens; the platform key store |

The rule "Rust or C, from scratch, no Linux, no Python" applies to the **box**. A client shell uses each
platform's own interfaces because the system loads nothing else as an extension. The core is the same code the
box's tests talk to, so the protocol is proven once.

## 4. What each platform uses

| Platform | VPN | NAS in the file manager | Key store |
|---|---|---|---|
| Windows 10/11 | Wintun (a TUN driver) and a service | Cloud Files API: a folder in Explorer with on-demand files | TPM through CNG |
| macOS | Network Extension (packet tunnel provider) | File Provider: a location in Finder's sidebar | Secure Enclave and Keychain |
| iOS, iPadOS | Network Extension (packet tunnel provider) | File Provider: a location in the Files app | Secure Enclave and Keychain |
| Android | VpnService | Documents provider (Storage Access Framework) | Android Keystore (StrongBox where present) |
| Linux | The kernel TUN device | A FUSE mount (Linux has no File Provider equivalent) | TPM where present, else the user's keyring |

- macOS and iOS share most of their shell code: both use Network Extension and File Provider.
- On iOS the VPN and the File Provider run as separate extensions with tight memory limits. The core must stay
  small: no large in-memory index, and transfers streamed chunk by chunk.
- Time Machine is not covered in v1 (ADR 0075 D4).

## 5. How the two features fit together

- **One pairing, one identity.** Pairing creates the device key in the hardware key store, and the box
  enrols it once. The same identity opens the VPN and authorises HSP. Revoking the device on the box cuts both.
- **Storage through the tunnel when away.** At home the app reaches HSP on the LAN directly. Away, HSP runs inside
  the VPN, so the box exposes one port to the internet, not two.
- **The kill-switch never blocks the NAS at home.** It cuts WAN traffic when the tunnel is down (as the box's
  own kill-switch does, `os/kernel/kernel/src/edge.rs`); LAN access to the box stays open.
- **The keys stay separate.** The tunnel's keys protect the connection. The file keys
  (`docs/storage/key-management.md`) protect the content. A compromised tunnel exposes no file.

## 6. What the user must be able to rely on

- A file shown as uploaded is committed on the box (and replicated, where shown so).
- A file opened offline is either available (pinned or cached) or clearly not.
- Two devices changing one file give two versions and a visible conflict, never a silent overwrite.
- The VPN shows when it is protecting traffic and when it is not; it never fails open silently.
- Signing out or revoking the device removes its keys and its cached plaintext.

## 7. Decisions and open questions

Decided (operator, 2026-12-12: "HTP v2 all native hookprobe via the app"):
1. **HTP v2 (section 2).** HTP's transport, keyed by heqk's Noise IK + ML-KEM-768 handshake, replaces the keyless
   identity. The mesh gateway moves to HTP v2 as well.
2. **No IKEv2 path.** Remote access is native HookProbe only, through the app, post-quantum end to end. The
   built-in IKEv2 VPN (strongSwan, HSG) is not carried forward, so HSG's audit findings are not fixed but retired
   with it. A device without the app has no remote access.

Still open:
3. **Distribution.** App Store and Play Store accounts, Windows code signing, and Linux packages (one of
   Flatpak or a plain package). Each needs a release step and a signing key the operator holds.
4. **Licence of the shells in the stores.** Settled by ADR 0086 (2026-12-14): the code is under the HookProbe Home
   and Research License, not a copyleft licence. FORENSICS SRL, as licensor, publishes the store builds on its own
   terms, so the copyleft conflict with App Store terms no longer arises (`LICENSING.md`).
5. **Order.** A proposal: the core first, tested against the box; then macOS and iOS (one shell family, both
   extensions); then Windows and Android; Linux last.

## 8. Steps

0. HTP v2 written down: `htp-v2-spec.md` (packet types, the handshake, NAT traversal,
   QoS, rekeying), and ADR 0083, since it replaces V1's HTP and the IKEv2 path.
1. The core: pairing, the HTP v2 tunnel, HSP and the end-to-end layer, with tests against the box's engine in CI.
2. The macOS and iOS shells: the tunnel and File Provider, behind a TestFlight build.
3. The Windows shell (Wintun, Cloud Files) and the Android shell (VpnService, Documents provider).
4. The Linux shell (TUN, FUSE).
5. Acceptance rows in `docs/storage/testing-and-acceptance.md` for every point of section 6, on every platform.
