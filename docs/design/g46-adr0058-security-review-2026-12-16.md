# G46 security review: ADR 0058 owner-signed configuration (2026-12-16)

Release gate item: SEC-05 (`tools/release-gate/items.txt` line 40, `signoff:g46-security-review`).

## Scope

- Commit reviewed: `6bb8cbfe0ba5d6d70698c5f075ddecb2478344b6` (origin/main, detached checkout).
- Mechanisms: verify-before-apply for WAN / Wi-Fi / POLICY and the HQCFG1 bundle; the A/B artifact store, its
  manifest and rollback; the cfgd trial, commit and revert; owner configuration key enroll and rotate.
- Inputs: `docs/design/adr0058-implementation.md`, ADR 0058, ADR 0059, and the code they cite under `os/kernel`
  (phases `[P-artstore]`, `[P-anchor]`, `[P-upload]`, `[P-wansig]`).
- Files read: `kernel/src/{anchor,policysig,artstore,upload,cfgd,cfgbundle,wificfg,mgmtenv,ownerapi,main,wanlive,verdict}.rs`,
  `os/build/make-cm5-heqk-image.sh`, `os/kernel/Cargo.lock`. All paths below are under `os/kernel/kernel/src/`
  unless stated.
- Out of scope: the boot image chain (HBoot, OTA), TLS, the HTTP parser, SEC-3 / RPMB / OTP (manufacturing).

## Threat model

- Assets: the owner key pin, the generation floors, the configuration in force (WAN, Wi-Fi PSK, PPPoE password,
  POLICY ACLs and the management floor).
- Attackers considered:
  1. LAN or Wi-Fi client with no credentials.
  2. Holder of a stolen owner session or the owner token.
  3. Card or eMMC writer (physical access).
  4. Holder of the vendor configuration key.
  5. Power loss at any write.
- Trust boundaries: browser to device (session, CSRF, Origin); session to privileged operation (HQMGMT1 envelope);
  store bytes to parser (signature); RAM floors to persisted floors (anchor record).

## Method

- Manual adversarial read of every verify, store, rollback, enroll and rotate path at the commit above.
- For each attack: find the code that stops it, or show the path that lets it through.
- One host proof for F1: a scratch Cargo project outside the repo, built offline against the same crate version
  the kernel locks (`ed25519-compact 2.3.1`, `os/kernel/Cargo.lock:294-297`).
- No device, QEMU or metal runs. Nothing in the repo was changed except this file.

## Findings

| ID | Severity | File:line | Attack | Status |
|---|---|---|---|---|
| F1 | medium | `anchor.rs:218-223`, `anchor.rs:242-253`, `anchor.rs:257-272`; `os/kernel/Cargo.lock:294-297` | The locked `ed25519-compact 2.3.1` rejects only the identity and all-zero public keys. A small-order public key (for example the order-2 point `ec ff..ff 7f`) verifies the fixed signature `R = identity, S = 0` for EVERY message. A host proof confirmed it for an `HQENR1` proof, an `HQCFG1-SIG` message, an `HQWAN1` message and an envelope message. `check_enroll` and `check_rotate` do not reject such keys. Whoever enrolls with the owner token before the real owner can pin a key that anyone can sign for. After that, R6 = D no longer holds: the owner session alone can forge every envelope, configuration and rotation. | Open. Fix: reject small-order keys in `check_enroll` and `check_rotate` (and in any future key intake), and move to `ed25519-compact >= 2.6`, whose verify rejects small-order A and R. A crate bump changes the shipping payload hash. |
| F2 | medium | `ownerapi.rs:703-709`, `anchor.rs:242-253`, `anchor.rs:72-89` | Enrollment needs only the owner token re-authentication and a proof of possession. ADR 0058 D3 asks for the setup network or physical presence too. That check is not built (note §2). Factory reset keeps the owner key. So whoever holds the flash-time token before the owner enrolls (installer, reseller, leaked token) can enroll first. They then control configuration until a full reflash. | Accepted design per note §2, but it differs from the ADR 0058 D3 text. Needs an operator decision. Suggested: gate enroll on the ADR 0059 D10 physical-presence window, and show the enrolled key fingerprint for the owner to compare with their browser key. |
| F3 | medium (residual) | `anchor.rs:158-201`, `artstore.rs:143-187` | The anchor record (owner key, floors) and the store manifest are protected by an unkeyed SHA-256 only. Someone who can write the raw eMMC can swap in their own owner key, lower every floor, or put back older signed halves. | Known and documented (ADR 0059 D10). Not blocking. It stays true until the keyed anchor MAC, RPMB floors and SEC-3 land. The UI and docs must not claim more. |
| F4 | low | `upload.rs:831-878`, `artstore.rs:710-753` | `POST /api/upload/rollback` accepts `type=config`. It flips the manifest to the other half without cfgd: no `busy()` check, and no `cfg_floor` check (the `Config` verify passes floor 0, `artstore.rs:379`). During a live trial, a later `commit()` raises the floor to the trial generation while the manifest names the older half. The next boot then refuses both halves and falls back to the per-file baseline (`cfgd.rs:366-377`, `cfgd.rs:312-328`). It needs a valid owner envelope, so this is not an attacker path. It is an integrity bug. | Open. Fix: refuse `Ty::Config` in `rollback_inner` and point to `/api/config/rollback` (cfgd). |
| F5 | low | `anchor.rs:343-349`, `anchor.rs:104-109` | When the anchor write fails, the new WAN / Wi-Fi floor (`accept_cfg`) and the bundle floor (`commit_cfg_floor`) are dropped without a word. The comment says the caller logs it, but `accept_cfg` returns `Ok(())`. After a reboot the floor is lower, so an older signed card file can come back. That needs a card writer. | Open. Fix: return the persist result and log it. Make `cfgd::commit` fail when the bundle floor does not persist. |
| F6 | low | `wanlive.rs:43-45`, `wanlive.rs:62-72`, `verdict.rs:295-304` | A signed WAN file or bundle WAN section may set `mgmt_floor` as wide as `/8`. That range is never enforced against. ADR 0059 D7 says to honour it only inside the management sub-interface subnet. That clamp is not built (note §6, open point). It needs an owner or vendor signature. | Open, waiting on the operator decision in note §6. |
| F7 | low | `cfgd.rs:266-299` | `load_half` copies the new half into the shared `BUF` before it verifies it. `SECS` still points at the old bundle's offsets. If verify fails, `section()` would return unverified bytes. Every current caller clears or reloads on failure (`cfgd.rs:332`, `343-345`, `358-361`, `370-376`, `569-575`, `720-742`), so this is not exploitable today. It breaks easily. | Open (hardening). Fix: set `NSEC = 0` at the top of `load_half`, or verify in a scratch buffer and copy after. |
| F8 | info | `policysig.rs:180-187`, `policysig.rs:207-209` | The self-test key override (`TEST_KEY`, seeds are public in the source) is compiled into CM5 builds. Today it is only set by self-tests that run in the QEMU `kmain` (`main.rs:8363-8365`, `#[cfg(not(feature = "cm5"))]`). | Not reachable on CM5. Hardening: gate `selftest_key` and `TEST_KEY` behind `cfg(not(feature = "cm5"))`. |
| F9 | info | `main.rs:17863-17865`, `cfgbundle.rs:125-226`, `wificfg.rs:82-198` | `[P-fuzz]` covers the POLICY and WAN parsers. It does not cover `wificfg::parse` or the post-signature part of `cfgbundle::verify`. Both are safe Rust with explicit bounds (`wificfg.rs` ssid/psk length checks; `cfgbundle.rs:204-208`). Their input is signed, so a parser bug is reachable only by the signer. | Prevented (signature first). Add both to `[P-fuzz]`. |
| F10 | info | `policysig.rs:202-206` | Once an owner is enrolled, the boot-partition baseline still verifies with the vendor key (note §5). A vendor-key holder with card access can change configuration. | Accepted design (no lock-out). Physical access is already "owner" until SEC-3. |
| F11 | info | `cfgbundle.rs:172`, `anchor.rs:204-217` | Per-file signatures, `HQENR1` and `HQROT1` carry no device id. HQCFG1 binding is optional. Replay to another device of the same owner over the network still needs a device-bound, boot-bound envelope (`mgmtenv.rs:120-130`). | Prevented on the network path. The card path is physical. |

## Attacks tried and how they are stopped

| Attack | Result | Code |
|---|---|---|
| WAN.SIG signed-prefix bypass (ADR 0059 C2): lines appended after the signed length | Prevented. Only `sec[..len]` is kept and parsed. Duplicate keys are refused. | `main.rs:16957-16962` keeps the verified bytes; `main.rs:16988-16993` hands the parsers only those; `main.rs:17020-17023` parses them; self-test `policysig.rs:152-166` |
| Signature over a different buffer than the one parsed: POLICY | Prevented. The same 4096-byte buffer is verified and parsed. | `main.rs:16858-16874`, `main.rs:16907`; `policysig.rs:53-59` |
| Same, Wi-Fi | Prevented. Verify `buf[..len]`, parse `buf[..len]`. | `wificfg.rs:244`, `wificfg.rs:257`, `wificfg.rs:267`, `wificfg.rs:201-218` |
| Same, HQCFG1 | Prevented. `total_len` must equal the buffer length. The digest and signature are checked before any field is read. No bytes after the last section. Sections are slices of the verified buffer. | `cfgbundle.rs:135-150`, `cfgbundle.rs:219`; `cfgd.rs:257-262`, `cfgd.rs:284-295`; volatile path `cfgd.rs:634-652` |
| Unsigned or bad-signature WAN on a keyed device | Prevented. Nothing verified, so no bytes reach the parser (DHCP, untagged, no management sub-interface). Live apply refuses and keeps the WAN in force. | `main.rs:3700-3706`, `main.rs:16989-16992`, `main.rs:16494-16502` |
| Unsigned POLICY on a keyed device | Prevented. Not parsed; management lockdown. | `main.rs:16890-16900` |
| Unsigned Wi-Fi on a keyed device | Prevented. | `wificfg.rs:259-264` |
| Keyless release image (accepts everything unsigned) | Prevented for device profiles. The build fails without `HEQK_POLICY_PUBKEY` unless it is a debug build. | `os/build/make-cm5-heqk-image.sh:93-103`; boot banner `main.rs:3603` |
| OS update with a different vendor key | Prevented. The pinned key wins. | `anchor.rs:149-156` |
| Older signed POLICY | Prevented. Persisted floor. | `policysig.rs:60-62`, `policysig.rs:190-192`, `anchor.rs:526-539`, `main.rs:16885-16888` |
| Older signed WAN / Wi-Fi from the card | Prevented (while the floor persists, see F5). A card file must be at least the generation in force. | `anchor.rs:321-333` |
| Older store half beyond one step | Prevented. One-step window only, two halves only. | `anchor.rs:113-124`, `artstore.rs:557-562` |
| Older HQCFG1 bundle | Prevented. Strictly above the committed floor; the floor rises on commit. | `cfgbundle.rs:166`, `cfgd.rs:349`, `cfgd.rs:569`, `cfgd.rs:400`, `upload.rs:608-611` |
| Activate or roll back with the owner token alone | Prevented. Needs an owner envelope bound to the type, generation and digest. | `upload.rs:659-664`, `upload.rs:843-856`, `mgmtenv.rs:106-145` |
| Rollback to a half that does not verify | Prevented. Re-verified with the type's own verifier first. | `artstore.rs:720-725` |
| Torn write while staging | Prevented. Data and signature go to the inactive half and are read back before the one-sector manifest commit. Power loss leaves the old manifest. | `artstore.rs:563-600`, `artstore.rs:621-631` |
| Torn manifest | Prevented. Two copies with SHA-256 and seq; the highest valid one wins. | `artstore.rs:163-187`, `artstore.rs:209-232` |
| Torn anchor record | Prevented. Two sectors, seq and hash, read back. | `anchor.rs:275-300` |
| Power loss during a bundle trial | Prevented. `trials` is persisted before apply; a second PENDING boot reverts. | `cfgd.rs:339-348`, `cfgd.rs:565-566` |
| New bundle staged during a trial (overwrites last-known-good) | Prevented (upload activate path; see F4 for the rollback path). | `upload.rs:691-694`, `cfgd.rs:487-489` |
| Sealed slot swapped for a plaintext slot | Prevented. Reads as zeros, so the verifier refuses. | `artstore.rs:975-979` |
| Enroll without the private key | Prevented, except for small-order keys (F1). | `anchor.rs:249` |
| Second enroll over an enrolled key | Prevented. | `anchor.rs:243-245` |
| Rotate without the current owner key | Prevented. `HQROT1` signed by the old key plus an envelope bound to the old key fingerprint, the new key digest and the generation. | `anchor.rs:265-267`, `ownerapi.rs:692-701` |
| Replay of an old rotation | Prevented. Generation strictly increasing; per-boot TRNG epoch and sequence; device id. | `anchor.rs:262-264`, `mgmtenv.rs:120-130` |
| Owner-key clear by factory reset on the token alone | Prevented. Reset needs an envelope and keeps the owner key. | `ownerapi.rs:610-613`, `anchor.rs:72-89` |
| No entropy for the envelope epoch | Fail-closed. | `mgmtenv.rs:21-25`, `mgmtenv.rs:123` |
| Oversized upload fields | Prevented. Size is capped at begin; chunks at exact offsets; sections capped. | `upload.rs:433-440`, `upload.rs:473-485`, `cfgbundle.rs:204-208` |
| Config change without a session | Prevented. | `http.rs:398-408` |

## Verdict

No blocking findings. No critical or high findings.
Counts: critical 0, high 0, medium 3 (F1, F2, F3 residual), low 4 (F4 to F7), info 4 (F8 to F11).

F1 should still be fixed before shipping. The fix is small, and F1 turns the one-time enrollment into a key that
anyone can sign for. F2 and F6 need an operator decision. F3 is the documented physical-access residual until SEC-3.

## Follow-up

- F1 is fixed in the same pull request as this review: `boot-abi::smallorder::is_small_order` (the 7 small-order
  encodings, either sign bit; host test: each one the crate accepts as a key is forgeable with R = identity,
  S = 0, which is 11 of 14) is refused at enroll and rotate (`OwnerErr::WeakKey`) and in `anchor::ed_ok`. The QEMU
  self-test row `[P-anchor] G46 F1` checks it. The crate bump to 2.6 or later is left for a separate change.
- F2 to F11 are open; F2 (the enrollment gate differs from ADR 0058 D3) needs the operator's decision.

## Operator sign-off

Name:

Date:

Decision:

Notes:
