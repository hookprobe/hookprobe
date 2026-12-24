# Trust chain, identity and crypto

Source analysis at `8aa47b83f`. Nothing on the device's trust configuration was touched or read.

## Boot chain (CM5)

```
BCM2712 boot ROM / EEPROM  — SIGNED_BOOT off (SEC-3, known: docs/design/heqk-svn-and-sec3-plan.md)
  │ reads an UNSIGNED FAT: config.txt / tryboot.txt / DTB
  ▼
HBoot @ EL2 (its own bytes are pinned by OTA, not signed)
  ├ PCR0 = board serial + self-hash                         hboot/src/main.rs:119-134
  ├ PM watchdog armed BEFORE verification                   main.rs:162-170
  ├ header geometry checks → park()                         main.rs:193-223
  ├ floor = max(compile 1, hw 0, popcount(OTP blk3))        hboot/src/rollback.rs:27-179
  ├ Ed25519 AND SLH-DSA-128s over SHA256(svn ‖ H(body))      boot-abi/src/verify.rs:41-51,146-177
  ├ svn ≥ floor, PCR1/2, attestation key, quote, scrub
  ├ re-hash after relocation; stage-2 hole + mailbox page carve
  └ SealHandoff: raw SRK = SHA256("HEQK-SEAL-SRK-v1" ‖ OTP)  main.rs:430-445   ← F-02
  ▼ eret EL1
heqk kernel
  ├ hvc #1 trial confirm (else watchdog → tryboot consumed → slot A)
  ├ hvc #2 mailbox proxy (allowlist on the first tag only)   hboot/src/mailbox.rs:161-202 ← F-01
  ├ signed config: POLICY / WAN / WIFI (owner or vendor key; unsigned allowed only on images built without a key)
  ├ OTA: shared verifier, svn ≥ max(floor, running), owner-signed envelope (device, per-boot epoch, seq)
  └ Mission Control: owner token → session; TLS 1.3 key = HKDF(SRK)
```

Every refusal in HBoot calls `park()`, and the early watchdog then resets into slot A: verification
fails closed. If slot A itself fails verification, the board loops on A; there is no third recovery slot.

## What looks sound

- **Signatures:** both are required; the signed message binds the recomputed hash and the SVN; the image is re-hashed after relocation.
- **Entropy:** every CM5 consumer uses RNG200 in strict mode and fails closed; seeded entropy is a compile error on metal (`kernel/src/entropy.rs:46-147`).
- **TLS:** 1.3 only, CHACHA20-POLY1305, X25519MLKEM768 preferred; the entropy pool is used once and zeroed; kernel copies of the scalar are wiped.
- **Mission Control secrets:** constant-time comparisons; 128-bit session IDs from the TRNG; HttpOnly, SameSite=Strict cookies.
- **Owner envelope:** signature checked first, then device, then per-boot epoch, then a one-time monotonic sequence number.
- **Wi-Fi keying:** ANonce/SNonce come from RNG200; SAE refuses when the DRBG is starved.

## Findings and open items

| Item | Status |
|---|---|
| **F-01** mailbox proxy checks only the first tag | Confirmed (source), High. The "tamper-proof" sealing claim at `hboot/src/main.rs:422-428` rests on it. |
| **F-02** seal root not bound to the measurement; SVN 1 everywhere, OTA accepts `svn >= running` | Confirmed (source), Medium |
| Dev key pair is the embedded trust root; the release gate is the env var `HOOKPROBE_DEBUG_ACCESS`, and `cm5-boot/mkimage-hboot.sh` defaults its key directory and skips the check | Partly known (ADR 0046). The bypass via `mkimage-hboot.sh` still needs checking against the release pipeline. |
| Software attestation key: private key in the tree, used on units with blank OTP (`hboot/src/attest_keys.rs`, path only) | To check against what verifiers accept |
| Config anchor record is a plain hash, not a MAC; corrupting both copies resets the floors and re-pins the vendor key (`anchor.rs:156-178,529-548`) | To check in QEMU |
| Mission Control login over plain :80 when no certificate or SRK exists (`mcserve.rs:960,1064`) | To check: is this only the first-boot setup window? |
| WAN/management DHCP xid from the cycle counter (`uplink.rs:185,266,595`); unauthenticated SNTP | Low; to check |
| smoltcp sPCG32 recoverable (**F-08**) | Confirmed offline (exact algorithm, evidence sa02), Low |
