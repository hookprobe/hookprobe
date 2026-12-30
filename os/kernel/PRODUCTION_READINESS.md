# The heqk Production-Readiness Report

> **PRODUCTION READINESS (2026-12-21): NOT READY — release gate 20 pass, 1 missing, 16 blocked, of 37; weighted
> readiness 65 %** (the README slider, recomputed nightly by `tools/release-gate/score.py` from the nightly gates).
> Every open item waits on an operator decision, the bench or a vendor: signing-key custody (TC-01), customer OTP
> provisioning (TC-02, decision record `heqk-decision-record-otp-rpmb-2026-11-10.md`), secure-boot fuses (TC-03), RPMB
> rollback (TC-04), dedicated workload / model keys (TC-08 / TC-09), the final 72 h soak on the release build
> (REL-05; a candidate soak passed 2026-11-27), enclosure thermal (REL-06), client scale (REL-07), the Wi-Fi vendor
> fixes (REL-08a / b), the household false-positive corpus (DET-01) and compliance (CMP-01…05). Live status per gate:
> `heqk-gate-status.md` (repository-root design docs).
>
> **Snapshot 2026-11-10 (metal batch 29), kept for its reasoning; its State column is historical — the ordered
> checklist below supersedes §4 and §7–§8** (kept underneath as the July history). Scope: hardware + kernel + detection for a commercial product; the UI is owned by the
> UI/UX designer. Legend: **D** = needs an operator decision, **B** = needs the CM5 bench, **A** = buildable
> autonomously (QEMU first, then bench). Detailed software gaps: the parity-gap register (`heqk-parity-gaps.md`, repository-root design docs); board
> plan: `heqk-metal-test-plan.md` (same place). **Execution order:** `heqk-production-phases-2026-11-09.md`
> (Phase 1 OTA trust chain → 2 key custody → 3 field self-heal → 4 detection on the shipped path → 5 parser
> isolation → 6 Wi-Fi features → 7 legal / factory).

### Done since July (metal-proven)
Product AP image with persistence (G12), SEC-2 OTP carve-out (CPU accesses only; device DMA is not confined), signed POLICY/lists/IOC/rules/OUI/devices
(ADR 0049/0052), Shield v2 + levels (ADR 0057), owner journal (ADR 0055), signed data-pack upload (ADR 0056
ph.1), sealed evidence log (#54), WPA2 AP + NAT at 100–150 Mbps, IPv6 (PPPoE/DHCP/RA/PD), VLAN/mgmt/ACLs,
TLS 1.3 with X25519MLKEM768 on Mission Control, eMMC at 25 MHz (boot 60 s), G0 apcore steps 1–3c, runtime watchdog (metal: armed, worst loop gap 330–347 ms), **OS update over Mission Control
(J1 commit 9/9 twice, J2 rollback 7/7)**, trust-anchor pin, in-loop WAN DHCP renewal + outage recovery, `/api/network`.

> **Audit 2026-11-10:** `heqk-audit-2026-11-10.md` in the repository-root design docs — feature truth
> table, ADR compliance, evidence, the autonomous plan (A1–A12) and the human-dependency register.

### 1. Release blockers — trust chain and supply
| # | Item | Kind | State |
|---|---|---|---|
| 1.1 | Production signing key custody (HSM / ceremony), reproducible signed release build (PH4) | D | dev key only |
| 1.2 | Secure-boot fuses (SEC-3) — irreversible, a provisioning-line step | D | out of scope (operator 2026-11-09) |
| 1.3 | Persistent anti-rollback (SEC-6 SVN + POLICY generation floor, RPMB or sealed counter — no fuse writes) | D+B | HBoot refuses a lower image (OTP SVN floor); OS-image uploads refuse SVN below the running image; POLICY floor persisted (sealed, `[P-anchor]`). Open: advancing the OTP floor (fuse = operator), RPMB monotonic counter for journal/pack rollback (one-time key = operator) |
| 1.4 | Per-unit factory provisioning (owner token, setup credential, MCTLS, label/QR, self-test log) | A+B | bench scripts only |
| 1.5 | OS image update over the network (ADR 0056 phase 2 → existing tryboot/abcommit) | A+B | **done, metal** — J1 (corrupt refused, signed SVN+1 uploaded, trial, commit-on-health, cold boot verified) and J2 (unhealthy trial rolls back); factory slot padding done |

### 2. Kernel hardening
| # | Item | Kind | State |
|---|---|---|---|
| 2.1 | ADR 0050 D4: HTTP parse, DHCP server, DNS forwarder, PPPoE/DHCP/RA clients, Noise, WPA2 authenticator → EL0 | A | TLS in EL0; the rest EL1 |
| 2.2 | G0 apcore steps 4–5 (Wi-Fi queue / mgmt / tick) | A | done under QEMU 2026-12-17 (mgmt step 4, tick 5a–5c, the Wi-Fi queue `WifiQ` last); metal throughput re-check owed |
| 2.3 | Coverage-guided host fuzzing of every parser + the upload / journal / store formats | A | **partly built**: libFuzzer over the host-buildable `hal` parsers (`tools/fuzz/heqk-hal/fuzz_targets`, CI job; 15M+ runs, 0 crashes) + A/B slot derivation (12.2 M) + the OS-image verifier `boot_abi::verify` (1.6 M); kernel-crate parsers still fixed-seed `[P-fuzz]` — host-buildable split of those modules is the next step |
| 2.4 | Owner-journal compaction (refused after ~1,000 records) | A | **built** (stage B, QEMU) — metal next batch |
| 2.5 | eMMC multi-block reads (boot time, larger stores) | A+B | **built** (CMD18, self-checked at probe) — metal batch 22 |
| 2.6 | Crypto assurance: libcrux ML-KEM decision; P-256 on-board timing run | D / B | source review done |

### 3. Hardware and field reliability
| # | Item | Kind | State |
|---|---|---|---|
| 3.1 | ≥ 72 h soak under real traffic (memory, counters, Wi-Fi stalls, NAT pressure, thermal, eMMC writes) | B | 55 min + 8 h runs (2026-11-10: health ok, 0 serial faults, 45–92 Mbps on the local sink); 24 h queued (batch 30); 72 h open |
| 3.2 | Wi-Fi TX-stall root cause | B | mitigated (kick); a stream still wedged after 120 s now resets the unit with a recorded reason (self-heal, backoff) — QEMU; metal J10 for the reset path |
| 3.3 | Scale: many mixed clients, roaming, sleep-heavy phones (design: 128 leases) | B | 2 bench clients |
| 3.4 | Randomized power-loss torture of journal / store / evidence log | B | single cuts PASS |
| 3.5 | Thermal in the enclosure at sustained throughput | B | open |
| 3.6 | WPA3-SAE + PMF, guest SSID; 5 GHz DFS (stock CLM forbids) | A+B | WPA2 only |
| 3.7 | Wall clock without network (RTC) | B | **built** (ffda850a): board RTC read at AP start (provisional — NTP still corrects it), written back after each NTP sync; HBoot proxy allows RTC register 0 only (never the backup-cell charger). Metal: batch 30 (warm reset keeps it; a power cut keeps it only with a backup cell) |

### 4. Detection
| # | Item | Kind | State |
|---|---|---|---|
| 4.1 | Accuracy benchmark: replayed benign + attack corpus → FP / detection rate per rule | A | **built** (`tools/detbench`, QEMU replay with the recorded clock); first run fixed 3 detector defects (MAC-flood slot hash, per-packet alert storms, ARP poisoning undetected → rule 127); all 8 synthetic attack classes detected — benign corpus from real captures in progress |
| 4.2 | Coverage: IPv6 LAN↔LAN lateral, IPv6-only devices, encrypted-traffic behaviour beyond JA4 | A | IPv6 lateral **built** (`[P-lateral6]`); per-device behaviour baseline for IoT (rule 128, `[P-devbase]`); rule 112 storm now per source device — evasive IPv4 variants (slow scan / exfil / brute, jittered beacon, DNS tunnel) **built** 2026-11-09 |
| 4.3 | Detection modules as signed Wasm at catalogue parity (napse-dpi, qsecbit, dnsXai) | A | one module at parity |
| 4.4 | Threat-intel publishing pipeline (sources → signed packs → generations) for the upload channel | A+D | channel built |
| 4.5 | Owner alert delivery (beyond syslog/SIEM) | A+D | none |

### 5. Compliance (process)
CE/RED + FCC for the finished product (the CM5 module is pre-certified; antenna / enclosure are not), EU RED
cybersecurity EN 18031 (applies since 2025-08), EU Cyber Resilience Act (reporting 2026-09, full 2027-12:
SBOM, CVD — SECURITY.md exists — support period), CYW43455 firmware redistribution terms, HookProbe HRL 1.0 + commercial (ADR 0086).

---

## History — snapshot 2026-07-25

_Hardened Edge Quantum-safe Kernel — bare-metal aarch64 capability microkernel for Raspberry Pi CM5 (BCM2712)._

**Snapshot date:** 2026-07-25
**Verdict:** Feature-complete P0–P17 with all QEMU-validatable phases GREEN and all four
build flavours linking. **NOT yet field-deployable** — a small, well-bounded set of
*metal-only* and *irreversible-security* steps (§4) cannot be finalized in emulation and
must be completed on hardware by a human operator with signing keys and physical access.

---

## 1. What "production ready" means here

This kernel is the security TCB for an edge sensor. "Ready" is split into three gates:

| Gate | Meaning | Status |
|------|---------|--------|
| **G1 Functional** | Every phase's logic is implemented and passes its self-test | ✅ 23/23 phases GREEN in `validate.sh`; 0 failing |
| **G2 Buildable** | All shipping flavours compile + link | ✅ default, cm5, cm5+p10bt, p15-write all build |
| **G3 Metal-hardened** | The provenance of every security root is REAL on silicon (not synthetic), and unflashed paths are boot-verified | ⚠️ Partial — see §4 |

G1 + G2 are complete. G3 has a bounded checklist that requires the board.

---

## 2. Phase matrix (P0–P17)

Legend: **QEMU** = self-test green in emulation · **METAL** = confirmed on CM5 silicon ·
**DEFER** = intentionally deferred, documented.

| Phase | What it is | QEMU | METAL | Notes |
|-------|-----------|:----:|:-----:|-------|
| P0 | Boot chain EL2→EL1, PL011, vectors | ✅ | ✅ | |
| P1 | Preemptive scheduler + context switch | ✅ | ✅ | |
| P1b | MMU stage-1 + frame allocator | ✅ | ✅ | |
| P2 | Capabilities: untyped/retype/CDT/revoke | ✅ | ✅ | + CORE-2 per-TCB CSpaces, CORE-9 gen-tagged CDT, CORE-1 revoke-unmaps |
| P3 | EL0 userspace + SVC boundary + fault containment | ✅ | ✅ | per-TCB fault-restart (CORE-6) |
| P4 | Synchronous IPC over Endpoint | ✅ | ✅ | |
| P5/P5b | Packet engine: zero-copy ring + in-place verdict; live virtio ARP | ✅ | ✅ | |
| P6/P6b | RFC 9669 BPF VM + verifier + JIT (W^X) + self-heal + telemetry | ✅ | ✅ | DET-13 verifier operators PROVEN SOUND |
| P8 (all) | Detection plane: PREVAIL verifier, JIT parity, L2/TCP/SYN-flood/blocklist/L7 rules, SOAR ring | ✅ | ✅ | incl. AUD-NET-1 VLAN-normalization gate (P8vlan) |
| P9 | WiFi SDIO bring-up (CYW43455) | ✅ | ✅ | HT clock via PMU res-mask; clmload+country=RO |
| P10 | WiFi escan (real APs) + Bluetooth HCI-UART LE scan | — | ✅ | 17 BLE devices seen; bcm7271-uart, pins gpio24-27 |
| P11 | Hardened device-class transport (sDDF borrow) | ✅ | DEFER | rejects forged descriptors; metal GemDev/RtlDev deferred |
| P12 | Notification objects + capability pub-sub | ✅ | — | typed caps (AUD-CAP-1), subscribe DoS + leak fixed (AUD-CAP-3/4) |
| P13 | RP1 peripheral buses (GPIO/I2C/SPI/UART), EL0-isolated | ✅ | ✅ | RESERVED deny-list enforced; index guards (AUD-RP1-4/5) |
| P15 | eMMC read-only block device + Encrypt-then-MAC sealing | ✅ | ✅ | per-seal nonce (AUD-STO-1); write path behind `p15-write` |
| P16 | Crypto primitives (SHA-256 / HMAC / HKDF / CTR) | ✅ | ✅ | metal-found short-tail HMAC bug fixed + guarded (P16sha) |
| P17 | Overlay convergence: net-class queue + dual-direction IPS gate | ✅ | — | smoltcp EL0 service deferred |

---

## 3. Security posture — what is REAL vs PROVISIONAL

**Real and enforced today:**
- Capability type-safety: a cap of one type cannot be used as another (AUD-CAP-1 closed).
- Per-TCB CSpaces + rights-narrowing delegation (CORE-2); revoke severs EL0 mappings (CORE-1).
- Generation-tagged CDT: a freed+reused slot cannot re-attach a stale cap (CORE-9).
- Encrypt-then-MAC sealing with a fresh per-seal nonce — no CTR keystream reuse (AUD-STO-1).
- W^X on the QEMU backend; RESERVED GPIO deny-list on RP1; bounded HW polls.
- BPF verifier abstract-domain operators proven sound (DET-13) + JIT↔interpreter differential.

**Provisional — correct crypto, but the ROOT's provenance is not yet hardware-bound:**
- **Sealing SRK (V3):** the kernel currently derives per-policy keys from a *synthetic* SRK.
  Measurement binding becomes REAL only once HBoot derives the SRK from the OTP secret with
  EL1 unable to read OTP. The crypto is correct either way; only provenance is provisional.
  The P15 self-test prints this limitation. (SEALED_STORAGE.md)
- **Attestation key liveness (SEC-7):** ephemeral attest seed must require full TRNG liveness
  or refuse to publish the key.
- **Anti-rollback (SEC-6):** SVN floor is inert (FLOOR=0); a real monotonic SVN counter +
  advance-floor release step is needed before rollback protection is meaningful.

---

## 3a. Adversarial bug-hunt hardening (2026-07-30)

A five-front adversarial code review (crypto/trust · capability-TCB/IPC · MMU/loader/Wasm ·
detection/enforcement · persistence/drivers) traced each subsystem to concrete failure inputs.
The confirmed defects below were **fixed and re-validated** (`validate.sh` all-green, plus new
regression self-tests); the remainder were reclassified as by-design or metal-gated residuals.

**Fixed (with a new or extended QEMU self-test each):**
- **Detection legit-drop (CRITICAL):** the live datapath fused all ingress to one port with a
  hardwired `PortRole::Access`, so a normal LAN/AP with **>20 client MACs** tripped the mac-flood
  wire cap and FrameDropped the whole segment — defeating the ADR-0023 D12 FP guard. Default is
  now `Uplink` (a genuine flood still DETECTS→`Observe`, never wire-caps the aggregate port).
  `verdict.rs::DEFAULT_PORT_ROLE`.
- **IPv6 WAN kill-switch fail-open (HIGH):** the kill-switch treated *all* IPv6 as `LocalOrLan`,
  leaking plaintext IPv6 to the internet with the tunnel down. Now parses the IPv6 dst,
  classifies global-unicast as `Wan` (cut) and fail-closes an unresolvable IPv6 dst. `edge.rs`
  + `net.rs::eth_ipv6_dst`; proven by a new `[P19-edge]` IPv6-leak-cut / link-local-pass case.
- **EL0 VA-window escape (HIGH):** `elf::parse` / the QEMU `map_frame_cap` path did not confine
  a segment's `vaddr`/`entry` to the EL0 user window (the CM5 side already had `user_va_ok`), so
  a crafted module could overwrite a **shared kernel `.text` PTE** for every address space. Added
  `elf::user_span_ok` (window `[0x8000_0000,0xC000_0000)`) + a kernel-window guard on every QEMU
  user-map primitive; new `[P-elf]` `VaOutOfWindow` case.
- **IPC server-death brick (HIGH):** a server that RECV'd a call then died before REPLY left the
  endpoint permanently `reply_to=Some` → every future call/recv `RC_NORESOURCE` (one compromised
  EL0 module could brick a shared IPC channel). The endpoint now tracks the serving TCB and, on
  its death, wakes the stranded client `RC_DENIED` and recovers; new `[P-r1-ipc-d]` case.
- **Module trust root not pinned (crypto):** `wasmhost::verify_module` verified against a
  caller-supplied pubkey (self-sign bypass once a real catalogue sources the key with the
  artifact). Pinned `TRUSTED_MODULE_PK` — a non-pinned key is refused before verify; new
  `[P-wasm]` self-signed-refused assertion.
- **fslog forged-seq DoS (persistence):** a forged `seq=u64::MAX` overflowed `next_seq` → boot
  abort under dev overflow-checks. Added a ring-placement reject (`seq % nslots == slot`) +
  saturating arithmetic in `next_seq`/`start`.
- **eMMC write-refusal disguised as I/O (persistence):** a gate-2 `WriteRefused` on metal was
  mapped to a generic `StoreErr::Io`. Now surfaced as the distinct `WindowEscape`, and the
  "two independent gates" claim in `store.rs` corrected to describe each backend honestly
  (virtio-blk = LBA-0-only; eMMC = reserved-window clamp; full multi-region eMMC = Gate R).
- **IPC self-test slot fragility:** the `victim = MAX_THREADS-1` scratch borrow now asserts the
  slot is unspawned (`scheduler::live_count()`), turning a latent silent-corruption into a loud
  FAIL if the boot spawn count ever grows into it.

**Reclassified (documented, not forced — a "fix" would regress a green gate or needs metal):**
- **Spoofable mgmt `Allowlisted` floor** (`is_allowlisted` keyed on an IPv4 prefix, forgeable):
  binding it to the physical mgmt interface/VLAN needs per-interface **Platform-Manifest**
  plumbing that heqk does not yet have (M2 follow-on). Until then the floor trades spoofability
  for the never-self-lock-out invariant, and malformed-frame/signature drops still apply.
- **Scan escalation on a legit pre-handshake burst** (a P2P/DHT client opening ≥100 ports in one
  window with zero establishment can momentarily reach `Quarantine`): the fix (require the
  distinct-port wall to persist across two windows) would change the tested ADR-0018 confirm
  contract and regress `[P8-flow]`. Left as a self-reverting (~10 s) degradation, not an outage.
- **Write-guard vs active partition** (`with_region` allows regions that overlap the first
  partition): by design — the CM5 A/B slots + data volume are **sub-ranges of the boot
  partition**; the active slot is protected by *deliberate non-registration* (see `[P15-guard2]`).
- **Free-list ABA** (`mmu::alloc_frame_raw`): concurrency-conditional, unreachable on the
  current single-core pre-scheduler path; a tagged pointer / IRQ-masked pop is the SMP-era fix.
- **Endpoint/Msg1-cookie hardening** (endpoint objects not reclaimed at runtime; the msg1 DoS
  cookie lacks epoch/source-address binding): both are Gate-R metal items (no live network
  intake yet), tracked in `docs/design/heqk-control-plane.md`.

---

## 4. Blockers to field deployment — METAL / HUMAN ACTION REQUIRED

These CANNOT be finalized autonomously (they need the board, signing keys, or are irreversible):

1. **cm5 W^X first-boot verification (NEW — AUD-BLD-1).** The `--features cm5` flavour has
   not linked since commit f754307 (missing `__text_start`/`__text_end`); that is now fixed and
   the flavour builds, but the W^X mapping in `mmu_cm5.rs` has **never executed on silicon**.
   The first metal boot MUST confirm EL1 `.text` executes RO+X and the RW+PXN split does not
   fault. Flash-once discipline applies (connector wear) — bundle this with the next flash.

2. **SRK provenance (V3).** Wire HBoot to derive the sealing SRK from the OTP secret with EL1
   OTP-read blocked, then flip the kernel off the synthetic SRK. Until then, sealed data is
   confidentiality/integrity-protected but not measurement-bound to *this* device's secret.

3. **Final signed + measured image.** Assemble the hybrid ed25519 + SLH-DSA (FIPS-205) signed,
   PCR-measured boot image. Requires the private signing keys (not in-repo) and is a
   flash-time operation. Licensed CYW43455 firmware is gitignored and must be staged locally.

4. **Anti-rollback activation (SEC-6)** and **attest-key TRNG gating (SEC-7)** — enable before
   exposing the device to an untrusted update channel.

5. **Deferred features (safe to ship without, needed for full product):**
   - P11 metal drivers (GemDev/RtlDev) — only LoopDev is exercised in QEMU today.
   - P17 smoltcp EL0 service — the largest attack surface; must be pinned + measured into a
     PCR and seeded from TRNG (not cntpct) before it terminates real traffic.

---

## 5. Assurance coverage & the QEMU↔metal gap

`validate.sh` is the always-on V&V harness (23 phases + the DET-13 verifier soundness tool).
The one recurring risk is the **QEMU↔metal coverage gap** (XC-15): the security-critical
short-tail HMAC bug (P16) was invisible in QEMU and only surfaced on silicon. Mitigations in
place: P16sha now tests the incremental hasher across all chunkings; the seal self-test uses a
short (28-byte) secret to force the previously-missed path. **Every security-sensitive change
should still be metal-smoke-tested**, not QEMU-only.

---

## 6. Deployment checklist (operator)

- [ ] Build the final image (all four flavours already link; pick cm5 / cm5+p10bt).
- [ ] Stage licensed CYW43455 firmware locally (gitignored).
- [ ] Complete V3: HBoot-derived SRK from OTP; flip kernel off synthetic SRK.
- [ ] Sign the image (ed25519 + SLH-DSA) with the private keys; measure into PCRs.
- [ ] Flash ONCE (connector wear) and on first boot verify: cm5 W^X does not fault;
      P15 prints measurement-binding REAL (not synthetic); P10 WiFi+BT alive.
- [ ] Enable anti-rollback SVN floor + attest-key TRNG gating.
- [ ] Bring up P11 metal drivers + P17 smoltcp service before terminating real traffic.
- [ ] Re-run `validate.sh` on the exact shipping build; archive the log with the image hash.

---

## 7. Production-Hardening Roadmap (the path from G2 → G3)

P0–P17 (§2) are the *capability* phases and are complete (QEMU-green, silicon-proven).
The phases below (**PH1–PH7**) are the *productization* phases — each is a discrete,
buildable step with explicit acceptance criteria, built and validated one at a time
(same discipline as the P0–P17 finalize sequence). Ordered by dependency + value.

| Phase | Goal | Autonomy |
|-------|------|----------|
| **PH1** | Production service profile — heqk boots into the *running sensor*, not the self-test | ✅ software |
| **PH2** | Real root of trust — SRK from OTP (closes V3/SEC-2); EL1 cannot read OTP | ✅ software, metal-gated |
| **PH3** | Anti-rollback advancement + attest-key TRNG liveness (SEC-6/SEC-7) | ✅ software |
| **PH4** | Production signing + release pipeline (dev keys → key custody) | ⚠️ needs key-custody decision |
| **PH5** | P11 metal device-class drivers (GemDev/RtlDev on the hardened transport) | ✅ software, metal-iterative |
| **PH6** | P17 smoltcp EL0 service — measured, TRNG-seeded, bounded (largest attack surface) | ✅ software |
| **PH7** | Assurance closeout — close the QEMU↔metal gap (XC-15) + final security review → declare G3 | ✅ software |

### PH1 — Production service profile  *(DONE — METAL-VALIDATED 2026-07-25)*
`prod` feature boots into `cm5_prod_service()`: isolated EL0 GEM driver → `packet::verdict`
→ forward PASS via `gem::tx_frame` / drop threat → recycle → wall-clock liveness heartbeat;
per-iteration trusted-stub reload = self-heal; never returns. QEMU gate `[PHprod] PASS`.
**Metal-validated on CM5:** sustained run, 124 real frames processed / 115 forwarded through
the verified rule plane, 0 dropped, **0 uncontained faults**; `[PROD hb]` beats every ~5 s and
keeps beating across quiet periods. The running sensor is operational on silicon. (Higher RX
throughput / MSI-X-driven delivery is PH5.)

- **Build:** a `prod` boot-mode/feature that SKIPS the P0–P17 self-test sequence and instead does
  minimal bring-up (MMU, caps, EL0, NIC via the isolated EL0 driver) → loads the compiled ruleset
  → runs the continuous **RX → classify → verdict → enforce** datapath (reusing the P7c EL0-driver
  server + P8 inline IPS + P17 dual-direction gate) → stays up, self-heals on driver crash, streams
  telemetry/QSecBit to the SOAR ring.
- **Acceptance:** metal boot reaches a *running* sensor that continuously forwards benign / drops
  threat traffic on the real NIC, survives a driver crash-restart, and has NO self-test scaffolding
  on the production path. `validate.sh` still green for the (separate) test build.

### PH2 — Real root of trust: SRK from OTP  (closes V3/SEC-2)
**Status 2026-07-25:** **PH2a DONE** (built, committed) — HBoot derives `SRK = SHA256("HEQK-SEAL-SRK-v1"‖OTP)`
and hands it to the kernel via the SealHandoff; sealing is now a REAL per-device key
(`SEAL_FLAG_SRK_FROM_OTP`), no longer a global synthetic constant. **PH2b OPEN & metal-iterative** —
closing V3/SEC-2 (EL1 must not read OTP) requires a *returning* HVC mailbox proxy in EL2
assembly (`boot.s`) + a stage-2 fine-grain carve of the mailbox page + rerouting the kernel's
`get/set_clock_rate` through the proxy. This is brick-prone EL2 work that **cannot be QEMU-gated**
(no VC mailbox in QEMU) and needs iterative on-metal bring-up like the P10 WiFi/BT work did — it
is NOT an "build-blind, works-first-try" change. Until PH2b lands, the kernel prints
`[P15-SRK] … V3/SEC-2 OPEN` (honest: per-device but not yet tamper-proof).

- **Build:** HBoot (EL2) reads the OTP secret, derives `SRK = KDF(OTP, PCR0_after_self_measure)`,
  passes it via a `SealHandoff` in `BootInfo`; blocks EL1 OTP access; the kernel consumes the real
  SRK and drops the synthetic one. **READ-only on OTP — no new burn** (the per-device AK is already
  provisioned; irreversible fuses are never touched here).
- **Acceptance:** `[P15]` stops printing the synthetic-limit line; a blob sealed on device A fails to
  unseal on device B (different OTP); an EL1 OTP read returns blocked/zero (verified on metal).

### PH3 — Anti-rollback advancement + attest liveness  (SEC-6/SEC-7)
**Status 2026-07-25:** **SEC-7 (attest-key TRNG liveness) already CLOSED** — `attest.rs`
`emit_ephemeral_cert` fails CLOSED when `rng::fill` reports `live < 8` (refuses to publish the
ephemeral key + zeroes the handoff). Confirmed on metal (the AK/ephemeral cert published only
because the TRNG was fully live). **SEC-6 (SVN advancement)** remains — it involves an
irreversible OTP/fuse SVN counter, so it lives in the metal bring-up batch, not build-blind.
- **Build:** a real monotonic SVN counter (sealed store or fuse row) + an `advance_floor` release
  step; attest seed/nonce require full TRNG liveness (`live==8`) or refuse to publish the key.
- **Acceptance:** a lower-SVN signed image is refused on metal; attest-key generation aborts without
  liveness.

### PH4 — Production signing + release pipeline
- **Build:** move from the dev signer (`~/heqk-sign`) to production key custody (HSM / key ceremony),
  reproducible signed-image build, SVN bump, release manifest with image hash.
- **Acceptance:** a production-signed image boots; key custody documented.
- **NOTE:** blocked on a **user decision** about key custody — cannot be finalized autonomously.

### PH5 — P11 metal device-class drivers (GemDev / RtlDev)
- **Build:** real GemDev (RP1 GEM) + RtlDev (RTL8111) implementing the DevQ NetClass on metal (not
  just LoopDev/QEMU); wire RX-IRQ/MSI (DRV-1/XC-4).
- **Acceptance:** `[P11]` passes on metal with real NIC traffic; forged-descriptor rejection holds.
- **Metal observation 2026-07-25 (from the audit-fixed prod sensor):** `tx_fail ≈ 7%` of PASS frames
  (`seen=411 fwd=381 tx_fail=30`) — the GEM `tx_frame` completion poll times out on some forwards.
  Now *observable* (audit fix D2); tuning the TX-completion path / ring is part of this phase.

### PH6 — P17 smoltcp EL0 service
**Status 2026-07-25:** **stack-integration core DONE + QEMU-gated** — smoltcp 0.13 (`no_std`,
no heap) added behind the `netsvc` feature (OFF by default, so the prod/metal kernel TCB is
untouched). `netsvc.rs` runs smoltcp ABOVE the P17 rule plane via a `phy::Device` that admits
an ingress frame only if `packet::verdict` PASSes it and emits an egress frame only if it
PASSes too (the netq dual-gate). `[PH6-net] PASS`: the stack correctly answers an ARP for its
own IP with both directions verdict-gated. **Deferred to metal (largest attack surface):**
running it as the EL0-ISOLATED service over the live netq (needs the multi-page EL0 loader,
DSN-10), a TRNG seed (not a constant), and a PCR3 measurement of the pinned stack (DSN-11).
- **Build:** smoltcp as an EL0 service — TRNG-seeded, pinned + checksummed + measured into PCR3,
  bounded resource use, fault-contained.
- **Acceptance:** `[P17]` handles real TCP with the stack measured into PCR3; faults are contained.

### PH7 — Assurance closeout → declare G3
**Status 2026-07-25:** dual-backend cap-invariant property sweep **DONE + metal-validated** —
`caps::cap_invariants_selftest` runs on BOTH the QEMU and CM5 MMU backends (`[PH7-caps] PASS`
on each), closing XC-15's "no cap-invariant tests / single-backend blind spot" for the
capability system. **Remaining for G3:** the metal-batch phases (PH2b, PH5, PH6) must land and
be metal-smoked before this report can flip **G3 → ✅** and a final security review runs.
- **Acceptance:** readiness shows **G3 Metal-hardened ✅**; security review clean.

---

_This report is honest about what is done and what is not. G1/G2 are complete and every
audited finding through 2026-07-25 is closed or verified not-present (see GAP_REGISTER.md).
§7 is the ordered path to G3; PH1 is in progress. The items that cannot be finalized
autonomously (PH4 key custody, the irreversible-fuse steps) are flagged as such._

---

## 8. Remaining work — what is NOT autonomously completable (2026-07-25)

Everything build-blindable is done + QEMU-gated, and PH1/PH2a/PH7 + the whole audit are
metal-validated. The tasks below are terminal for autonomous work; each needs either an
OPERATOR DECISION or a METAL bring-up loop (agreed: not built blind).

### Operator decisions
- **PH4 — production signing key custody.** The signing PIPELINE is realized: `mkimage-hboot.sh`
  hybrid-signs (ed25519 + SLH-DSA) and `os/build/make-cm5-heqk-image.sh` invokes it. It currently
  uses the DEV signer at `~/heqk-sign`. **Decision needed:** production key custody — HSM vs
  offline key ceremony vs KMS — and how the hookprobe-os module-signing key (ML-DSA-65+Ed25519)
  and heqk `hboot`'s boot key (Ed25519 + SLH-DSA-SHA2-128s, FIPS 205 — a **distinct** key, different
  algorithm family) are **co-rooted** under one governed custody process (NOT one shared key; see the
  ADR 0002 heqk-coupling note + `docs/design/heqk-signing-identity.md`). One decision from done.
- **Version control of the unified tree.** DONE — hookprobe-os is now `git init`'d (commit f149fef);
  heqk's 316-commit history is preserved at `~/heqk-git-history-backup-20260725.tar.gz`.

### Next metal bring-up session (the board in a flash→debug loop)
1. **PH2b — EL1 cannot read OTP (V3/SEC-2 tamper-proofing).** Returning HVC mailbox proxy in
   `hboot/boot.s` (tag allowlist refusing GET_USER_OTP 0x0003_0024 / 0x0003_8024) + stage-2
   fine-grain carve of the mailbox page (0x10_7C01_3000) + reroute the kernel's get/set_clock_rate
   through the proxy. Flips `[P15-SRK]` → `[P15-BOUND]` (bit0). Brick-prone EL2 asm — iterate.
2. **PH3 / SEC-6 — anti-rollback SVN advancement.** Real monotonic SVN counter (sealed store or
   OTP fuse — IRREVERSIBLE) + `advance_floor` release step. Refuse a lower-SVN image on metal.
3. **PH5 — metal NIC drivers + `tx_fail` tuning.** Real GemDev/RtlDev on the DevQ NetClass;
   tune the GEM TX-completion path (metal shows `tx_fail ≈ 7%`, now observable). RX-IRQ/MSI-X.
4. **PH6-metal — smoltcp EL0 service.** Run `netsvc` as the EL0-isolated service over the live
   netq (needs the multi-page EL0 loader, DSN-10), a TRNG `random_seed`, PCR3 measurement (DSN-11).

### Migration continuation (governed, in MIGRATION-heqk.md — Track C)
PH8/M1 landed. **M2** (detection parity), **M3** (storage/OTA), **M4** (control-plane net stack +
PQC-hybrid Noise secure channel + enrollment + secure-edge kill-switch) are all **QEMU-green
(2026-07-29)** — the 0.7 enforcement-separation matrix + the whole catalogue at parity ON heqk
METAL remain Gate R. → **M5** loader+Wasm host (in progress — the R1 IPC beachhead; the multi-year
app-host weight per ADR 0044 D4/D5) → **M6** app-tier **native-on-heqk OR hosted off-device — NO
Linux guest** (the Linux-guest app tier is SUPERSEDED by ADR 0044 D1/D3, B2 = off-device default)
→ **M7** unbuild. Each Amber/operator-gated.
