# Cleanroom drivers (bench feature `cleanroom-drivers`) on CM5 metal — 2026-12-15, fault rows 2026-12-16

**What was tested.** The bench feature `cleanroom-drivers` from #2433 (BCM2712 TRNG in the kernel and in HBoot, HBoot
watchdog disarm) and #2440 (RTL8111H outbound window and station address). These are rewrites from permissively
licensed references (`docs/security/driver-provenance.md`). The feature is **not** in `tools/ci/shipping-features.txt`;
this record is the evidence a promotion decision needs. It does not decide the promotion.

**Board.** The bench CM5 (single board, eMMC, RTL8111H on PCIe RC1, CYW43455). One wired client (a fortress NIC in
its own network namespace) on the RTL8111H port; one Wi-Fi client.

## Images

| Half | Build | Delivered by | Image |
| --- | --- | --- | --- |
| Kernel | `cleanlens-d506293ad` = shipping features + `httplens` + `cleanroom-drivers` | OTA, trial then commit | `heqk8.img` sha256 `0f61bcef75ca9f81…` |
| HBoot | `cleanhb` = HBoot built with `HBOOT_FEATURES=cleanroom-drivers` | rpiboot, in-place write of both 5 MiB slots, verified | slot sha256 `fca07c96668783257edebf554c4d170deeecf278e3cada767aa1e26f4ae4f396` |
| Restore | `lensmain-59222c85c` (pinned doc 100 image, original drivers) | rpiboot, both slots | slot sha256 `d7efd41539735daf6f4f7c919b02a3d67e8e20040745ecbcd85bc38dd61e984e` |

Times are UTC: kernel half 12:12–12:16, HBoot half 14:31–14:35.

## Checks

| # | Check | Result | Evidence (console) |
| --- | --- | --- | --- |
| 1a | Kernel TRNG delivers words; the Wi-Fi DRBG is seeded from it | **PASS** | `[EL0-WPA] … DRBG seeded from the kernel TRNG=true`; the AP served and the trial committed |
| 1b | TRNG health test, bounded failure, recovery | **PASS** (2026-12-16, fault injection) | `[P-rng-fault] PASS` — stall-once recovers, a permanent stall latches FAILED, stuck and dead-bus are refused, clean reads after (section below) |
| 2a | HBoot TRNG delivers the boot nonce | **PASS** (2 boots) | `attest : nonce (hw-trng words=8, 0x7a405ef1…)`, `(… 0x2041929b…)`, distinct per boot; `[P7d-B2] PASS` |
| 2b | HBoot continues safely if the entropy source fails | **PASS** (2026-12-16, 2 boots) | `[P-hb-rng-fault]` rows as expected; the boot nonce taken with the generator DEAD, the boot goes on, and attestation refuses to publish an ephemeral key: `attest : TRNG not fully live -> REFUSING to publish ephemeral key`; `[HBoot-AB] PASS` |
| 3a | HBoot watchdog: armed before verify, disarmed on confirm, slot committed | **PASS** (2 boots) | `[HBoot-AB] PASS — trial boot confirmed; EL2 watchdog disarmed, slot committed [BOOT-TIMING] t=+10621 ms (budget 15 s)` |
| 3b | Recovery through a watchdog reset under the cleanroom HBoot | **PASS** (2026-12-16) | bench `wdtest` hung the AP loop once; the PM watchdog reset the board; next boot `rsts = 0x1020 (watchdog reset HADWRF=true)`, `[HBoot-AB] PASS`, runtime watchdog re-armed, `prev_reset_was_watchdog=true`; recovery journal `last_boot.reason = watchdog`, nothing escalated or failed |
| 4a | RTL8111H found through the cleanroom outbound window | **PASS** | `[P9] downstream 01:00.0 vendor/device = 0x816810ec`; `[P9] PASS — RTL8111H found` |
| 4b | Station address | **PASS, with a board note** | the eFuse reads all-zero on this carrier with **both** drivers, so the kernel programs a locally administered address; the read-back equals it: `MAC=02:43:45:48:51:4c`, `eth1 … link=true` |
| 4c | Link, DHCP and traffic to a wired client | **PASS** | the wired client got a lease (`[M-NAT2] eth1 LAN client … leased — rtl8111 tx_frame PROVEN`); ping 5/5 |
| 5 | Exact shipping candidate (shipping line + `cleanroom-drivers`): feature selection, provenance guard, payload hash | **built, guards PASS** (2026-12-16) | section below; not flashed, and not a promotion |

Not part of this batch: `rtl8111_clean.rs` replaces only the outbound window and the station address. The RX/TX rings
are the same code in both builds. So the wired-port receive stall found on 2026-12-15 (below) affects both builds
equally and is a separate decision.

## Related finding (separate decision): wired-port receive stall

On 2026-12-15 18:39Z a 15 s TCP upload from the wired client (`wired-24df62498`, original drivers, bench `lanbridge`)
ran at 181 Mb/s for ~324 MB. Then the RTL8111H port stopped receiving for good: no frames reached the driver, and a
10 s link down/up did not recover it. The rest of the AP ran on (Wi-Fi station 0 % loss, watchdog fine). A reboot
cleared it.

The working theory is a latched receive overrun. The driver is polled (IMR = 0) and never acknowledges the
interrupt status register. A bench fix (`eth1-rx-ack`) is in its own PR and needs its own metal pass.

## Fault rows, 2026-12-16 (bench feature `rngfault`)

`rngfault` (bench only; `shipping_guard.py` forbids it) puts a fault switch at the register boundary of both cleanroom
TRNG leaves: the kernel's `rng200_clean.rs` and HBoot's `rng_clean.rs`. The modes are stall once (cleared by the
reset path), stall, stuck (one repeated word), and dead bus (all-ones). The times in the rows are loop bounds, not real
bus time, because the faults are injected at the register reads.

| Half | Build | Delivered by | Image |
| --- | --- | --- | --- |
| Kernel + HBoot | `crf-19496bf7d` = shipping + `httplens` + `rngfault` (implies `cleanroom-drivers`) + `wdtest`; HBoot `cleanroom-drivers,rngfault` | rpiboot, in-place write of both 5 MiB slots, verified | `heqk8.img` sha256 `f116b13df2d18b8f…`; slot sha256 `158ee53a19132c850ee04ab5ed24bbcf6a5f95bf332516c325abfc0f06e50fbf` |
| Restore | `lensmain-59222c85c` | rpiboot, both slots | slot sha256 `d7efd41539735daf…` (as on 2026-12-15) |

Times UTC: 07:43–07:54.

HBoot, on each of the two boots (the first boot and the boot after the watchdog reset):

| Row | Words live | Expected |
| --- | --- | --- |
| clean | 8 | 8 |
| stall-once | 8 (after one bounded wait) | 8 |
| stall | 0 (two bounded waits) | 0 |
| stuck | 3 | 3 |
| dead-bus | 0 | 0 |

The nonce stays nonzero and fresh in every row, because HBoot always mixes in the counter. HBoot then leaves the
generator DEAD and takes this boot's real nonce. The boot continues (`[HBoot-AB] PASS`), and attestation is correctly
refused (`TRNG not fully live -> REFUSING to publish ephemeral key`). On the restore boot afterwards, with the
original drivers, the nonce came from 8 live words and the ephemeral key was published again.

Kernel `[P-rng-fault]`, on both boots: `stall-once ok`, `stall ok` (latched), `stuck ok` (refused after at most one
word), `dead-bus ok`, `clean ok` (4 distinct words) → **PASS**.

Watchdog (3b): the bench `wdtest` masked IRQs 300 s into the AP loop, once (only when the previous reset was not a
watchdog reset). The PM watchdog reset the board. The boot after it read `rsts = 0x1020 (watchdog reset HADWRF=true)`,
passed HBoot under the cleanroom drivers, re-armed the runtime watchdog, and ran on without hanging again.

## Shipping candidate (check 5), 2026-12-16

Built from main `47e8fb657` with the shipping line plus `cleanroom-drivers`, and HBoot with
`HBOOT_FEATURES=cleanroom-drivers`. **Built only; not flashed and not proposed.**

| Item | Value |
| --- | --- |
| Kernel payload | 2,781,272 B, sha256 `5fad24c2e8a489b7437c57701416a7b9e4c175a756844ae6796f90d9e586a769` |
| HBoot | 320,027 B (the shipping pin is 320,564 B: a promotion changes the HBoot pin, so the first update is rpiboot or an HBoot-aware OTA) |
| `shipping_guard.py --features <shipping>,cleanroom-drivers` | OK — 103 active crate features, none development-only |
| `provenance_check.py` | ok — 80 driver files, each with a register row |

## What promotion would need (for the operator)

1. ~~Checks 1b, 2b and 3b on metal~~ — done 2026-12-16 (above).
2. Check 5 — the candidate is built and its guards pass (above). The promotion PR repeats the build from its own head and puts the hash in its body.
3. The shipping line edited once (`tools/ci/shipping-features.txt` is one line), with `docs/security/driver-provenance.md`
   and this record updated in the same PR.
4. The original implementations stay buildable (feature off) as the rollback until the soak on the new shipping image
   passes.
