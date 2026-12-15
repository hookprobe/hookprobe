# Cleanroom drivers (bench feature `cleanroom-drivers`) on CM5 metal — 2026-12-15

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
| 1b | TRNG health test, bounded failure, recovery | **not exercised on metal** | needs a fault-injection build; the fail-closed path is reviewed in code only |
| 2a | HBoot TRNG delivers the boot nonce | **PASS** (2 boots) | `attest : nonce (hw-trng words=8, 0x7a405ef1…)`, `(… 0x2041929b…)`, distinct per boot; `[P7d-B2] PASS` |
| 2b | HBoot continues safely if the entropy source fails | **not exercised on metal** | as 1b |
| 3a | HBoot watchdog: armed before verify, disarmed on confirm, slot committed | **PASS** (2 boots) | `[HBoot-AB] PASS — trial boot confirmed; EL2 watchdog disarmed, slot committed [BOOT-TIMING] t=+10621 ms (budget 15 s)` |
| 3b | Recovery through a watchdog reset under the cleanroom HBoot | **not exercised** | — |
| 4a | RTL8111H found through the cleanroom outbound window | **PASS** | `[P9] downstream 01:00.0 vendor/device = 0x816810ec`; `[P9] PASS — RTL8111H found` |
| 4b | Station address | **PASS, with a board note** | the eFuse reads all-zero on this carrier with **both** drivers, so the kernel programs a locally administered address; the read-back equals it: `MAC=02:43:45:48:51:4c`, `eth1 … link=true` |
| 4c | Link, DHCP and traffic to a wired client | **PASS** | the wired client got a lease (`[M-NAT2] eth1 LAN client … leased — rtl8111 tx_frame PROVEN`); ping 5/5 |
| 5 | Exact shipping candidate (shipping line + `cleanroom-drivers`): feature selection, provenance guard, reproducible payload hash | **not done** | belongs to the promotion PR |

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

## What promotion would need (for the operator)

1. Checks 1b, 2b and 3b on metal (fault injection for the TRNG, one forced watchdog reset).
2. Check 5: the shipping candidate built with the feature, its provenance guard, and its payload hash in the PR.
3. The shipping line edited once (`tools/ci/shipping-features.txt` is one line), with `docs/security/driver-provenance.md`
   and this record updated in the same PR.
4. The original implementations stay buildable (feature off) as the rollback until the soak on the new shipping image
   passes.
