# HBoot after #1700 (S0b + HCR_EL2.TSC) on CM5 metal: regression of the shipping single-core path, 2026-11-29

Image `main-15d3a9435` (main with #1700), bench flavour. HBoot changed, so delivery was a **USB flash**:

1. **OTA refused, as designed.** OTA verify failed with "boot loader differs from the installed one (boot-loader
   updates are USB-only)". Nothing was staged, and the device stayed on its image.
2. rpiboot used the operator's sequence (all off, 2 s, IN1 on, 1 s, IN2 on, 9 s, IN1 off → ROM at 13:08:44). Then
   `flash-image.sh --confirm-erase`: **VERIFIED** (sha256 `499ffd66…`). Then an IN1 power reset.

| Check | Result |
|---|---|
| Secure boot | **PASS** (ed25519 AND SLH-DSA, svn OK) |
| SMP line | `0 PSCI CPU(s) in the firmware tree; secondaries start only through hvc #4 (same stage-2)` |
| Stage-2 | `EL1<->EL2 isolation armed`; **[P7e] PASS**: EL1 blocked from the HBoot EL2 region |
| SEC-2 OTP carve-out | **[P-sec2-carve] PASS**: EL1 probe of the VC mailbox trapped ('V'); only `hvc #2` remains |
| Mission Control | up (HTTP 302) |
| AP + client | bench Pi rejoined on wlan0 (try 1); throughput **90.9 Mbps** median (3 runs) |
| Reboot via `hvc #0` | owner reboot through Mission Control → came back with secure boot PASS and the carve-out PASS again (`PM_RSTS 0`); MC up |

The CM5 kernel issues no `smc` (`smccc` is cloud-only), so `HCR_EL2.TSC = 1` changes nothing on this path, and the
checks above agree.

## Finding: the HCR_EL2.TSC security fix cannot reach a fielded device by OTA
OTA requires the HBoot prefix to equal the installed one byte for byte (`otaimg.rs`). A device in the field keeps its
old HBoot, without the TSC trap, until it is reflashed over USB. This needs an operator decision on an HBoot update
path, or an explicit note that HBoot fixes are USB/manufacturing-only. Every bench image built from main from now on
needs one USB flash before OTA works again on a board with the old HBoot.
