# heqk flash stub, first boot on the CM5 (ADR 0070 M2, stub half), 2026-11-29

The flash stub booted on the bench CM5 from a host-served `boot.img` and came up on USB as the HQFL device. The
host side of M2 (HELLO + VERIFY) is not run yet: it needs a host client, the browser page in Chrome or Edge,
planned with the operator. Nothing was written to the eMMC.

## Setup
- **Boot directory:** `HEQK_KEYDIR=~/heqk-sign/keys os/kernel/flashstub/mkbootdir.sh` (#1685), with development keys.
  It holds the bundled `bootfiles.bin`, a `config.txt` with `boot_ramdisk=1`, and `boot.img`, a FAT ramdisk with the
  zero-Linux CM5 `config.txt` and `heqk8.img` (HBoot + stub, 2,327,696 B, payload sha256 `356066cf…`).
- **rpiboot entry:** the operator's sequence as plain `cm5-relay.py` commands: `on; in2-off; sleep 2; off; sleep 1;
  in2-on; sleep 9; on`. The boot ROM `0a5c:2712` enumerated 1 s after the IN1 release; then `in2-off`.
- **Served** with the bundled usbboot: `sudo os/kernel/tools/usbboot/rpiboot -d <dir>`. The second stage read
  `config.txt` and `boot.img`. The 2712 firmware booted `heqk8.img` from the ramdisk; the separate `kernel=` fetch
  question in ADR 0070 D1 did not arise.

## Serial console (abridged)

```
Loading 'heqk8.img' to 0x00000000 offset 0x80000 / Read heqk8.img bytes 2327696
HBoot v1 ... verify : ed25519 OK / SLH-DSA OK / secure boot: PASS (ed25519 AND SLH-DSA, svn OK)
launch : EL1 entry 0x0000000001000000
heqk flash stub (ADR 0070) — HQFL v1, HookProbe OS v0.0-26
boot : HBoot v1 verified this stub: svn 1 (floor 1), verify_flags 0x3, sha256 356066cf…
boot : trial watchdog disarmed (hvc #1)
trust: DEBUG build (trust root ON the development block-list), SVN floor 1 (compiled 1, HBoot 1)
[EMMC-RPMB] RPMB_SIZE_MULT=32 ... — read-only probe, no RPMB access
emmc : 122142720 sectors (59640 MiB), sdclk 4000000 Hz, cache off, wear (1, 1, 1), multi-read true
usb  : GSNPSID=0x4f54280a GHWCFG1=0x00000000 GHWCFG2=0x228ddd50 GHWCFG3=0x0ff000e8 GHWCFG4=0x1ff00020 GUSBCFG=0x20402700
usb  : FIFO 4080 words, 7 device endpoints, dedicated TX FIFOs, HS PHY type 1, arch 2
usb  : device mode up, soft-connected as 1209:0001 serial HQFL-356066CFA1D0C054 — waiting for the host
usb  : enumerated at HIGH speed
usb  : configured at address 4 — HQFL ready
```

On the host (`lsusb -v -d 1209:0001`): bcdUSB 2.01, "HookProbe" / "heqk flash stub (HQFL v1)", serial
`HQFL-356066CFA1D0C054`, interface class 255 (vendor), bulk EP 0x01 OUT and EP 0x82 IN.

## What this proves (ADR 0070)

| Item | Result |
|---|---|
| D1 delivery: a FAT ramdisk `boot.img` with HBoot + stub | **works**: the 2712 firmware boots it with `boot_ramdisk=1` |
| HBoot verifies the stub payload (hybrid) and launches it at EL1 | **PASS** |
| D6 assumption: the controller behind the USB boot pins is a DWC2 core | **confirmed**: GSNPSID `0x4F54280A` |
| The stub's device-mode driver: enumeration, high speed, set-configuration | **PASS** (configured, HQFL ready) |
| No write before VERIFY; no RPMB, OTP or partition switch | eMMC probed read-only; RPMB probe read-only |
| The stub runs in its debug trust mode with development keys | `trust: DEBUG build`, as designed. A release host refuses it without allowDebugStub |

Restore: an IN1 power reset (on 5 s, off) booted the eMMC's `lansvcfix-07fdef234` again. Mission Control answered.

## Still open
- **M2 host half:** HELLO + VERIFY (verify-only) from the browser page in Chrome or Edge, with the operator.
- **M1** (rpiboot only, served by the page), **M3** (refusals), **M4** (full write), **M5** (unplug mid-write),
  **M6** (throughput).
- **Q2:** the stub's own USB ID (`1209:0001` is the pid.codes test placeholder).
