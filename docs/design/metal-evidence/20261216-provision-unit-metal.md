# Factory provisioning on metal: `provision-unit.py` takes the bench CM5 to SHIPPABLE (2026-12-16)

Release-gate item **X-PROVISION** (factory provisioning). Until today the station (`tools/provisioning/`, heqk
Phase 7) had run only against image files and replayed logs; its README listed serial capture, rpiboot disk
discovery, flashing and patching a real eMMC as never run on metal. This run does all of them on the bench CM5.

Operator decision, 2026-12-16: the bench eMMC may be wiped for this run (the model volume p3 and the storage
volume p4 are rebuilt afterwards). The day is excluded from the doc 100 window.

## Inputs

| | |
|---|---|
| Factory image | `os/build/make-cm5-heqk-disk.sh`, `FEATURES=shipping`, origin/main `6bb8cbfe0`, no `WIFI.TXT`, no `HEQK_AP_PSK`, owner left unclaimed, `MCTLS.CRT` empty |
| Image sha256 | `b0737061f7b2577951137c6eb940939005db6e06896b472bfc17341c354c261d` (`FACTORY: PASS`, every self-check of the script) |
| Signing | the bench **dev** boot keys (`HOOKPROBE_DEBUG_ACCESS=1`): a release build refuses them, and production keys are the operator's custody step (TC-01). The flag changes only the key check and the no-secrets checks; the kernel features are the shipping line. |
| Tool | `tools/provisioning/provision-unit.py` at `586263a00` (identical to origin/main for `tools/provisioning` and `mctls-provision.py`) |
| Unit | the bench CM5 (OTP-derived SRK present: `seal : SRK handed to kernel (per-device, OTP-derived)`) |

## What ran (UTC)

| Time | Step | Result |
|---|---|---|
| 21:53:19 | rpiboot (relay rig) + `flash-image.sh --confirm-erase`, whole eMMC | `VERIFIED: eMMC content == image (sha256 b0737061…)` |
| 21:54:16 | boot 1 from eMMC | `[HBoot-AB] PASS`, `[ID] image=factory-6bb8cbfe0`, setup AP + per-device passphrase printed, `[MC-TLS] HTTPS OFF — no certificate provisioned` |
| 21:57:57 | `provision-unit.py run --skip-flash --serial-log boot1` | capture1, identity (unit `760d02f8d2da`, `HookProbe-Setup-R3Q1`), owner key minted, TLS certificate from the owner CA: ok |
| 21:58:23 | the tool's own rpiboot + patch of the unit's eMMC | `{"owner": "written", "mctls": "written"}` (read-back verified by the tool) |
| 21:58:42 | boot 2 from eMMC | `[AP-MC] owner: CLAIMED — sign-in required`; `[MC-TLS] HTTPS ready on :443 — certificate chain of 1 from MCTLS.CRT, TLS1.3 CHACHA20_POLY1305 / X25519 / ECDSA-P256` |
| 22:01:43 | `run --resume-unit 760d02f8d2da --verify-serial-log boot2` | verify boot, label, self-test, record: **`RESULT: SHIPPABLE`** |

Self-test (`selftest.json`, all 11 ok): secure boot PASS · HBoot-AB PASS · Wi-Fi firmware up (P10-B) · WPA2 AP up
(P11-AP2) · no failure markers · owner CLAIMED after patch · HTTPS ready (MCTLS.CRT accepted) · setup credential
identical across reboot · TLS key identical across reboot · PSK source is the per-device setup credential · BSSID
equals the per-device Wi-Fi MAC.

`record.json`: schema `hookprobe-factory-record/1`, `shippable: true`, `selftest_ok: true`, image sha256 as above,
the setup passphrase and owner key not in it.

## How the bench drove it

- The relay was driven only by the bench's own relay script, never by the tool's `--relay` backend. The tool ran
  without `--relay` and without `--console`: boot 1 and boot 2 came from the bench's continuous serial capture,
  cut at the start of each boot and passed as `--serial-log` / `--verify-serial-log`. The tool's operator prompt
  ("fit the nRPIBOOT jumper") was answered once the boot ROM was already waiting. Everything else (parsing,
  owner key, certificate, rpiboot, disk discovery, the eMMC patch, verification, self-test, record) is the tool's
  own code.
- The raw captures were shredded after the run (they contain the passphrase); the tool's redacted copies are kept
  with the unit's work directory on the station.

## Found and fixed on the way

`make-cm5-heqk-disk.sh` could not build a shipping factory image on main: its firmware-in-image guard searched the
slot image for three windows of the raw Wi-Fi firmware, but since Gap H the image embeds the firmware as one LZ4
block, so it found 1 of 3 and refused (`FATAL: firmware-in-image guard cannot find the embedded Wi-Fi firmware`).
The guard now also searches windows of the packed block the build leaves (`cyw43455-sdio.bin.lz4`) and takes the
larger count: 3 of 3 on this image, and `fwfiles` still needs 0 of both.

## Not covered by this run

- The record is **unsigned** (`--sign-key` not given): a factory record-signing key is the operator's to create.
- `reset-verify` (credential after a factory reset) was not run: it needs another whole-eMMC flash.
- The network sign-in check (`--mc-url`) and `--run-mc-e2e` were not run; the label was not printed or scanned.
- OTP programming stays a separate, approved step (TC-02); this unit's OTP secret was already provisioned.
- One unit.
