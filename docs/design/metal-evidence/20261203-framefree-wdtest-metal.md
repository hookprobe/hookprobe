<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Frame-pool free (PS-27) and the recovery journal across a watchdog reset (PS-36), CM5 metal, 2026-12-03

**Result: 13/13** (`20261203-framefree-wdtest-rows.txt`, the run log unedited). Bench AP image `ffwd3` = branch
`ps36-wdtest` with bench features `framefree,wdtest` (both forbidden in the shipping flavour), heqk8.img sha256
`6cae1292395b896f…`, OTA'd over the main AP image and committed. The main AP image was OTA'd back and committed
afterwards.

## PS-27, ADR 0061 M3/D3 (feature `framefree`, merged #1854 / #1869 / #1882)
- `[P-frame-free] PASS` on CM5. Covers: IRQ-masked map access; 1000 frames alloc (zeroed, distinct) → free
  (scrubbed) → the same frames again with the watermark unmoved; refusals for double free, pinned, still-mapped
  and IRQ-context frames.
- `[P-asid-reclaim] PASS` on CM5: 16-bit ASIDs, ceiling lowered to 7, 28 create/free cycles with 2 spaces live,
  never exhausted, never a live ASID.
- The AP then ran on the freeing allocator. The Pi joined and had 0 % loss to 10.99.0.1. The same rows passed on
  all three images of the day (ffwd, ffwd2, ffwd3).

## PS-36, the journal across a watchdog reset (feature `wdtest`, this branch)
- Boot 1: 300 s into the AP loop, with the watchdog armed, `[WDTEST]` masks IRQs and stops petting. The PM watchdog
  reset the board about 30 s later.
- Boot 2:
  - `/api/recoveries.previous_boot` holds boot 1's journal (1 entry, identical).
  - `last_boot.reason = watchdog`.
  - Still the committed image; no trial revert.
  - No second hang over 7 minutes.

### Found on the way (fixed in this branch)
1. **CM5 PM_RSTS is 0 by HBoot time** (`reset  : PM_RSTS 0x0` on every boot, including right after the watchdog
   reset). HBoot's watchdog flag never fires on CM5. The first run (ffwd) therefore reported `last_boot = power-on`
   and hung a second time.
2. The bootloader's copy is **`/chosen/bootloader/rsts`** (read from the firmware DTB through the new
   `boot_abi::fdt::find_u32`). It reads **0x20 (HADWRF) after an OTA reboot too**: planned resets go through the PM
   watchdog as well. The second run (ffwd2) therefore took the OTA reboot for a watchdog reset.
3. Final rule: HBoot's flag, **or** HADWRF from the DTB **and** no planned reason left by the previous boot
   (`crashrec::take_planned`, consumed per boot). Run 3 (ffwd3): 13/13.

Logs on fortress: `~/heqk-metal-logs/20261203-{ffwd-framefree-wdtest,ffwd2-wdtest-fwrsts,ffwd3-wdtest}/`.
