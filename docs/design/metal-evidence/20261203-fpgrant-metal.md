<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0072 step 4: the EL0 FP/SIMD grant on CM5 metal, 2026-12-03

**Result: all ADR 0072 metal gates PASS in one boot** (`20261203-fpgrant-metal-rows.txt`, the run log unedited).

**Image:** bench AP image `fp4` = branch `adr0072-step4-metal`, bench features `wpa3,ari,wifi-diag,apsepdiag,fpgrant` (fpgrant is forbidden in the shipping flavour until the G46 review). heqk8.img sha256 `a8495f8976ddf112…`, 5,145,960 B, OTA'd over the main AP image and committed. The main AP image was OTA'd back and committed afterwards.

## The four ADR gates on the A76 (Cortex-A76 r4p1, 2.4 GHz)
The gates run once from the AP loop's first heartbeat, with el0-wifi, el0-wpa and the other resident servers loaded and the AP serving. They use their own private address space (`el0as`), as every resident server does.

- `[P-fpsimd-align] PASS`: SCTLR_EL1.A = 0, FPEN at rest = 0.
- `[P-fpsimd-grant] PASS`: the one grantee runs **SDOT .4S** (DotProd present on the A76; the QEMU gate's A72 uses MLA) and matches the scalar reference. FPEN is 0 after.
- `[P-fpsimd-deny] PASS`: the same code in a server without the grant traps. It is contained as a fault and stores nothing.
- `[P-fpsimd-persist] PASS`: V5 survives the registers being overwritten between two grantee excursions (the 528-byte eager save area).
- `[P-fpsimd-leak] PASS`: a non-grantee reading V5 after the grantee traps and writes nothing.

## Round trip (ADR 0072: "within 8% of 388 ns", ADR 0067 F2)
`[P-fpsimd-rt] PASS`: 2,048 interleaved round trips each of the exit-only program, same boot, same path (TTBR0 switch, watchdog arm, eret, svc, disarm).

| | ns per round trip |
|---|---|
| plain excursion | 182 |
| grantee (528 B restore + save, 3 CPACR writes) | **263** |
| ADR bar (388 + 8 %) | 419 |

**The bar passes as written, but read the numbers:**
- The 388 ns reference is ADR 0065 step 1's figure from the 1.5 GHz clock. Today's plain round trip is 182 ns.
- So the grant costs **about 81 ns per excursion, +44 %** over the same-boot plain path. An "8 % over the same-boot plain" bar would fail.
- This is for the G46 review to weigh. A grantee with long excursions (an engine step) amortises it. A per-frame server would not.

## Data plane and separation unchanged
- **Gate-R:** `GATE-R[ap]: PASS` 31/31 on the same boot. It covers 6 LAN-side rows (F1, F5, F8, F9, F10, L3), plus the 4 apsepdiag self-tests.
- **Worst loop gap:**

  | Image | Worst loop gap (max over the boot) |
  |---|---|
  | this image | 589 ms (values 155 / 505 / 530 / 589) |
  | main AP image, run 5 the same day | 594 ms (433 / 448 / 449 / 594) |

  The grant's excursions add ~1 ms in total, once at the first heartbeat.

## Found on the way
- **Run 1** (`20261203-fpgrant-metal`) printed no `[P-fpsimd-*]` rows. The CM5 call had been placed in `mcserve.rs`, which is the QEMU Mission Control path; the AP image never runs it. It moved to the AP loop's one-time resident-server report (`main.rs`, next to `el0as::report`). Gate-R passed 31/31 in that run too.
