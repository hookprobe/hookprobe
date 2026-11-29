# ARI capability audit A–J on CM5 metal — 2026-11-29

This covers ADR 0073 Phase 1, the metal checks requested on draft PR #1705. The operator gave the go on 2026-11-29, including C (CSA on the running AP) and H (country set with the radio down).

## Setup

**Image**
- `ari-caa30053b-diag`, git `d6dfcc36b6`, delivered by OTA. It committed on slot b after the healthy trial: AP serving and WAN usable for 30 s.
- Bench flavour: `hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,wifi-diag`.
- `wifi-diag` is bench-only. `tools/ci/shipping_guard.py` forbids it in the shipping flavour.

**Tool**
- `tools/diagnostics/cm5-ari-audit.sh`. Each step queues one `wifi diag …` request on the web console, and the AP loop runs it.
- Reads go through an allow-list.
- Every change carries an owner-signed HQMGMT1 envelope (msg 42). The bench owner key was re-enrolled after the USB reflash: `/api/anchor/enroll`, owner_generation 1.

**Client**
- The bench Pi 4 (`dc:a6:32:a4:b6:88`) stayed associated throughout, as a WPA3-SAE station.
- A 5 Hz ping to 10.99.0.1 gives the client-side gap.
- **Limitation:** nmcli reports its scan cache, so its CHAN and RATE values lag reality. They are not used as evidence below.

**Firmware:** stock **7.45.265** (`wl0: Aug 29 2023 01:47:08 version 7.45.265 (28bca26 CY) FWID 01-b677b91b`). The Infineon 7.45.314 test blob is not in this image.

**Raw data:** `~/heqk-metal-logs/20261129-ari-audit/` holds the `audit.log`, one `.txt` and `.ping` per step, and the serial excerpt.

## Verdicts

| Check | ARI assumption | Verdict | Evidence |
|---|---|---|---|
| **A** identity | A1 | **supported-and-behaves** | See "A: identity" below |
| **B** `chanim_stats` | A2 | **unsupported (BCME_UNSUPPORTED −23)** | See "B: chanim_stats" below |
| **C** CSA on the running AP | A4 | **supported, but clients drop on a width/centre change** | See "C: CSA" below |
| **D** 40 MHz | A3 | **supported (AP side)**; client 40 MHz rate not verified | See "D: 40 MHz" below |
| **E** `bw_cap` / `chanspecs` | A5 | **supported-and-behaves** | See "E: bw_cap and chanspecs" below |
| **F** `counters` / `sta_info` | A6 | **supported-and-behaves** (`sta_info` decoded); `counters` v10 decode pending | See "F: counters and sta_info" below |
| **G** passive scan while serving | A7 | **supported on a valid channel**; invalid channel = unbounded → now refused by the non-blocking escan | See "G: passive scan" below |
| **H** country set, radio down | A8 | **supported-and-behaves** | See "H: country" below |
| **I** `WLC_GET_MONITOR` | A9 | **supported (reads 0)** | See "I: monitor" below |
| **I2** monitor = 1 with the AP up | A9 | **supported-but-wrong: firmware trap** | See "I2: monitor = 1" below |
| **J** AP restart, client recovery | A11 | **supported**: restart 775 ms, WPA3 client back in 5.5 s (×3) | See "J: restart" below |
| peer question | A12 | radar=1 reads back on **7.45.265**; 7.45.314 not tested | `ioctl 242` → 1, `ioctl 245` (spect) → 1 |

### A: identity
- `clmver`: `API 12.2, Data RPi.4, Creation 2021-11-15`.
- `cap` includes `802.11h rm cqa cac dualband … mfp sae_ext`.
- Radar=1 (242), spect=1 (245). `dfs_status` state 0. `chanspec` 0xe02a.

### B: chanim_stats
- Returned −23 every time: idle ×3, under load ×3, and `count` = 0xff.
- `chanim_enab` = 0; `chanim_mode` is also −23.
- `cqa` in `cap` does **not** mean `chanim_stats`.
- ARI must use modelled inputs (Q8) on this firmware.

### C: CSA
`csa` was set with mode 0 and count 5, using `wl_chan_switch_t` per wlioctl.h. In all three moves the readback reached the target in **506 ms**, which is 5 beacons:

| Move | AP readback | Client |
|---|---|---|
| 0xe02a → **0xe12a** (36/80 → 40/80, same block) | 0xe12a | 34 replies, longest gap **0.71 s**: stayed connected |
| 0xe12a → **0xd02c** (44/20) | 0xd02c | replies stopped ~1 s after the CSA; 2× "left" on the AP; back after ~11 s |
| 0xd02c → **0xe02a** (36/80) | 0xe02a | replies stopped ~1 s after the CSA; 2× "left"; back after ~11 s |
| (re-run via `cyw43::ap_csa`, image `ari-csa-diag`) 0xe02a → **0xe12a** → **0xe02a** (both same block) | 0xe12a in 506 ms, 0xe02a in 558 ms | client stayed: 3/3 pings after, 0 % loss |

### D: 40 MHz
The AP was restarted on each 40 MHz chanspec:
- **0xd826** (36–40): read back exact. `restart_ms` 580; client gap 5.5 s.
- **0xd82e** (44–48): read back exact. `restart_ms` 580; client gap 12.5 s.
- Back to **0xe02a**: read back exact. Client gap 11.7 s.

The client's negotiated rate was not read during D, because nmcli shows a stale cache.

### E: bw_cap and chanspecs
- `bw_cap` 5 GHz = **0x7** (20/40/80); 2.4 GHz = **0x1** (20 only); `mimo_bw_cap` 0.
- RO `chanspecs`: **66** in total.
  - 2.4 GHz: ch 1–13 at 20 MHz.
  - 5 GHz 20 MHz: **19** (36–64, 100–140).
  - 5 GHz 40 MHz: **18**.
  - 5 GHz 80 MHz: **16**.
- Each width filter returns exactly the subset that `bw_cap` allows. UNII-3 (149+) is absent under RO.

### F: counters and sta_info
- `counters`: ver **10**, len 848. Hex is saved; the v10 field decode is still pending.
- `sta_info <Pi>`: ver **4**, len 200, decoded with `sta_info_t` taken verbatim from bcmdhd `wlioctl.h`. Natural alignment; `wl_rateset_t` is 20 B; `WL_STA_ANT_MAX` 4. The length matches the header exactly.
  - Station: flags 0x0012e13b, AID 0xc001, associated 84 s, idle 7 s.
  - Rates: **tx_rate 325 000 kbps** (VHT80, 1 stream, MCS9 short-GI, consistent with 36/80); rx_rate 24 000 kbps; fallback 97 500 kbps.
  - Signal: **RSSI −53 dBm** (antenna 0).
  - Traffic: tx 2 892 packets / 0 failures; **tx retries 102 of 2 889**; retry_exhausted 0; rx unicast 4 467.
  - HT caps 0x63; VHT flags 0x43.
- ARI's D5 `link_quality` can use per-station rate, retries and RSSI on this firmware (A6 holds).

### G: passive scan
- **0xd034** (ch52/20, a valid DFS channel, dwell 110 ms): complete in **114 ms** with 0 BSS. Client longest gap 0.60 s.
- **0xd095** (ch149) is **not in the RO list**:
  - The escan was accepted, but returned 28 results with no completion inside the 4 s budget.
  - The audit loop held the AP loop for those 4 s; client gap 4.71 s.
  - **Rule for ARI:** scan only chanspecs from the `chanspecs` list, and run the result read asynchronously.

**Follow-up, same day:** a non-blocking escan was added (`cyw43::escan_start` / `escan_poll`, image `ari-escan-diag`). Results are collected by `ap_poll`'s event path, so the AP loop never waits.
- **ch52** (0xd034, 110 ms dwell): done in **115 ms**, 0 BSS. Client longest gap **0.51 s**.
- **ch149** (unlisted under RO): **refused before any SET** (`NotListed`). The same request previously ran for 4 s.
- **ch6** (0x1006, 120 ms dwell): done in 128 ms, 2 BSS stored with chanspec and RSSI (−37, −70 dBm).
- **ch1** (0x1001, 120 ms dwell): done in 127 ms, 1 BSS stored (−62 dBm).

### H: country
With the radio down:
- **DE**: set and readback exact (DE rev 0); 66 chanspecs, identical to RO.
- **GB**: set and readback exact (GB rev 0); 66 chanspecs, identical to RO.
- **US**: set and readback exact (US rev 0); 84 chanspecs. Compared with RO it adds ch144 and 149–165, and drops ch12–13.

RO rev 0 was restored after each probe (verified by readback). Each AP restart: client back in about 5.7 s.

### I: monitor
`WLC_GET_MONITOR` (107) returns 0.

### I2: monitor = 1
`WLC_SET_MONITOR`(108)=1 returned ok and read back 1. Within about 1 s the firmware **trapped**:
- `[FWTRAP] type=0x4 epc=0x0019f0b6 lr=0x0019bbd9`
- The self-heal ladder classified it as a firmware crash and reloaded the firmware (834 ms; BSS serve-ready, PMKID correction on).
- The client was unreachable for 6.3 s.
- Monitor read 0 after the reload.

**Never set monitor on a serving AP** with this firmware. This confirms ADR 0073's "no AP+monitor" stance.

### J: restart
- AP restart on the same chanspec, 3 runs: `restart_ms` 775 each time, readback 0xe02a.
- WPA3-SAE client: longest gap **5.51 / 5.53 / 5.60 s**.
- WPA2-only client recovery: not measured.

### Notes on the restart timings
- The kernel-side `restart_ms` values repeat exactly: 580 (to a different chanspec) and 775 (same chanspec, or after a country probe).
- The fixed waits in `ap_start` appear to dominate.
- This is the AP-loop stall per restart, not the client outage. The client outage is the ping gap.

## What this changes in the ARI plan (#1705)

1. **A2 is false on 7.45.265.**
   - Measured airtime is unavailable, so G52 telemetry runs on modelled inputs.
   - Re-test `chanim_stats` on 7.45.314 and on any production firmware Infineon ships.
2. **A4 holds only within an 80 MHz block** (primary change, same centre).
   - A CSA that changes width or centre drops this client: a Pi 4 with brcmfmac and wpa_supplicant. It is about as costly as a restart, roughly 11 s against 5.5 s.
   - D7b: use CSA only for same-block primary moves. Otherwise use the controlled restart, with rollback.
   - Re-test with an iPhone and Android client (M7) before generalising.
3. **A3 holds on the AP side.** The `sta_info` decode now works (F), so the client's 40 MHz rate can be read in the next bench round.
4. **A7 holds for a valid channel.**
   - The off-channel cost was 114 ms per 110 ms dwell, and the client saw ≤ 0.6 s.
   - The guard must take the scan list from `chanspecs`.
   - Results must be read without blocking the AP loop. The bench tool blocks; a production port must not.
5. **A8 holds.** The country change works only with the radio down and needs an AP restart (about 5.7 s client outage).
6. **A9: monitor on a serving AP traps 7.45.265.** Exclude it permanently (already "informational only").
7. **A11 (non-DFS, WPA3):** 5.5 s median, 3/3 recovered.

## Safety

- All changes were bench-only and owner-signed. Each was journaled by mgmtenv.
- The country always returned to RO rev 0, and the AP ended on 36/80.
- No OTP, RPMB, fuse or key changes. No relay use.
- The one firmware trap (I2) was recovered by the existing self-heal: one reload, no reboot.
