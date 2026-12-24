<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Hardware capability assessment: what the existing boards can do for a spectrum-aware HookProbe

**Status:** proposal for review, 2026-12-24. Baseline: `main` at `dbe43b8`. One item has since been decided by
the operator: the purpose of slot J2 (item U6; DEC-03 in
[`../architecture/adr-proposals/RATIFICATION_2026-12-24.md`](../architecture/adr-proposals/RATIFICATION_2026-12-24.md)).

**How to read the proof levels.** Every capability is placed on the highest rung it has actually reached:

| Level | Meaning |
|---|---|
| P0 | Physically present in a design or on a board |
| P1 | Documented by the part's manufacturer (not re-checked here unless stated) |
| P2 | Driven by heqk code and passing under QEMU or on the host |
| P3 | Passing on real hardware ("metal") |
| P4 | Production-ready (release gate green) |

No capability in this repository is at P4: the release gate stands at 65 %
([`os/kernel/PRODUCTION_READINESS.md`](../../os/kernel/PRODUCTION_READINESS.md)). QEMU and metal evidence are never
merged into one claim (ADR 0084).

**Method and limits.** This is a read of the repository, not a schematic review and not a bench session. Part
capabilities marked *(memory)* are the author's recollection of a datasheet and must be confirmed before anyone
relies on them. Per ADR 0064 D7 nothing here says HookProbe "has" a board.

## 1. There are two "existing boards", and only one of them exists

| | Raspberry Pi CM5 on the Waveshare CM5-DUAL-ETH-MINI | HookProbe board (`hardware/hookprobe-sbc/`, rev A) |
|---|---|---|
| State | Real hardware on the bench; the only metal-proven heqk platform | Schematic and placement complete, 90 design checks pass; **not routed, never built** |
| heqk | Boots and runs with no Linux (P3) | No port. Gate H1 (hardware-layer split) has not started; 1,466 `arch_aarch64::` references and 134 `cfg(feature="cm5")` sites remain in `kernel/src` |
| Role per ADR 0064 | The only product target until validated (D1) | The board after gates H0 to H4 |

Everything the mission asks to "prove on the existing board" can today only be proven on the CM5. Every statement
about the HookProbe board below is at P0 or P1.

## 2. Capability matrix: CM5 bench platform

| Component | Existing hardware | Driver status | HEQK support | Full Stack support | Upgrade needed |
|---|---|---|---|---|---|
| CPU | BCM2712, 4× Cortex-A76 | Kernel on core 0; three worker cores (`smp`, shipping) | P3 | Same | None |
| WAN Ethernet | RP1 GEM, 1 GbE | `gem.rs`, in the kernel (EL1) | P3 (about 96 to 104 Mbit/s routed) | Same | None |
| LAN Ethernet | RTL8111H on external PCIe | `rtl8111.rs`; link, DHCP, ping pass; eFuse MAC reads zero; wired-client test MT-E1 open | P3 partial | Same | Close MT-E1 |
| Wi-Fi | CYW43455 (SDIO), firmware blob 7.45.265 | `cyw43.rs` + `el0-wifi`: WPA2/WPA3 access point, scan | P3 | Same | **Cannot monitor** (ADR 0042, retired). Scan results do carry beacon elements (`cyw43.rs:4776`) |
| Bluetooth | Same chip | `bt.rs`: HCI and legacy LE passive scan; advertising payload is discarded; no extended advertising, no Coded PHY; feature `p10bt`, not shipped | P3 for the scan | Same | Keep the payload (software only) |
| Storage | eMMC | `emmc.rs`, `sdhci.rs`, HS52 ladder | P3 | Same | None |
| Evidence storage | eMMC regions | Sealed evidence ring `evlog.rs`, owner journal, log store `fslog.rs` | P3 | Same | RPMB anti-rollback gate TC-04 open |
| Root of trust | OTP fuses; no TPM | Identity by HKDF over the OTP key; measured boot | P3 | Same | First boot stage is unverified (TC-03); dev signing keys (TC-01) |
| Clock | Firmware RTC, SNTP | `mailbox.rs`, `wanntp.rs`; `clock_synced` flag | P3 | Same | No PTP, no uncertainty value |
| Watchdog | BCM2712 PM watchdog | `rtwdog.rs`, HBoot trial-boot | P3 | Same | None |
| IOMMU | BCM2712: address ceiling only | `iommu.rs`; fence on external PCIe only | P3 partial | Same | No per-device isolation is possible on this chip |
| PCIe expansion | One Gen2 lane | Used by the LAN port | — | — | **None free** |
| USB host | Present on the module | No xHCI driver | Not written | Not written | A USB stack, if ever needed |
| NPU / FPGA / TPM / GNSS | Absent | — | — | — | External only |
| Spare low-speed I/O | RP1 UART, I2C, SPI, GPIO on the carrier header | `rp1_*` drivers, PIO only, isolated at EL0 | P3 | Same | Enough for a small radio or a GNSS module |

## 3. Capability matrix: HookProbe board rev A (paper only)

Sources: `hardware/hookprobe-sbc/schematic/build.py`, `design/allocation_check.py`, `docs/hookprobe-sbc-bom.csv`,
`VALIDATION.md`, ADR 0064. "Driver status" is the state of heqk code for that part.

| Component | Existing hardware (as designed) | Driver status | HEQK support | Full Stack support | Upgrade needed |
|---|---|---|---|---|---|
| SoC | RK3588, 8 cores | No port; GICv3, DWC PCIe, clocks, RK806 all unwritten (ADR 0064 D4) | P0 | P0 | Gates H1, H2 |
| RAM | 2× LPDDR4X, 8 GB total | Closed DDR training blob, recorded as unverifiable (D5) | P0 | P0 | None |
| Ethernet | 2× RTL8125BG on PCIe Gen2 lanes | No driver (`rtl8111.rs` is a different part) | P0 | P0 | Jack is rated 1 Gbit/s only (`README.md:84`); no 1588 or PPS pin wired |
| NVMe | M.2 M-key 2280, PCIe Gen3 ×1 | `nvme.rs` exists for the cloud tier under QEMU only | P2 on another platform | — | Shares the 3.3 V M.2 rail with J2 |
| Expansion slot J2 | M.2 M-key 2280, PCIe Gen3 ×1, about 10 W | None | P0 | P0 | **The only high-speed expansion.** Promised to an AI accelerator |
| Wi-Fi 7 | M.2 E-key, PCIe Gen2 ×1 + USB 2 | QCN9274 driver not written; "the heaviest" item in D4; needs firmware blobs | P0 | P0 | Slot budget about 5 W, "likely too little" (ADR 0064) |
| 5G | M.2 B-key, USB 3 + USB 2, nano-SIM | Needs xHCI and MBIM; neither written | P0 | P0 | — |
| Thread radio | ESP32-H2-MINI-1 on UART3 | None; no capability token (needs an ADR 0003 amendment) | P0 | P0 | Part was out of stock at the checked supplier. Supports 802.15.4 and Bluetooth LE 5 *(memory)* |
| TPM | Infineon SLB 9670 on SPI1 | Not written | P0 | P0 | The 9672 is the current part *(memory)*; confirm supply |
| Secure element | None | — | — | — | Not required if the TPM is used |
| RTC | HYM8563 on I2C6 | Not written | P0 | P0 | None |
| USB | 2× USB-C (USB 3 + DisplayPort), 2× USB-A via a USB 2 hub; **hub port 4 unconnected** | No xHCI; USB-C power needs software negotiation (two FUSB302) | P0 | P0 | DC jack is the only supported input until PD is in the boot chain |
| Spare PCIe | Combo PHY 1, "usable for SATA only" per the sheet | — | — | — | Confirm against Rockchip's documentation before treating it as unusable |
| NPU | RK3588 internal | No code; research notes only | P0 | P0 | — |
| Unused SoC interfaces | HDMI, eDP, HDMI-in, MIPI CSI/DSI, six ADC inputs, most GPIO: all left open | — | — | — | Free to bring to a header on a board that is not yet routed |
| GNSS, tamper switch, GPIO header, PoE, board watchdog, programmable logic | **Not on the board** | — | — | — | See section 6 |
| Power | 12 to 19 V jack or USB-C; estimates of 43 W base and 91 W with everything at peak | — | — | — | Estimates, not measurements; thermal "not checked" (`VALIDATION.md:116`) |

## 4. Architectural bottlenecks

| # | Bottleneck | Evidence | Consequence for RF sensing |
|---|---|---|---|
| B1 | No programmable logic on either board | BOM; build script | FPGA processing can only live on a card or in an external unit |
| B2 | One high-speed expansion slot, already promised | J2: Gen3 ×1, about 10 W, rail shared with NVMe | An RF card there removes the AI accelerator |
| B3 | No free PCIe on the CM5 | The single lane feeds the LAN port | A PCIe radio is impossible on the only proven platform |
| B4 | No USB host stack in heqk | No xHCI code | USB-attached radios need a large new driver first |
| B5 | Onboard Wi-Fi cannot capture raw frames | ADR 0042; `aridrv.rs:37` | Wi-Fi sensing is limited to scan results |
| B6 | No precise time | SNTP only; no PTP code; no PPS input on either board | Multi-node correlation is limited to SNTP accuracy until a time service exists |
| B7 | DMA isolation is weak on the CM5 | IOMMU is an address ceiling only | A new DMA-capable device widens the trusted base; a network-attached sensor does not |
| B8 | Memory model | 1 MiB kernel heap that never frees; frame allocator with free is bench-only | New services must use fixed tables, and restartable services need the frame allocator shipped |
| B9 | Most drivers run privileged | The GEM, RTL8111, eMMC and NAT code are kernel modules (EL1); `os/kernel/SECURITY.md:226` lists what stays in EL1 by decision | New acquisition code should not follow that pattern |
| B10 | The HookProbe board cannot power a remote sensor | No PoE on either port | An Ethernet RF unit needs an injector, a PoE switch or its own supply |

## 5. What the existing hardware can do for RF with no hardware change

| Capability | How | Platform | Proof today | Work |
|---|---|---|---|---|
| Remote ID over Bluetooth 4 legacy advertising | Keep the advertising payload `bt.rs` currently drops; parse it in an isolated parser | CM5 | Scan is P3; payload path unwritten | Small; software only |
| Remote ID over Wi-Fi beacons | Read the vendor element from scan results, as the driver already does for security elements | CM5 | Element parsing is P3 for other elements | Small to medium; limited by scan dwell (110 ms per channel in the weekly idle window, ADR 0073) |
| Wi-Fi environment change detection | Compare successive scan results (new, missing, moved networks) | CM5 | Scan is P3 | Small |
| Bluetooth environment change detection | Count and classify advertisers by type, never by person | CM5 | P3 scan | Small |
| Remote ID over Bluetooth 5 extended advertising and Wi-Fi NAN | Not possible with the current driver and firmware | — | — | Needs another radio |
| 802.15.4 and Bluetooth 5 sensing on the HookProbe board | Custom receive-only firmware on the ESP32-H2 already in the design *(memory for its radio features)* | HookProbe board | P0 | Firmware plus a UART service; no board change |
| Wideband spectrum occupancy | Not possible on either board | — | — | Needs a receiver; see [`RF_RECEIVER_FPGA_EXPANSION.md`](RF_RECEIVER_FPGA_EXPANSION.md) |

The transports Remote ID uses are taken from an IETF draft that summarises ASTM F3411, not from the standard.

## 6. Recommended changes, smallest first

No new motherboard is justified. The CM5 needs nothing. The HookProbe board is not routed yet, so the following are
schematic edits, not a respin:

| # | Change to rev A | Why | Cost |
|---|---|---|---|
| U1 | Bring one spare UART, an I2C bus, a few GPIO and hub port 4 to a small header | The board has no general header at all; this is the only way to add a GNSS module, a tamper loop or a small radio later | A connector and routing |
| U2 | Add a pulse-per-second input on a timer-capable GPIO | Time reference for B6 | One pin |
| U3 | Add an enclosure tamper input held by the RTC domain | The 2028 plan requires tamper events; the board has none | A switch and a pin |
| U4 | Fit a 2.5 Gbit/s rated jack | Already an open item in the board README | BOM change |
| U5 | Raise the Wi-Fi slot's power budget | Already flagged in ADR 0064 | Regulator sizing |
| U6 | ~~Decide the purpose of slot J2~~ **Decided 2026-12-24 (DEC-03):** local AI acceleration; RF sensing never depends on it | It cannot be both the AI accelerator and an RF card | No part. Note: no software uses an accelerator card today |

The RF receiver itself is recommended as a separate network-attached unit, not as a change to either board.
