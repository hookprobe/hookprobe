# appliance/nanopi-zero2 — FriendlyElec NanoPi Zero2 (RK3528A), one-port GbE board

**Status: candidate, checked against documents only (2026-12-24). No role decided, no heqk port, not on the bench.**
[ADR 0064 D1](../../docs/adr/0064-hookprobe-hardware-program.md) keeps the CM5 as the only product target until gate
H0 is green, and allows design research meanwhile. This profile is that research. Unlike the NanoPi M5 (ADR 0064
A1), there is **no amendment** that allows bench tooling or a probe for this board: anything past this page needs
an operator decision recorded in ADR 0064.

The variant checked: **2 GB RAM, 64 GB eMMC module, RTL8822CE Wi-Fi module, with case.**

This page is laid out against [`appliance/cm5/`](../cm5/), the primary target: the same items, in the same order,
with what exists for the CM5 and what this board would need.

## Where things are

| What | CM5 | NanoPi Zero2 |
|---|---|---|
| Boot config | [`os/kernel/cm5-boot/`](../../os/kernel/cm5-boot/) | none |
| Board notes, serial console, recovery | [`README-CM5.md`](../../os/kernel/cm5-boot/README-CM5.md) | this page |
| Boot entry / MMU | `os/kernel/arch-aarch64/src/boot_cm5.s`, `mmu_cm5.rs` | none |
| Signed image build | [`os/build/`](../../os/build/) | none |
| Flash | [`tools/flash/`](../../tools/flash/) | none |
| Bench runbook | [`bench-runbook-prod-mc-2026-11.md`](../../docs/design/bench-runbook-prod-mc-2026-11.md) | none |

Sources, all read 2026-12-24:

| Source | Used for |
|---|---|
| [Vendor wiki](https://wiki.friendlyelec.com/wiki/index.php/NanoPi_Zero2) and [product page](https://www.friendlyelec.com/index.php?route=product/product&product_id=304) | the board summary, variants, power, size |
| Schematic `NanoPi_Zero2_2407_SCH.pdf` (linked from the wiki) | connectors, the eMMC socket, the debug UART, the M.2 slot |
| `Rockchip_RK3528A_Datasheet_V1.2-20240410.pdf` (linked from the wiki) | SoC security, memory limit, PCIe/USB sharing |
| Mainline Linux device tree: `rk3528.dtsi`, `rk3528-nanopi.dtsi`, `rk3528-nanopi-zero2.dts` | addresses, interrupt controller, bus wiring, GPIO numbers |

The datasheet was read as extracted text. Of the schematic's 16 sheets, three were read as drawings (sheet 8: boot
mode; 13: power, debug, RTC, LEDs, microSD; 15: eMMC, M.2, buttons, USB); the rest as extracted text. The device tree is a description by a
third party: every value from it is checked on the board before heqk relies on it.

## The board

| Part | Fact |
|---|---|
| SoC | Rockchip RK3528A: 4× Cortex-A53 (ARMv8-A, NEON, crypto in the datasheet's block diagram), up to 1.8 GHz per the vendor. Mali-450 GPU. No NPU |
| RAM | 1 GB or 2 GB LPDDR4 / LPDDR4X (this variant: 2 GB). The SoC addresses 4 GB at most |
| eMMC | **Socketed module** (schematic: "eMMC Socket"); 64 GB or 256 GB sold. Host `mmc@ffbf0000`, 8-bit, HS200 at 1.8 V in the device tree |
| microSD | One slot, host `mmc@ffc30000`, 4-bit |
| Ethernet | **One** GbE port: GMAC1 `ethernet@ffbe0000` (Synopsys DWMAC 4.20a), RGMII-ID, PHY RTL8211F-CG at MDIO address 1, PHY reset GPIO4_C2 |
| M.2 | One E-key 2230 slot: PCIe 2.1 ×1 (5 Gbit/s), controller `pcie@fe000000`, reset GPIO1_A2 |
| Wi-Fi | Not on the board. Sold as an M.2 module: RTL8822CE (Wi-Fi 5 + Bluetooth) |
| Bluetooth | **Not usable in this slot.** Only PCIe is wired to the M.2 connector: its USB, SDIO, UART and PCM pins are unconnected (schematic sheet 15), and the module's Bluetooth needs USB |
| USB | USB 2.0 host (Type-A, power switch GPIO4_B5, 0.95 A limit) · USB 2.0 device (Type-C: power and maskrom). No USB 3 connector: the SoC's one high-speed lane is used for PCIe |
| Debug | **UART0** `serial@ff9f0000` (16550-compatible), 3.3 V, 1 500 000 8N1. 8-pin 2.54 mm header (2×4): pin 1 GND, 3 TX, 5 RX, 7 3.3 V; pins 2 and 4 are the 5 V rail (a second power input), 6 and 8 GND |
| Interrupts, timer | GIC-400 (GICv2) at `0xfed01000` · ARM generic timer · 24 MHz crystal |
| Firmware interface | PSCI 1.0 · SCMI over SMC for clocks, shared memory at `0x0010_f000` |
| Power | 5 V / 2 A over USB-C (no USB-PD) or the header. Peak about 5 W |
| RTC | HYM8563 on I2C1, address 0x51, 2-pin battery connector |
| Buttons, LEDs | RESET · MASK and RECOVERY (read through the ADC) · two LEDs on GPIO4_B0 and GPIO4_B1 |
| GPIO | 30-pin 0.5 mm FPC connector |
| Boot order | Internal flash → **eMMC → microSD** → USB, fixed by the resistor fitted on the boot ADC (schematic sheet 8). MASK held at power-on forces USB maskrom |
| Revision | Schematic revision 2407, dated 22 July 2024. A board ID is on ADC input 2 |
| Size | 45 × 45 mm, 8-layer board. 0 °C to 80 °C |
| Vendor software | Linux 6.1, U-Boot 2017.09 (vendor branches) |

## CM5 and Zero2, item by item

| Item | CM5 (exists in heqk) | NanoPi Zero2 | Gap |
|---|---|---|---|
| First stage | Pi firmware in SPI EEPROM reads `config.txt`, loads `heqk8.img` | Rockchip boot ROM loads a loader (DDR setup + TF-A + U-Boot) from the eMMC first, then microSD | A pinned first stage, as built for the NanoPi M5. Mainline U-Boot v2026.10 (the release pinned for the M5) carries `nanopi-zero2-rk3528_defconfig` |
| Entry | EL2, MMU off, load address fixed by the Pi firmware | From U-Boot, with a device tree. Exception level and load address to be measured | New boot entry + MMU map |
| A/B update | `tryboot.txt` one-shot + `hboot` | No tryboot. The A/B choice and the one-shot try must live in our own stage | New mechanism |
| Signed boot | `hboot` verifies Ed25519 + SLH-DSA | The same `hboot` check; who starts `hboot` differs | Port, not redesign |
| Recovery | rpiboot over USB | MASK button: maskrom + rockusb over the Type-C port. A microSD does **not** override a bootable eMMC | Bench tool; a bench relay would have to hold MASK |
| Console | RP1 UART0, PL011, 115200 (`uart.rs`) | UART0, 16550-compatible, 1 500 000 | New console driver (`bt.rs` is the MMIO 16550 template) |
| Interrupt controller | GIC-400 (`gic.rs`) | GIC-400 | **Reuse** |
| WAN port | RP1 GEM (`gem.rs`) | GMAC1 DWMAC 4.20a + RTL8211F | New driver (same MAC family as the NanoPi M5) |
| LAN port | RTL8111H on PCIe, on the bench carrier (`rtl8111.rs`) | **None.** The only PCIe lane is the M.2 slot | Wi-Fi or a second wired port in the slot, not both |
| Wi-Fi | CYW43455 on SDIO (`cyw43.rs`): station and access point proven | RTL8822CE on PCIe. The slot has no SDIO, so an SDIO radio cannot be fitted | New PCIe root-complex driver + new radio driver |
| eMMC | `sdhci.rs`, `emmc.rs` | Different host controller (the one RK3588 also uses) | New host driver |
| NVMe | `nvme.rs` on the carrier | No slot for it | Retention is eMMC only |
| Random numbers | `rng200.rs` | SoC has two generators; one is secure-world only | New driver |
| Device secret / sealing | OTP through the firmware mailbox, EL2 proxy | Secure OTP and a crypto engine in the SoC, behind TrustZone. No TPM, no secure element | New design: needs a secure-world service |
| Device identity seed | Derived from the device secret | 16-byte chip ID in non-secure OTP (an identifier, not a secret) | Depends on the sealing design |
| DMA isolation | The BCM2712 IOMMU, whole-block containment for PCIe (`iommu.rs`, a seed) | No IOMMU in front of PCIe in the device tree | A PCIe radio is a bus master with full memory access; the same concern as on the NanoPi M5 |
| SoC temperature | `soctemp.rs` | Thermal sensor in the SoC | New driver |
| RAM | up to 16 GB | 2 GB at most on this board | Fits the kernel; sizes the evidence window down |

## Ports and roles (if a port is ever approved)

| Port | Role |
|---|---|
| RJ45 | **The only wired port:** uplink and Mission Control |
| M.2 E-key | Wi-Fi: access point for clients, or receive-only WIDS |
| eMMC module · microSD | heqk A/B slots + data volume · recovery |
| Debug header | console |
| USB-C · USB-A | power + maskrom flashing · unused |

## Capabilities the board could grant (once each driver passes its metal gate)

Granted from the Platform Manifest, never from the board name. Everything starts absent.

| Capability (ADR 0003 token) | Hardware | Note |
|---|---|---|
| `soc`, `ids` | 1× GbE | out-of-band sensor on a mirror port, or a one-armed gateway |
| `inline_ips` | **not as a two-port wired bridge:** there is one wired port | inline only as a Wi-Fi access point routing to the wired uplink, and only if the Wi-Fi driver exists |
| `wifi`, `wifi_ap` | RTL8822CE on PCIe | Wi-Fi 5. No heqk driver for this chip family today |
| local retention (storage fact) | 64 GB eMMC module | small window; the real window is shown to the operator |
| `tpm`, `tpm_sealed` | **absent:** no TPM or secure element in the schematic | sealing would rest on the SoC's secure OTP, which needs a secure-world service |
| `edge_ai` | **absent:** no NPU | |

## Plain reading

This is the smallest and cheapest board looked at so far, and it is short on what a HookProbe device uses. One
wired port rules out the two-port inline profile. 2 GB of RAM and four A53 cores are far below the CM5. Of the CM5
work, only the interrupt controller and the board-independent kernel carry over: console, Ethernet, storage, PCIe,
Wi-Fi, boot chain and sealing are all new. Some of that is shared with the Rockchip work already planned (the MAC
family with the NanoPi M5, the eMMC host with RK3588), but the SoC is neither of those. It could fit a
**sensor-only** role (mirror port in, alerts out) or a small travel access point. Neither role is in the plan today.

## Still open

- **Exception level and load address at entry**, DRAM base and the memory TF-A keeps: measured on the board and
  read from the device tree at boot, never a constant.
- **Internal flash:** the SoC's flash pins are shared with the eMMC, and the boot order tries flash first. None is
  expected next to an eMMC module. Not confirmed on the board.
- **eMMC speed mode:** the socket carries the strobe line that HS400 needs; the device tree uses HS200. Measured
  on the module.
- **The antenna layout of the cased variant:** not in any document read.
- **The product page's "3-pin" debug header** disagrees with the schematic's 8-pin header. The schematic is taken
  as right; check on the board.
