# appliance/nanopi-zero2 — FriendlyElec NanoPi Zero2 (RK3528A), one-port GbE board

**Status: candidate, checked against the vendor documentation only (2026-12-24). No role decided, no heqk port, not
on the bench.** [ADR 0064 D1](../../docs/adr/0064-hookprobe-hardware-program.md) keeps the CM5 as the only product
target until gate H0 is green, and allows design research meanwhile. This profile is that research. Unlike the
NanoPi M5 (ADR 0064 A1), there is **no amendment** that allows bench tooling or a probe for this board: anything
past this page needs an operator decision recorded in ADR 0064.

The variant checked: **2 GB RAM, 64 GB eMMC module, RTL8822CE Wi-Fi module, with case.**

Sources: the [vendor wiki page](https://wiki.friendlyelec.com/wiki/index.php/NanoPi_Zero2) and the
[vendor product page](https://www.friendlyelec.com/index.php?route=product/product&product_id=304), read
2026-12-24. The schematic (`NanoPi_Zero2_2407_SCH.pdf`) and the RK3528A datasheet are linked from the wiki and have
**not** been read yet.

## What the board is

| Part | Fact (vendor documentation) |
|---|---|
| SoC | Rockchip RK3528A: 4× Cortex-A53, up to 1.8 GHz. Mali-450 GPU. No NPU figures given |
| RAM | 1 GB or 2 GB, LPDDR4 / LPDDR4X (this variant: 2 GB) |
| Storage | eMMC module (64 GB or 256 GB sold) · one microSD slot. No NVMe, no SATA |
| Ethernet | **One** GbE port, RTL8211F PHY |
| M.2 | One E-key 2230 slot, **PCIe 2.1 ×1** |
| Wi-Fi | Not on the board. Sold as an M.2 module: RTL8822CE (Wi-Fi 5, PCIe) |
| USB | One USB 2.0 host (Type-A, 0.95 A limit) · one USB 2.0 device (Type-C, power + eMMC upgrade). No USB 3 |
| Debug | UART, 3.3 V, 1 500 000 8N1 |
| Power | 5 V / 2 A over USB-C (no USB-PD) or the header. Peak about 5 W |
| RTC | HYM8563TS, 2-pin battery connector |
| Buttons, LEDs | RESET, RECOVERY, MASK (maskrom, for eMMC upgrade) · SYS (red) and LED1 (green), both GPIO |
| GPIO | 30-pin 0.5 mm FPC connector |
| Size | 45 × 45 mm, 8-layer board. 0 °C to 80 °C |
| Boot | From microSD or eMMC. Not from M.2 or USB |
| Vendor software | Linux 6.1, U-Boot 2017.09 (vendor branches) |

## Ports and roles (if a port is ever approved)

| Port | Silicon | heqk driver needed | Role |
|---|---|---|---|
| RJ45 | RK3528A GMAC + RTL8211F | Rockchip GMAC + RTL8211F (new; the same family the NanoPi M5 needs) | **The only wired port:** uplink and Mission Control |
| M.2 E-key 2230 | PCIe 2.1 ×1 + RTL8822CE module | Rockchip PCIe root complex + a Realtek 8822CE driver (both new) | Wi-Fi: access point for clients, or receive-only WIDS |
| eMMC module · microSD | SD/eMMC hosts | Rockchip SD/eMMC host (new) | heqk A/B slots + data volume (eMMC) · recovery (microSD) |
| Debug header | UART | Rockchip UART console (new) | console |
| USB-A · USB-C | USB 2.0 host · USB 2.0 device | none planned | maskrom / rockusb flashing on the bench |

## Capabilities the board could grant (once each driver passes its metal gate)

Granted from the Platform Manifest, never from the board name. Everything starts absent.

| Capability (ADR 0003 token) | Hardware | Note |
|---|---|---|
| `soc`, `ids` | 1× GbE | out-of-band sensor on a mirror port, or a one-armed gateway |
| `inline_ips` | **not as a two-port wired bridge:** there is one wired port | inline only as a Wi-Fi access point routing to the wired uplink, and only if the Wi-Fi driver exists |
| `wifi`, `wifi_ap` | RTL8822CE on PCIe | Wi-Fi 5. No heqk driver for this chip family today |
| local retention (storage fact) | 64 GB eMMC module | small window; the real window is shown to the operator |
| `tpm`, `tpm_sealed` | **absent:** the documentation lists no TPM or secure element | sealing would need another root, as on the CM5 |
| `edge_ai` | **absent:** no NPU documented | |

## How it compares with the boards already here

| | CM5 (primary) | NanoPi M5 (bench) | NanoPi Zero2 |
|---|---|---|---|
| CPU | 4× Cortex-A76 | 4× A72 + 4× A53 | 4× Cortex-A53 |
| RAM | up to 16 GB | up to 16 GB | 2 GB at most |
| Wired ports | 2 on the bench carrier | 2 | **1** |
| Wi-Fi bus | SDIO (CYW43455, driver exists) | SDIO only | PCIe (RTL8822CE, no driver) |
| heqk driver reuse | all | Rockchip GMAC, SD/eMMC, UART shared with RK3588 work | same Rockchip families, but a different SoC again |

Plain reading: this is the smallest and cheapest board looked at so far, and it is short on exactly what a
HookProbe device uses. One wired port rules out the two-port inline profile. 2 GB of RAM and four A53 cores are far
below the CM5. Its Wi-Fi needs two new drivers (a PCIe root complex and the radio), and its SoC is neither the
RK3588 of our own board nor the RK3576 of the bench. It could fit a **sensor-only** role (mirror port in, alerts
out) or a small travel access point. Neither role is in the plan today.

## Not yet verified (read the schematic and datasheet before any work)

- Which GMAC the RJ45 uses, and the RGMII delay mode.
- Which UART the debug header is. The wiki names the signals `UART2DBG_TX/RX` on an 8-pin header; the product page
  says a 3-pin header. Check on the board.
- Whether the eMMC is a socketed module on this variant, and its speed mode.
- Whether the M.2 slot also carries USB or SDIO (the documentation states PCIe only), and where Bluetooth connects.
- Whether there is an IOMMU in front of PCIe. Without one, a PCIe radio is a bus master with full memory access, the
  same concern recorded for the NanoPi M5.
- Interrupt controller, timer rate, DRAM base and the memory TF-A keeps: take these from the device tree at boot,
  never from a constant.
- ARMv8 crypto extensions: not stated by the vendor.
- SPI flash: not stated (the flashing guide treats it as optional). Antenna layout of the cased variant: not stated.
- Hardware revision.
