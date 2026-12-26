# NanoPi M5 bench runbook: serial, power/reboot control, flashing, netboot

**Date:** 2026-11-26 · **Status:** prepared before the board arrived; the board arrived 2026-12-10 (microSD only; serial adapter on order). Steps marked
**[day one]** must be confirmed on the real board before anything depends on them.
**Companions:** `heqk-nanopi-m5-hw-datapack-2026-11-26.md` (hardware facts) and
`heqk-nanopi-m5-rk3576-investigation-2026-11-26.md` (decisions).
**Tools:** `tools/diagnostics/m5-*.sh|py`, `tools/diagnostics/m5-netboot/`, `tools/build/m5-firmware-build.sh`.

## 1. Do we need relays?

**Yes. Use two channels, the same rig as the CM5 (Arduino Nano + `cm5-relay-nano` firmware, unchanged), as a second,
dedicated unit.** A third channel (RESET) is optional.

| Situation | Without relays | With POWER relay | With MASK relay |
|---|---|---|---|
| heqk/U-Boot alive, want reboot | PSCI SYSTEM_RESET / U-Boot `reset` / watchdog | same | — |
| heqk hung with no watchdog armed, or wedged in EL3/BL31 | **someone at the bench** | power-cycle (`m5-relay.py cycle`) | — |
| new image on every iteration | — | netboot: power-cycle → U-Boot TFTPs heqk (no flashing) | — |
| SPI-NOR loader update, U-Boot alive | U-Boot `sf update` from TFTP | — | — |
| SPI-NOR holds a loader that is *valid but broken* (boots, then hangs) | **someone at the bench** (hold MASK) | not enough: the ROM keeps booting the bad loader | maskrom → `m5-spi-flash.sh` |
| SPI-NOR empty/corrupt | ROM falls through FSPI → eMMC → **USB maskrom** by itself (strap config 4) | — | not needed |
| warm-reset tests (crash record survives reset, as on CM5) | — | (power-cycle loses DRAM) | 3rd channel on **TP9 RESET** |

Why not fewer: software reset covers the happy path only, and an unattended bench (`m5-metal-loop.sh` overnight) must
recover from a hang and from a bad loader without hands. Why not a smart plug on the PD charger: slow, mains-switched,
and it interrupts a USB-PD contract (see §3.1).

## 2. Parts list (beyond the board, NVMe and Wi-Fi in data pack §8)

| Item | Note |
|---|---|
| Arduino Nano v3 **with FT232RL or ATmega16U2** (unique USB serial) | a CH340 clone collides with the CM5 rig's Nano on `/dev/serial/by-id`; if CH340, use the by-port udev rule |
| 2-channel 5 V relay module (or 4-ch if TP9 RESET is wanted) | active-low default; `ACTIVE_LOW=0` build for active-high |
| 12 V / 3 A DC supply, 5.5×2.1 barrel + **barrel(female) → USB-C(male) DC cable** + a 5.5×2.1 pigtail with screw terminals | M5 accepts plain DC 6–20 V on USB-C (sch p16 "PD 9V/20V · DC 6V~20V") |
| 3.3 V USB-UART, ≥1.5 Mbaud: CP2102N / FT232RL / CH343 | not CP2102 (old) / PL2303 |
| USB-A ↔ USB-A cable (data + VBUS) | maskrom/rockusb on the OTG port; see the back-power check §5 |
| ~30 AWG wire-wrap wire, 2-pin 2.54 mm header | MASK switch pads; TP9 optional |
| Ethernet: a USB-GbE dongle (or spare NIC) on the host for the bench segment + 2 patch cables | netboot + `mc-e2e` on GMAC0; GMAC1 → test client |

## 3. Wiring

```
                 bench host
   ┌──────────────┬──────────────┬───────────────┬──────────────────┐
   │ USB          │ USB          │ USB           │ bench NIC        │
 CP2102N        Nano(M5)      A↔A cable      (dnsmasq DHCP+TFTP)
   │ 1.5 Mbaud    │ D2  D3       │                │
   │              │ │   │        │                │
 J1 GND/TX/RX   POWER MASK    upper USB-A      GMAC0 (WAN)
 (debug UART)   relay relay   (OTG, DRD0)       ── NanoPi M5 ──  GMAC1 (LAN) → test client
                  │     └── NO across MASK switch (SARADC_VIN0_BOOT ↔ GND)
 12 V PSU ──(+)── NC ── barrel→USB-C ── M5 USB-C
```

### 3.1 Power (relay 1, NC)
- **+12 V of the bench supply through the relay's COM/NC**, then the barrel→USB-C cable into the M5. Idle relay or
  unplugged Nano = board powered (same fail-safe as the CM5 rig).
- Why plain DC, not the PD charger: cutting VBUS under a live PD contract leaves the source (charger) and the
  board's PD MCU (STM32G030 + FUSB302, sch p16) to renegotiate unpredictably. With plain DC the board just sees VBUS
  appear (6–20 V accepted). The 5 V system buck (SY8386, 8 A) runs from it.
- **Never plug a USB-C PD charger into the board at the same time.**
- No-solder alternative (if the barrel→USB-C cable is unavailable): 12 V into **TP8** (2-pad test point = VDD_USBC +
  GND, sch p16). That needs soldering a header and also puts 12 V on the USB-C VBUS pins, so leave the USB-C port empty.

### 3.2 MASK (relay 2, NO)
- Solder two thin wires to the **MASK tact switch** pads (SMD 3.3×4.5 mm). One side is `SARADC_VIN0_BOOT` via 100 Ω, the
  other side is GND (sch p19). They go to relay 2 COM/NO. Closing the contact = pressing MASK.
- Dry contact, so there is no level or ground-loop concern.
- The firmware auto-releases it after 60 s.
- **[day one]** Identify the pads with a meter: continuity to GND on one side, and the other side reads ~1.8 V idle
  (the ADC strap).

### 3.3 RESET (optional relay 3, NO)
- **TP9** is a 2-pad test point: `RESET_L` and GND, with a TVS (sch p19). Shorting it is a cold reset of the SoC
  without dropping power: DRAM and PMIC rails stay up.
- Needed only for warm-reset tests. The Nano firmware has two channels today. Adding D4 = RESET (pulse only, auto-release)
  is a small firmware change; do it when warm-reset tests start.

### 3.4 Serial console
- J1 (3-pin 2.54 mm, by the edge): pin 1 GND, pin 2 TX (board → host), pin 3 RX (host → board).
- The board's RX has a series Schottky + pull-up (sch p19), so a powered adapter cannot back-power the SoC through RX.
  Still: **never connect the adapter's VCC pin.**
- 1 500 000 8N1, no flow control. The BootROM, DDR blob, SPL, TF-A, U-Boot and heqk all print here.

### 3.5 USB OTG (maskrom / rockusb)
- **The upper USB-A socket of the stacked pair is DRD0 (OTG)**: schematic rev 2411 p19, where the connector's "(UP)"
  pins carry `USB2_OTG0_*` + `USB3_OTG0_*` and `VCC5V0_USB_OTG0`. The lower socket is host-only (`USB2/3_HOST1`).
- **The USB-C port is power only**: p16 wires VBUS + CC (to the FUSB302 PD controller) and no USB data lines, so it
  cannot carry maskrom traffic. Power stays on USB-C (PD 9/20 V or plain DC 6–20 V); the A-A cable goes upper USB-A ↔
  host. A USB 2.0 cable is enough (U-Boot's gadget runs at USB 2.0 until the USBDP PHY probes).
- VBUS from the host is needed: the board detects device mode through `USB2_OTG0_VBUSDET`, a divider on the OTG VBUS rail
  (sch p19). So don't use a VBUS-cut cable.

### 3.6 Ethernet
- GMAC0 = WAN = netboot + `mc-e2e` uplink, on a **dedicated bench segment** (USB-GbE dongle on the host). dnsmasq answers
  only the M5's MAC there.
- GMAC1 = LAN → a test client (separation-matrix rows).
- The EUI-48 EEPROM is **not mounted** (sch p15), so MACs are derived from the OTP chip ID (U-Boot does this). heqk does the
  same (data pack §6).

## 4. Host setup (once)

1. `tools/build/m5-firmware-build.sh --pin`. This downloads U-Boot v2026.10, TF-A v2.15.0, rkbin DDR v1.13 + usbplug and
   rkdeveloptool, and writes their hashes to `tools/build/m5-firmware.sha256`. **Review that file** (compare the
   DDR blob hash with rkbin's published history), commit it, and from then on build without `--pin` (fail-closed on
   mismatch). Output: `~/heqk-m5-bench/fw/` (`u-boot-rockchip-spi.bin`, `u-boot-rockchip.bin`, `mkimage`,
   `rkdeveloptool`, `MANIFEST.txt`).
   **Done 2026-11-26 (operator-authorised `--pin`).** The pinned rebuild passed the hash check. The SPI image has `RKNS` at
   0x8000, a FIT at 0x60000, TF-A `v2.15.0(release)`, U-Boot/SPL 2026.10 and DDR `v1.13-e10b4dfeaf`. The pinned rkbin DDR
   blob is the same build FriendlyElec ships (cross-check), except for one parameter: **FriendlyElec derates LPDDR4/4X
   from 2112 to 1866 MHz** (u16 at 0x11C7C). LPDDR5 (2736 MHz) is untouched.
   **The bench board is the 4 GB LPDDR4X one (day one, 2026-12-24), so the build now applies that same change by default**
   (no closed `ddrbin_tool`): the derived blob is pinned (`d4168c77…`) and is byte-identical to FriendlyElec's shipped
   DDR image. The SPI image and all maskrom loaders carry it. `--ddr-stock` keeps the unmodified rkbin blob.
2. udev: `tools/diagnostics/m5-netboot/99-hq-m5-bench.rules.example` → `/dev/hq-m5-console`, `/dev/hq-relay-m5`,
   Rockchip `2207:*` for `plugdev`. Then `export M5_CONSOLE=/dev/hq-m5-console M5_RELAY=/dev/hq-relay-m5`, and
   `M5_FORBID=<CM5 rig Nano path>` so the M5 tools can never drive the CM5 relays.
3. Relay Nano: `make -C tools/diagnostics/cm5-relay-nano flash PORT=<M5 Nano>` (same firmware), then
   `tools/diagnostics/m5-relay.py status` → `power=1 mask=0`. Paper-test the sequence first: `m5-relay.py --dry-run maskrom`.
4. Bench network (permanent on the bench host since 2026-12-24): the bench port's NetworkManager profile holds
   `172.31.250.1/24` (the `nmcli` line is in `m5-netboot/dnsmasq-m5.conf.example`), and DHCP + TFTP run as the systemd
   unit `hq-m5-bench-dnsmasq` (`m5-netboot/hq-m5-bench-dnsmasq.service.example`) from `~/heqk-m5-bench/dnsmasq-m5.conf`.
   The M5's stock Linux gets `172.31.250.10`; any other client on that cable (our U-Boot) gets a pool address.
   On a bench host whose own network setup puts the bench port into a LAN bridge at boot (seen 2026-12-25 after a
   host update and reboot: the M5 landed on the LAN with a default route, and the bench server got nothing), the unit
   `hq-m5-bench-link` (`m5-netboot/hq-m5-bench-link.service.example`) takes the port out of the bridge after boot and
   brings its profile up; the DHCP/TFTP unit requires it.
   Compile the boot script:
   `~/heqk-m5-bench/fw/mkimage -A arm64 -T script -C none -n heqk-m5 -d tools/diagnostics/m5-netboot/boot.cmd ~/heqk-m5-bench/tftp/heqk-m5/boot.scr.uimg`.

## 5. Day one (board arrives): verify before trusting anything

Keep `m5-console.sh` running the whole time.

**One command for checks 1–5 and the check 8 prerequisite:** copy `tools/diagnostics/m5-dayone-linux.sh` to the stock
Debian (scp, or onto the SD card's rootfs) and run it as root. It writes `/root/m5-dayone-<date>.tar.gz` and prints a
PASS/WARN summary:
- SPI-NOR present
- 8 CPUs and a 24 MHz arch timer
- NVMe Gen2 ×1
- 2× RTL8211F
- first RAM range
- OTP/nvmem dump (chip id, to compare with m5probe key `i`)
- the reboot-mode register

It also captures `dmesg`, `/proc/iomem`, the live DTB, `lspci -vvv`, regulators and clocks. It is read-only, except
`--watchdog`, which deliberately stops feeding `/dev/watchdog` (check 7: the board must reboot). Fetch the tarball into
`~/heqk-m5-bench/dayone/`.

| # | Check | How | Why |
|---|---|---|---|
| 1 | **SPI-NOR populated** | stock Debian: `cat /proc/mtd` / `dmesg \| grep -i spi-nor` (expect a 16 MiB 1.8 V part on sfc1). Visually: U16 (8-pin) near the SoC | the schematic marks it "OPTIONAL". If absent, the plan switches to a UFS module for the first stage (BootROM UFS boot works) |
| 2 | Stock boot log | FriendlyElec Debian trixie core on microSD, switch **UFS/SD** | the reference log: DDR blob version, BL31, U-Boot, kernel. Compare with the RE findings (§9) |
| 3 | Hardware inventory | `lspci -vv` (NVMe Gen2 ×1 link), `cat /proc/iomem`, `cat /sys/firmware/devicetree/base/model`, `ip link` (MACs), `ethtool -i end0/end1`, `dmesg` (PHY id `0x001cc916`), `cat /proc/cpuinfo` + `dmesg \| grep -i arch_timer` (CNTFRQ 24 MHz) | the "passes QEMU, fails on metal" lesson: record truth first |
| 4 | Auto power-on | relay `cycle` with no button: does it boot? | if not, the power-on mode jumper/setting needs changing, or wire POWER (`PWRON_L`) to a relay |
| 5 | **No back-power** | relay `off` with the console + OTG cable attached: SYS LED fully off, `VCC5V0_SYS` ~0 V | a half-powered SoC defeats the power-cycle. If back-fed via OTG, connect the OTG cable only for recovery (or put it on a uhubctl-switchable hub port) |
| 6 | Maskrom by relay | `m5-relay.py maskrom` → `2207:350e`; `rkdeveloptool ld` → Maskrom | proves the recovery path before we depend on it |
| 7 | Watchdog really resets | stock Linux: `echo 1 > /dev/watchdog` then stop feeding → reboot within the timeout | the DW-WDT → global reset routing is unverified and A/B relies on it |
| 8 | Software maskrom | stock Linux: the reboot-to-loader/maskrom path from the RE findings (§9) | lets U-Boot/heqk enter recovery without the MASK relay |
| 9 | Our loader | `m5-spi-flash.sh` (maskrom path), switch to **FSPI**, power-cycle → mainline U-Boot banner; `bdinfo`, `fdt addr $fdtcontroladdr; fdt print /memory`, `pci enum; nvme scan`, `dhcp` | the chain from data pack §4 is live |

Keep the stock microSD: with the switch on UFS/SD it always brings back a known-good Linux.

**Day one, done 2026-12-24** (stock Debian from microSD, `m5-dayone-linux.sh` over SSH):

| Check | Result |
|---|---|
| 1 SPI-NOR | **fitted**: Winbond W25Q128FW, 16 MiB, 1.8 V (`mtd0 sfc_nor`), so the SPI first-stage plan holds |
| 3 inventory | 8 CPUs (4× A53 + 4× A72); **4 GB RAM = the LPDDR4X board**; 2× RTL8211F (`0x001cc916`); PCIe0 windows, 8+8 iATU and 32 MSI vectors as in the data pack; `rockchip-otp0` present. NVMe: none fitted yet (LTSSM stays at 0x3, detect) |
| timer | **1000 MHz under the vendor chain**, confirming the vendor loader's boot1 = 0x100 (1 GHz hrtimer). Our chain runs at 24 MHz; heqk reads CNTFRQ |
| network | `eth0` (the port the cable was in) works both ways: DHCP lease, ping 0.5 ms, SSH as the vendor default user |

More results from the same day:

| Check | Result |
|---|---|
| 7 watchdog | **PASS**: `/dev/watchdog` opened and not fed → the board reset itself after **~42 s** and answered ping again 19 s later. The DW-WDT reset is routed. The pstore/ramoops area was **empty** after that reset, so RAM contents are not a safe crash record across a watchdog reset |
| NVMe | Verbatim Vi3000 512 GB, Gen2 ×1, formatted GPT + ext4 `m5-data` |
| SPI-NOR content | **blank** (16 MiB, all 0xFF): the vendor chain does not use it, so nothing is lost when our first stage is written |

**Reference capture for driver work** (`tools/diagnostics/m5-reference-capture.sh`, run once on the stock system; result
in `~/heqk-m5-bench/reference/`): the SPI-NOR backup, the live device tree, the clock tree with rates, regulator
voltages, pin mux per pin, power domains, the RK806 register dump, CPU/DDR/GPU frequency tables, SD/SDIO bus settings,
PCIe config space, GMAC register dumps and PHY ids. These are the known-good values to compare heqk bring-up against.
Lesson: dumping the MMIO regmaps of blocks whose clock or power domain is off **hangs the SoC and resets the board**,
so that mode is opt-in (`--risky-regmaps`) and every stage is named and synced before it runs. heqk drivers must turn
on a block's clock and power domain before the first register access.

**First boot of our own chain, 2026-12-24 (no serial console yet).** `u-boot-rockchip-spi.bin` (`5e11a463…`, DDR at
1866 MHz) was written to the blank SPI-NOR from the stock Linux (`dd` to `/dev/mtd0`, read-back identical; the switch
on UFS/SD ignores the SPI flash, so this cannot affect the SD boot). With the switch on **FSPI**, the bench server log
shows U-Boot (its own MAC, a pool address) doing DHCP, then fetching `boot.scr.uimg` and `heqk-m5.img` (the probe)
over TFTP; the SYS LED (red) then blinks at the probe's 1 Hz. So: BootROM → SPI → rkbin DDR init → mainline SPL →
upstream TF-A → mainline U-Boot → GMAC0 netboot → `booti` → probe, all on metal. **Not yet seen:** the probe's report
(EL, CNTFRQ, RAM, PSCI) — that needs the serial adapter. Switch back to UFS/SD for the stock Linux.

**Baseline under the stock Linux, 2026-12-24** (reference numbers for later heqk drivers; log in
`~/heqk-m5-bench/reference/baseline-20261224.log`):

| Test | Result |
|---|---|
| GbE, ETH0 ↔ bench host (`iperf3`, 10 s each way) | 944 / 943 Mb/s, 0–1 retransmits |
| NVMe (Verbatim Vi3000, Gen2 ×1), 4 GiB direct I/O | write 248 MB/s, read 356 MB/s; 4 KiB random read, queue depth 1: ~12,100 IOPS |
| Memory (`memtester 2800M`, 1 pass, 19 min) | exit 0, no failure |
| Thermal, 8 cores loaded 10 min (cooling and room temperature as on the bench that day, not recorded) | idle 31–32 °C → 49–50 °C steady; no throttling (both clusters stayed at their top frequency) |
| Not tested | ETH1 (no second cable); Wi-Fi throughput |

Bench-host lesson: on the Fortress host, NetworkManager owns the spare ports and removes hand-added addresses.
Give the bench port a **runtime-only** NM config (`nmcli connection modify --temporary … connection.autoconnect yes
ipv4.method manual ipv4.addresses 172.31.250.1/24 ipv4.never-default yes`) and run `dnsmasq --bind-dynamic` on that
port only (the `m5-netboot/dnsmasq-m5.conf.example` settings), so the address and DHCP survive the board's reboots.

**Getting the stock SD card.** FriendlyElec's HTTP mirror carries only partition-image sets (`*-images-*.tgz`). The
verified Debian trixie core and FriendlyWrt sets are already on the bench host in `~/heqk-m5-bench/vendor/`.

**Recommended:** build the card image from the verified set with `tools/diagnostics/m5-make-stock-sd.py`. It needs no
root and none of FriendlyElec's prebuilt binaries: a GPT from `parameter.txt` in the same partition order and names,
`idbloader` at sector 64, and Android-sparse expansion. Then write it to the card:

```
tools/diagnostics/m5-make-stock-sd.py ~/heqk-m5-bench/vendor/debian-trixie-core-arm64-images-20280806.tgz \
    ~/heqk-m5-bench/vendor/sd/m5-stock-debian-trixie-core-20280806.img
lsblk                                   # find the card: /dev/sdX, the right size, nothing mounted from it
sudo dd if=~/heqk-m5-bench/vendor/sd/m5-stock-debian-trixie-core-20280806.img of=/dev/sdX bs=4M conv=fsync status=progress
```

Built and checked 2026-12-10:
- the set's sha256 matches FriendlyElec's
- the GPT matches `parameter.txt` (9 partitions)
- `RKNS` at sector 64, and an ext4 superblock in rootfs
- the rootfs region is byte-identical to an independent sparse expansion

The image is 2,388 MiB; the userdata partition grows on first boot.

Alternatives:
- download `rk3576-sd-debian-trixie-core-6.1-arm64-20260721.img.gz` from FriendlyElec's Google Drive ("01_Official
  images / 01_SD card images", linked from dl.friendlyelec.com/nanopim5) **in a browser** (scripted downloads hit Drive's
  quota, twice), check it against `sha256sum.txt` in the same folder, then `zcat … | sudo dd of=/dev/sdX bs=4M conv=fsync`; or
- FriendlyElec's `sd-fuse_rk3576` `mk-sd-image.sh`, which runs their prebuilt `tools/sd_update` binary.

**Without a serial adapter yet:** boot this card with the switch on **UFS/SD** and ETH0 on your LAN, find the board's
address in the router's DHCP list, and SSH in (FriendlyElec's default accounts are on their wiki). Checks 1–5 and 7
(`m5-dayone-linux.sh`, then `--watchdog`) and check 6 (maskrom by hand: hold MASK, power on, `lsusb` → `2207:350e`) all
work without a console. The probe (M5-0) and the U-Boot console need the serial adapter.

## 6. Flashing paths (SPI-NOR first stage)

| Path | When | How |
|---|---|---|
| **A. U-Boot self-update** (normal) | U-Boot is alive | put `u-boot-rockchip-spi.bin` in the TFTP root, then on the console: `setenv autoload no; dhcp; tftpboot ${loadaddr} heqk-m5/u-boot-rockchip-spi.bin; sf probe; sf update ${loadaddr} 0 ${filesize}; reset` |
| **B. Maskrom** (recovery) | bad loader, empty SPI, first time | `tools/diagnostics/m5-spi-flash.sh` (relay MASK → `rkdeveloptool db usbplug_fspi1` → `wl 0` → read-back compare → `rd`); `--in-maskrom` if entered by hand; `--dry-run` to see the steps |
| C. microSD fallback | SPI path unavailable | switch **UFS/SD** + FriendlyElec's SD image (their loader carries the boost fix for BootROM SD boot) |

**USB maskrom path: the CM5 `rpiboot` equivalent, no card reader, no SD swap, no RKDevTool.exe**
(`docs/design/heqk-nanopi-m5-maskrom-usb-2026-12-13.md`). Mainline U-Boot is loaded over USB into RAM and runs a
baked job. The only closed piece is the rkbin DDR init.

| Job | Command | Effect |
|---|---|---|
| write the SD / UFS / NVMe | `tools/diagnostics/m5-usb-flash.sh --target sd\|ufs\|nvme --image IMG[.gz\|.xz]` | relay maskrom → `rkdeveloptool db maskrom/m5-maskrom-ums-<t>.bin` → the board appears as a USB disk (vendor 2207) → `dd` → sha256 read-back → eject (U-Boot resets) |
| run the probe / heqk with nothing written | `rkdeveloptool db ~/heqk-m5-bench/fw/maskrom/m5-maskrom-netboot.bin` | U-Boot from RAM → DHCP → TFTP `boot.scr` → `booti` (the §7 loop, without SPI U-Boot) |

`--in-maskrom` if MASK was held by hand. A board with nothing bootable falls to maskrom by itself. The maskrom U-Boot
never drives VBUS on the OTG port (the build asserts it).

Never erase or rewrite the SPI-NOR from heqk itself until A/B is designed for it (the same guarded-write discipline as the
CM5 `flashstub`).

## 7. The development loop (no flashing per iteration)

```
m5-console.sh (always running) ──► ~/heqk-metal-logs/m5-*.log
m5-metal-loop.sh --image heqk-m5.img --log <that log>
   1. copies the image to ~/heqk-m5-bench/tftp/heqk-m5/heqk-m5.img
   2. m5-relay.py cycle
   3. U-Boot (SPI-NOR): DHCP from dnsmasq → boot.scr.uimg → tftpboot heqk-m5.img → booti (EL2, x0 = FDT)
   4. waits for --expect markers / --fail markers → PASS/FAIL report next to the log
```

The firmware's baked-in boot command (`tools/diagnostics/m5-netboot/bootcommand.txt`, set by `m5-firmware-build.sh`;
the M5 U-Boot has **no saved environment**) does DHCP → TFTP `heqk-m5/boot.scr.uimg` → `source`, and falls back to
`bootflow scan -lb` when no bench server answers.

### 7a. Day-one payload: the bring-up probe (`os/kernel/m5probe`)

A ~53 KiB position-independent `booti` payload: a bench tool, never part of heqk or a product image. It reuses the ONE
`boot-abi` FDT reader and reports, with `[m5probe]` lines:
- the exception level, MPIDR/MIDR (A53/A72), CNTFRQ and its own load address
- the FDT model, `/memory` (as U-Boot fixed it up), `/reserved-memory`, CPUs, and the PSCI conduit
- PSCI_VERSION, called for real
- the RK3576 reboot-mode register left by the previous boot
- `RESULT: PASS|FAIL`

It then waits for single keys on the console, which are day-one checks 6–8 without Linux:

| Key | Test |
|---|---|
| `r` | PSCI SYSTEM_RESET |
| `o` | PSCI SYSTEM_OFF (then test the RTC/relay power-on) |
| `m` | reboot-to-maskrom: `0xEF08A53C` → `0x2602_4040`, then reset → expect USB `2207:350e` |
| `w` | DW-WDT armed ~2.8 s and not kicked → must reset; it reports whether the counter even runs (tclk) |
| `l` | SYS LED (GPIO2_B3), which also heartbeats at 1 Hz while idle |

**RK3576 hardware checks** (`os/kernel/m5probe/src/rk3576.rs`). These are the first facts the drivers need. Each check
prints the block it is about to touch **before** the first access, because a clock-gated block can stall the bus. All
waits are bounded, and none of them runs automatically. They are compile-checked and clippy-clean but run for the first
time on the board: QEMU has no RK3576 blocks.

| Key | Check | Expected | Cross-check |
|---|---|---|---|
| `i` | OTP chip id (16 B) + cpu version through the non-secure OTP controller | a stable 16-byte id | `m5-dayone-linux.sh` nvmem dump; it is the source of the derived MACs |
| `n` | TRNG: 4 × 32 bytes, ones ratio, adjacent-word repeats | ~50 % ones, 0 repeats | heqk always conditions TRNG output and runs RCT/APT; this only proves the block answers |
| `p` | GMAC0/1 MAC_VERSION + PHY id via MDIO (addr 1, regs 2/3) | `0x001cc916` (RTL8211F) ×2 | GMAC1 may be clock-gated if U-Boot never used it: the log names it |
| `c` | PCIe0 GENERAL_CON + LTSSM_STATUS | after U-Boot `pci enum`/`nvme scan`: RC mode, link UP | stalls if the PHP power domain is off. Run it last |
| `k` | RK806 CHIP_NAME/CHIP_VER over I2C1 @0x23, read-only (only the register address is sent) | RK806 id bytes | proves the PMIC path DVFS will need |

Build: `tools/diagnostics/m5-probe-build.sh` (→ `~/heqk-m5-bench/probe/m5probe.img`). Run on metal:
`m5-metal-loop.sh --image ~/heqk-m5-bench/probe/m5probe.img --log …`; its default markers are the probe's contract.
Type keys with `printf w > /dev/hq-m5-console`.

**Rehearsed on the host (2026-11-26, PASS):** `tools/diagnostics/m5-qemu-rehearsal.py` builds the same pinned U-Boot for
`qemu_arm64` with the **same** boot command, serves the **same** `boot.cmd` and the probe over QEMU user-net TFTP, and
checks six things: DHCP, script fetched + sourced, DTB override, probe at EL2, `RESULT: PASS`, and PSCI reset. It caught a
real `boot.cmd` bug before metal: an unset `fdt_addr_r` produced an empty `booti` FDT argument. Re-run it after any change
to `boot.cmd`, `bootcommand.txt` or the probe.

### 7b. M5-0 contract (first heqk milestone)

`== booti` (U-Boot handed off), then heqk prints a banner containing `heqk` and its entry `EL2`, takes RAM from the FDT
`/memory` node, and toggles the SYS LED. Pass these as `--expect` to `m5-metal-loop.sh`. Prerequisites in heqk (data
pack §9): a board-profile build (`rk3576` feature), a DW-APB console, position independence or link/load addresses
above 0x4020_0000 (m5probe's self-relocating entry is the worked example), and an Image header whose `image_size` covers
the payload.

## 8. Reboot control: who can reset what

| Mechanism | From | Effect | Status |
|---|---|---|---|
| PSCI `SYSTEM_RESET` (SMC) | heqk EL1/EL2, U-Boot `reset` | full SoC reset via TF-A | upstream TF-A implements it |
| PSCI `SYSTEM_OFF` | heqk | PMIC off (RK806 DEV_OFF). Comes back only via relay power-cycle or an RTC alarm (HYM8563 INT drives `PWRON_L`, sch p15) | **[day one]** |
| DW-WDT (0x2ace_0000) | hboot gate / heqk | reset on missed kicks; the A/B trial arbiter | **[day one]** check 7 |
| Reboot-to-maskrom (boot-mode magic) | U-Boot / heqk | next boot enters USB maskrom without MASK | **[day one]** check 8; register/magic per the RE findings |
| Relay POWER | host | cold power-cycle | rig |
| Relay MASK | host | forced maskrom | rig |
| TP9 RESET (optional) | host | SoC reset, power kept (warm) | 3rd channel |

## 9. Reverse-engineering inputs (vendor firmware, read for facts only)

FriendlyElec's official RK3576 images (mirror `downloads.friendlyelec.com/os-images/rk3576/images/`, SHA-256 checked
against their `.sha256` files): FriendlyWrt 25.12 (`297a71b7…`) and Debian trixie core (`77a6b8d9…`), both dated 2026-08-06.
They supply: vendor loader/blob versions, the U-Boot boot flow and environment, the partition map (`parameter.txt`),
the vendor DTB (`resource.img`), DT overlays, the kernel config, and the shipped Wi-Fi firmwares. Findings:
`heqk-nanopi-m5-vendor-firmware-findings-2026-11-26.md`. Vendor code is never copied (clean-room rule).

## 10. Safety rules for this bench

- Relays idle-safe: board powered, MASK released. The firmware auto-restores after 120 s off / 60 s MASK.
- `m5-*` tools refuse the CM5 console, the CM5 relay Nano (`M5_FORBID`) and the LTE modem, and never auto-detect a relay.
- dnsmasq only on the dedicated bench interface and only for the M5's MAC.
- **Never fuse OTP** (secure-boot key hash) on the bench unit. It is irreversible and RSA-2048-only (data pack §4).
- Wireless is receive-only on this bench as on CM5: no management-frame injection.
- No host IPs, hostnames or MACs in committed files. Fill them only in the local copies of the `.example` files.
