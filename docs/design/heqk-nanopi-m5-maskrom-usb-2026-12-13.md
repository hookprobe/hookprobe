# NanoPi M5 (RK3576): USB maskrom boot and flashing, the open equivalent of the CM5's rpiboot

**Date:** 2026-12-13 · **Status: proven on the board 2026-12-24** (see "On metal" below). Bench tooling only (ADR 0064 A1, D1 (i)).

## Goal

The goal is the same automation the CM5 bench has: relay → nRPIBOOT → `rpiboot` + `mass-storage-gadget64` →
`dd` → relay. Here that means **no card reader, no SD card swapping, no Windows RKDevTool.exe and no closed
`boot_merger`/`upgrade_tool`**. The board boots a mainline U-Boot from its USB port and exposes its microSD, UFS or
NVMe as a USB disk that the host writes.

## How the RK3576 BootROM loads code over USB (verified)

Maskrom is reached with the MASK button or relay. The BootROM also falls through to USB maskrom on its own when nothing
bootable is found (strap config 8: UFS → SDMMC0 → USB). The device enumerates as `2207:350e` on the OTG port (the upper USB-A socket, schematic p19; USB-C is power-only,
DWC3 DRD0). Code arrives as vendor control transfers:

| Field | Value |
|---|---|
| Transfer | control OUT, `bmRequestType 0x40`, `bRequest 0x0C`, `wValue 0`, `wIndex 0x471` (→ SRAM, run, must return) or `0x472` (→ DRAM start, jump) |
| Chunking | 4 KiB per transfer. A CRC-16/CCITT-FALSE (0x1021, init 0xFFFF) of the whole payload is appended big-endian. A length ≡ 4095 (mod 4096) gets one 0 byte of padding; a payload + CRC that ends on a chunk boundary is followed by a 1-byte zero transfer |
| RC4 | **none on RK3576.** labgrid applies RC4 only for product id < 0x3500. xrock uses `--rc4-off` for RK3576/RK3588. FriendlyElec's loader stores its entries plain (below) |
| Speed | the ROM checks the CRC bit-serially, at ~124 KB/s per a Flipper binman note: ~11 s for our 1.4 MB 0x472 payload. A zero CRC skips the check (Collabora `rockusb --no-crc`) |

**What FriendlyElec's RKDevTool actually sends** (decoded from their `MiniLoaderAll.bin`, container `LDR `,
`rc4Flag = 1` = RC4 disabled, Rockchip CRC32 tail verified):

| Request | Entry | Content |
|---|---|---|
| 0x471 #1 | `UsbHead` (2 KiB) | an **RKNS v2 header**: image 0 = DDR (`size_and_off 0x9c0004`), image 1 = the 0x472 payload (`0x29c00a0`), each with a SHA-256 over its zero-padded sectors; a header SHA-256 at 0x600; and the **boot1 word at 0x60 = `0x100`** (rkbin's 1 GHz hrtimer) |
| 0x471 #2 | DDR blob | plain (0 bytes differ from the DDR image in their idbloader) |
| 0x472 | `usbplug` | plain, no header (starts with an AArch64 branch) |

**Proof that we can reproduce it with open tools:** mainline U-Boot's `mkimage -n rk3576 -T rksd -d ddr:usbplug`
builds a header that is **byte-identical** to the vendor `UsbHead` once the boot1 word is set to 0x100 and the header
hash recomputed (`tools/diagnostics/m5-mkloader.py --selftest`). Our chain keeps **boot1 = 0**. Mainline TF-A and
U-Boot run the timer at 24 MHz, and mixing the two is the documented failure (data pack §4).

## Our path

```
m5-relay.py maskrom  (or MASK by hand, or a board with nothing bootable)
  → rkdeveloptool db <fw>/maskrom/m5-maskrom-<job>.bin        # pinned, open rkdeveloptool; sends entries as stored
       0x471: RKNS v2 head (boot1 = 0) + rkbin DDR blob        # the only closed piece: DDR init
       0x472: mainline U-Boot SPL + FIT (TF-A v2.15.0 + U-Boot v2026.10), from RAM (SPL_RAM_DEVICE)
  → U-Boot runs its baked job:
       ums-sd    ums 0 mmc 0; reset                (board alias mmc0 = sdmmc; verify with `mmc list` on the bench)
       ums-ufs   ufs init; scsi scan; ums 0 scsi 0; reset
       ums-nvme  pci enum; nvme scan; ums 0 nvme 0; reset
       netboot   DHCP → TFTP boot.scr → booti        (runs the probe / heqk with NOTHING written to SD or SPI)
  → host: the board's disk (found by USB vendor 2207 in sysfs) → dd → read-back → eject → U-Boot resets
```

| Piece | What | Status |
|---|---|---|
| `tools/build/m5-firmware-build.sh` | also builds the four maskrom loaders from the pinned inputs (same hashes, same lock) | host-built |
| `tools/diagnostics/m5-mkloader.py` | RKNS v2 head via the pinned `mkimage` + an `LDR ` container + Rockchip CRC32 (0x04C10DB7, MSB-first). `--selftest` proves vendor equivalence | self-test passes 4/4 |
| `tools/diagnostics/m5-usb-flash.sh` | maskrom → `db` → wait for the 2207 disk → `dd` (+ .gz/.xz) → sha256 read-back → eject | lint-clean; first metal run pending |

**Why not `rkdeveloptool pack`:** it always RC4s 471/472 entries. Its `P_RC4` takes a 16-bit length, so it truncates
anything over 64 KiB, and it merges in a 1 MiB buffer (its `unpack` crashes on our 1.4 MB entry). The `db` path itself
allocates per entry and has no size cap.

**Alternatives, if the RKNS head ever turns out unnecessary or wrong on this ROM:** send the bare mainline images
raw, with no container: Collabora `rockusb download-sram u-boot-rockchip-usb471.bin; rockusb download-ddr
u-boot-rockchip-usb472.bin`, or `xrock extra maskrom --rc4 off --sram … --delay 10 --rc4 off --dram … --delay 10`.
This is what the upstream `ROCKCHIP_MASKROM_IMAGE` commit (Jonas Karlman, e22335a221f8) intends. Nobody has shown it
publicly on RK3576; the vendor-shaped sequence above is the one known to work.

## On metal (2026-12-24)

Host: a Raspberry Pi 4 (the bench host had no free USB port; `rkdeveloptool` built there from the same pinned source),
A-to-A cable to the M5's upper USB-A socket, MASK held at power-on.

- `rkdeveloptool db m5-maskrom-*.bin` → "Downloading bootloader succeeded" in ~2 s; the ROM left maskrom and our
  mainline U-Boot ran from RAM. **The RKNS-head + plain-DDR + plain-payload sequence with boot1 = 0 is accepted by
  the RK3576 BootROM.**
- First attempt: `ums` returned at once. U-Boot's error, read over netconsole: `rockchip_udphy phy@2b010000: cmn ana
  lcpll lock timeout` — the USB 3 (USBDP) combo PHY does not init in U-Boot here. Fix: the maskrom device tree makes
  the OTG port a **USB 2.0-only gadget** (`phys = <&u2phy0_otg>`, `maximum-speed = "high-speed"`).
- With the fix: the M5's microSD appeared on the host as `2207:0010` "UMS disk 0", 58.2 GiB, all 9 partitions, `RKNS`
  at sector 64; read at ~8.5 MB/s; `eject` ended `ums` cleanly. (The gadget's product id is 0x0010, not the ROM's
  0x350e: match the vendor id only.)
- In the same U-Boot: SD ok, PCIe + NVMe (`nvme scan`) ok, GMAC0 ok, UFS "link startup failed" (socket empty).

**Running it from the bench host when the USB cable is on another machine:** `m5-usb-flash.sh --remote USER@HOST …`
copies the loader, the manifest, the script and the image to `HOST:m5/` and runs the USB part there over ssh (that
host needs its own `rkdeveloptool` build and the vendor-2207 udev rule). Relay maskrom entry, when the relay rig
exists, still happens on the bench host. Checked 2026-12-27 as a dry run against the Pi 4; the first real write is
still to come (UFS module).

**Debugging without a serial console** (both used above, both need only the Ethernet cable):
- *TFTP markers:* a boot script line `tftpboot ${loadaddr} mark/<name>` leaves "file …/mark/<name> not found" in the
  bench TFTP log, so `if cmd; then …ok; else …FAIL; fi` reports each step.
- *netconsole:* the `netboot-nc` loader has `CONFIG_NETCONSOLE`; a boot script with `setenv ncip 172.31.250.1; setenv
  stdout nc; setenv stderr nc` sends all later U-Boot output to UDP port 6666 on the bench host.

## Safety and caveats

- **VBUS:** the OTG PHY node references the board's OTG 5 V switch (`vcc5v0_usb_otg0`, GPIO0_D1). In gadget mode
  U-Boot may switch it **on** while the host also supplies VBUS over the A-to-A cable. The maskrom builds drop that
  supply from U-Boot's device tree.
- **USB 2.0 speed:** U-Boot keeps the OTG port's USB 3 lane off until the USBDP PHY probes, so expect USB 2.0 `ums`
  throughput (~30–40 MB/s).
- **The SD card in the slot:** `ums-sd` writes the card in the board, so take care which job you start. The tool
  refuses a host disk: it only writes the block device whose USB ancestor is vendor 2207.
- **SPI-NOR** is not a mass-storage target. `m5-spi-flash.sh` (maskrom + `wl`) or U-Boot `sf update` remain the SPI
  paths.

## Sources

- FriendlyElec `MiniLoaderAll.bin` (FriendlyWrt 25.12 set, sha256-checked), decoded on the bench host.
- rkdeveloptool `RKComm.cpp` (wire format), `RKBoot.cpp` (container parse, CRC), `boot_merger.h` (layout), `main.cpp`
  (pack/RC4): https://github.com/rockchip-linux/rkdeveloptool
- U-Boot `tools/rkcommon.c` (RKNS v2 header), `arch/arm/mach-rockchip/Kconfig` (`ROCKCHIP_MASKROM_IMAGE`),
  commit e22335a221f8 "rockchip: Add support for RAM boot from maskrom mode":
  https://github.com/u-boot/u-boot/commit/e22335a221f88e7f61171e752ca195663f86d81f
- Collabora rockusb (`download-sram`/`download-ddr`): https://github.com/collabora/rockchiprs
- xrock (RK3576 section): https://github.com/xboot/xrock
- labgrid `rkusbmaskrom` (RC4 rule, wire format): https://github.com/labgrid-project/labgrid/pull/1721
- Flipper One build scripts (RK3576 incl. NanoPi M5 UFS; `rockchip-ramboot.config`):
  https://github.com/flipperdevices/flipperone-linux-build-scripts
