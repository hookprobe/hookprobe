#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# m5-firmware-build — build the NanoPi M5 (RK3576) first-stage firmware for the heqk bench:
#   rkbin DDR init blob (closed, pinned by sha256) + mainline U-Boot SPL/proper + upstream TF-A BL31,
#   packaged as u-boot-rockchip-spi.bin (SPI-NOR) and u-boot-rockchip.bin (SD/UFS),
#   plus rkdeveloptool (host, maskrom flashing) and U-Boot's mkimage (boot.scr).
#
#   tools/build/m5-firmware-build.sh [--out DIR] [--work DIR] [--pin]
#
# Everything is fetched as release tarballs / single files at pinned versions and checked against
# tools/build/m5-firmware.sha256. --pin (first run only) writes that file instead of checking it:
# review the diff before committing it. Nothing here needs root. Third-party sources are built
# outside the repo (default ~/heqk-m5-bench) and never committed (licences: U-Boot GPL-2.0,
# TF-A BSD-3, rkbin Rockchip binary licence -> recorded as a vendor blob in the SBOM/CBOM).
# See docs/design/heqk-nanopi-m5-bench-runbook-2026-11-26.md.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
LOCK="$HERE/m5-firmware.sha256"
WORK="$HOME/heqk-m5-bench/fw-build"
OUT="$HOME/heqk-m5-bench/fw"
PIN=0
DDR_STOCK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift ;;
    --work) WORK="$2"; shift ;;
    --pin) PIN=1 ;;
    --ddr-stock) DDR_STOCK=1 ;;   # use the rkbin DDR blob unmodified (LPDDR4/4X at 2112 MHz)
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

# ---- pinned inputs (docs/design/heqk-nanopi-m5-hw-datapack-2026-11-26.md §4) ----
UBOOT_TAG=v2026.10          # nanopi-m5-rk3576_defconfig since v2026.01; SPL UFS boot since v2026.07
TFA_TAG=v2.15.0             # plat/rockchip/rk3576 since v2.13.0 (PSCI + SCMI clock server)
RKBIN_REV=master            # replaced by a commit id when pinned; the blob itself is pinned by sha256
DDR_BLOB=rk3576_ddr_lp4_2112MHz_lp5_2736MHz_v1.13.bin   # one blob for LPDDR4/4X/5 (both M5 variants)
DDR_LP4X1866_SHA256=d4168c77a98c7ed9f4382eb93524144300079828a5d19711a90e1054e43f2f5b  # derived, see "DDR init" below
USBPLUG=rk3576_usbplug_fspi1_v1.03.bin                  # maskrom download stub for the SPI-NOR (FSPI1) path
RKDEV_REV=304f073752fd25c854e1bcf05d8e7f925b1f4e14      # rkdeveloptool master 2025-03-07
CROSS=${CROSS_COMPILE:-aarch64-linux-gnu-}

URL_UBOOT="https://github.com/u-boot/u-boot/archive/refs/tags/$UBOOT_TAG.tar.gz"
URL_TFA="https://github.com/ARM-software/arm-trusted-firmware/archive/refs/tags/$TFA_TAG.tar.gz"
URL_DDR="https://raw.githubusercontent.com/rockchip-linux/rkbin/$RKBIN_REV/bin/rk35/$DDR_BLOB"
URL_USBPLUG="https://raw.githubusercontent.com/rockchip-linux/rkbin/$RKBIN_REV/bin/rk35/$USBPLUG"
URL_RKDEV="https://github.com/rockchip-linux/rkdeveloptool/archive/$RKDEV_REV.tar.gz"

command -v "${CROSS}gcc" >/dev/null || { echo "missing ${CROSS}gcc (apt install gcc-aarch64-linux-gnu)" >&2; exit 1; }
for t in make bison flex dtc python3 curl sha256sum autoreconf pkg-config; do
  command -v "$t" >/dev/null || { echo "missing host tool: $t" >&2; exit 1; }
done
pkg-config --exists libusb-1.0 || { echo "missing libusb-1.0 dev headers (apt install libusb-1.0-0-dev)" >&2; exit 1; }

mkdir -p "$WORK/dl" "$OUT"
cd "$WORK"
[ "$PIN" = 1 ] && : > "$LOCK.new"

fetch() { # name url
  local f="dl/$1"
  [ -s "$f" ] || curl -sfL --retry 3 -o "$f.part" "$2" && { [ -s "$f" ] || mv "$f.part" "$f"; }
  [ -s "$f" ] || { echo "download failed: $2" >&2; exit 1; }
  local h; h=$(sha256sum "$f" | cut -d' ' -f1)
  if [ "$PIN" = 1 ]; then
    echo "$h  $1" >> "$LOCK.new"
  else
    [ -f "$LOCK" ] || { echo "no $LOCK: run once with --pin, review, commit" >&2; exit 1; }
    grep -q "^$h  $1\$" "$LOCK" || { echo "SHA-256 MISMATCH for $1 ($h) — refusing to build" >&2; exit 1; }
  fi
  echo "ok $1 ${h:0:16}…"
}
fetch "u-boot-$UBOOT_TAG.tar.gz" "$URL_UBOOT"
fetch "tf-a-$TFA_TAG.tar.gz" "$URL_TFA"
fetch "$DDR_BLOB" "$URL_DDR"
fetch "$USBPLUG" "$URL_USBPLUG"
fetch "rkdeveloptool-$RKDEV_REV.tar.gz" "$URL_RKDEV"
if [ "$PIN" = 1 ]; then mv "$LOCK.new" "$LOCK"; echo "pinned -> $LOCK (review + commit)"; fi

# Python for binman: pyelftools + swig (to build U-Boot's own pylibfdt). Installed with
# `pip --target` into a private directory: no root, and no python3-venv/ensurepip needed.
if [ ! -x pydeps/bin/swig ]; then
  python3 -m pip install -q --target "$WORK/pydeps" 'pyelftools==0.31' 'swig==4.3.1'
fi
export PYTHONPATH="$WORK/pydeps${PYTHONPATH:+:$PYTHONPATH}"
export PATH="$WORK/pydeps/bin:$PATH"

# ---- DDR init: FriendlyElec's LPDDR4/4X derate (default) ----
# FriendlyElec ships the same rkbin v1.13 blob with ONE field changed: the LPDDR4/4X frequency, u16 LE at 0x11C7C,
# 0x0840 (2112 MHz) -> 0x074A (1866 MHz); LPDDR5 (2736 MHz) is untouched. The bench board is the 4 GB LPDDR4X one
# (day one, 2026-12-24), so we run the memory at the speed the board maker validated. The result is byte-identical
# to the DDR image in FriendlyElec's own idbloader (docs/design/heqk-nanopi-m5-vendor-firmware-findings-2026-11-26.md)
# and is pinned below. --ddr-stock keeps the unmodified rkbin blob.
DDR_TPL="$WORK/dl/$DDR_BLOB"
DDR_NOTE="unmodified"
if [ "$DDR_STOCK" = 0 ]; then
  DDR_TPL="$WORK/dl/${DDR_BLOB%.bin}-lp4x1866.bin"
  python3 -I - "$WORK/dl/$DDR_BLOB" "$DDR_TPL" <<'PY' || exit 1
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
if struct.unpack_from("<H", d, 0x11C7C)[0] != 0x0840:
    sys.exit("DDR blob: LPDDR4 frequency field at 0x11C7C is not 0x0840 (2112 MHz): wrong blob, refusing to patch")
struct.pack_into("<H", d, 0x11C7C, 0x074A)
open(sys.argv[2], "wb").write(d)
PY
  [ "$(sha256sum "$DDR_TPL" | cut -d' ' -f1)" = "$DDR_LP4X1866_SHA256" ] \
    || { echo "derived LPDDR4X-1866 DDR blob does not match the pinned sha256 (FriendlyElec's shipped blob)" >&2; exit 1; }
  DDR_NOTE="LPDDR4/4X derated 2112 -> 1866 MHz (u16 @0x11C7C), == FriendlyElec's shipped blob, sha256 ${DDR_LP4X1866_SHA256:0:16}…"
fi

# ---- TF-A BL31 ----
rm -rf tf-a && mkdir tf-a && tar -xzf "dl/tf-a-$TFA_TAG.tar.gz" -C tf-a --strip-components=1
make -C tf-a CROSS_COMPILE="$CROSS" PLAT=rk3576 DEBUG=0 bl31 -j"$(nproc)" >tf-a.log 2>&1 || { tail -30 tf-a.log; exit 1; }
BL31="$WORK/tf-a/build/rk3576/release/bl31/bl31.elf"
[ -f "$BL31" ] || { echo "no bl31.elf" >&2; exit 1; }

# ---- U-Boot ----
rm -rf u-boot && mkdir u-boot && tar -xzf "dl/u-boot-$UBOOT_TAG.tar.gz" -C u-boot --strip-components=1
make -C u-boot CROSS_COMPILE="$CROSS" nanopi-m5-rk3576_defconfig >u-boot.log 2>&1
# not needed on the bench and they pull gnutls/uuid dev headers
u-boot/scripts/config --file u-boot/.config -d TOOLS_MKEFICAPSULE -d TOOLS_MKFWUMDATA
# The M5 U-Boot has no saved environment (ENV_IS_NOWHERE), so the bench netboot is baked in:
# DHCP -> TFTP heqk-m5/boot.scr.uimg -> source; falls back to the stock `bootflow scan -lb`.
BOOTCMD="$(tr -d '\n' < "$HERE/../diagnostics/m5-netboot/bootcommand.txt")"
u-boot/scripts/config --file u-boot/.config -e USE_BOOTCOMMAND -d BOOTSTD_BOOTCOMMAND --set-str BOOTCOMMAND "$BOOTCMD"
make -C u-boot CROSS_COMPILE="$CROSS" olddefconfig >>u-boot.log 2>&1
make -C u-boot CROSS_COMPILE="$CROSS" BL31="$BL31" ROCKCHIP_TPL="$DDR_TPL" -j"$(nproc)" >>u-boot.log 2>&1 \
  || { tail -40 u-boot.log; exit 1; }
for f in u-boot-rockchip-spi.bin u-boot-rockchip.bin; do
  [ -f "u-boot/$f" ] || { echo "U-Boot did not produce $f" >&2; exit 1; }
  cp "u-boot/$f" "$OUT/"
done
cp u-boot/tools/mkimage "$OUT/mkimage"
cp u-boot/.config "$OUT/u-boot.config"

# ---- rkdeveloptool (host) ----
rm -rf rkdeveloptool && mkdir rkdeveloptool && tar -xzf "dl/rkdeveloptool-$RKDEV_REV.tar.gz" -C rkdeveloptool --strip-components=1
( cd rkdeveloptool && autoreconf -i >/dev/null 2>&1 && ./configure >/dev/null && make -j"$(nproc)" CXXFLAGS="-O2 -Wno-format-truncation -Wno-stringop-truncation" >../rkdev.log 2>&1 ) \
  || { tail -30 rkdev.log; exit 1; }
cp rkdeveloptool/rkdeveloptool "$OUT/"
cp "dl/$USBPLUG" "$OUT/"

# ---- USB maskrom loaders: mainline U-Boot run from RAM (no SD/SPI write), one baked job each ----
# docs/design/heqk-nanopi-m5-maskrom-usb-2026-12-13.md. The same tree is rebuilt with ROCKCHIP_MASKROM_IMAGE
# (binman: usb471 = DDR blob, usb472 = SPL + FIT) and a per-job BOOTCOMMAND (no console needed), then packed by
# m5-mkloader.py into an "LDR " loader for `rkdeveloptool db`: 0x471 = RKNS v2 head + DDR, 0x472 = SPL + FIT.
mkdir -p "$OUT/maskrom"
# VBUS safety (maskrom builds only): the OTG PHY port (u2phy0_otg, DRD0 = the maskrom/gadget port) references the
# board's OTG 5 V switch (vcc5v0_usb_otg0). In gadget mode U-Boot would switch it on while the host also drives VBUS
# over the A-A cable. Drop it from U-Boot's DT; the host side (DRD1, u2phy1) keeps its supply.
printf '\n/* m5-firmware-build.sh, maskrom builds: never drive VBUS on the gadget port */\n&u2phy0_otg {\n\t/delete-property/ phy-supply;\n};\n' \
  >> u-boot/arch/arm/dts/rk3576-nanopi-m5-u-boot.dtsi
# USB 2.0-only gadget (maskrom builds): on metal (2026-12-24) U-Boot's USBDP combo PHY init fails on this board
# ("cmn ana lcpll lock timeout"), which makes `ums` fail. The gadget only needs the USB 2.0 PHY.
printf '\n&usb_drd0_dwc3 {\n\tmaximum-speed = "high-speed";\n\tphys = <&u2phy0_otg>;\n\tphy-names = "usb2-phy";\n};\n' \
  >> u-boot/arch/arm/dts/rk3576-nanopi-m5-u-boot.dtsi
for job in ums-sd ums-ufs ums-nvme netboot netboot-nc; do
  case "$job" in
    ums-sd)   cmd="ums 0 mmc 0; reset" ;;
    ums-ufs)  cmd="ufs init; scsi scan; ums 0 scsi 0; reset" ;;
    ums-nvme) cmd="pci enum; nvme scan; ums 0 nvme 0; reset" ;;
    netboot)  cmd="$BOOTCMD" ;;
    netboot-nc) cmd="$BOOTCMD" ;;   # + U-Boot netconsole (CONFIG_NETCONSOLE): a console over Ethernet, see the maskrom doc
  esac
  nc=-d; [ "$job" = netboot-nc ] && nc=-e
  u-boot/scripts/config --file u-boot/.config $nc NETCONSOLE
  u-boot/scripts/config --file u-boot/.config -e ROCKCHIP_MASKROM_IMAGE --set-str BOOTCOMMAND "$cmd"
  make -C u-boot CROSS_COMPILE="$CROSS" olddefconfig >>u-boot.log 2>&1
  make -C u-boot CROSS_COMPILE="$CROSS" BL31="$BL31" ROCKCHIP_TPL="$DDR_TPL" -j"$(nproc)" >>u-boot.log 2>&1 \
    || { tail -40 u-boot.log; exit 1; }
  grep -qF "CONFIG_BOOTCOMMAND=\"$cmd\"" u-boot/.config || { echo "maskrom $job: BOOTCOMMAND did not stick" >&2; exit 1; }
  n=$(dtc -q -I dtb -O dts u-boot/u-boot.dtb | awk '/otg-port \{/{o=1} o&&/phy-supply/{c++} o&&/\};/{o=0} END{print c+0}')
  [ "$n" = 1 ] || { echo "maskrom $job: expected exactly 1 otg-port phy-supply (u2phy1 host side), found $n" >&2; exit 1; }
  python3 -I "$HERE/../diagnostics/m5-mkloader.py" --ddr u-boot/u-boot-rockchip-usb471.bin \
    --payload u-boot/u-boot-rockchip-usb472.bin --out "$OUT/maskrom/m5-maskrom-$job.bin" >/dev/null || exit 1
done
python3 -I "$HERE/../diagnostics/m5-mkloader.py" --selftest "$HOME/heqk-m5-bench/vendor/friendlywrt25-images-20280806.tgz" \
  2>/dev/null | grep -q "^FAIL" && { echo "m5-mkloader selftest FAILED" >&2; exit 1; }

# ---- manifest (what the SBOM/CBOM must say) ----
{
  echo "# NanoPi M5 bench firmware, built $(date -Is) on $(uname -m)"
  echo "u-boot $UBOOT_TAG (GPL-2.0, open) defconfig nanopi-m5-rk3576_defconfig"
  echo "tf-a   $TFA_TAG (BSD-3-Clause, open) PLAT=rk3576 bl31"
  echo "ddr    $DDR_BLOB (Rockchip binary, CLOSED vendor blob — unverifiable); $DDR_NOTE"
  echo "usbplug $USBPLUG (Rockchip binary, CLOSED, host-side maskrom stub only)"
  echo "rkdeveloptool $RKDEV_REV (GPL-2.0, host tool)"
  ( cd "$OUT" && sha256sum u-boot-rockchip-spi.bin u-boot-rockchip.bin mkimage rkdeveloptool "$USBPLUG" maskrom/*.bin )
} > "$OUT/MANIFEST.txt"
cat "$OUT/MANIFEST.txt"
echo "done -> $OUT"
