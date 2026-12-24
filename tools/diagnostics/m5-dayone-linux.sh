#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# m5-dayone-linux — runs ON the NanoPi M5 under FriendlyElec's stock Debian (as root), once, on day one.
# Collects the reference facts of runbook §5 (checks 1-5 and 8) into one tarball and prints a
# PASS/WARN summary to stdout (which the m5-console.sh capture also records when run on the serial console).
# Read-only, except --watchdog, which deliberately reboots the board (check 7).
#
#   copy:  scp tools/diagnostics/m5-dayone-linux.sh root@<m5>:/root/      (or put it on the SD rootfs)
#   run:   bash /root/m5-dayone-linux.sh              -> /root/m5-dayone-<date>.tar.gz + summary
#          bash /root/m5-dayone-linux.sh --watchdog   -> arms /dev/watchdog and stops feeding it (REBOOTS)
#   fetch: scp root@<m5>:/root/m5-dayone-*.tar.gz ~/heqk-m5-bench/dayone/
#
# Every probe degrades to WARN when a tool or path is missing; nothing here installs packages.
set -u
OUT="${M5_DAYONE_OUT:-/root}"
mkdir -p "$OUT" 2>/dev/null; [ -w "$OUT" ] || OUT="$(mktemp -d)"
TS="$(date +%Y%m%d-%H%M%S)"
D="$OUT/m5-dayone-$TS"
mkdir -p "$D"
SUM="$D/summary.txt"
pass() { echo "PASS $*" | tee -a "$SUM"; }
warn() { echo "WARN $*" | tee -a "$SUM"; }
info() { echo "INFO $*" | tee -a "$SUM"; }
cap() { # cap <file> <cmd...>: capture a command's output, never fail
  local f="$1"; shift
  if command -v "$1" >/dev/null 2>&1; then "$@" >"$D/$f" 2>&1 || true; else echo "(no $1)" >"$D/$f"; fi
}
copy() { [ -r "$1" ] && cat "$1" >"$D/$2" 2>/dev/null || echo "(unreadable $1)" >"$D/$2"; }

if [ "${1:-}" = "--watchdog" ]; then
  # Check 7: does the DW-WDT really reset the board? Linux's dw_wdt drives it; we open it and stop feeding.
  [ -w /dev/watchdog ] || { echo "no writable /dev/watchdog (dw_wdt not bound?)"; exit 1; }
  echo "[m5-dayone] watchdog: opening /dev/watchdog and NOT feeding it; the board must reboot within ~45 s (measured: 42 s)"
  echo "[m5-dayone] watchdog: armed at $(date -Is), uptime $(cut -d' ' -f1 /proc/uptime) s"
  exec 3>/dev/watchdog
  for i in $(seq 1 120); do sleep 1; echo "[m5-dayone] watchdog: still alive after $i s"; done
  echo "[m5-dayone] watchdog FAIL: no reset within 120 s (reset not routed?)"
  exit 1
fi

echo "== m5-dayone $(date -Is) -> $D" | tee "$SUM"

# ---- identity -------------------------------------------------------------------------------
copy /proc/device-tree/model model.txt
copy /proc/device-tree/compatible compatible.txt
model="$(tr -d '\0' 2>/dev/null </proc/device-tree/model)"
case "$model" in *"NanoPi M5"*) pass "board model: $model" ;; *) warn "board model: '${model:-unknown}' (expected NanoPi M5)" ;; esac
cap uname.txt uname -a
copy /proc/cmdline cmdline.txt
copy /proc/cpuinfo cpuinfo.txt
ncpu=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 0)
parts=$(awk -F: '/CPU part/{gsub(/ /,"",$2); print $2}' /proc/cpuinfo 2>/dev/null | sort | uniq -c | tr -s ' ' | tr '\n' ';')
[ "$ncpu" = 8 ] && pass "8 CPUs (parts:${parts} 0xd03=A53 0xd08=A72)" || warn "CPUs=$ncpu (expected 8; parts:${parts})"
cap dmesg.txt dmesg
freq=$(grep -oE 'arch_timer: cp15 timer\(s\) running at [0-9.]+MHz' "$D/dmesg.txt" | head -1)
case "$freq" in *24.00MHz*) pass "arch timer 24 MHz ($freq)" ;; "") warn "arch timer frequency not in dmesg" ;; *) warn "arch timer: $freq (expected 24.00MHz)" ;; esac
grep -iE 'BL31|TF-A|U-Boot|OP-TEE|DDR Version|fwver' "$D/dmesg.txt" >"$D/firmware-lines.txt" 2>/dev/null || true

# ---- memory map + device tree ------------------------------------------------------------
copy /proc/iomem iomem.txt
copy /proc/interrupts interrupts.txt
copy /proc/meminfo meminfo.txt
memk=$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null)
info "MemTotal ${memk:-?} kB"
copy /sys/firmware/fdt live.dtb
command -v dtc >/dev/null 2>&1 && dtc -q -I dtb -O dts -o "$D/live.dts" "$D/live.dtb" 2>/dev/null
grep -E '^ *4[0-9a-f]{7}-.*System RAM' "$D/iomem.txt" | head -1 | sed 's/^ */INFO first RAM range: /' | tee -a "$SUM" >/dev/null

# ---- storage: SPI-NOR (check 1), UFS, SD, NVMe --------------------------------------------
copy /proc/mtd mtd.txt
if grep -q '^mtd' "$D/mtd.txt" 2>/dev/null || grep -qiE 'spi-nor|sfc.*flash|jedec' "$D/dmesg.txt"; then
  pass "SPI-NOR present: $(grep -m1 -iE 'spi-nor|^mtd0' "$D/mtd.txt" "$D/dmesg.txt" 2>/dev/null | cut -d: -f2- | head -c 120)"
else
  warn "SPI-NOR NOT detected (schematic marks it OPTIONAL) -> first stage must move to a UFS module; see runbook §5"
fi
cap lsblk.txt lsblk -o NAME,SIZE,TYPE,MODEL,TRAN,MOUNTPOINT
grep -qiE 'ufshcd|ufs.*link' "$D/dmesg.txt" && info "UFS host active (see dmesg)" || info "no UFS device (socket empty?)"

# ---- PCIe / NVMe (check 3) ------------------------------------------------------------------
cap lspci.txt lspci -vvv -nn
for p in /sys/bus/pci/devices/*; do
  [ -e "$p/vendor" ] || continue
  echo "$(basename "$p") $(cat "$p/vendor"):$(cat "$p/device") class=$(cat "$p/class") speed=$(cat "$p/current_link_speed" 2>/dev/null) width=$(cat "$p/current_link_width" 2>/dev/null)"
done >"$D/pci-links.txt" 2>/dev/null
if grep -q 'class=0x010802' "$D/pci-links.txt" 2>/dev/null; then
  l=$(grep 'class=0x010802' "$D/pci-links.txt" | head -1)
  case "$l" in *"5.0 GT/s"*"width=1"*) pass "NVMe link Gen2 x1: $l" ;; *) warn "NVMe link not Gen2 x1: $l" ;; esac
else
  warn "no NVMe on PCIe (M-key slot empty or link down)"
fi

# ---- Ethernet + PHYs ---------------------------------------------------------------------
cap ip-link.txt ip -d link
for n in /sys/class/net/*; do
  i=$(basename "$n"); [ "$i" = lo ] && continue
  drv=$(basename "$(readlink -f "$n/device/driver" 2>/dev/null)" 2>/dev/null)
  echo "$i mac=$(cat "$n/address") driver=${drv:-?}" ; command -v ethtool >/dev/null && ethtool -i "$i" 2>/dev/null | sed 's/^/   /'
done >"$D/net.txt" 2>&1
for p in /sys/bus/mdio_bus/devices/*; do
  [ -e "$p/phy_id" ] && echo "$(basename "$p") phy_id=$(cat "$p/phy_id")"
done >"$D/phy-ids.txt" 2>/dev/null
nphy=$(grep -c 'phy_id=0x001cc916' "$D/phy-ids.txt" 2>/dev/null)
[ "${nphy:-0}" -ge 2 ] && pass "2x RTL8211F (phy_id 0x001cc916)" || warn "RTL8211F count=${nphy:-0}: $(tr '\n' ' ' <"$D/phy-ids.txt" 2>/dev/null)"

# ---- OTP (chip id: MAC derivation cross-check with m5probe key i) -----------------------
for n in /sys/bus/nvmem/devices/*; do
  [ -r "$n/nvmem" ] || continue
  b=$(basename "$n"); dd if="$n/nvmem" of="$D/nvmem-$b.bin" bs=4096 count=1 2>/dev/null
  echo "$b $(od -An -tx1 -v "$D/nvmem-$b.bin" 2>/dev/null | head -2 | tr -s ' ')"
done >"$D/nvmem.txt" 2>/dev/null
info "nvmem devices: $(cut -d' ' -f1 "$D/nvmem.txt" 2>/dev/null | tr '\n' ' ')"

# ---- reboot-mode register (check 8 prerequisite) -------------------------------------------
v=$(dd if=/dev/mem bs=4 skip=$((0x26024040 / 4)) count=1 2>/dev/null | od -An -tx4 | tr -d ' ')
[ -n "$v" ] && info "reboot-mode reg 0x26024040 = 0x$v" || info "reboot-mode reg unreadable via /dev/mem (STRICT_DEVMEM); m5probe reports it"
grep -rl 'reboot-mode' /proc/device-tree 2>/dev/null | head -3 >"$D/reboot-mode-nodes.txt"

# ---- thermal, regulators, clocks, watchdog presence -------------------------------------------
for z in /sys/class/thermal/thermal_zone*; do echo "$(cat "$z/type" 2>/dev/null) $(cat "$z/temp" 2>/dev/null)"; done >"$D/thermal.txt" 2>/dev/null
mountpoint -q /sys/kernel/debug 2>/dev/null || mount -t debugfs none /sys/kernel/debug 2>/dev/null
copy /sys/kernel/debug/regulator/regulator_summary regulators.txt
copy /sys/kernel/debug/clk/clk_summary clocks.txt
[ -e /dev/watchdog ] && info "watchdog device present (run with --watchdog for check 7)" || warn "no /dev/watchdog"

# ---- USB (maskrom port identification, check 6 prep) ----------------------------------------
cap lsusb.txt lsusb -t
for u in /sys/bus/usb/devices/usb*; do echo "$(basename "$u") $(readlink -f "$u" | sed 's#.*/platform/##')"; done >"$D/usb-roots.txt" 2>/dev/null

echo "== done $(date -Is)" | tee -a "$SUM"
tar -czf "$D.tar.gz" -C "$OUT" "$(basename "$D")" 2>/dev/null && echo "tarball: $D.tar.gz ($(du -h "$D.tar.gz" | cut -f1))"
