#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# m5-reference-capture — runs ON the NanoPi M5 under FriendlyElec's stock Debian (as root), once, before heqk
# drivers are written. It records the hardware STATE the vendor system leaves behind (facts about our board: register
# values, clock rates, pin mux, voltages, timings), so heqk bring-up can be compared against a known-good reference.
# It also backs up the 16 MiB SPI-NOR before our first stage ever overwrites it.
#
#   copy:  scp tools/diagnostics/m5-reference-capture.sh pi@<m5>:/tmp/      run:  sudo bash /tmp/m5-reference-capture.sh
#   output: /root/m5-reference-<date>.tar.gz (+ the SPI-NOR image inside, with its sha256)
#
# Read-only: it reads sysfs/debugfs/procfs and the MTD device; it mounts debugfs if needed and writes nothing else.
set -u
OUT="${M5_REF_OUT:-/root}"
mkdir -p "$OUT" 2>/dev/null; [ -w "$OUT" ] || OUT="$(mktemp -d)"
TS="$(date +%Y%m%d-%H%M%S)"
D="$OUT/m5-reference-$TS"
mkdir -p "$D"/{dt,debugfs,regmap,pci,net,clk,mmc,power,spi}
note() { echo "[m5-ref] $*" | tee -a "$D/README.txt"; }
# Every stage is announced and synced to disk BEFORE it runs: on 2026-12-24 a full regmap dump hung the SoC (a
# register read of a block whose clock or power domain was off) and the board reset, losing the unsynced output.
# After a reset, $D/progress names the stage that did it.
stage() { echo "$*" >> "$D/progress"; sync; }
RISKY=0; [ "${1:-}" = "--risky-regmaps" ] && RISKY=1
cp_() { [ -r "$1" ] && cat "$1" > "$2" 2>/dev/null || true; }
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug 2>/dev/null
note "NanoPi M5 reference capture $(date -Is); kernel $(uname -r); model $(tr -d '\0' </proc/device-tree/model)"

stage "SPI-NOR backup"
# ---- SPI-NOR backup (before our first stage overwrites it) ----
if [ -r /dev/mtd0 ]; then
  dd if=/dev/mtd0 of="$D/spi/mtd0-sfc_nor.bin" bs=64k status=none
  ( cd "$D/spi" && sha256sum mtd0-sfc_nor.bin > mtd0-sfc_nor.bin.sha256 )
  cp_ /proc/mtd "$D/spi/proc_mtd.txt"
  note "SPI-NOR backed up: $(stat -c %s "$D/spi/mtd0-sfc_nor.bin") B, sha256 $(cut -c1-16 "$D/spi/mtd0-sfc_nor.bin.sha256")…, non-0xFF bytes: $(tr -d '\377' <"$D/spi/mtd0-sfc_nor.bin" | wc -c)"
fi

stage "device tree as"
# ---- device tree as the vendor kernel used it ----
cp_ /sys/firmware/fdt "$D/dt/live.dtb"
tar -C /proc -cf "$D/dt/proc-device-tree.tar" device-tree 2>/dev/null

stage "kernel / boot"
# ---- kernel / boot ----
dmesg > "$D/dmesg.txt" 2>&1
for f in cmdline iomem interrupts cpuinfo meminfo modules softirqs; do cp_ /proc/$f "$D/proc_$f.txt"; done
uname -a > "$D/uname.txt"

stage "clocks, regulators"
# ---- clocks, regulators, power domains, pin mux, GPIO ----
cp_ /sys/kernel/debug/clk/clk_summary "$D/clk/clk_summary.txt"
cp_ /sys/kernel/debug/clk/clk_dump "$D/clk/clk_dump.json"
cp_ /sys/kernel/debug/regulator/regulator_summary "$D/power/regulator_summary.txt"
cp_ /sys/kernel/debug/pm_genpd/pm_genpd_summary "$D/power/pm_genpd_summary.txt"
for f in pinctrl-devices pinctrl-handles pinctrl-maps; do cp_ /sys/kernel/debug/pinctrl/$f "$D/debugfs/pinctrl_$f.txt"; done
for p in /sys/kernel/debug/pinctrl/*/; do
  n=$(basename "$p"); for f in pinmux-pins pins pingroups pinconf-pins gpio-ranges; do cp_ "$p$f" "$D/debugfs/pinctrl_${n}_$f.txt"; done
done
cp_ /sys/kernel/debug/gpio "$D/debugfs/gpio.txt"
cp_ /sys/kernel/debug/devices_deferred "$D/debugfs/devices_deferred.txt"

# ---- register maps: the RK806 PMIC (I2C1 @0x23) by default. The MMIO regmaps (HDMI/DSI/SAI/PHYs/PMU) can hang
# the SoC when their block is unclocked, so they are dumped only with --risky-regmaps, one at a time, each named in
# $D/progress first. Run that mode LAST: a hang resets the board. ----
stage "regmap 1-0023 (RK806)"
cp_ /sys/kernel/debug/regmap/1-0023/registers "$D/regmap/1-0023.registers.txt"
if [ "$RISKY" = 1 ]; then
  for r in /sys/kernel/debug/regmap/*/; do
    n=$(basename "$r"); case "$n" in dummy-qos*|1-0023) continue ;; esac
    stage "regmap $n"
    cp_ "$r/registers" "$D/regmap/$n.registers.txt"; sync
  done
fi

stage "frequencies"
# ---- frequencies: CPU OPPs, DMC (DDR) devfreq, thermal ----
for c in /sys/devices/system/cpu/cpufreq/policy*; do
  [ -d "$c" ] || continue
  echo "$(basename "$c") cpus=$(cat "$c/related_cpus") cur=$(cat "$c/scaling_cur_freq") avail=$(cat "$c/scaling_available_frequencies" 2>/dev/null) gov=$(cat "$c/scaling_governor")"
done > "$D/power/cpufreq.txt" 2>&1
for f in /sys/class/devfreq/*; do
  [ -d "$f" ] && echo "$(basename "$f") cur=$(cat "$f/cur_freq") avail=$(cat "$f/available_frequencies" 2>/dev/null) gov=$(cat "$f/governor")"
done > "$D/power/devfreq.txt" 2>&1
for z in /sys/class/thermal/thermal_zone*; do echo "$(cat "$z/type") $(cat "$z/temp")"; done > "$D/power/thermal.txt" 2>/dev/null

stage "SD / SDIO"
# ---- SD / SDIO / UFS host state ----
for m in /sys/kernel/debug/mmc*; do
  n=$(basename "$m"); cp_ "$m/ios" "$D/mmc/${n}_ios.txt"; cp_ "$m/clock" "$D/mmc/${n}_clock.txt"
done
for c in /sys/bus/mmc/devices/* /sys/bus/sdio/devices/*; do
  [ -d "$c" ] && { echo "== $(basename "$c")"; for f in type name vendor device class cid csd ocr; do [ -r "$c/$f" ] && echo "$f=$(cat "$c/$f")"; done; }
done > "$D/mmc/cards.txt" 2>/dev/null

stage "PCIe"
# ---- PCIe (config space from sysfs; lspci is not in the core image) ----
for p in /sys/bus/pci/devices/*; do
  [ -e "$p/config" ] || continue
  n=$(basename "$p"); od -An -tx1 -v "$p/config" > "$D/pci/$n.config.hex"
  echo "$n $(cat "$p/vendor"):$(cat "$p/device") class=$(cat "$p/class") speed=$(cat "$p/current_link_speed" 2>/dev/null) width=$(cat "$p/current_link_width" 2>/dev/null) irq=$(cat "$p/irq")" >> "$D/pci/devices.txt"
done
for n in /sys/class/nvme/nvme*; do
  [ -d "$n" ] && for f in model serial firmware_rev transport queue_count sqsize; do [ -r "$n/$f" ] && echo "$f=$(cat "$n/$f")"; done
done > "$D/pci/nvme.txt" 2>/dev/null

stage "Ethernet"
# ---- Ethernet: MAC registers, driver, PHY ids ----
for i in /sys/class/net/eth*; do
  n=$(basename "$i")
  ethtool -i "$n" > "$D/net/${n}_driver.txt" 2>&1
  ethtool -d "$n" > "$D/net/${n}_regs.txt" 2>&1
  ethtool "$n" > "$D/net/${n}_link.txt" 2>&1
  ethtool -k "$n" > "$D/net/${n}_offloads.txt" 2>&1
done
for p in /sys/bus/mdio_bus/devices/*; do [ -e "$p/phy_id" ] && echo "$(basename "$p") phy_id=$(cat "$p/phy_id")"; done > "$D/net/phy_ids.txt" 2>/dev/null
cp_ /sys/kernel/debug/stmmaceth/eth0/dma_cap "$D/net/eth0_dma_cap.txt"
cp_ /sys/kernel/debug/stmmaceth/eth1/dma_cap "$D/net/eth1_dma_cap.txt"

stage "USB, Wi-Fi/BT"
# ---- USB, Wi-Fi/BT ----
cp_ /sys/kernel/debug/usb/devices "$D/debugfs/usb_devices.txt"
command -v iw >/dev/null 2>&1 && { iw phy > "$D/net/iw_phy.txt" 2>&1; iw reg get > "$D/net/iw_reg.txt" 2>&1; }
[ -x /usr/sbin/iw ] && { /usr/sbin/iw phy > "$D/net/iw_phy.txt" 2>&1; /usr/sbin/iw reg get > "$D/net/iw_reg.txt" 2>&1; }
find /lib/firmware -maxdepth 2 -type f \( -iname '*8822*' -o -iname '*rtl_bt*' -o -path '*rtl_bt*' \) -exec sha256sum {} + > "$D/net/radio_firmware.sha256" 2>/dev/null

note "done $(date -Is)"
tar -czf "$D.tar.gz" -C "$OUT" "$(basename "$D")" && echo "tarball: $D.tar.gz ($(du -h "$D.tar.gz" | cut -f1))"
