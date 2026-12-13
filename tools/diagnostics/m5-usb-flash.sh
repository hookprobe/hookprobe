#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# m5-usb-flash — write an image to the NanoPi M5's microSD, UFS or NVMe over USB, with no card reader and nothing
# pre-installed on the board: the RK3576 equivalent of the CM5's rpiboot + mass-storage gadget.
#
#   1. maskrom: MASK relay (m5-relay.py maskrom), or --in-maskrom (held MASK by hand / board with no bootable media)
#   2. rkdeveloptool db <fw>/maskrom/m5-maskrom-ums-<target>.bin   -> mainline U-Boot runs from RAM and
#      exports <target> as a USB mass-storage disk (U-Boot `ums`)
#   3. the disk is found by its USB vendor id 2207 in sysfs (never by guessing /dev/sdX), written with dd,
#      read back and compared, then ejected (U-Boot leaves `ums` and resets; else --relay power-cycles)
#
#   tools/diagnostics/m5-usb-flash.sh --target sd|ufs|nvme --image IMG[.gz|.xz] [--in-maskrom] [--relay-dev DEV]
#        [--fw DIR] [--no-verify] [--dry-run]
#
# The OTG port (upper USB-A socket, DRD0; USB-C is power-only) must be cabled to this host (USB A-A). sudo is needed for the raw write
# (cached ticket, or SUDO_PASS_FILE = a 0600 file holding the password, as cm5-metal-loop.sh).
# docs/design/heqk-nanopi-m5-maskrom-usb-2026-12-13.md
set -u -o pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FW="$HOME/heqk-m5-bench/fw"
TARGET="" IMG="" INMASK=0 VERIFY=1 DRY=0 RDEV="${M5_RELAY:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift ;;
    --image) IMG="$2"; shift ;;
    --in-maskrom) INMASK=1 ;;
    --relay-dev) RDEV="$2"; shift ;;
    --fw) FW="$2"; shift ;;
    --no-verify) VERIFY=0 ;;
    --dry-run) DRY=1 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
case "$TARGET" in sd|ufs|nvme) ;; *) echo "--target sd|ufs|nvme is required" >&2; exit 2 ;; esac
[ -f "$IMG" ] || { echo "--image IMG is required" >&2; exit 2; }
RKD="$FW/rkdeveloptool"
LDR="$FW/maskrom/m5-maskrom-ums-$TARGET.bin"
for f in "$RKD" "$LDR"; do [ -e "$f" ] || { echo "missing $f (run tools/build/m5-firmware-build.sh)" >&2; exit 1; }; done
( cd "$FW" && grep " maskrom/m5-maskrom-ums-$TARGET.bin\$" MANIFEST.txt | sha256sum -c --quiet ) \
  || { echo "$LDR does not match $FW/MANIFEST.txt" >&2; exit 1; }

SUDO=(sudo)
[ -n "${SUDO_PASS_FILE:-}" ] && SUDO=(sudo -S -p '')
run_sudo() { if [ -n "${SUDO_PASS_FILE:-}" ]; then "${SUDO[@]}" "$@" <"$SUDO_PASS_FILE"; else "${SUDO[@]}" "$@"; fi; }
say() { echo "[m5-usb-flash] $*"; }

# Block devices whose USB ancestor is vendor 2207 (the board: maskrom ROM and U-Boot's gadget both use 2207:350e).
rk_disks() {
  for b in /sys/block/sd*; do
    [ -e "$b" ] || continue
    p=$(readlink -f "$b/device")
    while [ "$p" != "/" ] && [ -n "$p" ]; do
      if [ -f "$p/idVendor" ]; then
        [ "$(cat "$p/idVendor")" = "2207" ] && echo "/dev/$(basename "$b")"
        break
      fi
      p=$(dirname "$p")
    done
  done
}
in_maskrom() { "$RKD" ld 2>/dev/null | grep -qi maskrom; }

say "$(date -Is) target=$TARGET image=$(basename "$IMG") loader=$(basename "$LDR")"
before=$(rk_disks)
[ -z "$before" ] || { say "a 2207 USB disk is already present ($before): refusing (stale ums session?)"; exit 1; }

# 1. maskrom
if [ "$DRY" = 1 ]; then
  say "dry-run: would enter maskrom (relay: $([ "$INMASK" = 1 ] && echo no || echo yes)), db $LDR, wait for the 2207 disk, dd, verify, eject"
  [ "$INMASK" = 1 ] || python3 "$HERE/m5-relay.py" --dry-run maskrom
  exit 0
fi
if [ "$INMASK" = 1 ] || in_maskrom; then
  say "1/4 board already in maskrom"
else
  say "1/4 relay: maskrom"
  python3 "$HERE/m5-relay.py" --dev "$RDEV" maskrom || exit 1
fi
in_maskrom || { say "rkdeveloptool sees no Maskrom device"; "$RKD" ld; exit 1; }

# 2. U-Boot from RAM, exporting the target
say "2/4 db $(basename "$LDR")"
"$RKD" db "$LDR" || { say "db failed"; exit 1; }
dev=""
for _ in $(seq 1 60); do
  dev=$(rk_disks | head -1)
  [ -n "$dev" ] && break
  sleep 1
done
[ -n "$dev" ] || { say "no USB mass-storage disk from the board within 60 s (target $TARGET missing? UFS/NVMe not fitted?)"; exit 1; }
size=$(( $(cat "/sys/block/$(basename "$dev")/size") * 512 ))
say "board exports $dev ($((size / 1048576)) MiB) as the $TARGET"
grep -q "^$dev" /proc/mounts && { say "$dev has mounted partitions (desktop automount?): unmount them first"; exit 1; }

# 3. write + verify
case "$IMG" in
  *.gz) CAT=(zcat "$IMG") ;;
  *.xz) CAT=(xzcat "$IMG") ;;
  *) CAT=(cat "$IMG") ;;
esac
say "3/4 writing (sudo dd)"
"${CAT[@]}" | run_sudo dd of="$dev" bs=4M conv=fsync iflag=fullblock status=progress || { say "dd failed"; exit 1; }
if [ "$VERIFY" = 1 ]; then
  want=$("${CAT[@]}" | tee >(wc -c >"/tmp/m5-usb-flash.$$.len") | sha256sum | cut -d' ' -f1)
  n=$(cat "/tmp/m5-usb-flash.$$.len"); rm -f "/tmp/m5-usb-flash.$$.len"
  got=$(run_sudo head -c "$n" "$dev" | sha256sum | cut -d' ' -f1)
  [ "$want" = "$got" ] && say "read-back OK ($n B, sha256 ${want:0:16}…)" || { say "READ-BACK MISMATCH want ${want:0:16} got ${got:0:16}"; exit 1; }
fi

# 4. eject -> U-Boot leaves ums and resets
say "4/4 eject"
sync
run_sudo eject "$dev" 2>/dev/null || run_sudo blockdev --flushbufs "$dev"
for _ in $(seq 1 15); do [ -z "$(rk_disks)" ] && break; sleep 1; done
if [ -n "$(rk_disks)" ]; then
  if [ -n "$RDEV" ]; then say "disk still present: relay power-cycle"; python3 "$HERE/m5-relay.py" --dev "$RDEV" cycle; else say "disk still present: power-cycle the board"; fi
else
  say "board left ums and reset"
fi
say "done. Set the BOOT switch for $TARGET (UFS/SD position) to boot what was written."
