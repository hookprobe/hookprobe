#!/usr/bin/env bash
# Build the system disk of a cloud machine: OCI-importable, with what is in an image and nothing else (ADR 0097 A1). Emits
# <out>.img (raw and sparse, for QEMU) and, with MKDISK_QCOW2=1, <out>.qcow2 (OCI custom-image import format).
#   1  boot      EFI System Partition (FAT32): EFI/BOOT/BOOTAA64.EFI (+ optional extra files at its root); never written by heqk
# What a machine has to keep lies on a second disk, the data disk, which heqk lays out itself when the owner says so at the serial
# console. Its partition types never stand in an image: this script ends if they do. So a system disk can be replaced at any time.
# Size in MiB: MKDISK_BOOT_MB. Empty space costs nothing in the files.
# Usage: mkdisk.sh <out-basename> <BOOTAA64.EFI> [extra-file...]
set -euo pipefail
OUT=${1:?usage: mkdisk.sh <out> <BOOTAA64.EFI> [extra...]}
EFI=${2:?usage: mkdisk.sh <out> <BOOTAA64.EFI> [extra...]}
shift 2
IMG="$OUT.img"
BOOT_MB=${MKDISK_BOOT_MB:-256}
rm -f "$IMG"
truncate -s "$(( 1 + BOOT_MB + 1 ))M" "$IMG"
# (no -q: with -q this sgdisk silently skipped -n on a fresh image)
sgdisk -o -n 1:2048:+"${BOOT_MB}"M -t 1:ef00 -c 1:"EFI System" "$IMG" >/dev/null 2>&1
sgdisk -i 1 "$IMG" | grep -q 'First sector' || { echo "mkdisk: the boot partition was not created" >&2; exit 1; }
FIRST=$(sgdisk -i 1 "$IMG" | awk '/First sector/{print $3}')
LAST=$(sgdisk -i 1 "$IMG" | awk '/Last sector/{print $3}')
ESP=$(mktemp)
trap 'rm -f "$ESP"' EXIT
truncate -s $(( (LAST - FIRST + 1) * 512 )) "$ESP"
mkfs.vfat -F 32 -n HEQK "$ESP" >/dev/null
mmd -i "$ESP" ::/EFI ::/EFI/BOOT
mcopy -i "$ESP" "$EFI" ::/EFI/BOOT/BOOTAA64.EFI
for f in "$@"; do mcopy -i "$ESP" "$f" ::/"$(basename "$f")"; done
dd if="$ESP" of="$IMG" bs=512 seek="$FIRST" conv=notrunc,sparse status=none
# no image carries a place for what only one machine has, so none carries a secret either (ADR 0097 D1, A1). The bytes of the
# types are searched in both tables, not asked of a tool
FOREIGN=$({ head -c 1M "$IMG"; tail -c 1M "$IMG"; } | grep -caE 'HEQK-(ROOT-SECRET|PROGRAMS--1|RECORDS---1)' || true)
[ "$FOREIGN" = 0 ] || { echo "mkdisk: the image has a partition that belongs on the data disk" >&2; rm -f "$IMG"; exit 1; }
if [ "${MKDISK_QCOW2:-0}" = 1 ]; then qemu-img convert -f raw -O qcow2 "$IMG" "$OUT.qcow2"; fi
echo "$IMG"
