#!/usr/bin/env bash
# Build an OCI-importable boot disk. Emits <out>.img (raw and sparse, for QEMU) and, with MKDISK_QCOW2=1, <out>.qcow2
# (OCI custom-image import format). The disk is laid out once, for all that is planned (ADR 0097 D2): heqk never writes a
# partition table, and an image with another layout replaces the disk and the root secret with it.
#   1  boot      EFI System Partition (FAT32): EFI/BOOT/BOOTAA64.EFI (+ optional extra files at its root); never written by heqk
#   2  secret    the root secret of the machine, two copies. EMPTY in every image; heqk draws it at the first start
#   3  programs  installed programs and their data, the website (nothing uses it yet)
#   4  records   what the machine keeps of its events (nothing uses it yet; 8 GB: Conductor, #1815, 2026-12-29)
# The types of 2 to 4 are the 16 bytes "HEQK-ROOT-SECRET", "HEQK-PROGRAMS--1" and "HEQK-RECORDS---1" as a GUID.
# Sizes in MiB: MKDISK_BOOT_MB, MKDISK_PROGRAMS_MB, MKDISK_RECORDS_MB. Empty space costs nothing in the files.
# Usage: mkdisk.sh <out-basename> <BOOTAA64.EFI> [extra-file...]
set -euo pipefail
OUT=${1:?usage: mkdisk.sh <out> <BOOTAA64.EFI> [extra...]}
EFI=${2:?usage: mkdisk.sh <out> <BOOTAA64.EFI> [extra...]}
shift 2
IMG="$OUT.img"
BOOT_MB=${MKDISK_BOOT_MB:-256} PROGRAMS_MB=${MKDISK_PROGRAMS_MB:-2048} RECORDS_MB=${MKDISK_RECORDS_MB:-8192}
rm -f "$IMG"
truncate -s "$(( 1 + BOOT_MB + 1 + PROGRAMS_MB + RECORDS_MB + 1 ))M" "$IMG"
# (no -q: with -q this sgdisk silently skipped -n on a fresh image)
sgdisk -o -n 1:2048:+"${BOOT_MB}"M -t 1:ef00 -c 1:"EFI System" \
  -n 2:0:+1M -t 2:4B514548-522D-4F4F-542D-534543524554 -c 2:"heqk root secret" \
  -n 3:0:+"${PROGRAMS_MB}"M -t 3:4B514548-502D-4F52-4752-414D532D2D31 -c 3:"heqk programs" \
  -n 4:0:+"${RECORDS_MB}"M -t 4:4B514548-522D-4345-4F52-44532D2D2D31 -c 4:"heqk records" "$IMG" >/dev/null 2>&1
for n in 1 2 3 4; do sgdisk -i $n "$IMG" | grep -q 'First sector' || { echo "mkdisk: partition $n not created" >&2; exit 1; }; done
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
# no image carries a secret (ADR 0097 D1)
dd if="$IMG" bs=512 skip="$(sgdisk -i 2 "$IMG" | awk '/First sector/{print $3}')" count=2048 status=none | tr -d '\0' | cmp -s - /dev/null \
  || { echo "mkdisk: the partition of the root secret is not empty" >&2; rm -f "$IMG"; exit 1; }
if [ "${MKDISK_QCOW2:-0}" = 1 ]; then qemu-img convert -f raw -O qcow2 "$IMG" "$OUT.qcow2"; fi
echo "$IMG"
