#!/usr/bin/env bash
# The cloud machine's disk (virtio-scsi), on the QEMU model of the Oracle A1: [P-scsi] and [P-scsi-write].
#   1. two starts with one disk: what the first writes and flushes, the second finds; nothing outside its partition changed
#   2. the same with the disk as unit 1, where Oracle puts a boot volume
#      and after its rows the machine switches itself off
#   3. an empty volume as unit 0 in front of the boot disk is passed over; these disks have no write cache, as Oracle's
#      (QEMU takes the command to empty one all the same: that a disk refuses it is a matter of the tests in hal::scsi)
#   4. the root secret (ADR 0097): drawn at the first start and found at the second; one damaged copy is repaired and the
#      secret stays; with both damaged there is none and nothing is written; an emptied partition gives a new one
#   5. another disk with the same layout, on the lower unit: not used and not written (the loader names its partition)
# Usage: disk-gate.sh [out-dir]     env: OCI_ACCEL=hvf|kvm as in run-oci-a1.sh; HEQK_EFI=<BOOTAA64.EFI> already built
#        with --features scsigate; WAIT (seconds for one start, 240)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../target/oci-disk-gate}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ -z "${HEQK_EFI:-}" ]; then
  HEQK_FEATURES=scsigate BOOT=0 "$HERE/boot-heqk.sh" "$OUT/build"
  HEQK_EFI=$OUT/build/efiboot/aarch64-unknown-uefi/release/efiboot.efi
fi
MKDISK_BOOT_MB=64 MKDISK_PROGRAMS_MB=4 MKDISK_RECORDS_MB=4 "$HERE/mkdisk.sh" "$OUT/base" "$HEQK_EFI" >/dev/null   # small: they are compared whole
truncate -s +4M "$OUT/base.img"
# the type is the bytes "HEQK-SCSI-GATE-1" (kernel/src/clouddisk.rs)
sgdisk -e -n 5:0:+2M -t 5:4B514548-532D-5343-492D-474154452D31 "$OUT/base.img" >/dev/null 2>&1
FIRST=$(sgdisk -i 5 "$OUT/base.img" | awk '/First sector/{print $3}')
LAST=$(sgdisk -i 5 "$OUT/base.img" | awk '/Last sector/{print $3}')
ROOT=$(sgdisk -i 2 "$OUT/base.img" | awk '/First sector/{print $3}')

start() {   # name, unit, row that ends the wait, more for qemu: starts the disk once, ends when the row is there
  local name=$1 unit=$2 row=$3; shift 3
  OCI_LUN=$unit "$HERE/run-oci-a1.sh" "$OUT/$name.img" -pidfile "$OUT/$name.pid" "$@" </dev/null >"$OUT/$name.log" 2>&1 &
  local run=$! i
  for i in $(seq "$(( ${WAIT:-240} * 5 ))"); do
    if grep -qaF "$row" "$OUT/$name.log" || ! kill -0 "$run" 2>/dev/null; then break; fi
    sleep 0.2
  done
  # after its rows the machine switches itself off: a rented one must not start over and over (a reset would end QEMU
  # here as well, but only after a line "[heqk-exit]")
  for _ in $(seq 50); do kill -0 "$run" 2>/dev/null || break; sleep 0.2; done
  if kill -0 "$run" 2>/dev/null || grep -qaF '[heqk-exit]' "$OUT/$name.log"; then echo "[disk-gate] did not switch itself off" >>"$OUT/$name.log"; fi
  kill "$(cat "$OUT/$name.pid" 2>/dev/null)" 2>/dev/null || true
  wait "$run" 2>/dev/null || true
  grep -aE '\[(P-scsi|P-root|ROOT)' "$OUT/$name.log" | sed "s/^/[$name]/" || true
}
want() { ! grep -qaF '[disk-gate] did not' "$OUT/$1.log" && grep -qaE "$2" "$OUT/$1.log" || { echo "[$1] FAIL: no line like: $2"; tail -n 5 "$OUT/$1.log"; exit 1; }; }
twice() {   # name, unit
  cp "$OUT/base.img" "$OUT/$1.img"
  for n in 1 2; do
    start "$1" "$2" '[P-root]'
    want "$1" "\[P-scsi\] PASS disk 0:$2,.*write cache on"
    want "$1" "\[P-scsi-write\] PASS start $n:"
  done
  python3 -I - "$OUT/base.img" "$OUT/$1.img" "$FIRST" "$LAST" "$ROOT" <<'PY'
import sys
a, b = (bytearray(open(f, "rb").read()) for f in sys.argv[1:3])
lo, hi = int(sys.argv[3]) * 512, (int(sys.argv[4]) + 1) * 512
root = int(sys.argv[5]) * 512
# the two copies of the root secret, and nothing else in their partition
assert b[root:root + 8] == b"HEQKROOT" and b[root:root + 4096] == b[root + 4096:root + 8192], "no two equal copies"
b[root:root + 8192] = bytes(8192)
assert a[2048 * 512 + (64 << 20):lo] == b[2048 * 512 + (64 << 20):lo], "written between the partitions"
assert a[lo:hi] != b[lo:hi], "nothing was written"
# the firmware keeps its own notes in the boot partition, and may; heqk may not touch the tables
assert a[:2048 * 512] == b[:2048 * 512] and a[hi:] == b[hi:], "written outside the partition"
PY
}
second() {   # (a damaged table is a matter of the host tests in hal::gpt: the firmware repairs the first copy)
  cp "$OUT/base.img" "$OUT/second.img"
  truncate -s 1M "$OUT/empty.img"
  start second 1 '[P-root]' -drive "if=none,id=empty,format=raw,file=$OUT/empty.img" -device scsi-hd,drive=empty,bus=scsi0.0,lun=0 -global scsi-hd.write-cache=off
  want second '\[P-scsi\] PASS disk 0:1,.*write cache off'
  want second '\[P-scsi-write\] PASS start 1:'
  tr -d '\0' <"$OUT/empty.img" | cmp -s - /dev/null || { echo "[second] FAIL: the empty volume was written"; exit 1; }
}
other() {   # a disk with the same layout stands in front of the one that is started from: it stays as it is, and that one is used
  cp "$OUT/base.img" "$OUT/other.img"; cp "$OUT/base.img" "$OUT/front.img"
  sgdisk -G "$OUT/front.img" >/dev/null 2>&1; cp "$OUT/front.img" "$OUT/front.was"   # the same disk with numbers of its own
  start other 1 '[P-root]' -drive "if=none,id=front,format=raw,file=$OUT/front.img" -device scsi-hd,drive=front,bus=scsi0.0,lun=0
  want other 'kernel told: true'
  want other '\[P-scsi\] PASS disk 0:1,'
  cmp -s "$OUT/front.img" "$OUT/front.was" || { echo "[other] FAIL: the other disk was written"; exit 1; }
}
name_of() { sed -n 's/.*\[P-root\] name \([0-9a-f]\{16\}\).*/\1/p' "$OUT/$1.log" | tail -1; }
hit() { printf '\377' | dd of="$OUT/root.img" bs=1 seek="$(( ROOT * 512 + $1 ))" conv=notrunc status=none; }   # one byte
same() { cmp -s <(dd if="$OUT/root.img" bs=512 skip="$ROOT" count=2048 status=none) "$OUT/root.was"; }
root() {
  cp "$OUT/base.img" "$OUT/root.img"
  start root 0 '[P-root]'; want root '\[ROOT\] a new secret was drawn'; local first; first=$(name_of root)
  [ -n "$first" ] || { echo "[root] FAIL: no name"; exit 1; }
  start root 0 '[P-root]'; want root '\[ROOT\] the secret of this machine is there'; [ "$(name_of root)" = "$first" ] || { echo "[root] FAIL: another secret at the second start"; exit 1; }
  local at
  for at in 20 4116; do   # inside the first copy's secret, inside the second's
    hit $at; start root 0 '[P-root]'; want root '\[ROOT\] one copy of the secret was damaged and is good again'
    [ "$(name_of root)" = "$first" ] || { echo "[root] FAIL: another secret after the repair"; exit 1; }
  done
  hit 20; hit 4116; dd if="$OUT/root.img" of="$OUT/root.was" bs=512 skip="$ROOT" count=2048 status=none
  start root 0 '[P-root]'; want root '\[ROOT\] no secret, so no HTTPS: both copies are damaged'; want root '\[P-root\] NONE'
  same || { echo "[root] FAIL: a damaged place was written"; exit 1; }
  dd if=/dev/zero of="$OUT/root.img" bs=512 seek="$ROOT" count=2048 conv=notrunc status=none
  start root 0 '[P-root]'; want root '\[ROOT\] a new secret was drawn'; [ "$(name_of root)" != "$first" ] || { echo "[root] FAIL: the old secret again"; exit 1; }
}
rc=0; twice unit0 0 & A=$!; twice unit1 1 & B=$!; second & C=$!
for p in $A $B $C; do wait "$p" || rc=1; done
other & A=$!; root & B=$!
for p in $A $B; do wait "$p" || rc=1; done
[ "$rc" = 0 ] && echo "[oci-a1] disk gate: PASS"
exit "$rc"
