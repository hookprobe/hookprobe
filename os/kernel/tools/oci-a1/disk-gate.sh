#!/usr/bin/env bash
# The cloud machine's two disks (virtio-scsi), on the QEMU model of the Oracle A1: [P-scsi], [P-scsi-write], [DISK], [ROOT].
#   1. two starts with one pair of disks: what the first writes and flushes, the second finds; nothing outside its partition on the
#      data disk changed, and nothing at all on the system disk
#   2. the same with the system disk as unit 1, where Oracle puts a boot volume, behind the data disk
#      and after its rows the machine switches itself off
#   3. an empty volume as unit 0 in front of both is passed over; these disks have no write cache, as Oracle's
#      (QEMU takes the command to empty one all the same: that a disk refuses it is a matter of the tests in hal::scsi)
#   4. the root secret (ADR 0097): drawn at the first start and found at the second; one damaged copy is repaired and the
#      secret stays; with both damaged there is none and nothing is written; an emptied partition gives a new one
#   5. another system disk with the same layout, on the lower unit: not used and not written (the loader names its partition)
#   6. ADR 0097 A1: a NEW SYSTEM DISK with the same data disk has the same secret. No data disk, two of them, or places for data on
#      the system disk, or a data disk whose tables are gone: no secret, and nothing is written. A data disk that comes later than the system disk is found
#   7. the two places for pages (hal::pagestore): each start finds the package of the one before and brings in the next while that one is
#      read; a damaged one gives way to the one before it; a new system disk changes nothing; only the place for pages is written
# Laying out an empty disk needs the serial console: cert-gate.sh.
# Usage: disk-gate.sh [out-dir]     env: OCI_ACCEL=hvf|kvm as in run-oci-a1.sh; HEQK_EFI=<BOOTAA64.EFI> already built
#        with --features scsigate; WAIT (seconds for one start, 240)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../target/oci-disk-gate}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ -z "${HEQK_EFI:-}" ]; then
  HEQK_FEATURES=scsigate BOOT=0 "$HERE/boot-heqk.sh" "$OUT/build"
  HEQK_EFI=$OUT/build/efiboot/aarch64-unknown-uefi/release/efiboot.efi
fi
MKDISK_BOOT_MB=64 "$HERE/mkdisk.sh" "$OUT/base" "$HEQK_EFI" >/dev/null   # small: they are compared whole
"$HERE/mkdata.sh" "$OUT/data.img"
FIRST=$(sgdisk -i 4 "$OUT/data.img" | awk '/First sector/{print $3}')
LAST=$(sgdisk -i 4 "$OUT/data.img" | awk '/Last sector/{print $3}')
ROOT=$(sgdisk -i 1 "$OUT/data.img" | awk '/First sector/{print $3}')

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
  grep -aE '\[(P-scsi|P-root|P-pages|ROOT|DISK)' "$OUT/$name.log" | sed "s/^/[$name]/" || true
}
with() { printf '%s\n' -drive "if=none,id=$1,format=raw,file=$OUT/$1.img" -device "scsi-hd,drive=$1,bus=scsi0.0,lun=$2"; }   # one more disk, and its unit
disks() { mapfile -t MORE < <(while [ $# -gt 0 ]; do with "$1" "$2"; shift 2; done); }
# nothing but the boot partition differs, where the firmware keeps its own notes
system_as_it_was() {   # image
  cmp -s <(head -c 1M "$OUT/$1.img") <(head -c 1M "$OUT/${2:-base}.img") && cmp -s <(tail -c 1M "$OUT/$1.img") <(tail -c 1M "$OUT/${2:-base}.img") || { echo "[$1] FAIL: the system disk was written outside its boot partition"; exit 1; }
}
want() { ! grep -qaF '[disk-gate] did not' "$OUT/$1.log" && grep -qaE "$2" "$OUT/$1.log" || { echo "[$1] FAIL: no line like: $2"; tail -n 5 "$OUT/$1.log"; exit 1; }; }
twice() {   # name, unit
  cp "$OUT/base.img" "$OUT/$1.img"; cp "$OUT/data.img" "$OUT/$1-data.img"
  disks "$1-data" "$(( 1 - $2 ))"
  for n in 1 2; do
    start "$1" "$2" '[P-root]' "${MORE[@]}"
    want "$1" "\[P-scsi\] PASS disk 0:$2,.*write cache on"
    want "$1" "\[DISK\] the data disk of this machine: 0:$(( 1 - $2 )), 16 MiB"
    want "$1" '\[P-scsi-write\] system disk: writes refused true'
    want "$1" "\[P-scsi-write\] PASS start $n:"
  done
  system_as_it_was "$1"
  python3 -I - "$OUT/data.img" "$OUT/$1-data.img" "$FIRST" "$LAST" "$ROOT" <<'PY'
import sys
a, b = (bytearray(open(f, "rb").read()) for f in sys.argv[1:3])
lo, hi = int(sys.argv[3]) * 512, (int(sys.argv[4]) + 1) * 512
root = int(sys.argv[5]) * 512
# the two copies of the root secret, and nothing else in their partition
assert b[root:root + 8] == b"HEQKROOT" and b[root:root + 4096] == b[root + 4096:root + 8192], "no two equal copies"
b[root:root + 8192] = bytes(8192)
assert a[lo:hi] != b[lo:hi], "nothing was written"
assert a[:lo] == b[:lo] and a[hi:] == b[hi:], "written outside the partition"
PY
}
second() {   # (a damaged table is a matter of the host tests in hal::gpt: the firmware repairs the first copy)
  cp "$OUT/base.img" "$OUT/second.img"; cp "$OUT/data.img" "$OUT/second-data.img"
  truncate -s 1M "$OUT/empty.img"
  disks empty 0 second-data 2
  start second 1 '[P-root]' "${MORE[@]}" -global scsi-hd.write-cache=off
  want second '\[P-scsi\] PASS disk 0:1,.*write cache off'
  want second '\[DISK\] the data disk of this machine: 0:2,'
  want second '\[P-scsi-write\] PASS start 1:'
  tr -d '\0' <"$OUT/empty.img" | cmp -s - /dev/null || { echo "[second] FAIL: the empty volume was written"; exit 1; }
}
other() {   # a system disk with the same layout stands in front of the one that is started from: it stays as it is, and that one is used
  cp "$OUT/base.img" "$OUT/other.img"; cp "$OUT/base.img" "$OUT/front.img"; cp "$OUT/data.img" "$OUT/other-data.img"
  sgdisk -G "$OUT/front.img" >/dev/null 2>&1; cp "$OUT/front.img" "$OUT/front.was"   # the same disk with numbers of its own
  disks front 0 other-data 2
  start other 1 '[P-root]' "${MORE[@]}"
  want other 'kernel told: true'
  want other '\[P-scsi\] PASS disk 0:1,'
  want other '\[ROOT\] a new secret was drawn'
  cmp -s "$OUT/front.img" "$OUT/front.was" || { echo "[other] FAIL: the other disk was written"; exit 1; }
}
no_secret() {   # name, what it says
  want "$1" "\[ROOT\] no secret, so no HTTPS: $2"
  want "$1" '\[P-root\] NONE'
  want "$1" '\[P-scsi-write\] system disk: writes refused true'
}
without() {   # no data disk, and none that comes
  cp "$OUT/base.img" "$OUT/without.img"
  start without 0 '[P-root]'
  want without '\[DISK\] no second disk yet: looking for 10 s'
  no_secret without 'no data disk'
  system_as_it_was without
}
two() {   # two data disks: neither is used
  cp "$OUT/base.img" "$OUT/two.img"; cp "$OUT/data.img" "$OUT/two-a.img"; cp "$OUT/data.img" "$OUT/two-b.img"
  disks two-a 1 two-b 2
  start two 0 '[P-root]' "${MORE[@]}"
  no_secret two 'more than one data disk: nothing is used'
  cmp -s "$OUT/two-a.img" "$OUT/data.img" && cmp -s "$OUT/two-b.img" "$OUT/data.img" || { echo "[two] FAIL: a data disk was written"; exit 1; }
}
older() {   # a system disk of the time before A1, alone and with a data disk beside it
  cp "$OUT/base.img" "$OUT/older.img"; truncate -s +4M "$OUT/older.img"; cp "$OUT/data.img" "$OUT/older-data.img"
  sgdisk -e -n 2:0:+1M -t 2:4B514548-522D-4F4F-542D-534543524554 "$OUT/older.img" >/dev/null 2>&1
  cp "$OUT/older.img" "$OUT/older-was.img"
  start older 0 '[P-root]'
  no_secret older 'the system disk has places for data'
  disks older-data 1
  start older 0 '[P-root]' "${MORE[@]}"
  no_secret older 'places for data on the system disk and on a second one: nothing is used'
  cmp -s "$OUT/older-data.img" "$OUT/data.img" || { echo "[older] FAIL: the data disk was written"; exit 1; }
  system_as_it_was older older-was
  # its place for the secret stands right behind the boot partition
  cmp -s <(tail -c 5M "$OUT/older.img") <(tail -c 5M "$OUT/older-was.img") || { echo "[older] FAIL: a secret on the system disk"; exit 1; }
}
late() {   # the data disk is plugged in while heqk looks for it
  cp "$OUT/base.img" "$OUT/late.img"; cp "$OUT/data.img" "$OUT/late-data.img"
  python3 -I - "$OUT/late.log" "$OUT/late.qmp" <<'PY' &
import json, os, socket, sys, time
log, path = sys.argv[1:]
end = time.time() + 300
while time.time() < end and not (os.path.exists(path) and b"no second disk yet" in open(log, "rb").read()):
    time.sleep(0.1)
time.sleep(1.5)
s = socket.socket(socket.AF_UNIX)
s.connect(path)
f = s.makefile("rw")
f.readline()
# The machine stands still meanwhile, so this shows that a late disk is found, and no more. Without the stop QEMU 8.2.2 hangs in its own
# device_add (drain_call_rcu) and hands on no request meanwhile, so heqk's next one runs into its 20 s. Seen three times of three in QEMU's
# threads and trace (2027-01-01): no request was open when the disk came. A disk that arrives during a request is NOT tested.
plug = {"driver": "scsi-hd", "drive": "late-data", "bus": "scsi0.0", "lun": 1}
for c in ({"execute": "qmp_capabilities"}, {"execute": "stop"}, {"execute": "device_add", "arguments": plug}, {"execute": "cont"}):
    f.write(json.dumps(c) + "\n")
    f.flush()
    answer = {}
    while "return" not in answer and "error" not in answer:
        answer = json.loads(f.readline())
    print("[late]", c["execute"], answer, flush=True)
PY
  rm -f "$OUT/late.qmp" "$OUT/late.log"; : >"$OUT/late.log"
  start late 0 '[P-root]' -drive "if=none,id=late-data,format=raw,file=$OUT/late-data.img" -qmp "unix:$OUT/late.qmp,server=on,wait=off"
  want late 'no second disk yet'
  want late '\[DISK\] the data disk of this machine: 0:1,'
  want late '\[ROOT\] a new secret was drawn'
}
pages() {
  cp "$OUT/base.img" "$OUT/pages.img"; "$HERE/mkdata.sh" "$OUT/pages-data.img" 204; cp "$OUT/pages-data.img" "$OUT/pages-was.img"
  disks pages-data 1
  local first=$(( $(sgdisk -i 2 "$OUT/pages-data.img" | awk '/First sector/{print $3}') / 2048 ))   # MiB
  start pages 0 '[P-pages]' "${MORE[@]}"; want pages '\[P-pages\] PASS found version 0 after 0 damaged; version 1 is in'
  want pages '\[P-pages-signed\] PASS'; want pages '\[P-visitors\] PASS'
  start pages 0 '[P-pages]' "${MORE[@]}"; want pages '\[P-pages\] PASS found version 1 after 0 damaged; version 2 is in'
  # version 2 stands in the second half: one byte in the middle of it
  printf '\377' | dd of="$OUT/pages-data.img" bs=1 seek="$(( (first + 64 + 1 + 32) * 1048576 + 1234567 ))" conv=notrunc status=none
  start pages 0 '[P-pages]' "${MORE[@]}"; want pages '\[P-pages\] PASS found version 1 after 1 damaged; version 2 is in'
  cp "$OUT/base.img" "$OUT/pages.img"; sgdisk -G "$OUT/pages.img" >/dev/null 2>&1
  start pages 0 '[P-pages]' "${MORE[@]}"; want pages '\[P-pages\] PASS found version 2 after 0 damaged; version 3 is in'
  want pages '\[ROOT\] the secret of this machine is there'
  local gate; gate=$(sgdisk -i 4 "$OUT/pages-data.img" | awk '/First sector/{print $3}')
  python3 -I - "$OUT/pages-was.img" "$OUT/pages-data.img" "$(( first + 64 ))" "$(( gate / 2048 ))" <<'PY' || { echo "[pages] FAIL: written outside the place for pages"; exit 1; }
import sys
a, b = (bytearray(open(f, "rb").read()) for f in sys.argv[1:3])
at, gate = int(sys.argv[3]) << 20, int(sys.argv[4]) << 20
assert a[at:at + (65 << 20)] != b[at:at + (65 << 20)], "nothing was written"
for lo, n in (1 << 20, 1 << 20), (at, 65 << 20), (gate, 2 << 20):   # the secret, the pages, the partition of [P-scsi-write]
    a[lo:lo + n] = b[lo:lo + n] = bytes(n)
assert a == b
PY
}
name_of() { sed -n 's/.*\[P-root\] name \([0-9a-f]\{16\}\).*/\1/p' "$OUT/$1.log" | tail -1; }
hit() { printf '\377' | dd of="$OUT/root-data.img" bs=1 seek="$(( ROOT * 512 + $1 ))" conv=notrunc status=none; }   # one byte
same() { cmp -s <(dd if="$OUT/root-data.img" bs=512 skip="$ROOT" count=2048 status=none) "$OUT/root.was"; }
root() {
  cp "$OUT/base.img" "$OUT/root.img"; cp "$OUT/data.img" "$OUT/root-data.img"
  disks root-data 1
  start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] a new secret was drawn'; local first; first=$(name_of root)
  [ -n "$first" ] || { echo "[root] FAIL: no name"; exit 1; }
  start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] the secret of this machine is there'; [ "$(name_of root)" = "$first" ] || { echo "[root] FAIL: another secret at the second start"; exit 1; }
  # what an update is: a new system disk, which is not even the same one copied. The data disk stays, and so does the secret
  system_as_it_was root
  cp "$OUT/base.img" "$OUT/root.img"; sgdisk -G "$OUT/root.img" >/dev/null 2>&1
  start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] the secret of this machine is there'; [ "$(name_of root)" = "$first" ] || { echo "[root] FAIL: another secret with a new system disk"; exit 1; }
  local at
  for at in 20 4116; do   # inside the first copy's secret, inside the second's
    hit $at; start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] one copy of the secret was damaged and is good again'
    [ "$(name_of root)" = "$first" ] || { echo "[root] FAIL: another secret after the repair"; exit 1; }
  done
  hit 20; hit 4116; dd if="$OUT/root-data.img" of="$OUT/root.was" bs=512 skip="$ROOT" count=2048 status=none
  start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] no secret, so no HTTPS: both copies are damaged'; want root '\[P-root\] NONE'
  same || { echo "[root] FAIL: a damaged place was written"; exit 1; }
  dd if=/dev/zero of="$OUT/root-data.img" bs=512 seek="$ROOT" count=2048 conv=notrunc status=none
  start root 0 '[P-root]' "${MORE[@]}"; want root '\[ROOT\] a new secret was drawn'; [ "$(name_of root)" != "$first" ] || { echo "[root] FAIL: the old secret again"; exit 1; }
  # both tables gone, the secret still there (one table alone is repaired by the firmware): nobody is told to take a new disk
  dd if=/dev/zero of="$OUT/root-data.img" bs=512 count=34 conv=notrunc status=none
  dd if=/dev/zero of="$OUT/root-data.img" bs=512 seek=$(( 16 * 2048 - 33 )) count=33 conv=notrunc status=none
  cp "$OUT/root-data.img" "$OUT/root-data.was"
  start root 0 '[P-root]' "${MORE[@]}"; no_secret root 'a disk is there that may be the data disk of this machine, and its table is damaged. DO NOT REPLACE IT'
  cmp -s "$OUT/root-data.img" "$OUT/root-data.was" || { echo "[root] FAIL: a damaged data disk was written"; exit 1; }
}
rc=0
together() { local p pids=(); for p in "$@"; do $p & pids+=($!); done; for p in "${pids[@]}"; do wait "$p" || rc=1; done; }   # three machines at a time
together "twice unit0 0" "twice unit1 1" second
together other root without
together two older late pages
[ "$rc" = 0 ] && echo "[oci-a1] disk gate: PASS"
exit "$rc"
