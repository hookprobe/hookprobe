#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 100 §3.2: replay capture groups through the bench HTTP lens's REAL device path in QEMU, and compare each group's
# line with `httplens-parity --bounded` on the same pcaps.
#   tools/build/httplens-replay.sh <out dir> <groups file>
# groups file: one group per line, "<label> <pcap> [<pcap> ...]" (the doc 64 lab: 16 lines).
# Path: httplens-parity --export-frames (the frames its parser accepts, with v5's minute/day) -> QEMU kernel built with
# `httplens-replay` reads them over semihosting -> httplens::tap_at -> the queue -> el0-httplens -> hal::httplens::agg.
# Output in <out dir>: parity.jsonl, device.jsonl, replay.txt (cap / queue / table counters), qemu.log, and the diff.
set -euo pipefail
OUT=${1:?usage: httplens-replay.sh OUT_DIR GROUPS_FILE}
GRP=${2:?usage: httplens-replay.sh OUT_DIR GROUPS_FILE}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
GRP=$(cd "$(dirname "$GRP")" && pwd)/$(basename "$GRP")
T=${CARGO_TARGET_DIR:-$OUT/target}
echo "== parity tool"
(cd "$ROOT/tools/build/httplens-parity" && CARGO_TARGET_DIR=$T/parity cargo build --release -q)
P=$T/parity/release/httplens-parity
: > "$OUT/parity.jsonl"; : > "$OUT/parity.err"; : > "$OUT/httplens-replay.lst"
while read -r label pcaps; do
  [ -z "$label" ] && continue
  case $label in \#*) continue ;; esac
  # shellcheck disable=SC2086
  set -- $pcaps
  "$P" --bounded "$label" --export-frames "$OUT/$label.frames" "$@" >> "$OUT/parity.jsonl" 2>> "$OUT/parity.err"
  echo "$label $# $label.frames" >> "$OUT/httplens-replay.lst"
done < "$GRP"
echo "   $(wc -l < "$OUT/parity.jsonl") group(s) exported"
# A debug build, as validate.sh boots: a release QEMU build could not give el0-httplens an address space (2026-12-10,
# under investigation), and the lens is off then (every request "unanalysed").
echo "== QEMU kernel (httplens-replay, debug as validate.sh)"
(cd "$ROOT/os/kernel/kernel" && CARGO_TARGET_DIR=$T/kernel cargo build -q \
  --features netsvc,securechannel,securechannel-selftest,wasmhost,wpa3,smpboot,httplens-replay)
K=$T/kernel/aarch64-unknown-none-softfloat/debug/kernel
echo "== replay (QEMU; ends at [HTTPLENS-REPLAY] DONE)"
cd "$OUT"
timeout "${REPLAY_TIMEOUT:-21600}" qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 6G -nographic -serial mon:stdio \
  -semihosting -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 -kernel "$K" \
  < /dev/null 2>&1 | tr -d '\r' | tee qemu.log | grep --line-buffered -m1 "HTTPLENS-REPLAY\] DONE\|HTTPLENS-REPLAY\] no " || true
pkill -u "$(id -u)" -f "qemu-system-aarch64 .*-kernel $K" 2>/dev/null || true
grep -a '^{"label": ' qemu.log > device.jsonl || true
grep -a "\[HTTPLENS-REPLAY\]" qemu.log | sed 's/^ *//' > replay.txt || true
echo "== result"
cat replay.txt
if diff parity.jsonl device.jsonl > diff.txt; then
  echo "EQUAL: every group's device-path line equals httplens-parity --bounded ($(wc -l < device.jsonl) groups)"
else
  echo "DIFFERENT: see $OUT/diff.txt (and the cap / queue / table counters above)"
fi
