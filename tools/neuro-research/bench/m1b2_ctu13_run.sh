#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 62 §7 (M1b-2): replay the botnet-only pcaps of CTU-13 DEV scenarios 1, 5, 8 (captures 42, 46, 49; the only
# ones read from the operator's CTU-13-Dataset.tar.bz2) through the REAL heqk detection pipeline (detbench, QEMU), in
# two arms: A = as captured (CTU's public campus addresses: the infected host replays as WAN ingress), B = home view
# (147.32.0.0/16 -> 10.32.0.0/16: the infected host replays as a LAN device, as in a home). Labels from each scenario's
# .binetflow (ctu13_hqdb.py). Same kernel build as m1b_run.sh. Aggregates only to <out>/report-{A,B}.md; raw consoles
# stay in <out>/raw-{A,B} and are never published.
# Usage: m1b2_ctu13_run.sh <out dir>
set -uo pipefail
OUT=$1
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd); K="$REPO/os/kernel"
D=~/.cache/hookprobe-neuro/m1b/ctu13-dev
export RUSTUP_HOME=~/.cache/hookprobe-neuro/rust/rustup CARGO_HOME=~/.cache/hookprobe-neuro/rust/cargo
export PATH=$CARGO_HOME/bin:$PATH
TGT=~/.cache/hookprobe-neuro/m1a/target
mkdir -p "$OUT"
echo "[$(date '+%F %T')] kernel at $(git -C "$REPO" rev-parse --short HEAD)"
( cd "$K" && CARGO_TARGET_DIR=$TGT cargo build --features netsvc,securechannel,detbench > "$OUT/build.log" 2>&1 ) || { tail -20 "$OUT/build.log"; exit 2; }
KERN=$TGT/aarch64-unknown-none-softfloat/debug/kernel
shasum -a 256 "$KERN" | tee "$OUT/kernel.sha256"
( cd "$D" && shasum -a 256 -c SHA256SUMS | grep -c ": OK" | sed 's/^/files hash-checked (of 10): /' )

one() {   # one <arm> <scenario dir> <name>
  arm=$1; s=$2; c=$3; w="$OUT/work-$arm/$c"; mkdir -p "$w" "$OUT/raw-$arm"
  extra=(); [ "$arm" = B ] && extra=(--remap 147.32.0.0/16=10.32.0.0/16)
  python3 -I "$HERE/ctu13_hqdb.py" "$w/corpus.img" "$D/CTU-13-Dataset/$s"/*.pcap "$D/CTU-13-Dataset/$s"/*.binetflow "${extra[@]}" \
    > "$w/convert.json" 2> "$w/convert.err" || { echo "convert failed: $arm $c: $(tail -1 "$w/convert.err")"; return 1; }
  start=$(date +%s)
  timeout 7200 qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
    -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -drive file="$w/corpus.img",format=raw,if=none,id=hd0,readonly=on -device virtio-blk-device,drive=hd0 \
    -kernel "$KERN" < /dev/null 2>&1 | tr -d '\r' > "$OUT/raw-$arm/$c.console"
  echo "$(( $(date +%s) - start ))" > "$w/seconds"
  rm -f "$w/corpus.img"
  grep -q "DETBENCH\] DONE" "$OUT/raw-$arm/$c.console" && echo "[$(date '+%T')] $arm $c done" || echo "[$(date '+%T')] $arm $c FAILED (no DONE marker)"
}
export -f one; export OUT HERE KERN D
printf '%s\n' "A 1 ctu13-1-neris" "A 5 ctu13-5-virut" "A 8 ctu13-8-murlo" "B 1 ctu13-1-neris" "B 5 ctu13-5-virut" "B 8 ctu13-8-murlo" \
  | xargs -P 3 -L 1 bash -c 'one "$@"' _
for arm in A B; do
  # m1b_report.py reads <dir>/raw and <dir>/work: give it a per-arm view
  mkdir -p "$OUT/arm-$arm"; ln -sfn "$OUT/raw-$arm" "$OUT/arm-$arm/raw"; ln -sfn "$OUT/work-$arm" "$OUT/arm-$arm/work"
  python3 -I "$HERE/m1b_report.py" "$OUT/arm-$arm" "M1b-2 arm $arm: CTU-13 dev scenarios 1, 5, 8 (botnet-only pcaps) through heqk (detbench, QEMU)" | tee "$OUT/report-$arm.md"
done
echo "[$(date '+%F %T')] M1B2 DONE"
