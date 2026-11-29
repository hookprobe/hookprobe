#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 60 (M1a): replay every Kitsune capture (spent, evaluation only) through the REAL heqk detection pipeline
# (os/kernel detbench feature, QEMU), one corpus and one fresh kernel per capture, per-frame labels.
# Builds the kernel exactly as tools/detbench/run.sh does (debug, features netsvc,securechannel,detbench) into a
# private target dir. Writes only aggregate tables to <out>/report.md; the raw consoles (which print the first hit
# flows, lab addresses) stay in <out>/raw and are never published.
# Usage: m1a_run.sh <out dir> [parallel=4]
set -uo pipefail
OUT=$1; PAR=${2:-4}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd); K="$REPO/os/kernel"
KIT=${M1A_KIT:-~/.cache/hookprobe-intel-data/raw/kitsune-network-attack/extracted}
export RUSTUP_HOME=~/.cache/hookprobe-neuro/rust/rustup CARGO_HOME=~/.cache/hookprobe-neuro/rust/cargo
export PATH=$CARGO_HOME/bin:$PATH
TGT=~/.cache/hookprobe-neuro/m1a/target
mkdir -p "$OUT/raw" "$OUT/work"
echo "[$(date '+%F %T')] kernel at $(git -C "$REPO" rev-parse --short HEAD)"
( cd "$K" && CARGO_TARGET_DIR=$TGT cargo build --features netsvc,securechannel,detbench > "$OUT/build.log" 2>&1 ) || { tail -20 "$OUT/build.log"; exit 2; }
KERN=$TGT/aarch64-unknown-none-softfloat/debug/kernel
shasum -a 256 "$KERN" | tee "$OUT/kernel.sha256"

one() {   # one <capture dir name>
  d=$1; cap=$(ls "$KIT/$d"/*_pcap.pcap* | head -1); lab=$(ls "$KIT/$d"/*_labels.csv* | head -1)
  w="$OUT/work/$d"; mkdir -p "$w"
  case "$cap" in *.gz) gunzip -c "$cap" > "$w/in" ;; *) cp "$cap" "$w/in" ;; esac
  mv "$w/in" "$w/cap.pcap"   # kitsune_hqdb.py reads classic pcap and pcapng (some "*.pcap.gz" are pcapng inside)
  case "$lab" in *.gz) gunzip -c "$lab" > "$w/labels.csv" ;; *) cp "$lab" "$w/labels.csv" ;; esac
  python3 -I "$HERE/kitsune_hqdb.py" "$w/corpus.img" "$d" "$w/cap.pcap" "$w/labels.csv" > "$w/convert.json" 2> "$w/convert.err" || { echo "convert failed: $d: $(tail -1 "$w/convert.err")"; return 1; }
  rm -f "$w/cap.pcap" "$w/labels.csv"
  start=$(date +%s)
  timeout 7200 qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
    -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -drive file="$w/corpus.img",format=raw,if=none,id=hd0,readonly=on -device virtio-blk-device,drive=hd0 \
    -kernel "$KERN" < /dev/null 2>&1 | tr -d '\r' > "$OUT/raw/$d.console"
  echo "$(( $(date +%s) - start ))" > "$w/seconds"
  rm -f "$w/corpus.img"
  grep -q "DETBENCH\] DONE" "$OUT/raw/$d.console" && echo "[$(date '+%T')] $d done" || echo "[$(date '+%T')] $d FAILED (no DONE marker)"
}
export -f one; export OUT KIT HERE KERN
ls "$KIT" | grep -v '\.txt$' | xargs -P "$PAR" -I{} bash -c 'one "$@"' _ {}

python3 -I "$HERE/m1a_report.py" "$OUT" | tee "$OUT/report.md"
echo "[$(date '+%F %T')] M1A DONE"
