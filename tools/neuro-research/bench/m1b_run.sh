#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 62 (M1b): replay the 9 IoT-23 DEV captures through the REAL heqk detection pipeline (detbench, QEMU), one
# corpus and one fresh kernel per capture, per-frame labels from the capture's Zeek conn.log.labeled (iot23_hqdb.py),
# first --max-frames frames of each capture. Kernel build as m1a_run.sh / tools/detbench/run.sh (debug, features
# netsvc,securechannel,detbench). Aggregate tables only to <out>/report.md; raw consoles (first-hit flow lines with
# lab addresses) stay in <out>/raw and are never published.
# Usage: m1b_run.sh <out dir> [parallel=3] [max frames=10000000]
set -uo pipefail
OUT=$1; PAR=${2:-3}; CAP=${3:-10000000}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd); K="$REPO/os/kernel"
PC=~/.cache/hookprobe-neuro/dna-v2/data/iot23-dev-pcap; RAW=~/.cache/hookprobe-intel-data/raw/iot-23
export RUSTUP_HOME=~/.cache/hookprobe-neuro/rust/rustup CARGO_HOME=~/.cache/hookprobe-neuro/rust/cargo
export PATH=$CARGO_HOME/bin:$PATH
TGT=~/.cache/hookprobe-neuro/m1a/target
mkdir -p "$OUT/raw" "$OUT/work"
echo "[$(date '+%F %T')] kernel at $(git -C "$REPO" rev-parse --short HEAD), cap $CAP frames"
( cd "$K" && CARGO_TARGET_DIR=$TGT cargo build --features netsvc,securechannel,detbench > "$OUT/build.log" 2>&1 ) || { tail -20 "$OUT/build.log"; exit 2; }
KERN=$TGT/aarch64-unknown-none-softfloat/debug/kernel
shasum -a 256 "$KERN" | tee "$OUT/kernel.sha256"
( cd "$PC/.." && shasum -a 256 -c SHA256SUMS 2>/dev/null | grep -c ": OK" | sed 's/^/pcaps hash-checked: /' )

one() {   # one <capture> <conn acquisition id>
  c=$1; acq=$2; w="$OUT/work/$c"; mkdir -p "$w"
  conn="$RAW/$acq/${c}__conn.log.labeled"
  [ -f "$conn" ] || { echo "no conn log for $c"; return 1; }
  python3 -I "$HERE/iot23_hqdb.py" "$w/corpus.img" "$PC/$c.pcap" "$conn" --max-frames "$CAP" > "$w/convert.json" 2> "$w/convert.err" \
    || { echo "convert failed: $c: $(tail -1 "$w/convert.err")"; return 1; }
  start=$(date +%s)
  timeout 21600 qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
    -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -drive file="$w/corpus.img",format=raw,if=none,id=hd0,readonly=on -device virtio-blk-device,drive=hd0 \
    -kernel "$KERN" < /dev/null 2>&1 | tr -d '\r' > "$OUT/raw/$c.console"
  echo "$(( $(date +%s) - start ))" > "$w/seconds"
  rm -f "$w/corpus.img"
  grep -q "DETBENCH\] DONE" "$OUT/raw/$c.console" && echo "[$(date '+%T')] $c done" || echo "[$(date '+%T')] $c FAILED (no DONE marker)"
}
export -f one; export OUT HERE KERN PC RAW CAP
# smallest first; acquisition ids = the full conn.log.labeled of each dev capture (intel-data catalog)
cat <<'L' | xargs -P "$PAR" -L 1 bash -c 'one "$@"' _
CTU-IoT-Malware-Capture-42-1 269fa1b22d9a37e159cf41b81a213a0032d21306f5d39b4c20cb0d211b04e8aa
CTU-IoT-Malware-Capture-44-1 12cd99bcda78140dd5f31cf3d786642f150e42e0ebc3599190f35314e406f71f
CTU-IoT-Malware-Capture-3-1 9851009bbca03e15089fa1a356dd4b5eee4a98161a51703626058a0b507f50d0
CTU-IoT-Malware-Capture-1-1 953e8c27a9b2fcfc2776aa136baf9249e6dde4cf752b9192ac7ca0e63b86e232
CTU-IoT-Malware-Capture-7-1 3d603dc7c5a78f59b65aee892c8ccdca6023c8517ce1322eda6ecf2d903bfd73
CTU-IoT-Malware-Capture-48-1 9f69946243df93c199876c0783cb4b5fb188e6d2325c593858f2db8fb5fa847f
CTU-IoT-Malware-Capture-49-1 12e12cd6d01cb0f2b5330c217069ab4de103aa2044a97dd60d8af5f0d3cfa54f
CTU-IoT-Malware-Capture-52-1 68796959779c4ec5b77bf0d40b220af2b4fa5550fc212725add1b48ae86f61a9
CTU-IoT-Malware-Capture-60-1 4e15902f6c39b1fad60605e667761b10c0c9866beb514aa6320b7baf108ea7c0
L
python3 -I "$HERE/m1b_report.py" "$OUT" | tee "$OUT/report.md"
echo "[$(date '+%F %T')] M1B DONE"
