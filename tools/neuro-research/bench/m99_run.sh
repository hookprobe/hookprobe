#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 99: doc 94's rerun. The heqk detectors with R-M7 (rule 112), R-M8 (rule 135) and R-M9 (rule 134), on 17
# still-sealed CICIoT2023 captures, streamed from the sealed PCAP.zip. One look: runs once, after doc 99 is merged,
# intel-data records the unseal, and the operator says go. Steps:
#   1. stop if the Mac has under 60 GiB free, if os/kernel differs from the pinned commit, or if the zip's size differs
#      from the seal record;
#   2. m99_select.py picks the 17 members from doc 94's committed listing (no new listing) and checks each against
#      the zip's central directory; stop on any mismatch (doc 99 section 7);
#   3. per corpus: ciciot_hqdb.py (unchanged) streams the member's first frames into an HQDB1 corpus, one fresh kernel
#      replays it, the corpus is deleted;
#   4. m1b_report.py (unchanged) and m99_score.py write the aggregate tables.
# Raw consoles (first-hit lines with lab addresses) stay in <out>/raw, never published.
# Usage: m99_run.sh <out dir> [parallel=3] [max frames=3000000]
set -uo pipefail
OUT=$1; PAR=${2:-3}; CAP=${3:-3000000}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd); K="$REPO/os/kernel"
# M99_ZIP / M99_ZIP_BYTES: the synthetic mechanics check only (doc 99 section 9); the real run sets neither
ZIP=${M99_ZIP:-/Volumes/THINKPAD/ciciot2023-inbox/PCAP.zip}; ZIP_BYTES=${M99_ZIP_BYTES:-261433234301}
KPIN=7f163288
export RUSTUP_HOME=~/.cache/hookprobe-neuro/rust/rustup CARGO_HOME=~/.cache/hookprobe-neuro/rust/cargo
export PATH=$CARGO_HOME/bin:$PATH
TGT=~/.cache/hookprobe-neuro/m99/target
mkdir -p "$OUT/raw" "$OUT/work"
free=$(df -g "$HOME" | awk 'NR==2{print $4}')
[ "$free" -ge 60 ] || { echo "STOP: $free GiB free, under 60"; exit 4; }
git -C "$REPO" diff --quiet "$KPIN" HEAD -- os/kernel || { echo "STOP: os/kernel differs from $KPIN"; exit 4; }
[ "$(stat -f %z "$ZIP")" = "$ZIP_BYTES" ] || { echo "STOP: zip size differs from the seal record"; exit 4; }
echo "[$(date '+%F %T')] repo $(git -C "$REPO" rev-parse --short HEAD), os/kernel = $KPIN, cap $CAP frames, $free GiB free"
if [ ! -f "$OUT/select/selection.json" ]; then
  D=${M99_LISTING_DIR:-$REPO/docs/research/neuro/data/m94}   # M99_LISTING_DIR: the synthetic check only
  python3 -I "$HERE/m99_select.py" "$D/listing.tsv" "$D/selection.json" "$ZIP" "$OUT/select" | tee "$OUT/select.log"
  [ "${PIPESTATUS[0]}" = 0 ] || { echo "STOP: selection check failed (doc 99 section 7)"; exit 3; }
fi
( cd "$K" && CARGO_TARGET_DIR=$TGT cargo build --features netsvc,securechannel,detbench > "$OUT/build.log" 2>&1 ) || { tail -20 "$OUT/build.log"; exit 2; }
KERN=$TGT/aarch64-unknown-none-softfloat/debug/kernel
shasum -a 256 "$KERN" | tee "$OUT/kernel.sha256"

one() {   # one <corpus name> <class> <member>
  c=$1; cls=$2; mem=$3; w="$OUT/work/$c"; mkdir -p "$w"
  free=$(df -g "$HOME" | awk 'NR==2{print $4}')
  [ "$free" -ge 60 ] || { echo "STOP before $c: $free GiB free"; return 1; }
  python3 -I "$HERE/ciciot_hqdb.py" "$w/corpus.img" "$ZIP" "$mem" "$cls" --max-frames "$CAP" > "$w/convert.json" 2> "$w/convert.err" \
    || { echo "convert failed: $c: $(tail -1 "$w/convert.err")"; return 1; }
  start=$(date +%s)
  timeout 7200 qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
    -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -drive file="$w/corpus.img",format=raw,if=none,id=hd0,readonly=on -device virtio-blk-device,drive=hd0 \
    -kernel "$KERN" < /dev/null 2>&1 | tr -d '\r' > "$OUT/raw/$c.console"
  echo "$(( $(date +%s) - start ))" > "$w/seconds"
  rm -f "$w/corpus.img"
  grep -q "DETBENCH\] DONE" "$OUT/raw/$c.console" && echo "[$(date '+%T')] $c done" || echo "[$(date '+%T')] $c FAILED (no DONE marker)"
}
export -f one; export OUT HERE KERN ZIP CAP
python3 -I -c '
import json, sys
sys.path.insert(0, sys.argv[2]); from ciciot_hqdb import SHORT
sel = json.load(open(sys.argv[1]))["selection"]; k = 0
for s in sel:
    name = SHORT[s["class"]]
    if s["class"] == "BenignTraffic":
        k += 1; name = "benign-%d" % k
    print("%s\t%s\t%s" % (name, s["class"], s["member"]))
' "$OUT/select/selection.json" "$HERE" > "$OUT/corpora.tsv"
while IFS=$'\t' read -r c cls mem; do printf '%s\0%s\0%s\0' "$c" "$cls" "$mem"; done < "$OUT/corpora.tsv" \
  | xargs -0 -n 3 -P "$PAR" bash -c 'one "$@"' _
python3 -I "$HERE/m1b_report.py" "$OUT" "Doc 99: CICIoT2023 rerun through heqk (detbench, QEMU)" > "$OUT/report.md"
python3 -I "$HERE/m99_score.py" "$OUT" | tee "$OUT/score.md"
echo "[$(date '+%F %T')] M99 DONE"
