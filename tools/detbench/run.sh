#!/usr/bin/env bash
# detbench/run.sh — detection-accuracy benchmark (readiness 4.1): replay a labelled corpus through the real
# heqk detection pipeline under QEMU and print a per-rule table (alerts per label; the first label is benign,
# so its column is the false-positive count).
#   tools/detbench/run.sh CORPUS.img [report.md]
# Build a corpus: tools/detbench/gen-attacks.py DIR ; tools/detbench/pcap2hqdb.py OUT.img benign:bg.pcap scan:DIR/portscan.pcap ...
set -u -o pipefail
IMG="${1:?corpus image (pcap2hqdb.py)}"; REP="${2:-}"
HERE=$(cd "$(dirname "$0")" && pwd); K=$(cd "$HERE/../../os/kernel" && pwd)
( cd "$K" && CARGO_TARGET_DIR=target/detbench cargo build --features netsvc,securechannel,detbench >/tmp/detbench-build.$$ 2>&1 ) || { tail -20 /tmp/detbench-build.$$; exit 2; }
KERN="$K/target/detbench/aarch64-unknown-none-softfloat/debug/kernel"
RAW=$(mktemp); trap 'rm -f "$RAW"' EXIT
timeout 1800 qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -drive file="$IMG",format=raw,if=none,id=hd0,readonly=on -device virtio-blk-device,drive=hd0 \
  -kernel "$KERN" 2>&1 | tr -d '\r' > "$RAW"; QRC=${PIPESTATUS[0]}
OUT=$(grep -a "\[DETBENCH\]" "$RAW")
HITS=$(grep -a "\[DETBENCH\] hit " "$RAW" | sed "s/^.*\[DETBENCH\] hit //")
if ! grep -q "DETBENCH\] DONE" <<<"$OUT"; then
  # Show WHY: the exit status (124 = the 1800 s timeout) and the tail of the raw console, not just the
  # [DETBENCH] lines — an early panic or a QEMU error is otherwise invisible.
  echo "no DONE marker — replay did not finish (qemu exit $QRC$([ "$QRC" = 124 ] && echo ', timed out after 1800 s'))"
  echo "$OUT"; echo "--- last 40 console lines ---"; tail -n 40 "$RAW"; exit 1
fi
python3 - "$OUT" "$REP" <<'PY'
import re, sys
out, rep = sys.argv[1], sys.argv[2]
labels, rows, frames, drops = [], [], {}, []
for l in out.splitlines():
    # R-M2: dropped frames per (rule, verdict class) — what dropped them, per frame (events are deduplicated)
    m = re.search(r"\] drop rule=(\d+) class=(\d+)(.*)", l)
    if m:
        drops.append((int(m.group(1)), int(m.group(2)), dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(3)))))
        continue
    m = re.search(r"label=(\S+) frames=(\d+) drops=(\d+)", l)
    if m:
        labels.append(m.group(1)); frames[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    m = re.search(r'rule=(\d+) msg="([^"]*)"(.*)', l)
    if m:
        rows.append((int(m.group(1)), m.group(2), dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(3)))))
md = ["| label | frames | dropped |", "|---|---|---|"] + [f"| {l} | {frames[l][0]} | {frames[l][1]} |" for l in labels]
md += ["", "| rule | " + " | ".join(labels) + " |", "|---" * (len(labels) + 1) + "|"]
for rid, msg, c in rows:
    md.append(f"| {rid} {msg} | " + " | ".join(str(c.get(l, 0)) for l in labels) + " |")
benign = labels[0] if labels else "?"
fp = sum(c.get(benign, 0) for _, _, c in rows)
missed = [l for l in labels[1:] if not any(c.get(l, 0) for _, _, c in rows)]
md += ["", f"**False positives on `{benign}`:** {fp} alerts over {frames.get(benign, (0, 0))[0]} frames.",
       f"**Attack classes with no alert at all:** {', '.join(missed) if missed else 'none'}."]
CLS = {3: "rate-limit (under)", 4: "rate-limit (over)", 5: "frame drop", 6: "confirmed (quarantine)", 0: "unattributed"}
if drops:
    md += ["", "Dropped frames by the rule and verdict class that dropped them (rule 0 = no detector fired a DROP:",
           "malformed / segmentation / VM fault):", "",
           "| rule | class | " + " | ".join(labels) + " |", "|---" * (len(labels) + 2) + "|"]
    for rid, cl, c in drops:
        md.append(f"| drop:{rid} | {cl} {CLS.get(cl, '?')} | " + " | ".join(str(c.get(l, 0)) for l in labels) + " |")
text = "\n".join(md)
print(text)
if rep:
    open(rep, "w").write(text + "\n")
PY
# DET-01 review: the flows behind each rule's first hits (corpus is local; never published)
if [ -n "$HITS" ]; then
  echo; echo "First hits per rule (rule label t src dst dport):"; echo "$HITS" | sed 's/^/  /'
  [ -n "$REP" ] && { echo; echo "## First hits per rule"; echo; echo '```'; echo "$HITS"; echo '```'; } >> "$REP"
fi
# Audit D10: the second pass replays the same corpus through the AP's own entry points (client4 / forward4 with SNAT,
# lan_ids_first, wan4 after the reply is addressed to the WAN, WAN ARP consumed by the uplink). ci.sh gates both
# passes; the comparison names any (rule, class) pair the direct replay raises and the AP path does not.
APOUT=$(grep -a "\[DETBENCH-AP\]" "$RAW")
if ! grep -q "DETBENCH-AP\] DONE" <<<"$APOUT"; then
  echo; echo "AP-path pass (audit D10): no DONE marker — it did not finish"; exit 1
fi
python3 - "$APOUT" "$OUT" "$REP" <<'PY'
import re, sys
ap, gate, rep = sys.argv[1], sys.argv[2], sys.argv[3]
def parse(out):
    labels, rows, frames, paths = [], [], {}, []
    for l in out.splitlines():
        m = re.search(r"\] path=(\S+)(.*)", l)
        if m:
            paths.append((m.group(1), dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(2)))))
            continue
        if re.search(r"\] drop rule=", l):
            continue
        m = re.search(r"label=(\S+) frames=(\d+) drops=(\d+)", l)
        if m:
            labels.append(m.group(1)); frames[m.group(1)] = (int(m.group(2)), int(m.group(3)))
        m = re.search(r'rule=(\d+) msg="([^"]*)"(.*)', l)
        if m:
            rows.append((int(m.group(1)), m.group(2), dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(3)))))
    return labels, rows, frames, paths
labels, rows, frames, paths = parse(ap)
_, grows, gframes, _ = parse(gate)
md = ["", "## AP-path pass (audit D10)", "",
      "The same corpus through the AP's own entry points: `client4` (lease binding, parse, IDS, relay, `forward4` with",
      "SNAT, exfil and Shield), `lan_ids_first`, `wan4` after a reply is addressed to the WAN address and its SNAT port,",
      "WAN ARP consumed by the uplink. IPv6 still replays directly.", "",
      "| label | frames | dropped (gate pass) | dropped (AP path) | alerts (gate pass) | alerts (AP path) |", "|---|---|---|---|---|---|"]
tot = lambda rs, l: sum(c.get(l, 0) for _, _, c in rs)
for l in labels:
    md.append(f"| {l} | {frames[l][0]} | {gframes.get(l, (0, 0))[1]} | {frames[l][1]} | {tot(grows, l)} | {tot(rows, l)} |")
md += ["", "| rule | " + " | ".join(labels) + " |", "|---" * (len(labels) + 1) + "|"]
for rid, msg, c in rows:
    md.append(f"| {rid} {msg} | " + " | ".join(str(c.get(l, 0)) for l in labels) + " |")
md += ["", "What the AP path did with the frames:", "", "| path | " + " | ".join(labels) + " |", "|---" * (len(labels) + 1) + "|"]
for name, c in paths:
    if any(c.values()):
        md.append(f"| {name} | " + " | ".join(str(c.get(l, 0)) for l in labels) + " |")
missed = [l for l in labels[1:] if l != "dga" and tot(rows, l) == 0]
lost = sorted(set((rid, l) for rid, _, gc in grows for l in labels if gc.get(l, 0) and not any(r == rid and c.get(l, 0) for r, _, c in rows)))
md += ["", f"**Attack classes with no alert on the AP path:** {', '.join(missed) if missed else 'none'}.",
       f"**(rule, class) pairs the gate pass raises and the AP path does not:** {', '.join(f'{r}/{l}' for r, l in lost) if lost else 'none'}."]
text = "\n".join(md)
print(text)
if rep:
    open(rep, "a").write(text + "\n")
PY
