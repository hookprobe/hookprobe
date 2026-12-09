#!/usr/bin/env bash
# detbench/ci.sh — detection regression gate (readiness 4.1): the deterministic synthetic attack corpus must
# be fully detected (incl. the evasive slow / jittered variants), without alert storms. Fails if any class gets no alert, or one rule raises > 30 alerts in one class, on either pass (direct, and through the AP's own entry points: audit D10).
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
python3 -I "$HERE/gen-attacks.py" "$D" >/dev/null || { echo "gen-attacks.py failed"; exit 1; }
L=""
for c in dga portscan c2port ssh_brute beacon arp_spoof exfil lateral syn_victim ssdp_reflect udp_flood port_sweep wan_portscan wan_synflood wan_udpflood v6_portscan v6_wan_scan vlan_stack arp_malformed mac_flood bcast_storm; do L="$L $c:$D/$c.pcap"; done
python3 -I "$HERE/gen-attacks.py" "$D/ev" --evasive >/dev/null || { echo "gen-attacks.py --evasive failed"; exit 1; }
for c in slowscan jitterbeacon slowexfil dnstunnel slowbrute; do L="$L $c:$D/ev/$c.pcap"; done
python3 -I "$HERE/pcap2hqdb.py" "$D/attacks.img" --stagger 7200 $L >/dev/null || { echo "pcap2hqdb.py failed"; exit 1; }
bash "$HERE/run.sh" "$D/attacks.img" "$D/report.md" > "$D/out" 2>&1 || { cat "$D/out"; exit 1; }
cat "$D/report.md"
python3 - "$D/report.md" <<'PY'
import re, sys
# audit D10: both passes are gated: the direct replay and the replay through the AP's own entry points
parts = open(sys.argv[1]).read().split("\n## AP-path pass")
def check(t, name):
    rows = [l for l in t.splitlines() if l.startswith("| ") and re.match(r"\| \d+ ", l)]
    hdr = [l for l in t.splitlines() if l.startswith("| rule |")][0].strip("|").split("|")
    labels = [h.strip() for h in hdr[1:]]
    tot = {l: 0 for l in labels}
    storms = []
    for r in rows:
        cells = [x.strip() for x in r.strip().strip("|").split("|")]
        for l, v in zip(labels, cells[1:]):
            tot[l] += int(v)
            if int(v) > 30:  # one rule, one episode: the 60 s de-dup allows ~1/min, episodes run <= 2 h with gaps
                storms.append(f"{name} {l}: {v} x '{cells[0]}' (storm)")
    # D10 step 3: the IPv6 detectors run on the AP's IPv6 entry points (client6 / wan6); the direct replay has no IPv6
    # router, so the v6_ classes are gated on the AP-path pass only
    skip = (lambda l: l.startswith("v6_")) if name == "direct" else (lambda l: False)
    bad = [f"{name} {l}: no alert" for l in labels if l != "dga" and tot[l] == 0 and not skip(l)] + storms
    if tot.get("dga", 0) == 0:
        bad.append(f"{name} dga: no alert")
    return bad
bad = check(parts[0], "direct")
if len(parts) < 2:
    bad.append("AP path: the pass did not report (audit D10)")
else:
    bad += check(parts[1], "AP path")
print("DETBENCH-CI:", "FAIL — " + "; ".join(bad) if bad else "PASS — every attack class detected on the direct replay and on the AP's own path, no alert storm")
sys.exit(1 if bad else 0)
PY
