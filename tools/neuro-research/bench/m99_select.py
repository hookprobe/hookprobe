#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 99 section 3: pick the rerun's corpora from doc 94's listing (data/m94/listing.tsv, names and sizes only), never
by reading the archive. Per target class: the unspent member (not in doc 94's selection) with the highest file number,
the one farthest from the head doc 94 read. Then check each pick against the zip's central directory (name, size,
method); stop (exit 3) on any mismatch or a missing member, before any member is opened.
Usage: m99_select.py <listing.tsv> <doc 94 selection.json> <zip> <out dir>"""
import csv, json, os, re, sys, zipfile

# (class, role): R-M8 = rule 135's flood gaps; R-M9 = rule 134's name; REG = doc 94's attack-shaped flood HITs
TARGETS = [
    ("DDoS-ICMP_Flood", "R-M8"), ("DDoS-ICMP_Fragmentation", "R-M8"), ("DDoS-UDP_Fragmentation", "R-M8"),
    ("DDoS-RSTFINFlood", "R-M8"), ("DDoS-PSHACK_Flood", "R-M8"), ("DDoS-ACK_Fragmentation", "R-M8"),
    ("Mirai-greeth_flood", "R-M8"), ("Mirai-greip_flood", "R-M8"),
    ("DDoS-TCP_Flood", "R-M9"), ("DoS-TCP_Flood", "R-M9"),
    ("DDoS-SYN_Flood", "REG"), ("DDoS-SynonymousIP_Flood", "REG"), ("DoS-SYN_Flood", "REG"),
    ("DDoS-UDP_Flood", "REG"), ("DoS-UDP_Flood", "REG"), ("Mirai-udpplain", "REG"),
    ("BenignTraffic", "BENIGN"),
]
CAT = lambda c: "Benign" if c == "BenignTraffic" else c.split("-")[0]
num = lambda n: int((re.findall(r"(\d+)\.pcap$", n) or ["0"])[0])


def main(listing, sel94, zpath, out):
    rows = [r for r in csv.DictReader(open(listing), delimiter="\t") if r["class"] not in ("(dir)", "-")]
    spent = {s["member"] for s in json.load(open(sel94))["selection"]}
    picks = []
    for cls, role in TARGETS:
        cand = [r for r in rows if r["class"] == cls and r["name"] not in spent]
        if not cand:
            print(json.dumps({"stop": "no unspent member", "class": cls})); return 3
        r = max(cand, key=lambda r: num(r["name"]))
        picks.append({"class": cls, "category": CAT(cls), "role": role, "member": r["name"],
                      "bytes": int(r["bytes"]), "compressed": int(r["compressed"]), "method": int(r["method"])})
    zf = zipfile.ZipFile(zpath)
    for p in picks:
        try:
            i = zf.getinfo(p["member"])
        except KeyError:
            print(json.dumps({"stop": "member not in zip", "member": p["member"]})); return 3
        if (i.file_size, i.compress_size, i.compress_type) != (p["bytes"], p["compressed"], p["method"]):
            print(json.dumps({"stop": "member differs from doc 94 listing", "member": p["member"]})); return 3
        if i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            print(json.dumps({"stop": "unsupported method", "member": p["member"]})); return 3
    os.makedirs(out, exist_ok=True)
    json.dump({"selection": picks}, open(os.path.join(out, "selection.json"), "w"), indent=1)
    for p in picks:
        print("%s\t%s\t%s\t%d" % (p["role"], p["class"], p["member"], p["bytes"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
