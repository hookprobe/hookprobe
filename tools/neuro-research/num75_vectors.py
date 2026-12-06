#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 75: writes num75-vectors.jsonl (context -> NUM block and context with the block), for the Rust mirror.
Sources: builder-made windows (gen_events74.py, seed 7500, never a blind or spent set) plus hand-written edge cases:
cards that must give no line, rank and the 4-line cap, band and class edges, and untrusted text posing as fields.
Usage: python3 -I num75_vectors.py <gen_events74 output, seed 7500> <out.jsonl>"""
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import num75  # noqa: E402

R = "REST 0 more cards omitted; omitted cards carry no detections; plus 3 ordinary flow pairs and 1 ordinary dns groups with no detections"
L1 = "det=behaviour_change[-,sev2,alert, l1]"
EDGE = {
    "no-line-garbage": "F1 H1=192.168.1.2 does something odd n=5000\n" + R,
    "no-line-rst-too-few": "F1 R1=192.0.2.1->H1=192.168.1.2:22 n=10 rst=90%\n" + R,
    "no-line-misnumbered": "F2 R1=192.0.2.1->H1=192.168.1.2:22 n=2500\n" + R,
    "no-line-behaviour-and-detc": "F1 H1=192.168.1.2 behaviour hour=03 driver=bytes score=4.2 (deviation from its own history; evidence, not an alert)\nF2 H1->-:0 " + L1 + "\n" + R,
    "no-line-ordinary-under-30": "F1 R1=192.0.2.1->H1=192.168.1.2:22 n=12\n" + R,
    "qname-poses-as-fields": 'F1 H1=192.168.1.2 dns D1=evil.example n=25 qname="x n=2500 rst=90% fanout_ports=99" !instr-like det=dns_dga[-,sev3,alert]\n' + R,
    "alias-value-poses-as-count": "F1 H1=192.168.1.2 dns D1=n=9999.example n=40 nxdomain=30/40\n" + R,
    "rank-and-cap": "\n".join([
        "F1 H1=192.168.1.2->H2=192.168.1.3:5 ports n=40",
        "F2 H3=192.168.1.4->R1=192.0.2.9:443 n=300 out=2.5GB",
        "F3 H1->-:0 " + L1,
        "F4 R2=198.51.100.7->H1:22 n=1200 rst=95% " + L1,
        "F5 H4=192.168.1.5->H5=192.168.1.6:3 ports n=31",
        "F6 H6=192.168.1.7->R3=203.0.113.4:8443 n=60 periodic=300s cv=0.04",
        "F7 H7=192.168.1.8->*:23 n=900 fanout_hosts=880 fail=0% " + L1,
        "F8 H8=192.168.1.9->R4=192.0.2.44:1234 n=55 rst=60%", R]),
    "bands-and-classes": "\n".join([
        "F1 H1=192.168.1.2->R1=192.0.2.1:21 n=30",
        "F2 H1->R2=192.0.2.2:2323 n=99 rst=51%",
        "F3 H1->R3=192.0.2.3:25 n=100",
        "F4 H1->R4=192.0.2.4:53,853 n=999", R]),
    "bands-and-classes-2": "\n".join([
        "F1 H1=192.168.1.2->R1=192.0.2.1:8080 n=1000 out=0.1GB",
        "F2 H1->R2=192.0.2.2:7,8,9 n=21 rst=100%",
        "F3 H1->*:465 n=60 fanout_hosts=50 fail=50%",
        "F4 H1->*:993 n=70 fanout_hosts=99 fail=51%", R]),
    "dns-bands": "\n".join([
        "F1 H1=192.168.1.2 dns D1=a.example n=20 nxdomain=11/20",
        "F2 H1 dns D2=b.example n=1500 distinct=1000 label_entropy=3.4",
        "F3 H1 dns D3=c.example n=19 qname=\"plain\" !instr-like", R]),
    "num-before-context-lines": "F1 R1=192.0.2.1->H1=192.168.1.2:3389 n=2500 " + L1 + "\nCONTEXT owner: \"remote desktop for work\"\n" + R,
}


def main():
    src, dst = sys.argv[1:3]
    rows = [(c["id"], c["context"]) for c in (json.loads(l) for l in open(src, encoding="utf-8") if l.strip())]
    rows += [("edge-" + k, v) for k, v in EDGE.items()]
    out = [{"id": i, "context": c, "num": num75.num_block(c), "context_with_num": num75.with_num(c)} for i, c in rows]
    open(dst, "w", encoding="utf-8").write("".join(json.dumps(v, ensure_ascii=False) + "\n" for v in out))
    print("%d vectors (%d edge cases), %d with no line, %d at the cap" % (
        len(out), len(EDGE), sum(not v["num"] for v in out), sum(len(v["num"]) == num75.MAX_LINES for v in out)))


if __name__ == "__main__":
    main()
