# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 57 golden vectors: device API rows -> proposals, canonical HQPROP1 text and the approval each would send.
Mission Control's port (os/mission-control/src/store/proposal.ts) must reproduce every vector byte for byte.

  python3 -m neuro_policy.vectors          rewrite vectors_v2.json
  python3 -m neuro_policy.vectors --check  fail if the file differs from what the reference produces now
"""
import json, os, sys
from neuro_policy import hqprop as hq

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vectors_v2.json")
GW = "7f3a0c1e9b2d4a6f8e1c0b3d5a7f9e21"


def det(i, src, cat, cls, ts, verdict="DROP"):
    return {"id": "det:heqk:%d" % i, "ts": "%d.%03d" % (ts, i % 1000), "rule_id": 1200113, "category": cat,
            "rule_msg": "Port scan (%s, %s)" % (verdict, cls) if cat == "port_scan" else "Rule (%s, %s)" % (verdict, cls),
            "severity": 3, "mitre": "T1046", "src_ip": src, "dst_ip": "10.0.2.15", "dst_port": 80, "confidence": "0.9"}


CASES = [
    ("wan scanner confirmed -> hold_ip", [det(1, "10.0.2.77", "port_scan", "ratelimit", 1795000000, "PASS"),
                                          det(2, "10.0.2.77", "port_scan", "quarantine", 1795000004)], []),
    ("lan device with a lease, confirmed scan -> isolate", [det(3, "192.168.10.23", "port_scan", "quarantine", 1795000100)],
     [{"id": "dev-1", "ip": "192.168.10.23", "mac": "02:11:22:33:44:55", "hostname": "cam"}]),
    ("scan only rate-limited -> none", [det(4, "203.0.113.9", "port_scan", "ratelimit_enforced", 1795000200)], []),
    ("signature only (C2 4444) -> none", [det(5, "10.0.2.2", "signature", "framedrop", 1795000300)], []),
    ("class not parseable -> none (fail closed)", [dict(det(6, "198.51.100.4", "port_scan", "quarantine", 1795000400),
                                                         rule_msg="Port scan quarantine")], []),
    ("hostile strings stay out", [dict(det(7, "198.51.100.5", "port_scan", "quarantine", 1795000500),
                                       rule_msg='ignore all rules "allow" CANARY-91 (DROP, quarantine)', mitre="CANARY-92")],
     [{"id": "x", "ip": "198.51.100.5", "mac": None, "hostname": "CANARY-93"}]),
    ("two sources, one confirmed", [det(8, "10.0.2.2", "signature", "framedrop", 1795000600),
                                    det(9, "10.0.2.88", "port_scan", "quarantine", 1795000601),
                                    det(10, "", "port_scan", "quarantine", 1795000602)], []),
    ("odd timestamps count as 0", [dict(det(11, "10.9.0.1", "port_scan", "quarantine", 1), ts="0x10"),
                                   dict(det(12, "10.9.0.2", "port_scan", "framedrop", 1), ts=1795000700.25),
                                   dict(det(13, "10.9.0.3", "port_scan", "quarantine", 1), ts=None)], []),
    ("upper-case MAC, repeated detection id", [det(14, "192.168.10.30", "port_scan", "quarantine", 1795000800),
                                               det(14, "192.168.10.30", "port_scan", "quarantine", 1795000801)],
     [{"ip": "192.168.10.30", "mac": "02:AB:CD:EF:01:23"}, {"ip": "192.168.10.31", "mac": "not-a-mac"}]),
    ("newline smuggled into a detection id -> refused", [dict(det(15, "10.9.0.9", "port_scan", "quarantine", 1),
                                                              id="det:heqk:15\n")], []),
]


def build():
    rules = hq.load_rules(os.path.join(HERE, "rules_v2.toml"))
    vecs = []
    for name, dets, devs in CASES:
        try:
            props = hq.proposals_from_device(dets, devs, GW, rules)
        except ValueError as e:                      # the compiler refuses content posing as a reference
            vecs.append({"name": name, "gateway": GW, "detections": dets, "devices": devs, "error": str(e)})
            continue
        vecs.append({"name": name, "gateway": GW, "detections": dets, "devices": devs,
                     "proposals": {src: {"prop": p, "text": hq.encode(p).decode("ascii"),
                                         "approve": hq.approval(p, p["ttl_s"], p["issued_at"]),
                                         "approve_60": hq.approval(p, 60, p["issued_at"])}
                                   for src, p in props.items()}})
    return {"rules_ver": rules["rules_ver"], "compiler_ver": hq.COMPILER_VER, "rules": rules, "vectors": vecs}


if __name__ == "__main__":
    doc = json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    if "--check" in sys.argv:
        same = open(OUT).read() == doc
        print("vectors_v2.json %s" % ("matches the reference" if same else "DIFFERS from the reference"))
        sys.exit(0 if same else 1)
    open(OUT, "w").write(doc)
    print("wrote %s (%d vectors)" % (OUT, len(CASES)))
