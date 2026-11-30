#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 (DNA v2, step D0): DNA v1 (doc 27, dna_features.py, unchanged) plus 7 flow-level DNS features.

A DNS flow is an OUTBOUND flow (src_ip == host) to destination port 53, 853 or 5353. Only fields that both the
IoT-23 (Zeek conn) and CTU-13 (NetFlow) exports carry are used: dst_port, proto, bytes_out, bytes_in, direction.
resp_pkts and Zeek's `service` guess are deliberately NOT used (CTU-13 lacks the first; the second is a guess).

  32 log_dns_flows        log1p DNS flow count
  33 dns_noresp_frac      share of DNS flows with bytes_in == 0
  34 log_resolvers        log1p distinct DNS peers
  35 ext_resolver_frac    share of DNS flows to a non-LAN peer
  36 dns_tcp_frac         share of DNS flows over TCP
  37 log_dns_bytes        log1p mean (bytes_out + bytes_in) per DNS flow
  38 log_nondns_per_dns   log1p(outbound non-DNS flows / (DNS flows + 1))

The first 32 entries of every vector are exactly dna_features' (checked by d0_run.py against the doc 58 files).
Usage: dna_v2a.py <windows build dir> <out.jsonl>          (window exports, as dna_features.py)
       dna_v2a.py --ipfix <ipfix_to_dna.py arguments...>   (runs the frozen ipfix_to_dna.py with this aggregator)
"""
import json, math, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dna_features as D  # noqa: E402

DNS_PORTS = (53, 853, 5353)
V2A = ["log_dns_flows", "dns_noresp_frac", "log_resolvers", "ext_resolver_frac", "dns_tcp_frac", "log_dns_bytes",
       "log_nondns_per_dns"]
FEATURES = list(D.FEATURES) + V2A


class AggV2a(D.Agg):
    __slots__ = ("dn", "dnr", "dres", "dext", "dtcp", "dbytes", "ondns")

    def __init__(self, meta):
        super().__init__(meta)
        self.dn = self.dnr = self.dext = self.dtcp = self.dbytes = self.ondns = 0
        self.dres = set()

    def add(self, j):
        super().add(j)
        host = self.meta["host"]
        for e in j["events"]:
            if e.get("type") != "flow" or e["src_ip"] != host:
                continue
            if e.get("dst_port") in DNS_PORTS:
                self.dn += 1
                self.dnr += not (e.get("bytes_in") or 0)
                self.dres.add(e["dst_ip"])
                self.dext += not D.lan(e["dst_ip"])
                self.dtcp += (e.get("proto") or "").lower() == "tcp"
                self.dbytes += (e.get("bytes_out") or 0) + (e.get("bytes_in") or 0)
            else:
                self.ondns += 1

    def vector(self):
        r = super().vector()
        n = self.dn
        lg = lambda v: math.log1p(max(0.0, v))
        x = [lg(n), self.dnr / n if n else 0.0, lg(len(self.dres)), self.dext / n if n else 0.0,
             self.dtcp / n if n else 0.0, lg(self.dbytes / n) if n else 0.0, lg(self.ondns / (n + 1))]
        r["x"] = r["x"] + [round(v, 5) for v in x]
        return r


def one(path):
    """dna_features.one with the v2a aggregator (same window grouping, same metadata)."""
    cap = os.path.basename(path)[:-6]
    aggs = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            j = json.loads(line)
            wid = j["window_id"]
            a = aggs.get(wid)
            if a is None:
                a = aggs[wid] = AggV2a({"window_id": wid, "dataset": j.get("dataset"), "capture": cap, "host": j["host"],
                                        "hour": j["hour_utc"], "split": j.get("split")})
            a.add(j)
    return [a.vector() for a in aggs.values()]


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--ipfix":
        import ipfix_to_dna as I
        I.Agg = AggV2a                     # the frozen converter, unchanged, with this aggregator
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        return I.main()
    build, out = sys.argv[1:3]
    files = sorted(os.path.join(build, f) for f in os.listdir(build) if f.endswith(".jsonl"))
    with open(out, "w") as o:
        for p in files:
            rows = one(p)
            for r in sorted(rows, key=lambda r: r["window_id"]):
                o.write(json.dumps(r) + "\n")
            print("  %s: %d windows" % (os.path.basename(p), len(rows)), flush=True)
    assert len(FEATURES) == 39


if __name__ == "__main__":
    main()
