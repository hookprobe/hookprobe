#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 66: H1-H5 (http_rules_v3.py) under the constraints of the proposed EL0 HTTP lens
(docs/design/heqk-http-lens-el0.md, #1858), to size its parameters before the G46-style review.

The lens sees only what the kernel copies out:
  - a request record: a TCP segment on a LISTED port whose payload starts with an HTTP method; at most CUT bytes;
  - a response record: a segment from the server whose payload starts with "HTTP/1."; the status line (<= 64 B);
  - a rate cap: at most R records per second in total and R // 8 per source (the request's client for both
    directions); records over the cap are dropped (counted), never queued.
Rules, thresholds and the incident definition are v3's, unchanged; only the input is constrained.
Configurations (one pass over the data each):
  base     all ports, 4096 B head, no cap         (= v3 as measured in doc 64)
  any512   all ports, 512 B, no cap
  def512   ports 80/8080/8000/8888, 512 B, no cap  (the design note's default)
  any512_R all ports, 512 B, cap R for R in RATES (first-N: the first R // 8 records of a source each second)
  any512_RNs  the same cap, SAMPLED: the first half of a source's budget, then every 8th record, up to the budget
              (a burst keeps a spread of its paths instead of only its first moments); in this variant the status
              line of an ADMITTED request always passes (requests only are capped): dropping the response of an
              admitted request makes it look unanswered, which H5 counts as an error (doc 66 §1.3)
Also reported: the server ports HTTP requests were seen on (counts, top 12) - what a port list would have to cover;
peak_rps: the most HTTP requests in one second from one source to one server (all ports, uncapped), and
rps_ge: how many (source, server, second) cells reached 8 / 16 / 32 / 64 requests - whether "a source over its
per-source cap" could itself be burst evidence without firing on benign clients.
Usage: http_lens_sim.py <label> <pcap> ...   -> one JSON line of aggregates (no addresses, no payloads)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v3 as V3  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

DEF_PORTS = {80, 8080, 8000, 8888}
RATES = (512, 256, 128, 64)
CONFIGS = [("base", None, 4096, None), ("any512", None, 512, None), ("def512", DEF_PORTS, 512, None)] + \
          [("any512_R%d" % r, None, 512, r) for r in RATES] + [("any512_R%ds" % r, None, 512, (r, "s")) for r in RATES]


class Lens:
    def __init__(self, ports, cut, rate):
        self.ports, self.cut, self.rate = ports, cut, rate
        self.alerts = collections.defaultdict(set)
        self.w1 = collections.defaultdict(lambda: [0, set(), 0, 0])
        self.w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])
        self.pend = {}
        self.n = collections.Counter()
        self.sec = -1; self.tot = 0; self.per = collections.Counter(); self.seen = collections.Counter()

    def admit(self, client, now):
        if self.rate is None:
            return True
        rate, sampled = (self.rate[0], True) if isinstance(self.rate, tuple) else (self.rate, False)
        if now != self.sec:
            self.sec, self.tot = now, 0; self.per.clear(); self.seen = collections.Counter()
        cap = max(1, rate // 8)
        self.seen[client] += 1
        k = self.seen[client]
        ok = self.tot < rate and self.per[client] < cap
        if ok and sampled and k > cap // 2:
            ok = (k - cap // 2) % 8 == 0
        if not ok:
            self.n["capped"] += 1
            return False
        self.tot += 1; self.per[client] += 1
        return True

    def request(self, ts, src, dst, sp, dp, pl):
        if self.ports is not None and dp not in self.ports:
            self.n["req_port_skipped"] += 1
            return
        if not self.admit(src, int(ts)):
            return
        self.n["requests"] += 1
        k1, k10 = (src, dst, int(ts // 60)), (src, dst, int(ts // 600))
        seg = pl[:self.cut]
        head = seg.split(b"\r\n\r\n", 1)[0]
        line = head.split(b"\r\n", 1)[0].split(b" ")
        path = (line[1] if len(line) > 1 else b"").split(b"?", 1)[0]
        text = head + b"\n" + urllib.parse.unquote_to_bytes(head)
        for rx in V3.SIG_RE.values():
            if rx.search(text):
                self.alerts["H1"].add(k1); self.n["sig_requests"] += 1
                break
        ua = re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I)
        if ua and V1.TOOL_UA.search(ua.group(1)):
            self.alerts["H3"].add(k1)
        a = self.w1[k1]; a[0] += 1; a[1].add(path)
        b = self.w10[k10]; b[0].add(path); b[2] += 1
        if V3.SENSITIVE.match(path):
            b[1].add(path.lower())
        self.pend[(src, dst, sp)] = (k1, k10)

    def response(self, ts, src, dst, sp, dp, pl):
        if self.ports is not None and sp not in self.ports:
            return
        kk = self.pend.get((dst, src, dp))
        if kk is None:
            return
        if not (isinstance(self.rate, tuple)) and not self.admit(dst, int(ts)):
            return
        del self.pend[(dst, src, dp)]
        c = pl[9:10]
        self.w1[kk[0]][2] += 1; self.w1[kk[0]][3] += c == b"4"
        self.w10[kk[1]][3] += 1; self.w10[kk[1]][4] += c in (b"4", b"5")

    def result(self):
        al = self.alerts
        for k, (r, ps, a, c4) in self.w1.items():
            if r >= V1.BURST_REQ and len(ps) >= V1.BURST_PATHS and a and c4 / a >= V1.BURST_4XX:
                al["H2"].add(k)
        for k, (ps, sens, r, a, e) in self.w10.items():
            if len(sens) >= V3.SENS_MIN:
                al["H4"].add(k)
            if len(ps) >= V3.SLOW_PATHS and r and (e + r - a) / r >= V3.SLOW_ERR:
                al["H5"].add(k)
        inc = {(s, d, w // 10) for (s, d, w) in al["H1"] | al["H2"] | al["H3"]} | al["H4"] | al["H5"]
        return dict(self.n, incidents=len(inc), alert_windows={k: len(v) for k, v in al.items()})


def analyse(paths):
    lenses = {name: Lens(p, c, r) for name, p, c, r in CONFIGS}
    ports = collections.Counter(); rps = collections.Counter()
    for p in paths:
        with open(p, "rb") as f:
            for ts, fr, lt in u.packets(f):
                q = u.parse(fr, lt)
                if q is None or q[5] != 6 or not q[9]:
                    continue
                src, dst, sp, dp, pl = q[3], q[4], q[6], q[7], q[9]
                if pl.startswith(V1.METHODS):
                    ports[dp] += 1; rps[(src, dst, int(ts))] += 1
                    for L in lenses.values():
                        L.request(ts, src, dst, sp, dp, pl)
                elif pl.startswith(b"HTTP/1."):
                    for L in lenses.values():
                        L.response(ts, src, dst, sp, dp, pl)
    peak = max(rps.values(), default=0)
    ge = {str(t): sum(1 for v in rps.values() if v >= t) for t in (8, 16, 32, 64)}
    return dict(http_ports=dict(ports.most_common(12)), peak_rps=peak, rps_ge=ge,
                **{k: L.result() for k, L in lenses.items()})


if __name__ == "__main__":
    print(json.dumps(dict(label=sys.argv[1], files=len(sys.argv) - 2, **analyse(sys.argv[2:]))))
