#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 97: score HTTP rules v3, v4 and v5 on one CSE-CIC-IDS2018 day's pcap.zip, streamed (never extracted).

Fixed before any look (doc 97 section 3):
  attack frames = every IPv4 frame to or from CIC's documented attacker 18.218.115.60;
  benign        = every other frame of every pcap member (all hosts, one combined stream, so a pair seen by both
                  endpoints' captures is one pair);
  the attack frames are cut into three sessions by ORDER, not by clock (CIC's schedule gives no time zone): the
  attacker's HTTP requests are sorted by time and split at the two largest gaps -> bf, xss, sqli in time order
  (2018-02-22: Brute Force-Web, then XSS, then SQL Injection). Stop (exit 3) if either gap is under 30 minutes,
  a session has no request, or no member is a pcap.
Members that are not pcap/pcapng are skipped and counted. Three streaming passes over the zip: v5 (which also writes
the attack frames), then v3, then v4. v3 and v4 are imported unchanged and fed frames through a stand-in for their
pcap reader. Prints JSON lines of aggregates only: no member name, no address.
Usage: http97_zip.py <pcap.zip> <out dir>
"""
import json, os, struct, sys, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import unsw_to_d1 as u  # noqa: E402
import http_rules_v3 as V3  # noqa: E402
import http_rules_v4 as V4  # noqa: E402
import http_rules_v5 as V5  # noqa: E402
from http96_split import ipv4, METHODS  # noqa: E402

ATT = bytes([18, 218, 115, 60])
MIN_GAP = 1800
NAMES = ("bf", "xss", "sqli")


def members(zf):
    return sorted((i for i in zf.infolist() if not i.is_dir()), key=lambda i: i.filename)


def frames(zf, infos, want_attack, stats=None, attack_out=None):
    """Yield (ts, frame, linktype) of benign frames (want_attack False) across all pcap members."""
    for info in infos:
        with zf.open(info) as f:
            try:
                for ts, fr, lt in u.packets(f):
                    q = ipv4(fr) if lt == 1 else None
                    att = bool(q) and (q[0] == ATT or q[1] == ATT)
                    if stats is not None:
                        stats["attack_frames" if att else "benign_frames"] += 1
                    if att:
                        if attack_out is not None:
                            sec = int(ts)
                            attack_out.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)) % 1000000,
                                                         len(fr), len(fr)) + fr)
                        continue
                    yield ts, fr, lt
                if stats is not None:
                    stats["pcap_members"] += 1
            except ValueError:                                   # not a pcap/pcapng member
                if stats is not None:
                    stats["skipped_members"] += 1


class _Reader:
    """Stand-in for unsw_to_d1 inside v3/v4: same parser, frames from the zip stream."""
    def __init__(self, gen):
        self.gen, self.parse = gen, u.parse

    def packets(self, f):
        yield from self.gen


def run_frozen(mod, gen):
    real = mod.u
    mod.u = _Reader(gen)
    try:
        return mod.analyse([os.devnull])
    finally:
        mod.u = real


def sessions(attack_pcap, out):
    with open(attack_pcap, "rb") as f:
        rows = list(u.packets(f))
    req = sorted(ts for ts, fr, lt in rows
                 if (q := ipv4(fr)) and q[0] == ATT and q[2].startswith(METHODS))
    if len(req) < 3:
        return None, {"attacker_requests": len(req)}
    gaps = sorted(((req[i + 1] - req[i], i) for i in range(len(req) - 1)), reverse=True)[:2]
    info = {"attacker_requests": len(req), "gap_minutes": [round(g / 60, 1) for g, _ in gaps]}
    if gaps[1][0] < MIN_GAP:
        return None, info
    cuts = sorted((req[i] + req[i + 1]) / 2 for _, i in gaps)
    paths = [os.path.join(out, n + ".pcap") for n in NAMES]
    fh = [open(p, "wb") for p in paths]
    for o in fh:
        o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for ts, fr, lt in rows:
        k = 0 if ts < cuts[0] else 1 if ts < cuts[1] else 2
        sec = int(ts)
        fh[k].write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)) % 1000000, len(fr), len(fr)) + fr)
    for o in fh:
        o.close()
    info["session_requests"] = {n: sum(1 for t in req if (0 if t < cuts[0] else 1 if t < cuts[1] else 2) == k)
                                for k, n in enumerate(NAMES)}
    return paths, info


def main(zpath, out):
    os.makedirs(out, exist_ok=True)
    zf = zipfile.ZipFile(zpath)
    infos = members(zf)
    stats = {"members": len(infos), "pcap_members": 0, "skipped_members": 0, "benign_frames": 0, "attack_frames": 0,
             "compression": sorted({i.compress_type for i in infos}),
             "uncompressed_bytes": sum(i.file_size for i in infos)}
    if not set(stats["compression"]) <= {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA}:
        print(json.dumps({"stats": stats, "stop": "unsupported compression method"})); return 3
    apath = os.path.join(out, "attack.pcap")
    with open(apath, "wb") as ao:
        ao.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        r5 = V5.analyse_frames(frames(zf, infos, False, stats, ao))
    print(json.dumps({"stats": stats}), flush=True)
    if not stats["pcap_members"]:
        print(json.dumps({"stop": "no pcap member"})); return 3
    print(json.dumps(dict(label="benign:v5", **r5)), flush=True)
    paths, info = sessions(apath, out)
    print(json.dumps({"sessions": info}), flush=True)
    if paths is None or min(info["session_requests"].values()) == 0:
        print(json.dumps({"stop": "attack sessions not separable (doc 97 section 7)"})); return 3
    for n, p in zip(NAMES, paths):
        for v, mod in (("v3", V3), ("v4", V4), ("v5", V5)):
            print(json.dumps(dict(label=f"{n}:{v}", **mod.analyse([p]))), flush=True)
    for v, mod in (("v3", V3), ("v4", V4)):
        print(json.dumps(dict(label=f"benign:{v}", **run_frozen(mod, frames(zf, infos, False)))), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
