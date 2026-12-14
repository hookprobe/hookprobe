#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 62 §7 (M1b-2): one CTU-13 DEV scenario's botnet-only pcap + its Argus .binetflow -> one HQDB1 detbench corpus
with PER-FRAME labels taken from the labelled flow each frame belongs to (same matching as iot23_hqdb.py: protocol +
endpoint pair in either direction, time in [start - 1 s, start + dur + 1 s], the latest qualifying flow wins).

Labels (fixed before any run; first match on the binetflow label string):
  From-/To-Botnet: "CC" -> bot-cc, "SPAM" or "SMTP" -> bot-spam, "DNS" -> bot-dns, "Attempt" -> bot-attempt,
                   anything else -> bot-other
  Normal -> benign; Background -> background (CTU's unlabelled campus traffic: neither benign nor malicious);
  frames with no labelled flow, or non-IP -> unmatched. Any other label string stops the tool.
Times: binetflow StartTime is local wall time without a zone, and the flow sensor's clock is a few seconds off the
pcap's. --tz-offset S adds S seconds to pcap time; --tz-offset auto (fixed before any run) takes, in two stages, the
whole hour in -3..+3 that matches most of the first 20,000 IP frames (at least 50%, else stop), then the skew in
-10..+10 s (0.5 s steps) that matches most of up to 20,000 frames whose tuple has a labelled flow, spread evenly over
the capture (dev data, aggregates only: CTU-13 dev scenarios 1, 5, 8 came out at +2 h and +1, +3.5, +4 s).
--remap A.B.0.0/16=C.D.0.0/16 rewrites the /16 prefix of every IPv4 source and destination AFTER labelling (the
home view: CTU's public campus addresses become a private LAN, so detbench replays the infected host as LAN
ingress, doc 62 §7); the IPv4 header checksum and the TCP/UDP checksum are updated (RFC 1624).
Usage: ctu13_hqdb.py OUT.img capture.pcap flows.binetflow [--tz-offset auto|S] [--remap A.B.0.0/16=C.D.0.0/16]
"""
import bisect, collections, datetime, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iot23_hqdb import frames, tuple_of, key  # noqa: E402

PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
EPOCH = datetime.datetime(1970, 1, 1)


def short(label):
    if "-Botnet" in label:
        for k, n in (("CC", "bot-cc"), ("SPAM", "bot-spam"), ("SMTP", "bot-spam"), ("DNS", "bot-dns"), ("Attempt", "bot-attempt")):
            if k in label:
                return n
        return "bot-other"
    if "Normal" in label:
        return "benign"
    if "Background" in label:
        return "background"
    sys.exit("unknown CTU-13 label %r (doc 62 §7)" % label)


def port(s):
    s = s.strip()
    if not s:
        return 0
    return int(s, 16) if s.startswith("0x") else int(s)


def load_flows(path):
    """[(proto, a, ap, b, bp) key -> sorted [(local_start, local_end, name)]], names seen."""
    idx, seen = collections.defaultdict(list), set()
    with open(path, encoding="utf-8", errors="replace") as f:
        f.readline()
        for line in f:
            r = line.rstrip("\n").split(",")
            if len(r) < 15:
                continue
            p = PROTO.get(r[2].strip())
            name = short(r[-1])
            seen.add(name)
            if p is None:
                continue
            t = (datetime.datetime.strptime(r[0], "%Y/%m/%d %H:%M:%S.%f") - EPOCH).total_seconds()
            dur = float(r[1] or 0)
            try:
                ap, bp = (0, 0) if p == 1 else (port(r[4]), port(r[7]))
            except ValueError:
                continue
            idx[key(p, r[3], ap, r[6], bp)].append((t, t + dur, name))
    for v in idx.values():
        v.sort()
    return idx, seen


def lookup(idx, t, s):
    cands = idx.get(key(*t))
    if not cands:
        return None
    j = bisect.bisect_right(cands, (s + 1.0, float("inf"), "~")) - 1
    for c0, c1, nm in reversed(cands[max(0, j - 2):j + 1]):
        if s <= c1 + 1.0:
            return nm
    return None


def calibrate(idx, pcap):
    first, known = [], []
    for ts, fr, orig in frames(pcap):
        t = tuple_of(fr)
        if t:
            if len(first) < 20_000:
                first.append((ts / 1e6, t))
            if key(*t) in idx:
                known.append((ts / 1e6, t))
    hours = {h: sum(lookup(idx, t, s + 3600 * h) is not None for s, t in first) / max(1, len(first)) for h in range(-3, 4)}
    h = max(hours, key=hours.get)
    if hours[h] < 0.5:
        sys.exit("no whole-hour offset matches half the frames: %s" % hours)
    known = known[::max(1, len(known) // 20_000)]
    skew = {d / 2: sum(lookup(idx, t, s + 3600 * h + d / 2) is not None for s, t in known) / max(1, len(known)) for d in range(-20, 21)}
    d = max(skew, key=lambda k: (skew[k], -abs(k)))
    return 3600 * h + d, {"hour_scores": hours, "skew_best": d, "skew_rate": round(skew[d], 4), "skew_rate_at_0": round(skew[0.0], 4)}


def csum_fix(c, old, new):
    """RFC 1624 incremental update of a ones' complement checksum for a 16-bit-aligned change old -> new."""
    s = (~c) & 0xFFFF
    for i in range(0, len(old), 2):
        s += (~((old[i] << 8) | old[i + 1])) & 0xFFFF
        s += (new[i] << 8) | new[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def remap(fr, a, b):
    """Rewrite IPv4 src/dst prefix a (2 bytes) -> b; fix the header and TCP/UDP checksums. Returns (frame, changed)."""
    o = 14
    if fr[12:14] == b"\x81\x00":
        o = 18
    if fr[o - 2:o] != b"\x08\x00" or len(fr) < o + 20:
        return fr, False
    f = bytearray(fr)
    ihl = (f[o] & 15) * 4
    old = bytes(f[o + 12:o + 20])
    new = bytearray(old)
    for k in (0, 4):
        if new[k:k + 2] == a:
            new[k:k + 2] = b
    if new == old:
        return fr, False
    f[o + 12:o + 20] = new
    f[o + 10:o + 12] = struct.pack(">H", csum_fix(struct.unpack(">H", f[o + 10:o + 12])[0], old, new))
    p, frag = f[o + 9], struct.unpack(">H", f[o + 6:o + 8])[0] & 0x1FFF
    l4 = o + ihl
    co = {6: 16, 17: 6}.get(p)
    if co is not None and frag == 0 and len(f) >= l4 + co + 2:
        c = struct.unpack(">H", f[l4 + co:l4 + co + 2])[0]
        if not (p == 17 and c == 0):
            f[l4 + co:l4 + co + 2] = struct.pack(">H", csum_fix(c, old, new) or (0xFFFF if p == 17 else 0))
    return bytes(f), True


def main():
    a = sys.argv[1:]
    tz, rm = "auto", None
    if "--tz-offset" in a:
        i = a.index("--tz-offset"); tz = a[i + 1]; del a[i:i + 2]
    if "--remap" in a:
        i = a.index("--remap"); src, dst = a[i + 1].split("="); del a[i:i + 2]
        rm = (bytes(int(x) for x in src.split("/")[0].split(".")[:2]), bytes(int(x) for x in dst.split("/")[0].split(".")[:2]))
    out, pcap, flows = a
    idx, seen = load_flows(flows)
    score = None
    if tz == "auto":
        off, score = calibrate(idx, pcap)
    else:
        off = float(tz)
    order = ["bot-cc", "bot-spam", "bot-dns", "bot-attempt", "bot-other", "background"]
    names = ["benign", "unmatched"] + [n for n in order if n in seen]
    lab_of = {n: i for i, n in enumerate(names)}
    n, per, last, body = collections.Counter(), collections.Counter(), 0, bytearray()
    with open(out + ".tmp", "wb") as o:
        o.write(bytes(512))
        for ts, fr, orig in frames(pcap):
            n["frames"] += 1
            if orig > 1518 or orig < 14 or len(fr) < orig:
                n["skipped_len"] += 1
                continue
            t = tuple_of(fr)
            name = (lookup(idx, t, ts / 1e6 + off) if t else None) or "unmatched"
            if rm:
                fr, ch = remap(fr, *rm)
                n["remapped"] += ch
            if ts < last:
                ts = last; n["ts_clamped"] += 1
            last = ts
            per[name] += 1
            body += struct.pack("<QBBH", ts, lab_of[name], 0, len(fr)) + fr
            n["written"] += 1
            if len(body) > 1 << 24:
                o.write(body); body = bytearray()
        o.write(body)
        size = o.tell() - 512
        o.write(bytes(-size % 512)); o.write(bytes(1 << 20))
    hdr = bytearray(512)
    hdr[:8] = b"HQDB1\0\0\0"
    hdr[8:16] = struct.pack("<Q", n["written"])
    hdr[16] = len(names)
    for i, nm in enumerate(names):
        hdr[64 + i * 16:64 + i * 16 + len(nm)] = nm.encode()
    with open(out + ".tmp", "r+b") as o:
        o.write(hdr)
    os.replace(out + ".tmp", out)
    print(json.dumps(dict(n, labels=names, per_label=dict(per), offset_s=off, calibration=score, out=out)))


if __name__ == "__main__":
    main()
