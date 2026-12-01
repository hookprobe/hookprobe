#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §8 (D1): synthetic test for d1_run.py (documentation addresses, made-up names).
Run: ~/.cache/hookprobe-neuro/w/venv/bin/python -I test_d1_run.py"""
import json, os, random, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d1_run as D  # noqa: E402

MAC = bytes.fromhex("02aabbccdd01"); GW = bytes.fromhex("02aabbccdd02")
DEV, RES = bytes([192, 0, 2, 10]), bytes([198, 51, 100, 53])


def dns(txid, name, resp=False, rcode=0):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    return struct.pack(">HHHHHH", txid, (0x8180 | rcode) if resp else 0x0100, 1, 0, 0, 0) + q


def udp_frame(smac, dmac, src, dst, sp, dp, payload):
    l4 = struct.pack(">HHHH", sp, dp, 8 + len(payload), 0) + payload
    ip = bytes([0x45, 0]) + struct.pack(">HHHBBH", 20 + len(l4), 0, 0, 64, 17, 0) + src + dst
    return dmac + smac + b"\x08\x00" + ip + l4


def write_pcap(path, items):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, fr in items:
            f.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)), len(fr), len(fr)) + fr)


def test_extract_unsw_cut_and_rcodes():
    d = tempfile.mkdtemp(); pd = d + "/p"; os.mkdir(pd)
    day = 17000 * 86400
    q = lambda t, i, n: (t, udp_frame(MAC, GW, DEV, RES, 40000 + i, 53, dns(i, n)))
    r = lambda t, i, n, rc: (t, udp_frame(GW, MAC, RES, DEV, 53, 40000 + i, dns(i, n, True, rc)))
    items = [q(day + 10, 1, "a.example.com"), r(day + 10.1, 1, "a.example.com", 0),
             q(day + 20, 2, "nope.example.org"), r(day + 20.2, 2, "nope.example.org", 3),
             q(day + 30, 3, "lost.example.net"), q(day + 31, 3, "lost.example.net"),          # repeat, no answer
             q(day + 40, 4, "late.example.com"), r(day + 46, 4, "late.example.com", 0),        # answer after 5 s
             q(day + 86400 + 5, 5, "after.example.com"), r(day + 86400 + 5.1, 5, "after.example.com", 0)]  # cut day
    write_pcap(pd + "/Dev_02aabbccdd01.pcap", items)
    with open(d + "/cut.tsv", "w") as f:
        f.write("device\tcut_day\tlast_active_day\thours_total\nDev_02aabbccdd01\t17001\t17002\t10\n")
    D.extract_unsw(pd, d + "/cut.tsv", d + "/u.tsv", workers=1)
    rows = [l.rstrip("\n").split("\t") for l in open(d + "/u.tsv")]
    got = [(r[4], r[5]) for r in rows]
    assert got == [("a.example.com", "NOERROR"), ("nope.example.org", "NXDOMAIN"), ("lost.example.net", "-"),
                   ("late.example.com", "-")], got
    assert all(r[0] == "unsw" and r[2] == "benign" for r in rows)


def test_extract_ctu_roles():
    d = tempfile.mkdtemp()
    with open(d + "/f.binetflow", "w") as f:
        f.write("StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n")
        f.write("2011/08/10 10:00:00.0,1,udp,192.0.2.66,1,  ->,198.51.100.53,53,CON,0,0,2,1,1,flow=From-Botnet-V42-UDP-DNS\n")
        f.write("2011/08/10 10:00:00.0,1,udp,192.0.2.77,1,  ->,198.51.100.53,53,CON,0,0,2,1,1,flow=From-Normal-V42-Grill\n")
    with open(d + "/dns.log", "w") as f:
        f.write("#fields\tts\tuid\tid.orig_h\n")
        for h, n, rc in (("192.0.2.66", "x.example.com", "NXDOMAIN"), ("192.0.2.77", "y.example.com", "NOERROR"),
                         ("192.0.2.88", "z.example.com", "NOERROR"), ("192.0.2.66", "-", "-")):
            f.write("\t".join(["1312970000.5", "C", h, "1", "198.51.100.53", "53", "udp", "7", n, "1", "C_INTERNET",
                               "1", "A", "3", rc, "F", "F", "T", "T", "0", "-", "-", "F"]) + "\n")
    D.extract_ctu(d + "/dns.log", d + "/f.binetflow", "1", d + "/c.tsv")
    rows = [l.rstrip("\n").split("\t") for l in open(d + "/c.tsv")]
    assert [(r[0], r[1], r[2], r[4], r[5]) for r in rows] == [("ctu1", "bot0", "bot", "x.example.com", "NXDOMAIN"),
                                                             ("ctu1", "normal0", "normal", "y.example.com", "NOERROR")], rows
    assert not any("192.0.2" in "\t".join(r) for r in rows)


def test_run_gates_on_synthetic_data():
    d = tempfile.mkdtemp(); ud = d + "/umudga"
    rng = random.Random(1)
    legit = ["google", "weather", "amazon", "netflix", "spotify", "apple", "github", "office", "update", "music"] * 10
    for i, (lab, fam, names) in enumerate([("benign", None, legit)] + [
            ("malicious", "fam%02d" % k, ["".join(rng.choice("qxzkjvwpbcdfgh0123456789") for _ in range(16)) for _ in range(20)])
            for k in range(10)]):
        os.makedirs("%s/%02d" % (ud, i))
        with open("%s/%02d/records.jsonl" % (ud, i), "w") as f:
            for n in names:
                f.write(json.dumps({"body": {"qname": n + ".com"}, "labels": {"label": lab, "family": fam}}) + "\n")
    ev = d + "/ev.tsv"
    with open(ev, "w") as f:
        for dev in range(4):                                     # homes: 10 days x 24 hours of quiet DNS
            for h in range(240):
                for k in range(3):
                    f.write("unsw\tdev%d\tbenign\t%d\t%s.example.com\tNOERROR\n" % (dev, 3600 * (400000 + h) + k, legit[k]))
        for s in (1, 5, 8):
            for h in range(30):
                f.write("ctu%d\tnormal0\tnormal\t%d\tweather.example.org\tNOERROR\n" % (s, 3600 * (400000 + h)))
            for h in range(3):                                   # the bot: 40 failing lookups to 40 DGA-like names
                for k in range(40):
                    n = "".join(rng.choice("qxzkjvwpbcdfgh0123456789") for _ in range(16))
                    f.write("ctu%d\tbot0\tbot\t%d\t%s.com\tNXDOMAIN\n" % (s, 3600 * (400000 + h) + k, n))
    out = subprocess.run([sys.executable, "-I", HERE + "/d1_run.py", "run", ev, "--umudga", ud, "--out", d + "/o"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    r = json.load(open(d + "/o/d1_result.json"))
    assert r["homes"]["false_alerts_per_device_day"] == 0, r["homes"]
    assert r["summary"]["bot_hours_n10"] == 9 and r["summary"]["bot_alert_hours_n10"] == 9, r["summary"]
    assert r["summary"]["ctu_normal_alert_hours"] == 0
    assert r["scorer"]["heldout_auc"] > 0.9 and r["summary"]["go"], r


if __name__ == "__main__":
    for k, f in sorted(globals().items()):
        if k.startswith("test_"):
            f(); print("ok", k)
