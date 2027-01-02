#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 144: which DHCP option 55 lists do the study devices send, with which vendor class, and what does the kernel's table call them?
Reads doc 143's saved table (DHCP frames per device) and the kernel's fpdb.rs. Prints lists, counts and, of a vendor class, only a
word from a fixed list: no host name, no address, no full vendor class, no device name.

Usage: option_lists.py count TABLE_DIR [KERNEL_SRC_DIR]     default source: os/kernel/kernel/src of this checkout
       option_lists.py --selftest"""
import collections, glob, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def options(fr):
    """(message type, option 55 as the kernel writes it, vendor class) of an untagged Ethernet frame with DHCP, or None."""
    if len(fr) < 42 or fr[12:14] != b"\x08\x00" or fr[23] != 17: return None
    o = 14 + (fr[14] & 15) * 4 + 8 + 236
    if fr[o:o + 4] != b"\x63\x82\x53\x63": return None
    o += 4; mt, prl, vc = 0, None, b""
    while o < len(fr) and fr[o] != 255:
        if fr[o] == 0: o += 1; continue
        if o + 2 > len(fr): break
        k, n = fr[o], fr[o + 1]; v = fr[o + 2:o + 2 + n]; o += 2 + n
        if k == 53 and n: mt = v[0]
        elif k == 55: prl = ",".join(str(b) for b in v[:24])        # the kernel keeps 24 bytes
        elif k == 60: vc = v
    return mt, prl, vc


WORDS = ("udhcp", "dhcpcd", "dhclient", "msft", "android", "linux")
MAKERS = ("Amazon", "August", "Awair", "Belkin", "BlipCare", "Canary", "HP", "HelloBarbie", "LiFX", "Nest", "Netatmo", "Philips", "PixStar",
          "Ring", "Samsung", "TPLink", "Triby", "Withings", "iHome")       # name prefixes of the 27 study devices; fixed before the count
USED = 75                                                                  # devid.rs takes an option 55 entry from this confidence up


def word(vc):
    """A vendor class as printed: a word of WORDS if it begins with one (case ignored, after blanks), '(none)' if empty, else '(other)'."""
    t = vc.strip().lower()
    return "(none)" if not t else next((w for w in WORDS if t.startswith(w.encode())), "(other)")


def maker(dev):
    """The maker of a device file name: the longest prefix of MAKERS, else the name itself (its own maker)."""
    return max((m for m in MAKERS if dev.startswith(m)), key=len, default=dev)


def table(src):
    s = open(os.path.join(src, "fpdb.rs")).read(); s = s[s.index("pub static OPT55"):]; s = s[:s.index("\n];")]
    return {m[0]: (m[1], m[2], int(m[3])) for m in re.findall(r'\("([0-9,]+)", \("([^"]*)", "[^"]*", "([^"]*)", "[^"]*", (\d+)\)\)', s)}


def count(tdir, src):
    fp = table(src); S = collections.defaultdict; n = norq = nolist = 0
    seen = S(lambda: dict(devs=set(), plain=set(), req=0, words=S(set)))   # plain: devices with a REQUEST of this list and no udhcp vendor class
    g = lambda *a: __import__("subprocess").run(["git", "-C", src] + list(a), capture_output=True, text=True).stdout.strip()
    print("kernel source: commit %s%s" % (g("rev-parse", "HEAD") or "unknown", ", with changes not committed in fpdb.rs or devid.rs" if g("status", "--porcelain", "--", "fpdb.rs", "devid.rs") else ""))
    for p in sorted(glob.glob(os.path.join(tdir, "*.json"))):
        dev = os.path.basename(p)[:-5]; n += 1; got = False; had = False
        for t0, t1, c, mt, hx in json.load(open(p))["dhcp"]:
            o = options(bytes.fromhex(hx))
            if not o or o[0] != 3: continue                        # the access point keeps the identity of a REQUEST only
            got = True
            if o[1] is None: continue
            had = True; e = seen[o[1]]; e["devs"].add(dev); e["req"] += c; e["words"][word(o[2])].add(dev)
            if not o[2].startswith(b"udhcp"): e["plain"].add(dev)  # devid.rs: the option 55 step is skipped for b"udhcp", case matters
        norq += not got; nolist += got and not had
    print("devices %d, without a REQUEST %d, with REQUESTs but never an option 55 %d, different lists %d, entries in the kernel's table %d (used, confidence %d or more: %d)"
          % (n, norq, nolist, len(seen), len(fp), USED, sum(v[2] >= USED for v in fp.values())))
    mk = lambda devs: len({maker(d) for d in devs}); a, b, same = [], [], []
    for prl, e in sorted(seen.items(), key=lambda x: (-len(x[1]["devs"]), x[0])):
        f = fp.get(prl); used = f is not None and f[2] >= USED
        print("%-40s devices %2d, makers %2d | without a udhcp vendor class: devices %2d, makers %2d | REQUESTs %6d | vendor class, devices: %s | table: %s"
              % (prl, len(e["devs"]), mk(e["devs"]), len(e["plain"]), mk(e["plain"]), e["req"],
                 ", ".join("%s %d" % (w, len(d)) for w, d in sorted(e["words"].items(), key=lambda x: (-len(x[1]), x[0]))),
                 ("%s, %s, %d" % f + ("" if used else ", NOT USED BY THE KERNEL")) if f else "-"))
        if f and mk(e["devs"]) >= 2: a.append("%s by %d makers" % (prl, mk(e["devs"])))
        if used and mk(e["plain"]) >= 2: b.append("%s by %d makers" % (prl, mk(e["plain"])))
        if f and len(e["devs"]) >= 2 and mk(e["devs"]) == 1: same.append(prl)
    hit = [p for p in seen if p in fp]
    print("RESULT: %d of %d lists stand in the kernel's table (%d of them used). Table lists sent by two or more makers: (a) in all: %d (%s); "
          "(b) used by the kernel, counting only devices without a udhcp vendor class: %d (%s). Table lists shared by products of one maker only: %d (%s)"
          % (len(hit), len(seen), sum(fp[p][2] >= USED for p in hit), len(a), "; ".join(a) or "none", len(b), "; ".join(b) or "none", len(same), "; ".join(same) or "none"))


def selftest():
    import struct, tempfile
    def fr(mt, prl=None, vc=None):
        o = bytes([53, 1, mt]) + (bytes([55, len(prl)]) + bytes(prl) if prl is not None else b"") + (bytes([60, len(vc)]) + vc if vc is not None else b"") + b"\xff"
        p = bytes(236) + b"\x63\x82\x53\x63" + o; u = struct.pack(">HHHH", 68, 67, 8 + len(p), 0) + p
        return (b"\xff" * 6 + bytes(6) + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">HH", 20 + len(u), 0) + bytes(3) + b"\x11" + bytes(10) + u).hex()
    assert options(bytes.fromhex(fr(3, [1, 3, 6], b"udhcp 1.19.4"))) == (3, "1,3,6", b"udhcp 1.19.4")
    assert options(bytes.fromhex(fr(1))) == (1, None, b"") and options(b"\x00" * 60) is None
    assert word(b"udhcp 1.19.4") == "udhcp" and word(b"") == "(none)" and word(b"4.2") == "(other)" and word(b"MSFT 5.0") == "msft"
    assert word(b"KevinsCamera") == "(other)" and word(b" Udhcp 1") == "udhcp"
    assert maker("BelkinWemoSwitch_aa") == "Belkin" and maker("HPPrinter_1") == "HP" and maker("HelloBarbie_1") == "HelloBarbie" and maker("Zed_1") == "Zed_1"
    src = os.path.join(HERE, "../../../os/kernel/kernel/src"); fp = table(src)
    assert len(fp) > 50 and fp["1,3,6"][2] < USED and fp["1,3,6,15,28"][2] >= USED, len(fp)
    with tempfile.TemporaryDirectory() as d:
        J = lambda name, runs: json.dump({"dhcp": runs}, open(os.path.join(d, name + ".json"), "w"))
        T = [1, 3, 6, 15, 28]                                      # in the table with 94: used
        J("NestA_1", [[0, 1, 5, 3, fr(3, [1, 3, 6], b"udhcp 1.1")], [0, 1, 9, 1, fr(1, [9, 9])], [0, 1, 1, 3, fr(3, T, b"udhcp 1.1")]])
        J("RingB_2", [[0, 1, 2, 3, fr(3, [1, 3, 6])], [0, 1, 900, 3, fr(3, T, b"Udhcp 1.1")]])
        J("NestC_3", [[0, 1, 1, 1, fr(1, [1, 3, 6])]]); J("Awair_4", [[0, 1, 4, 3, fr(3)]]); J("Triby_5", [[0, 1, 1, 3, fr(3, [7, 7, 7])]])
        J("BelkinX_6", [[0, 1, 1, 3, fr(3, [1, 3, 6, 15, 28, 33])]]); J("BelkinY_7", [[0, 1, 1, 3, fr(3, [1, 3, 6, 15, 28, 33], b"Secret")]])
        import io, contextlib; b = io.StringIO()
        with contextlib.redirect_stdout(b): count(d, src)
        t = b.getvalue(); assert "devices 7, without a REQUEST 1, with REQUESTs but never an option 55 1, different lists 4" in t, t
        L = lambda p: next(l for l in t.splitlines() if l.startswith(p + " "))
        assert "devices  2, makers  2 | without a udhcp vendor class: devices  1, makers  1 | REQUESTs      7 | vendor class, devices: (none) 1, udhcp 1 | table: Minimal IoT, iot, 60, NOT USED BY THE KERNEL" in L("1,3,6"), t
        assert "devices  2, makers  2 | without a udhcp vendor class: devices  1, makers  1 | REQUESTs    901 | vendor class, devices: udhcp 2" in L("1,3,6,15,28"), t   # 'Udhcp' is not skipped by the kernel
        assert "makers  1" in L("1,3,6,15,28,33") and "(other) 1" in L("1,3,6,15,28,33") and "Secret" not in t and "Belkin" not in t and "9,9" not in t, t
        assert "RESULT: 3 of 4 lists stand in the kernel's table (2 of them used). Table lists sent by two or more makers: (a) in all: 2 (1,3,6 by 2 makers; 1,3,6,15,28 by 2 makers); (b) used by the kernel, counting only devices without a udhcp vendor class: 0 (none). Table lists shared by products of one maker only: 1 (1,3,6,15,28,33)" in t, t
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[:1] == ["--selftest"]: selftest()
    elif A[:1] == ["count"] and len(A) in (2, 3): count(A[1], A[2] if len(A) == 3 else os.path.join(HERE, "../../../os/kernel/kernel/src"))
    else: sys.exit(__doc__)
