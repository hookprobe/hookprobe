#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 144: which DHCP option 55 lists do the study devices send, with which vendor class, and what does the kernel's table call them?
Reads doc 143's saved table (DHCP frames per device) and the kernel's fpdb.rs. Prints lists, counts and the first word of a
vendor class only: no host name, no address, no full vendor class.

Usage: option_lists.py count TABLE_DIR [KERNEL_SRC_DIR]     default source: os/kernel/kernel/src of this checkout
       option_lists.py --selftest"""
import collections, glob, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def options(fr):
    """(message type, option 55 as the kernel writes it, vendor class) of an untagged Ethernet frame with DHCP, or None."""
    if len(fr) < 42 or fr[12:14] != b"\x08\x00" or fr[23] != 17: return None
    o = 14 + (fr[14] & 15) * 4 + 8 + 236
    if fr[o:o + 4] != b"\x63\x82\x53\x63": return None
    o += 4; mt, prl, vc = 0, None, ""
    while o < len(fr) and fr[o] != 255:
        if fr[o] == 0: o += 1; continue
        if o + 2 > len(fr): break
        k, n = fr[o], fr[o + 1]; v = fr[o + 2:o + 2 + n]; o += 2 + n
        if k == 53 and n: mt = v[0]
        elif k == 55: prl = ",".join(str(b) for b in v[:24])        # the kernel keeps 24 bytes
        elif k == 60: vc = v.decode("latin-1")
    return mt, prl, vc


def word(vc):
    """First word of a vendor class, letters only, lower case: 'udhcp 1.19.4' -> 'udhcp'; '' -> '(none)'."""
    m = re.match(r"[A-Za-z]+", vc.strip()); return m.group(0).lower() if m else "(none)" if not vc.strip() else "(other)"


def table(src):
    s = open(os.path.join(src, "fpdb.rs")).read(); s = s[s.index("pub static OPT55"):]; s = s[:s.index("\n];")]
    return {m[0]: (m[1], m[2], int(m[3])) for m in re.findall(r'\("([0-9,]+)", \("([^"]*)", "[^"]*", "([^"]*)", "[^"]*", (\d+)\)\)', s)}


def count(tdir, src):
    fp = table(src); seen = collections.defaultdict(lambda: [set(), 0, collections.Counter()]); n = norq = nolist = 0
    for p in sorted(glob.glob(os.path.join(tdir, "*.json"))):
        dev = os.path.basename(p)[:-5]; n += 1; got = False; had = False
        for t0, t1, c, mt, hx in json.load(open(p))["dhcp"]:
            o = options(bytes.fromhex(hx))
            if not o or o[0] != 3: continue                        # the access point keeps the identity of a REQUEST only
            got = True
            if o[1] is None: continue
            had = True; e = seen[o[1]]; e[0].add(dev); e[1] += c; e[2][word(o[2])] += c
        norq += not got; nolist += got and not had
    print("devices %d, without a REQUEST %d, with REQUESTs but never an option 55 %d, different lists %d, entries in the kernel's table %d"
          % (n, norq, nolist, len(seen), len(fp)))
    hit = 0
    for prl, (devs, c, w) in sorted(seen.items(), key=lambda x: (-len(x[1][0]), x[0])):
        f = fp.get(prl); hit += f is not None
        print("%-40s devices %2d | REQUESTs %6d | vendor class: %s | table: %s"
              % (prl, len(devs), c, ", ".join("%s %d" % x for x in w.most_common()), "%s, %s, %d" % f if f else "-"))
    gen = [(p, len(d[0])) for p, d in seen.items() if p in fp and len(d[0]) >= 2]
    print("RESULT: %d of %d lists stand in the kernel's table; of those, sent by two or more different devices: %d (%s)"
          % (hit, len(seen), len(gen), "; ".join("%s by %d" % x for x in sorted(gen)) or "none"))


def selftest():
    import struct, tempfile
    def fr(mt, prl=None, vc=None):
        o = bytes([53, 1, mt]) + (bytes([55, len(prl)]) + bytes(prl) if prl is not None else b"") + (bytes([60, len(vc)]) + vc if vc is not None else b"") + b"\xff"
        p = bytes(236) + b"\x63\x82\x53\x63" + o; u = struct.pack(">HHHH", 68, 67, 8 + len(p), 0) + p
        return (b"\xff" * 6 + bytes(6) + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">HH", 20 + len(u), 0) + bytes(3) + b"\x11" + bytes(10) + u).hex()
    assert options(bytes.fromhex(fr(3, [1, 3, 6], b"udhcp 1.19.4"))) == (3, "1,3,6", "udhcp 1.19.4")
    assert options(bytes.fromhex(fr(1))) == (1, None, "") and options(b"\x00" * 60) is None
    assert word("udhcp 1.19.4") == "udhcp" and word("") == "(none)" and word("4.2") == "(other)" and word("MSFT 5.0") == "msft"
    fp = table(os.path.join(HERE, "../../../os/kernel/kernel/src")); assert len(fp) > 50 and fp["1,3,6"][1] == "iot", len(fp)
    with tempfile.TemporaryDirectory() as d:
        J = lambda name, runs: json.dump({"dhcp": runs}, open(os.path.join(d, name + ".json"), "w"))
        J("A_1", [[0, 1, 5, 3, fr(3, [1, 3, 6], b"udhcp 1.1")], [0, 1, 9, 1, fr(1, [9, 9])]]); J("B_2", [[0, 1, 2, 3, fr(3, [1, 3, 6])]])
        J("C_3", [[0, 1, 1, 1, fr(1, [1, 3, 6])]]); J("D_4", [[0, 1, 4, 3, fr(3)]]); J("E_5", [[0, 1, 1, 3, fr(3, [7, 7, 7])]])
        import io, contextlib; b = io.StringIO()
        with contextlib.redirect_stdout(b): count(d, os.path.join(HERE, "../../../os/kernel/kernel/src"))
        t = b.getvalue(); assert "devices 5, without a REQUEST 1, with REQUESTs but never an option 55 1, different lists 2" in t, t
        assert re.search(r"1,3,6 +devices  2 \| REQUESTs +7 \| vendor class: udhcp 5, \(none\) 2 \| table: Minimal IoT, iot, 60", t), t
        assert "7,7,7" in t and "9,9" not in t and "RESULT: 1 of 2 lists stand in the kernel's table; of those, sent by two or more different devices: 1 (1,3,6 by 2)" in t, t
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[:1] == ["--selftest"]: selftest()
    elif A[:1] == ["count"] and len(A) in (2, 3): count(A[1], A[2] if len(A) == 3 else os.path.join(HERE, "../../../os/kernel/kernel/src"))
    else: sys.exit(__doc__)
