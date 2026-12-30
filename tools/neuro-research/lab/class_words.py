#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 142: which device categories can the kernel's identification give, and which of them does the baseline call single-purpose?
Reads the kernel's source only, no recording and no table.

Usage: class_words.py [KERNEL_SRC_DIR]     default: os/kernel/kernel/src of this checkout. Exit 0; the lines are the result.
       class_words.py --selftest"""
import collections, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def body(s, start, end):
    i = s.index(start); return s[i:s.index(end, i)]


def read(src):
    """(single-purpose words, {table: Counter(category)}, {oui hex: (model, category)})"""
    fp, dv, db, dc = (open(os.path.join(src, f)).read() for f in ("fpdb.rs", "devid.rs", "devbase.rs", "discovery.rs"))
    sp = set(re.findall(r'"([a-z_]+)"', body(db, "pub fn is_single_purpose", "}")))
    o55 = re.findall(r'\("[^"]*",\s*\("[^"]*",\s*"[^"]*",\s*"([^"]*)",\s*"[^"]*",\s*(\d+)\)\)', body(fp, "pub static OPT55", "];"))
    od = re.findall(r'\(\[0x(..), 0x(..), 0x(..)\],\s*\("([^"]*)",\s*"[^"]*",\s*"([^"]*)",\s*"[^"]*",\s*\d+\)\)', body(fp, "pub static OUI_DEV", "];"))
    hn = re.findall(r'\(b"[^"]*",\s*"[^"]*",\s*"[^"]*",\s*"([^"]*)",\s*"[^"]*",\s*\d+\)', body(dv, "fn by_hostname", "pub fn oui_vendor"))
    di = re.findall(r'^\s*"([a-z_]+)"\s*$', body(dc, "pub fn category", "\n}"), re.M)
    T = {"DHCP option 55 (confidence 75 or more)": collections.Counter(c for c, n in o55 if int(n) >= 75), "hardware address prefix that names a product": collections.Counter(c for *_, c in od),
         "DHCP host name": collections.Counter(hn), "announced services (used only when the others give no category)": collections.Counter(di)}
    return sp, T, {(a + b + c).lower(): (m, cat) for a, b, c, m, cat in od}


def show(src):
    sp, T, _ = read(src); every = set()
    print("single-purpose words of the baseline: " + ", ".join(sorted(sp)))
    for name, c in T.items():
        n, j = sum(c.values()), sum(v for k, v in c.items() if k in sp); every |= set(c)
        print("%s: %d entries, %d give a single-purpose word" % (name, n, j))
        for k, v in c.most_common(): print("   %-16s %3d  %s" % (k or "(none)", v, "judged" if k in sp else ""))
    every.discard("")
    print("single-purpose words that no table gives: " + ", ".join(sorted(sp - every)))
    print("categories given and not single-purpose: " + ", ".join(sorted(every - sp)))


def selftest():
    sp, T, D = read(os.path.join(HERE, "../../../os/kernel/kernel/src"))
    assert "camera" in sp and "printer" in sp and len(sp) >= 5
    assert all(sum(c.values()) >= 5 for c in T.values()), {k: sum(c.values()) for k, c in T.items()}
    assert D["000e58"][1] and all(len(k) == 6 for k in D)
    assert body("a{b}c", "{", "}") == "{b"
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[:1] == ["--selftest"]: selftest()
    else: show(A[0] if A else os.path.join(HERE, "../../../os/kernel/kernel/src"))
