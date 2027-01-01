#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 143: which category does the kernel's own identification give the 27 devices of the UNSW recordings, and are they judged?
Cuts devid.rs, discovery.rs, fpdb.rs and os_guess out of the kernel's source, builds them on this computer, and gives them what
each device said about itself: its DHCP request and the mDNS and SSDP frames it sent.

Usage: class_devices.py read <pcaps.zip or dir> <cut.tsv> <out dir>    one pass over the recordings; keeps only DHCP requests and
                                                                        announcement frames of the listed devices
       class_devices.py count <out dir> [KERNEL_SRC_DIR]               needs rustc on PATH
       class_devices.py --selftest                                     made-up frames only; needs rustc on PATH
Not the kernel's: the lease keeps 32 bytes of host name and vendor class and 24 of the option 55 list, cut here by hand; the full IEEE
maker list (oui.rs) is left out, it gives a maker's name and never a category."""
import collections, glob, hashlib, io, json, os, re, struct, subprocess, sys, tempfile, zipfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(HERE)]
import class_words as W, unsw_to_d1 as u  # noqa: E402
KEEP = 400                                                                      # different announcement frames kept per device
MAIN = r'''#![allow(dead_code, unused, static_mut_refs)]
mod arch_aarch64 { pub fn _print(_: core::fmt::Arguments) {} pub mod dhcpd { OSGUESS } }
mod oui { pub fn vendor(_: &[u8; 6]) -> &'static str { "" } }
mod fpdb; mod discovery; mod devid;
use std::io::BufRead;
fn hx(s: &str) -> Vec<u8> { if s == "-" { return Vec::new(); } (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn main() {
    // "F frame" -> an announcement frame; "C mac host vendor prl" -> category|source|model|vendor|confidence
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap(); let f: Vec<&str> = l.split(' ').collect();
        if f[0] == "F" { discovery::observe(&hx(f[1])); continue; }
        let m = hx(f[1]); let mut mac = [0u8; 6]; mac.copy_from_slice(&m);
        let r = devid::classify(&mac, &hx(f[2]), &hx(f[3]), &hx(f[4]));
        println!("{}|{}|{}|{}|{}", r.category, r.source, r.model, r.vendor, r.confidence);
    }
}
'''


def fn_text(s, head):
    """the text of the function that starts with `head`, by counting braces"""
    i = s.index(head); j = s.index("{", i); d = 0
    for k in range(j, len(s)):
        d += (s[k] == "{") - (s[k] == "}")
        if d == 0: return s[i:k + 1]
    raise ValueError(head)


def build(src, out):
    k = lambda f: open(os.path.join(src, f)).read()
    dh = open(os.path.join(src, "../../arch-aarch64/src/dhcpd.rs")).read(); di = k("discovery.rs")
    di = di.replace(fn_text(di, "fn ms() -> u64"), "fn ms() -> u64 { static mut T: u64 = 0; unsafe { T += 1; T } }")
    own = lambda t: t.replace("arch_aarch64::", "crate::arch_aarch64::")      # in the kernel that is another crate, here a small module
    for f, t in (("fpdb.rs", k("fpdb.rs")), ("devid.rs", own(k("devid.rs"))), ("discovery.rs", own(di)), ("main.rs", MAIN.replace("OSGUESS", fn_text(dh, "pub fn os_guess")))):
        open(os.path.join(out, f), "w").write(t)
    r = subprocess.run(["rustc", "--edition", "2021", "-O", "-o", os.path.join(out, "ident"), os.path.join(out, "main.rs")], capture_output=True, text=True)
    if r.returncode: sys.exit("the kernel's identification did not build here:\n" + r.stderr[-3000:])
    return os.path.join(out, "ident")


def ask(exe, mac, req, frames=()):
    """(category, source, model, vendor, confidence) for one device; a new process each time, so nothing of another device is known"""
    h = lambda b: b.hex() or "-"
    t = "".join("F %s\n" % f.hex() for f in frames) + "C %s %s %s %s\n" % (mac.hex(), h(req[0][:32]), h(req[1][:32]), h(req[2][:24]))
    return tuple(subprocess.run([exe], input=t, capture_output=True, text=True, check=True).stdout.strip().split("|"))


def said(fr, lt, mac):
    """('dhcp', (host, vendor class, option 55)) or ('ann', frame) or None for a frame the device sent"""
    if lt != 1 or fr[6:12] != mac or len(fr) < 42: return None
    if fr[12:14] == b"\x08\x00" and fr[23] == 17: l4 = 14 + (fr[14] & 15) * 4
    elif fr[12:14] == b"\x86\xdd" and fr[20] == 17: l4 = 54
    else: return None
    if l4 + 8 > len(fr): return None
    sp, dp = struct.unpack(">HH", fr[l4:l4 + 4]); p = fr[l4 + 8:]
    if 5353 in (sp, dp) or 1900 in (sp, dp): return "ann", fr
    if (sp, dp) != (68, 67) or len(p) < 240 or p[0] != 1 or p[236:240] != b"\x63\x82\x53\x63": return None
    o, i = {}, 240
    while i < len(p) and p[i] != 255:
        if p[i] == 0: i += 1; continue
        if i + 2 > len(p): break
        o[p[i]] = p[i + 2:i + 2 + p[i + 1]]; i += 2 + p[i + 1]
    return ("dhcp", (o.get(12, b""), o.get(60, b""), o.get(55, b""))) if o.get(53, b"") in (b"\x01", b"\x03") else None


def gather(f, mac):
    req, ann, seen, n = collections.Counter(), [], set(), 0
    for ts, fr, lt in u.packets(f):
        s = said(fr, lt, mac)
        if not s: continue
        if s[0] == "dhcp": req[s[1]] += 1; continue
        n += 1; h = hashlib.sha256(fr[14:]).digest()
        if h not in seen and len(ann) < KEEP: seen.add(h); ann.append(fr)
    return dict(dhcp=[[a.hex(), b.hex(), c.hex(), k] for (a, b, c), k in req.most_common()], ann=[a.hex() for a in ann], ann_total=n)


def read(src, cut, out):
    names = [l.split("\t")[0] for l in open(cut).read().splitlines()[1:]]; os.makedirs(out, exist_ok=True); done = 0
    def one(name, f):
        d = gather(f, bytes.fromhex(name.rsplit("_", 1)[1])); json.dump(d, open(os.path.join(out, name + ".json"), "w"))
        print("%-26s DHCP requests %d (different %d), announcement frames %d (kept %d)" % (name.split("_")[0], sum(x[3] for x in d["dhcp"]), len(d["dhcp"]), d["ann_total"], len(d["ann"])), flush=True)
    if os.path.isdir(src):
        for p in sorted(glob.glob(src + "/**/*.pcap*", recursive=True)):
            n = os.path.basename(p).split(".")[0]
            if n in names:
                with open(p, "rb") as f: one(n, f)
                done += 1
    else:
        with zipfile.ZipFile(src) as z:
            for m in sorted(z.namelist()):
                n = os.path.basename(m).split(".")[0]
                if n in names and ".pcap" in m:
                    with z.open(m) as f: one(n, io.BufferedReader(f, 1 << 20))
                    done += 1
    print("devices listed %d, recordings read %d" % (len(names), done)); assert done == len(names), "not every listed device was read"


def judge(exe, sp, name, d):
    """(lower, upper, steady): lower = the most frequent DHCP request alone; upper = with every kept announcement frame before it;
    steady = every different DHCP request gives the same answer to "judged?" as the most frequent one, with the announcements"""
    mac = bytes.fromhex(name.rsplit("_", 1)[1]); rq = [tuple(bytes.fromhex(x) for x in r[:3]) for r in d["dhcp"]] or [(b"", b"", b"")]
    fr = [bytes.fromhex(x) for x in d["ann"]]; lo, up = ask(exe, mac, rq[0]), ask(exe, mac, rq[0], fr)
    return lo, up, all((ask(exe, mac, r, fr)[0] in sp) == (up[0] in sp) for r in rq[1:])


def count(out, src):
    sp = W.read(src)[0]; lo = up = 0; rows = sorted(glob.glob(out + "/*.json")); kinds = collections.Counter()
    with tempfile.TemporaryDirectory() as t:
        exe = build(src, t)
        for p in rows:
            name = os.path.basename(p)[:-5]; d = json.load(open(p)); a, b, steady = judge(exe, sp, name, d); lo += a[0] in sp; up += b[0] in sp; kinds[b[0] or "(none)"] += 1
            print("%-24s DHCP only: %-16s by %-12s %-10s | with its announcements: %-16s by %-12s %-10s%s%s" % (
                name.split("_")[0], a[0] or "(none)", a[1] or "-", "JUDGED" if a[0] in sp else "not judged", b[0] or "(none)", b[1] or "-", "JUDGED" if b[0] in sp else "not judged",
                "" if d["dhcp"] else " | no DHCP request in the recording", "" if steady else " | another of its DHCP requests changes the answer"))
    print("categories with announcements: " + ", ".join("%s %d" % x for x in kinds.most_common()))
    print("RESULT: of %d devices, judged with the DHCP request alone: %d; with every announcement they ever sent: %d" % (len(rows), lo, up))


def selftest():
    src = os.path.join(HERE, "../../../os/kernel/kernel/src"); sp = W.read(src)[0]
    def dhcp(mac, host=b"", vc=b"", prl=b"", mt=1, sport=68):
        o = b"\x35\x01" + bytes([mt]) + b"".join(bytes([c, len(v)]) + v for c, v in ((12, host), (60, vc), (55, prl)) if v) + b"\xff"
        p = bytes([1, 1, 6, 0]) + bytes(232) + b"\x63\x82\x53\x63" + o
        return b"\xff" * 6 + mac + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">H", 28 + len(p)) + bytes(5) + b"\x11" + bytes(10) + struct.pack(">HHHH", sport, 67, 8 + len(p), 0) + p
    def mdns(mac, svc):
        q = b"".join(bytes([len(x)]) + x for x in svc.split(b".")) + b"\0"
        p = struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + q + struct.pack(">HHIH", 12, 1, 120, len(q) + 4) + b"\x03dev" + q
        return b"\x01\x00\x5e\x00\x00\xfb" + mac + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">H", 28 + len(p)) + bytes(5) + b"\x11" + bytes(10) + struct.pack(">HHHH", 5353, 5353, 8 + len(p), 0) + p
    A, B = bytes.fromhex("3c0102030405"), bytes.fromhex("000e58aabbcc")
    assert said(dhcp(A, b"Roku-Ultra", b"", bytes([1, 3, 6])), 1, A) == ("dhcp", (b"Roku-Ultra", b"", bytes([1, 3, 6])))
    assert said(dhcp(A, b"x"), 1, B) is None and said(dhcp(A, b"x", mt=8), 1, A) is None and said(dhcp(A, b"x", sport=4000), 1, A) is None
    assert said(mdns(A, b"_ipp._tcp.local"), 1, A)[0] == "ann" and said(mdns(A, b"_ipp._tcp.local"), 113, A) is None
    pc = io.BytesIO(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 1500000000 + i, 0, len(f), len(f)) + f for i, f in enumerate(
        [dhcp(A, b"Roku-Ultra", prl=bytes([1, 3, 6]))] * 3 + [dhcp(A, b"other")] + [mdns(A, b"_ipp._tcp.local")] * 5 + [dhcp(B, b"not-mine")])))
    d = gather(pc, A); assert [x[3] for x in d["dhcp"]] == [3, 1] and d["ann_total"] == 5 and len(d["ann"]) == 1, d
    with tempfile.TemporaryDirectory() as t:
        exe = build(src, t)
        assert ask(exe, A, (b"Roku-Ultra", b"", bytes([1, 3, 6])))[:2] == ("tv", "hostname"), "the kernel's own self-test case"
        s = ask(exe, B, (b"", b"", b"")); assert s[1] == "pinned-oui" and s[0] not in sp, s
        assert ask(exe, A, (b"", b"MSFT 5.0", bytes([1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252])))[0] == "desktop"
        none = ask(exe, A, (b"", b"", b"")); pr = ask(exe, A, (b"", b"", b""), [mdns(A, b"_ipp._tcp.local")])
        assert none[0] == "" and pr[0] == "printer" and pr[0] in sp, (none, pr)
        assert ask(exe, B, (b"", b"", b""), [mdns(B, b"_ipp._tcp.local")])[0] == s[0], "an entry with its own category is not changed by announcements"
        lo, up, steady = judge(exe, sp, "X_" + A.hex(), dict(dhcp=[["", "", "", 2], [b"Roku-Ultra".hex(), "", "010306", 1]], ann=[]))
        assert lo[0] == "" and up[0] == "" and not steady
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "read": read(A[1], A[2], A[3])
    else: count(A[1], A[2] if len(A) > 2 else os.path.join(HERE, "../../../os/kernel/kernel/src"))
