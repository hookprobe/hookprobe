#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 143: which category does the kernel's own identification give the 27 devices of the UNSW recordings, and are they judged?
Cuts devid.rs, discovery.rs, fpdb.rs, os_guess and the DHCP identity parser (hal dhcpwire.rs) out of the kernel's source, builds them
on this computer, and gives them, in the order of time, what each device said about itself: its DHCP requests and the mDNS and SSDP
frames it sent.

Usage: class_devices.py read <pcaps.zip or dir> <cut.tsv> <out dir>    one pass; keeps only DHCP discovers and requests and the
                                                                        announcement frames the kernel uses, of the listed devices
       class_devices.py count <out dir> [KERNEL_SRC_DIR]               needs rustc on PATH
       class_devices.py --selftest                                     made-up frames only; needs rustc on PATH
The lease is built as the kernel's access point does: at each REQUEST, every field that is not empty replaces the old one.
Not the kernel's: the full IEEE maker list (oui.rs) is left out, it gives a maker's name and never a category; a REQUEST that the
kernel would refuse (an address that is not the device's) counts like an accepted one."""
import collections, glob, hashlib, io, json, os, struct, subprocess, sys, tempfile, zipfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(HERE)]
import class_words as W, unsw_to_d1 as u  # noqa: E402
KEEP = 400                                                                      # different announcement frames kept per device
TV = ("tv", "media")                                                            # devbase::note_class: left out of new place and many places
MAIN = r'''#![allow(dead_code, unused, static_mut_refs)]
mod arch_aarch64 { pub fn _print(_: core::fmt::Arguments) {} pub mod dhcpd { OSGUESS } }
mod oui { pub fn vendor(_: &[u8; 6]) -> &'static str { "" } }
mod wire { #[derive(Clone, Copy)] CLIENTID
CLEAN
IDENTITY }
mod fpdb; mod discovery; mod devid;
use std::io::BufRead;
fn hx(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn main() {
    // "F frame": a frame the device sent (announcements); "D frame": a DHCP frame of the device, kept at a REQUEST as the access
    // point does (dhcpd::note_identity); "C mac": category|source|model|vendor|confidence with the lease as it stands
    let (mut host, mut vend, mut prl) = (Vec::new(), Vec::new(), Vec::new());
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap(); let f: Vec<&str> = l.split(' ').collect();
        match f[0] {
            "F" => discovery::observe(&hx(f[1])),
            "D" => { let id = wire::client_identity(&hx(f[1])); if id.mt == 3 {
                if id.hlen > 0 { host = id.host[..id.hlen as usize].to_vec(); }
                if id.vlen > 0 { vend = id.vendor[..id.vlen as usize].to_vec(); }
                if id.plen > 0 { prl = id.prl[..id.plen as usize].to_vec(); } } }
            _ => { let m = hx(f[1]); let mut mac = [0u8; 6]; mac.copy_from_slice(&m);
                let r = devid::classify(&mac, &host, &vend, &prl);
                println!("{}|{}|{}|{}|{}", r.category, r.source, r.model, r.vendor, r.confidence); }
        }
    }
}
'''


def fn_text(s, head):
    """the text of the item that starts with `head`, by counting braces"""
    i = s.index(head); j = s.index("{", i); d = 0
    for k in range(j, len(s)):
        d += (s[k] == "{") - (s[k] == "}")
        if d == 0: return s[i:k + 1]
    raise ValueError(head)


def build(src, out):
    k = lambda f: open(os.path.join(src, f)).read()
    dh = open(os.path.join(src, "../../arch-aarch64/src/dhcpd.rs")).read(); wi = open(os.path.join(src, "../../hal/src/dhcpwire.rs")).read(); di = k("discovery.rs")
    di = di.replace(fn_text(di, "fn ms() -> u64"), "fn ms() -> u64 { static mut T: u64 = 0; unsafe { T += 1; T } }")
    own = lambda t: t.replace("arch_aarch64::", "crate::arch_aarch64::")      # in the kernel that is another crate, here a small module
    main = MAIN.replace("OSGUESS", fn_text(dh, "pub fn os_guess")).replace("CLIENTID", fn_text(wi, "pub struct ClientId")).replace("CLEAN", fn_text(wi, "pub fn clean")).replace("IDENTITY", fn_text(wi, "pub fn client_identity"))
    for f, t in (("fpdb.rs", k("fpdb.rs")), ("devid.rs", own(k("devid.rs"))), ("discovery.rs", own(di)), ("main.rs", main)):
        open(os.path.join(out, f), "w").write(t)
    r = subprocess.run(["rustc", "--edition", "2021", "-O", "-o", os.path.join(out, "ident"), os.path.join(out, "main.rs")], capture_output=True, text=True)
    if r.returncode: sys.exit("the kernel's identification did not build here:\n" + r.stderr[-3000:])
    return os.path.join(out, "ident")


def run(exe, mac, events):
    """events: ('D' or 'F', frame) in the order of time. -> the answer after each event, and first of all the answer before any.
    A new process each time, so nothing of another device is known."""
    t = "C %s\n" % mac.hex() + "".join("%s %s\nC %s\n" % (k, f.hex(), mac.hex()) for k, f in events)
    o = subprocess.run([exe], input=t, capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(o) == len(events) + 1; return [tuple(x.split("|")) for x in o]


def untag(fr):
    """(the frame without VLAN tags, how many it had)"""
    n = 0
    while fr[12:14] in (b"\x81\x00", b"\x88\xa8") and len(fr) >= 18: fr = fr[:12] + fr[16:]; n += 1
    return fr, n


def said(fr):
    """What a frame (without tags) that the device sent says: ('dhcp', message type, key), ('ann', hash of the UDP payload),
    ('ask',) for an mDNS or SSDP frame the kernel ignores, ('out',) for a first frame of a connection to a public address,
    ('odd',) for a frame that is neither IPv4 nor IPv6 nor ARP, ('short',) for a cut UDP header, or None."""
    et = fr[12:14]
    if et == b"\x08\x00" and len(fr) >= 34: proto, l4, dst = fr[23], 14 + (fr[14] & 15) * 4, fr[30:34]
    elif et == b"\x86\xdd" and len(fr) >= 54: proto, l4, dst = fr[20], 54, None
    else: return None if et in (b"\x08\x06", b"\x08\x00", b"\x86\xdd") else ("odd",)
    if proto == 17:
        if l4 + 8 > len(fr): return ("short",)
        sp, dp = struct.unpack(">HH", fr[l4:l4 + 4]); p = fr[l4 + 8:]
        if 5353 in (sp, dp): return ("ann", hashlib.sha256(b"m" + p).digest()) if len(p) >= 12 and p[2] & 0x80 else ("ask",)
        if 1900 in (sp, dp): return ("ann", hashlib.sha256(b"s" + p).digest()) if p.startswith(b"NOTIFY ") or p.startswith(b"HTTP/1.1 200") else ("ask",)
        if dst and (sp, dp) == (68, 67) and len(p) >= 240 and p[0] == 1 and p[236:240] == b"\x63\x82\x53\x63":
            o, i = {}, 240
            while i + 2 <= len(p) and p[i] != 255:
                if p[i] == 0: i += 1; continue
                o[p[i]] = p[i + 2:i + 2 + p[i + 1]]; i += 2 + p[i + 1]
            mt = o.get(53, b"\0")[:1]
            return ("dhcp", mt[0], b"|".join(o.get(c, b"") for c in (12, 60, 55))) if mt in (b"\x01", b"\x03") else None
    syn = proto == 6 and l4 + 14 <= len(fr) and fr[l4 + 13] & 0x12 == 0x02
    if dst and (syn or proto == 17) and not (dst[0] in (0, 10, 127) or dst[0] >= 224 or (dst[0] == 172 and 16 <= dst[1] <= 31) or dst[:2] in (b"\xc0\xa8", b"\xa9\xfe")): return ("out",)
    return None


GROUPS = {bytes.fromhex(x) for x in ("01005e0000fb", "01005e7ffffa", "01005e0000fc", "3333000000fb", "33330000000c", "333300010003")}   # lanrelay.rs DISCOVERY_MACS
INSIDE = lambda a: a[0] in (10, 127) or (a[0] == 172 and 16 <= a[1] <= 31) or a[:2] == b"\xc0\xa8"                               # behavioral::is_internal


def asks(fr):
    """Does this frame (without tags) make the kernel ask for the device's class? apcore.rs client4: IPv4, a TCP SYN or any UDP, to an
    address that is not inside by behavioral::is_internal (broadcast, link-local and multicast are not inside), from a leased
    address (taken here as: a private one), and not to one of the discovery groups that lanrelay takes out before."""
    if fr[12:14] != b"\x08\x00" or len(fr) < 38 or fr[0:6] in GROUPS: return False
    l4, src, dst = 14 + (fr[14] & 15) * 4, fr[26:30], fr[30:34]
    syn = fr[23] == 6 and l4 + 14 <= len(fr) and fr[l4 + 13] & 0x12 == 0x02
    return (syn or fr[23] == 17) and len(fr) >= l4 + 4 and not INSIDE(dst) and INSIDE(src) and src[0] != 127


def gather(f, mac):
    """the table of one device: DHCP frames as runs of equal ones in the order of time, the kept announcement frames, counts"""
    d = dict(dhcp=[], ann=[], ann_used=0, ann_ignored=0, ann_full=False, first_out=None, first_asked=None, frames=0, tagged=0, odd=0, short=0); seen = set(); last = None
    for ts, fr, lt in u.packets(f):
        if lt != 1 or len(fr) < 14 or fr[6:12] != mac: continue
        fr, n = untag(fr); d["frames"] += 1; d["tagged"] += n > 0; s = said(fr)
        if d["first_asked"] is None and asks(fr): d["first_asked"] = ts
        if not s: continue
        if s[0] == "odd": d["odd"] += 1
        elif s[0] == "short": d["short"] += 1
        elif s[0] == "ask": d["ann_ignored"] += 1
        elif s[0] == "out":
            if d["first_out"] is None: d["first_out"] = ts
        elif s[0] == "dhcp":
            if last == s[1:]: d["dhcp"][-1][1] = ts; d["dhcp"][-1][2] += 1
            else: d["dhcp"].append([ts, ts, 1, s[1], fr.hex()]); last = s[1:]
        else:
            d["ann_used"] += 1
            if s[1] in seen: continue
            if len(d["ann"]) < KEEP: seen.add(s[1]); d["ann"].append([ts, fr.hex()])
            else: d["ann_full"] = True
    return d


def read(src, cut, out):
    names = [l.split("\t")[0] for l in open(cut).read().splitlines()[1:]]; os.makedirs(out, exist_ok=True); done = 0
    def one(name, f):
        d = gather(f, bytes.fromhex(name.rsplit("_", 1)[1])); json.dump(d, open(os.path.join(out, name + ".json"), "w"))
        print("%-24s frames sent %d (with a VLAN tag %d, not IPv4, IPv6 or ARP %d, cut short %d) | DHCP discovers and requests %d in %d runs | announcements used %d, different kept %d%s, ignored by the kernel %d" % (
            name.split("_")[0], d["frames"], d["tagged"], d["odd"], d["short"], sum(x[2] for x in d["dhcp"]), len(d["dhcp"]), d["ann_used"], len(d["ann"]), " (LIMIT REACHED)" if d["ann_full"] else "", d["ann_ignored"]), flush=True)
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
    """(DHCP only, after everything, judged at any moment, how the DHCP-only lease was chosen, at the moment the kernel asks, how).
    At the moment the kernel asks: the REQUESTs and the kept announcements up to the first frame that makes the kernel ask (`asks`);
    announcements count, because discovery::observe runs before that.
    DHCP only: the lease from the REQUESTs before the device's first connection to a public address, no announcements; if the
    recording has none before it, from the first REQUEST in the recording."""
    mac = bytes.fromhex(name.rsplit("_", 1)[1]); rq = [(r[0], bytes.fromhex(r[4])) for r in d["dhcp"] if r[3] == 3]; fo = d["first_out"]
    early = [f for t, f in rq if fo is not None and t <= fo]
    how = "requests before its first connection" if early else "first request in the recording" if rq else "no request in the recording"
    lo = run(exe, mac, [("D", f) for f in (early or [f for _, f in rq[:1]])])[-1]
    ev = sorted([(t, 0, "D", f) for t, f in rq] + [(t, 1, "F", bytes.fromhex(x)) for t, x in d["ann"]])
    al = run(exe, mac, [(k, f) for _, _, k, f in ev])
    fa = d["first_asked"]; pre = [(k, f) for t, _, k, f in ev if fa is not None and t <= fa]
    how2 = "no such frame in the recording" if fa is None else "with a request before it" if any(k == "D" for k, _ in pre) else "no request before it: the recording's beginning, not the device's first day"
    return lo, al[-1], any(a[0] in sp for a in al), how, run(exe, mac, pre)[-1], how2


def count(out, src):
    g = lambda *a: subprocess.run(["git", "-C", src] + list(a), capture_output=True, text=True).stdout.strip()
    print("kernel source: commit %s%s" % (g("rev-parse", "HEAD") or "unknown", ", with changes not committed in these files" if g("status", "--porcelain", "--", ".", "../../hal/src/dhcpwire.rs", "../../arch-aarch64/src/dhcpd.rs") else ""))
    sp = W.read(src)[0]; n = collections.Counter(); rows = sorted(glob.glob(out + "/*.json")); kinds = collections.Counter(); J = lambda c: "JUDGED" if c in sp else "not judged"
    with tempfile.TemporaryDirectory() as t:
        exe = build(src, t)
        for p in rows:
            name = os.path.basename(p)[:-5]; d = json.load(open(p)); a, b, ever, how, k, how2 = judge(exe, sp, name, d); kinds[b[0] or "(none)"] += 1
            n["ask"] += k[0] in sp; n["asknoreq"] += not how2.startswith("with"); n["lo"] += a[0] in sp; n["up"] += b[0] in sp; n["ever"] += ever; n["tv"] += b[0] in TV; n["full"] += d["ann_full"]
            nothing = not d["dhcp"] and not d["ann"]
            print("%-24s WHEN THE KERNEL ASKS (%s): %-16s by %-11s %-10s | DHCP only (%s): %-16s by %-11s %-10s | after everything it said: %-16s by %-11s %-10s | at any moment: %s%s%s%s" % (
                name.split("_")[0], how2, k[0] or "(none)", k[1] or "-", J(k[0]), how, a[0] or "(none)", a[1] or "-", J(a[0]), b[0] or "(none)", b[1] or "-", J(b[0]), "JUDGED" if ever else "never",
                " | a television: judged by rule 128 and missing names only" if b[0] in TV else "", " | NOTHING SEEN: no DHCP frame and no announcement" if nothing else "",
                " | announcement limit reached" if d["ann_full"] else ""))
    print("categories after everything: " + ", ".join("%s %d" % x for x in kinds.most_common()))
    print("RESULT: of %d devices, start as single-purpose at the moment the kernel asks: %d (without a request before that moment: %d); with the DHCP requests alone: %d; after everything they said: %d (televisions among them: %d); at any moment: %d; announcement limit reached: %d"
          % (len(rows), n["ask"], n["asknoreq"], n["lo"], n["up"], n["tv"], n["ever"], n["full"]))


def selftest():
    src = os.path.join(HERE, "../../../os/kernel/kernel/src"); sp = W.read(src)[0]
    def ip4(mac, dst, sp_, dp, p, ident=0, dmac=b"\xff" * 6, proto=17, tag=False, src=(192, 168, 1, 50)):
        l4 = struct.pack(">HHHH", sp_, dp, 8 + len(p), 0) + p if proto == 17 else struct.pack(">HHIIBBHHH", sp_, dp, 1, 0, 0x50, p[0], 64240, 0, 0)
        return dmac + mac + (b"\x81\x00\x00\x05" if tag else b"") + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">HH", 20 + len(l4), ident) + bytes(3) + bytes([proto]) + bytes(2) + bytes(src) + bytes(dst) + l4
    def dhcp(mac, host=b"", vc=b"", prl=b"", mt=3, sport=68, tag=False):
        o = b"\x35\x01" + bytes([mt]) + b"".join(bytes([c, len(v)]) + v for c, v in ((12, host), (60, vc), (55, prl)) if v) + b"\xff"
        return ip4(mac, [255] * 4, sport, 67, bytes([1, 1, 6, 0]) + bytes(232) + b"\x63\x82\x53\x63" + o, tag=tag, src=(0, 0, 0, 0))
    def mdns(mac, svc, ident=0, answer=True):
        q = b"".join(bytes([len(x)]) + x for x in svc.split(b".")) + b"\0"
        p = (struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + q + struct.pack(">HHIH", 12, 1, 120, len(q) + 4) + b"\x03dev" + q) if answer else struct.pack(">6H", 0, 0, 1, 0, 0, 0) + q + struct.pack(">HH", 12, 1)
        return ip4(mac, [224, 0, 0, 251], 5353, 5353, p, ident, dmac=bytes.fromhex("01005e0000fb"))
    def pcap(frames): return io.BytesIO(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 1500000000 + i, 0, len(f), len(f)) + f for i, f in enumerate(frames)))
    A, B = bytes.fromhex("3c0102030405"), bytes.fromhex("000e58aabbcc"); roku = dhcp(A, b"Roku-Ultra", prl=bytes([1, 3, 6]))
    assert said(roku)[:2] == ("dhcp", 3) and said(dhcp(A, b"x", mt=8)) is None and said(dhcp(A, b"x", sport=4000)) is None and said(dhcp(A, b"x", mt=1))[1] == 1
    assert untag(dhcp(A, b"Roku-Ultra", prl=bytes([1, 3, 6]), tag=True)) == (roku, 1) and untag(roku) == (roku, 0)
    assert said(mdns(A, b"_ipp._tcp.local"))[0] == "ann" and said(mdns(A, b"_ipp._tcp.local", answer=False)) == ("ask",)
    assert said(mdns(A, b"_ipp._tcp.local", 1)) == said(mdns(A, b"_ipp._tcp.local", 2)), "the IP header's number does not make a frame different"
    assert said(ip4(A, [239, 255, 255, 250], 1900, 1900, b"M-SEARCH * HTTP/1.1\r\n")) == ("ask",) and said(ip4(A, [239, 255, 255, 250], 1900, 1900, b"NOTIFY * HTTP/1.1\r\n"))[0] == "ann"
    assert said(ip4(A, [93, 184, 216, 34], 40000, 443, b"\x02", proto=6)) == ("out",) and said(ip4(A, [93, 184, 216, 34], 40000, 443, b"\x12", proto=6)) is None
    assert said(ip4(A, [192, 168, 1, 1], 40000, 53, b"x")) is None and said(ip4(A, [8, 8, 8, 8], 40000, 53, b"x")) == ("out",) and said(A + A + b"\x88\x8e" + bytes(40)) == ("odd",)
    # 500 questions and 500 repeats of one announcement must not fill the table before the printer's announcement
    d = gather(pcap([roku] * 3 + [dhcp(B, b"not-mine")] + [mdns(A, b"_http._tcp.local", i, False) for i in range(500)] + [mdns(A, b"_device-info._tcp.local", i) for i in range(500)] + [mdns(A, b"_ipp._tcp.local")]), A)
    assert [x[2] for x in d["dhcp"]] == [3] and (d["ann_used"], len(d["ann"]), d["ann_ignored"], d["ann_full"], d["frames"]) == (501, 2, 500, False, 1004), d
    d2 = gather(pcap([mdns(A, b"_s%d._tcp.local" % i) for i in range(KEEP + 5)]), A); assert d2["ann_full"] and len(d2["ann"]) == KEEP
    tg = gather(pcap([dhcp(A, b"Roku-Ultra", prl=bytes([1, 3, 6]), tag=True), A + A + b"\x88\x8e" + bytes(40)]), A); assert (tg["tagged"], tg["odd"], len(tg["dhcp"])) == (1, 1, 1)
    with tempfile.TemporaryDirectory() as t:
        exe = build(src, t); ans = lambda mac, ev: run(exe, mac, ev)
        assert ans(A, [("D", roku)])[-1][:2] == ("tv", "hostname"), "the kernel's own self-test case"
        assert ans(A, [("D", dhcp(A, b"Roku-Ultra", prl=bytes([1, 3, 6]), mt=1))])[-1][0] == "", "a DISCOVER is not kept, only a REQUEST"
        s = ans(B, [])[-1]; assert s[1] == "pinned-oui" and s[0] not in sp, s
        assert ans(A, [("D", dhcp(A, b"", b"MSFT 5.0", bytes([1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252])))])[-1][0] == "desktop"
        # the lease: a later request without a host name keeps the old one; odd bytes are cleaned out by the kernel's parser
        assert ans(A, [("D", roku), ("D", dhcp(A, b"", prl=bytes([1, 3, 6, 15])))])[-1][:2] == ("tv", "hostname")
        assert ans(A, [("D", dhcp(A, b"Ro\x00ku-\x07Ultra", prl=bytes([1, 3, 6])))])[-1][:2] == ("tv", "hostname")
        a = ans(A, [("F", mdns(A, b"_ipp._tcp.local"))]); assert (a[0][0], a[1][0]) == ("", "printer")
        assert ans(B, [("F", mdns(B, b"_ipp._tcp.local"))])[-1][0] == s[0], "an entry with its own category is not changed by announcements"
        # more announcements can take a category away: a speaker that also announces a workstation
        a = ans(A, [("F", mdns(A, b"_raop._tcp.local")), ("F", mdns(A, b"_workstation._tcp.local"))]); assert a[1][0] == "speaker" and a[2][0] not in sp, a
        dd = gather(pcap([mdns(A, b"_raop._tcp.local"), mdns(A, b"_workstation._tcp.local")]), A); lo, up, ever, how, k, how2 = judge(exe, sp, "X_" + A.hex(), dd)
        assert lo[0] == "" and up[0] not in sp and ever and how == "no request in the recording" and k[0] == "" and how2 == "no such frame in the recording"
        # DHCP only: the requests before the first connection; a later request does not count for it
        dd = gather(pcap([dhcp(A, b"plain"), ip4(A, [93, 184, 216, 34], 40000, 443, b"\x02", proto=6), roku]), A); lo, up, ever, how, k, how2 = judge(exe, sp, "X_" + A.hex(), dd)
        assert lo[0] == "" and up[0] == "tv" and ever and how == "requests before its first connection" and k[0] == "" and how2 == "with a request before it", (lo, up, how, k, how2)
        # the kernel asks earlier than the first public connection: a broadcast from the leased address; an announcement before it counts
        bc = ip4(A, [255, 255, 255, 255], 5000, 5000, b"hello"); out = ip4(A, [93, 184, 216, 34], 40000, 443, b"\x02", proto=6)
        dd = gather(pcap([mdns(A, b"_ipp._tcp.local"), bc, roku, out]), A); lo, up, ever, how, k, how2 = judge(exe, sp, "X_" + A.hex(), dd)
        assert dd["first_asked"] < dd["first_out"] and k[0] == "printer" and how2.startswith("no request before it") and lo[0] == "tv" and up[0] == "tv", (k, how2, lo, up)
        assert asks(bc) and asks(out) and asks(ip4(A, [169, 254, 1, 1], 1, 2, b"x")) and not asks(ip4(A, [192, 168, 1, 1], 1, 53, b"x")) and not asks(mdns(A, b"_ipp._tcp.local"))
        assert asks(ip4(A, [224, 0, 0, 1], 1, 2, b"x", dmac=bytes.fromhex("01005e000001"))) and not asks(ip4(A, [93, 184, 216, 34], 40000, 443, b"\x12", proto=6))
        z = bytearray(dhcp(A, b"x")); assert z[26:30] == bytes(4) and not asks(bytes(z)), "a frame from 0.0.0.0 has no lease"
        dd = gather(pcap([ip4(A, [93, 184, 216, 34], 40000, 443, b"\x02", proto=6), roku]), A); assert judge(exe, sp, "X_" + A.hex(), dd)[3] == "first request in the recording"
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "read": read(A[1], A[2], A[3])
    else: count(A[1], A[2] if len(A) > 2 else os.path.join(HERE, "../../../os/kernel/kernel/src"))
