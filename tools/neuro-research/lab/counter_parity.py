#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Do the kernel's bench counters count what the studies counted? Cuts the pure parts out of the kernel's own source, builds them as
small programs on this computer, and runs made-up traffic through them and through the studies' code.

  counter_parity.py [KERNEL_SRC_DIR]     default: os/kernel/kernel/src of this checkout. Needs rustc on PATH. Exit 1 on a difference.

Compared: missing names (doc 123): the registered domain and the three windows of devcounts.rs against lab/failed_names.py;
new place (doc 122): Model of newplace.rs against the study's model bench/newplace/newplace.rs.
Not compared, and why: many places (doc 124), where the kernel counts places that answered and the study counted places the device
sent 500 bytes to, on purpose (doc 137); the Wi-Fi counts (doc 120), which have no limit; and everything before the counters:
which frames reach them, address translation, IPv6, the device's class. Reads no recording."""
import os, random, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(HERE)]
import failed_names as F, unsw_to_d1 as u  # noqa: E402
H_MAIN = r'''use std::io::BufRead;
fn key(s: &str) -> u64 { let mut h: u64 = 0xcbf29ce484222325; for b in s.bytes() { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); } h | 1 }
fn main() {
    // lines: "R name" -> registered domain; "N" -> new device; "E t domain" -> readings of the three windows
    const NX: [(u64, usize); 3] = [(600, 20), (3600, 20), (86400, 26)];
    let mut w: [Win<26>; 3] = [Win::NEW; 3];
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap(); let f: Vec<&str> = l.split(' ').collect();
        match f[0] {
            "R" => println!("{}", std::str::from_utf8(registered(f[1].as_bytes())).unwrap()),
            "N" => w = [Win::NEW; 3],
            _ => { let t: u64 = f[1].parse().unwrap(); let r: Vec<String> = w.iter_mut().zip(&NX).map(|(x, &(span, _))| x.add(t, span, key(f[2])).to_string()).collect(); println!("{}", r.join(" ")); }
        }
    }
}
'''
NP_MAIN = r'''// the same random stream of answers and sends through the kernel's Model and through the study's model
struct R(u64);
impl R { fn n(&mut self, m: u64) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 % m } }
fn main() {
    let (mut sends, mut reports, mut diff, mut homes) = (0u64, 0u64, 0u64, 0u64);
    for seed in 1..=300u64 {
        let mut r = R(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
        let mut a: Box<k::Model> = Box::new(k::Model::new()); let mut b = m::Model::new(m::BENCH);
        let (devs, addrs, names) = (1 + r.n(6), 5 + r.n(400), 3 + r.n(200)); let mut t: u32 = 10;
        for _ in 0..(200 + r.n(4000)) {
            t += [0u32, 0, 1, 1, 3, 20, 200, 1500][r.n(8) as usize];
            let dev = 1 + r.n(devs); let ad = r.n(addrs); let addr = (ad + 1) | 1 << 40; let net = (ad / 4 + 1) | 1 << 62;
            match r.n(10) {
                0 | 1 | 2 => { let name = (ad % names + 1) | 1 << 63; a.answer(t, dev, addr, name, b"x.example"); b.answer(t, dev, addr, name); }
                9 if r.n(400) == 0 => { a.restart(); b.restart(); }
                _ => {
                    let bytes = [60u64, 1500, 40_000, 300_000, 900_000][r.n(5) as usize];
                    let (x, y) = (a.sent(t, dev, addr, net, bytes), b.sent(t, dev, addr, net, bytes));
                    sends += 1; if x.is_some() { reports += 1 } if x != y { diff += 1; if diff <= 3 { println!("differ at seed {} t {}: kernel {:?} study {:?}", seed, t, x, y) } }
                }
            }
        }
        homes += 1;
    }
    println!("made-up homes: {}, sends compared: {}, reports by the kernel's code: {}, different answers: {}", homes, sends, reports, diff);
}
'''


def cut(text, a, b): i = text.index(a); return text[i:text.index(b, i)]


def build(src, d, name):
    open(os.path.join(d, name + ".rs"), "w").write(src)
    r = subprocess.run(["rustc", "--edition", "2021", "-O", "-A", "warnings", "-o", os.path.join(d, name), os.path.join(d, name + ".rs")], capture_output=True, text=True)
    if r.returncode: sys.exit("the kernel's lines no longer build alone (%s): %s" % (name, r.stderr[-600:]))
    return os.path.join(d, name)


def names_and_windows(exe, seed):
    """-> (compared, different)"""
    r = random.Random(seed); lab = lambda: "".join(r.choice("abcdefghij0123456789-") for _ in range(r.choice((1, 2, 3, 3, 4, 5, 9))))
    names = [".".join(lab() for _ in range(r.randint(2, 6))) for _ in range(20000)] + ["a.abc.com", "x.co.uk", "www.bbc.co.uk", "a.b", "a.b.c", "one.two.three.four"]
    lines = ["R " + n for n in names]; want = [u.registered_domain(n) for n in names]
    # event streams: per device a sorted list of (t, domain); bursts and slow drips, up to 40 domains
    W = (600, 3600, 86400); streams = []
    for d in range(600):
        t, ev = r.randint(0, 10**6), []
        for _ in range(r.randint(1, 120)):
            t += r.choice((0, 1, 1, 5, 5, 30, 30, 59, 60, 120, 599, 600, 601, 3599, 3600, 3601, 86400)); ev.append((t, "d%d.example" % r.randint(0, 200)))
        streams.append(ev); lines.append("N"); lines += ["E %d %s" % e for e in ev]
    for ev in streams:
        cur = {w: None for w in W}
        for t, dom in ev:
            row = []
            for w in W:
                if cur[w] is None or t - cur[w][0] >= w: cur[w] = (t, set())
                cur[w][1].add(dom); row.append(str(min(26, len(cur[w][1]))))
            want.append(" ".join(row))
    got = subprocess.run([exe], input="\n".join(lines) + "\n", capture_output=True, text=True).stdout.split("\n")[:-1]
    exp = [x for x in want]; got = [g for g in got]
    assert len(got) == len(exp), (len(got), len(exp))
    bad = [(i, g, e) for i, (g, e) in enumerate(zip(got, exp)) if g != e]
    print("registered domains compared: %d, readings compared: %d, different: %d" % (len(names), len(exp) - len(names), len(bad)))
    for i, g, e in bad[:5]: print("  ", lines[i] if i < len(names) else "event", "kernel:", g, "study:", e)
    # alerts: the study's alerts() against first crossings of the kernel readings
    lim = {600: 20, 3600: 20, 86400: 26}; n_al = n_k = 0; i = len(names)
    for ev in streams:
        A = F.alerts(ev, lim); n_al += len(A); said = {}; ks = []
        cur = {w: None for w in W}
        for (t, dom), g in zip(ev, got[i:i + len(ev)]):
            for w, x in zip(W, g.split()):
                if cur[w] is None or t - cur[w] >= w: cur[w] = t; said[w] = False
                if int(x) >= lim[w] and not said[w]: said[w] = True; ks.append((t, w))
        i += len(ev); n_k += len(ks)
        assert sorted(ks) == A, (sorted(ks)[:3], A[:3])
    print("alerts by the study's rule: %d; by the kernel's readings, before its once-an-hour limit: %d; same times and windows" % (n_al, n_k))

    return len(exp), len(bad)


if __name__ == "__main__":
    k = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../os/kernel/kernel/src")
    dc, npk = open(os.path.join(k, "devcounts.rs")).read(), open(os.path.join(k, "newplace.rs")).read()
    model = open(os.path.join(HERE, "../bench/newplace/newplace.rs")).read(); bad = 0
    with tempfile.TemporaryDirectory() as d:
        win = cut(dc, "/// Different keys within a window", "#[derive(Clone, Copy)]\nstruct Dev"); reg = cut(dc, "pub fn registered", "\n}\n") + "\n}\n"
        exe = build(win + reg + H_MAIN, d, "h")
        for seed in (7, 11, 23): bad += names_and_windows(exe, seed)[1]
        np_exe = build("mod k {\n" + cut(npk, "pub const DEVS", "// ---- the keys") + "}\nmod m {\n" + cut(model, "pub const DEVS", "\nconst D: u32") + "\n}\n" + NP_MAIN, d, "np")
        o = subprocess.run([np_exe], capture_output=True, text=True).stdout; print(o, end=""); bad += 0 if o.strip().endswith("different answers: 0") else 1
    print("SAME" if not bad else "DIFFERENT"); sys.exit(1 if bad else 0)
