#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Compiles the list reader and the decision out of the kernel's shield.rs, unchanged, and asks it.

  shield_check.py SHIELD.rs BLOCK.TXT ALLOW.TXT|- < names     one line a name: name TAB verdict TAB category (network level)
The last line on stderr is what Shield loaded: names, lines skipped, names that did not fit.
"""
import os, re, subprocess, sys, tempfile


def item(src, start):
    i = src.index("\n" + start) + 1
    j = i
    if start.startswith(("const", "static", "pub const")):
        d = 0
        while True:                                                                     # to the `;` outside of brackets
            d += (src[j] in "[{(") - (src[j] in "]})")
            if src[j] == ";" and d == 0: return src[i:j + 1]
            j += 1
    e = src.index("\n}", i)
    return src[i:e + 2]


ITEMS = ["pub const BLOCK_CAP", "pub const ALLOW_CAP", "static mut BLOCK:", "static mut BLEN", "static mut ALLOW:", "static mut ALEN", "pub struct Policy", "const POLICY_DEFAULT",
         "pub const CAT_MALWARE", "pub const CAT_PHISHING", "pub const CAT_GENERAL", "pub const CAT_ADS", "pub const CAT_TRACKERS", "pub const CAT_ADULT", "pub const CAT_NONE", "pub fn cat_name", "fn cat_from",
         "pub enum Level", "impl Level", "pub fn cat_malicious", "pub fn category_of", "fn block_cat", "static mut POLICY", "fn fnv", "fn block_table", "fn allow_table", "pub fn policy", "fn parse_line", "fn trim",
         "fn valid_domain", "fn directive", "struct Builder", "impl Builder", "fn sort_dedup", "fn seal_tables", "fn reset_tables", "pub fn load_text", "const FLOOR", "const RELAY", "const DOH", "fn suffix_in",
         "pub enum Verdict", "fn at_level", "fn classify"]
MAIN = r'''
mod actions { pub fn shield_allowed(_: u64) -> bool { false } }                          // no owner exceptions in this check
fn main() {
    use std::io::{BufRead, Write};
    let a: Vec<String> = std::env::args().collect();
    let b = std::fs::read(&a[1]).unwrap();
    let al = if a[2] == "-" { Vec::new() } else { std::fs::read(&a[2]).unwrap() };
    let (sk, tr) = load_text(&b, &al);
    let o = std::io::stdout();
    let mut o = std::io::BufWriter::new(o.lock());
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap().to_ascii_lowercase();
        let (v, c) = classify(l.as_bytes());
        writeln!(o, "{}\t{:?}\t{}", l, at_level(v, c, policy().level, policy().strict_adult), cat_name(c)).unwrap();
    }
    eprintln!("names {} skipped {} did not fit {}", block_table().len(), sk, tr);
}
'''


def program(shield, out):
    src = open(shield).read()
    parts = []
    for n in ITEMS:
        t = item(src, n)
        i = src.index("\n" + n)
        parts.append(("#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]\n#[repr(u8)]\n" if " enum " in n else "#[derive(Clone, Copy, Debug)]\n" if n == "pub struct Policy" else "") + t)
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "m.rs")
        open(p, "w").write("#![allow(warnings)]\n" + "\n".join(parts) + MAIN)
        r = subprocess.run(["rustc", "--edition", "2021", "-O", "-o", out, p], capture_output=True, text=True)
        if r.returncode: sys.exit(r.stderr[-3000:])


if __name__ == "__main__":
    if len(sys.argv) != 4: sys.exit(__doc__)
    with tempfile.TemporaryDirectory() as t:
        exe = os.path.join(t, "shield")
        program(sys.argv[1], exe)
        sys.exit(subprocess.run([exe, sys.argv[2], sys.argv[3]]).returncode)
