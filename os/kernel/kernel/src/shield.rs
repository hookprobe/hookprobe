// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Shield v2 — DNS protection on the heqk AP (ADR 0052; dnsXai model, its bugs not repeated).
//!
//! Pure, `no_std`, allocation-free. Every client DNS query the AP forwards passes `on_client_frame`; every
//! DNS reply on its way back to a client passes `on_reply_frame` (CNAME cloaking). IPv6 has the twins `on_client_frame6` /
//! `on_reply_frame6`; both families share one decision (`decide_seg`, `reply_blocked`). Lists come from the boot
//! partition (BLOCK.TXT / ALLOW.TXT, operator-signed). Decisions, in order (ADR 0052 D4):
//!   1. SYSTEM floor (captive/connectivity checks, NTP, OCSP) — always allowed, cannot be removed;
//!   2. encrypted-DNS / bypass controls (DDR, Firefox canary, iCloud Private Relay, DoH hostnames);
//!   3. the LONGEST matching rule between ALLOW and BLOCK (ties -> allow);
//!   4. otherwise allowed.
//!
//! Blocked names get NXDOMAIN for every QTYPE (+ Extended DNS Error 15 "Blocked" when the query used
//! EDNS), no SOA (nothing negatively cached). No ML/keyword rule ever blocks.

#[cfg(feature = "netsvc")]
use crate::mcstate::JsonBuf;
#[cfg(feature = "netsvc")]
use core::fmt::Write;
use hal::BlockDev;

// ---------------------------------------------------------------------------------------------------
// Lists

pub const BLOCK_CAP: usize = 262_144;
pub const ALLOW_CAP: usize = 16_384;
pub const MAX_FILE: u64 = 16 << 20;

static mut BLOCK: [u64; BLOCK_CAP] = [0; BLOCK_CAP];
static mut BLEN: usize = 0;
static mut ALLOW: [u64; ALLOW_CAP] = [0; ALLOW_CAP];
static mut ALEN: usize = 0;

/// Operator policy (directives `#! key=value` inside the signed BLOCK.TXT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// true = DoT (TCP/853) refused and known DoH hostnames answered NXDOMAIN (default).
    pub encrypted_dns_block: bool,
    /// true = iCloud Private Relay hostnames answered NXDOMAIN; false = answered normally and reported (default).
    pub private_relay_block: bool,
    /// ADR 0057: the network-default protection level (`#! level=`), balanced unless the list says otherwise.
    pub level: Level,
    /// ADR 0057: `#! strict_adult=block` — the strict level also blocks the `adult` category.
    pub strict_adult: bool,
}
const POLICY_DEFAULT: Policy = Policy { encrypted_dns_block: true, private_relay_block: false, level: Level::Balanced, strict_adult: false };

// ---- ADR 0057 categories + levels --------------------------------------------------------------------
// Every BLOCK entry is `(fnv(name) & !7) | category`: the 3-bit category rides in the low bits of the sorted
// hash, so the table stays one u64 per name. Categories come only from the signed list (`#! category=`).
pub const CAT_MALWARE: u8 = 0;
pub const CAT_PHISHING: u8 = 1;
pub const CAT_GENERAL: u8 = 2;
pub const CAT_ADS: u8 = 3;
pub const CAT_TRACKERS: u8 = 4;
pub const CAT_ADULT: u8 = 5;
pub const CAT_NONE: u8 = 0xff;
pub fn cat_name(c: u8) -> &'static str {
    match c {
        CAT_MALWARE => "malware",
        CAT_PHISHING => "phishing",
        CAT_GENERAL => "general",
        CAT_ADS => "ads",
        CAT_TRACKERS => "trackers",
        CAT_ADULT => "adult",
        _ => "none",
    }
}
fn cat_from(v: &[u8]) -> Option<u8> {
    Some(match v {
        b"malware" | b"c2" => CAT_MALWARE,
        b"phishing" => CAT_PHISHING,
        b"general" => CAT_GENERAL,
        b"ads" => CAT_ADS,
        b"trackers" => CAT_TRACKERS,
        b"adult" => CAT_ADULT,
        _ => return None,
    })
}

/// A protection level — a fixed, published table of which categories it blocks (ADR 0057 D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Relaxed = 0,
    Balanced = 1,
    Strict = 2,
}
impl Level {
    pub fn name(self) -> &'static str {
        ["relaxed", "balanced", "strict"][self as usize]
    }
    fn from(v: &[u8]) -> Option<Level> {
        match v {
            b"relaxed" => Some(Level::Relaxed),
            b"balanced" | b"standard" => Some(Level::Balanced),
            b"strict" => Some(Level::Strict),
            _ => None,
        }
    }
    /// D2: malware / phishing always; general / ads / trackers from balanced; adult only strict AND opted in.
    pub fn blocks(self, cat: u8, strict_adult: bool) -> bool {
        match cat {
            CAT_MALWARE | CAT_PHISHING => true,
            CAT_ADULT => self == Level::Strict && strict_adult,
            _ => self >= Level::Balanced,
        }
    }
}
/// Malware / phishing: confirmed-malicious classes no level, `off` profile or owner allow relaxes (D4).
pub fn cat_malicious(c: u8) -> bool {
    c == CAT_MALWARE || c == CAT_PHISHING
}
/// The category of the longest BLOCK match for `name` (CAT_NONE when not listed). Allow rules are ignored.
pub fn category_of(name: &[u8]) -> u8 {
    let name = name.strip_suffix(b".").unwrap_or(name);
    let bt = block_table();
    let mut start = 0usize;
    loop {
        let suf = &name[start..];
        if !suf.contains(&b'.') {
            #[cfg(feature = "listkey")] return listkey::category_of(name); #[cfg(not(feature = "listkey"))] return CAT_NONE;
        }
        if let Some(c) = block_cat(bt, fnv(suf)) {
            return c;
        }
        match suf.iter().position(|&c| c == b'.') {
            Some(p) => start += p + 1,
            None => { #[cfg(feature = "listkey")] return listkey::category_of(name); #[cfg(not(feature = "listkey"))] return CAT_NONE; }
        }
    }
}
/// The (most severe) category stored for hash `h`, if listed.
fn block_cat(bt: &[u64], h: u64) -> Option<u8> {
    let key = h & !7;
    let i = bt.partition_point(|&e| e < key);
    (i < bt.len() && bt[i] & !7 == key).then(|| (bt[i] & 7) as u8)
}
static mut POLICY: Policy = POLICY_DEFAULT;

/// What the boot loader found (shown in /api/dns and the boot line).
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadInfo {
    pub block_file: u8, // 0 none, 1 loaded, 2 refused
    pub allow_file: u8,
    pub signed: bool,
    pub generation: u64,
    pub refused: Option<LoadErr>,
    pub skipped_lines: u32,
    pub truncated: u32,
}
static mut INFO: LoadInfo = LoadInfo { block_file: 0, allow_file: 0, signed: false, generation: 0, refused: None, skipped_lines: 0, truncated: 0 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadErr {
    SigMissing,
    SigMalformed,
    DigestMismatch,
    BadSignature,
    TooBig,
    Io,
}

fn fnv(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in name {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn block_table() -> &'static [u64] {
    unsafe { &(&*core::ptr::addr_of!(BLOCK))[..BLEN] }
}
fn allow_table() -> &'static [u64] {
    unsafe { &(&*core::ptr::addr_of!(ALLOW))[..ALEN] }
}
pub fn block_len() -> usize {
    unsafe { BLEN }
}
pub fn allow_len() -> usize {
    unsafe { ALEN }
}
pub fn policy() -> Policy {
    unsafe { POLICY }
}
pub fn info() -> LoadInfo {
    unsafe { INFO }
}

/// One list line → (domain, is_allow). Formats: bare, hosts (`0.0.0.0 d`), adblock `||d^`, `@@||d^`, `*.d`.
/// Returns Err(()) for a line that is not blank/comment but cannot be used (counted as skipped).
fn parse_line(line: &[u8]) -> Result<Option<(&[u8], bool)>, ()> {
    let line = trim(line);
    if line.is_empty() || line[0] == b'#' || line[0] == b'!' || line[0] == b'[' {
        return Ok(None);
    }
    let (mut body, mut allow) = (line, false);
    if let Some(r) = body.strip_prefix(b"@@") {
        body = r;
        allow = true;
    }
    if let Some(r) = body.strip_prefix(b"||") {
        // adblock: ||domain^  (any $options -> skipped: a network-filter option we do not implement)
        let end = r.iter().position(|&c| c == b'^').ok_or(())?;
        if r.get(end + 1..).is_some_and(|t| !trim(t).is_empty()) {
            return Err(());
        }
        return valid_domain(&r[..end]).map(|d| Some((d, allow))).ok_or(());
    }
    if allow {
        return Err(()); // `@@` without `||`
    }
    // strip a trailing comment
    if let Some(p) = body.iter().position(|&c| c == b'#') {
        body = trim(&body[..p]);
    }
    let mut toks = body.split(|c| c.is_ascii_whitespace()).filter(|t| !t.is_empty());
    let first = toks.next().ok_or(())?;
    let dom = if matches!(first, b"0.0.0.0" | b"127.0.0.1" | b"::" | b"::1" | b"0:0:0:0:0:0:0:0") {
        let d = toks.next().ok_or(())?;
        if matches!(d, b"localhost" | b"localhost.localdomain" | b"local" | b"broadcasthost" | b"ip6-localhost" | b"ip6-loopback" | b"0.0.0.0") {
            return Ok(None);
        }
        d
    } else {
        if toks.next().is_some() {
            return Err(());
        }
        first
    };
    let dom = dom.strip_prefix(b"*.").unwrap_or(dom);
    valid_domain(dom).map(|d| Some((d, false))).ok_or(())
}

fn trim(s: &[u8]) -> &[u8] {
    let a = s.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(s.len());
    let b = s.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(a, |p| p + 1);
    &s[a..b]
}

/// A usable domain: ≥ 2 labels, LDH(+underscore), not an IP literal, ≤ 253.
fn valid_domain(d: &[u8]) -> Option<&[u8]> {
    let d = d.strip_suffix(b".").unwrap_or(d);
    if d.len() < 3 || d.len() > 253 || !d.contains(&b'.') || d.starts_with(b".") || d.ends_with(b".") || d.windows(2).any(|w| w == b"..") {
        return None;
    }
    if !d.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_') {
        return None;
    }
    if d.iter().all(|&c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    Some(d)
}

/// Directive `#! key=value` → policy (and the current section category for the lines that follow).
fn directive(line: &[u8], p: &mut Policy, cat: &mut u8) {
    let Some(rest) = trim(line).strip_prefix(b"#!") else { return };
    let rest = trim(rest);
    let Some(eq) = rest.iter().position(|&c| c == b'=') else { return };
    let (k, v) = (trim(&rest[..eq]), trim(&rest[eq + 1..]));
    match k {
        b"encrypted_dns" => p.encrypted_dns_block = v != b"allow",
        b"private_relay" => p.private_relay_block = v == b"block",
        // ADR 0057: an unknown category name falls back to `general` (never silently to a weaker class)
        b"category" => *cat = cat_from(v).unwrap_or(CAT_GENERAL),
        b"level" => {
            if let Some(l) = Level::from(v) {
                p.level = l
            }
        }
        b"strict_adult" => p.strict_adult = v == b"block",
        _ => {}
    }
}

/// Streams list text (any chunking) into the tables. `allow_only` = ALLOW.TXT (every entry is an allow).
struct Builder {
    line: [u8; 300],
    ll: usize,
    overlong: bool,
    allow_only: bool,
    skipped: u32,
    truncated: u32,
    policy: Policy,
    cat: u8,
}

impl Builder {
    fn new(allow_only: bool, policy: Policy) -> Self {
        Builder { line: [0; 300], ll: 0, overlong: false, allow_only, skipped: 0, truncated: 0, policy, cat: CAT_GENERAL }
    }
    fn end_line(&mut self) {
        if self.overlong {
            self.skipped += 1;
        } else if self.ll > 0 {
            let l = &self.line[..self.ll];
            if !self.allow_only && l.starts_with(b"#!") {
                directive(l, &mut self.policy, &mut self.cat);
            } else {
                match parse_line(l) {
                    Ok(Some((d, allow))) => {
                        let allow = allow || self.allow_only;
                        let h = fnv(d);
                        unsafe {
                            if allow {
                                if ALEN < ALLOW_CAP {
                                    (*core::ptr::addr_of_mut!(ALLOW))[ALEN] = h;
                                    ALEN += 1;
                                } else {
                                    self.truncated += 1;
                                }
                            } else if BLEN < BLOCK_CAP {
                                (*core::ptr::addr_of_mut!(BLOCK))[BLEN] = (h & !7) | self.cat as u64;
                                BLEN += 1;
                            } else {
                                self.truncated += 1;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(()) => self.skipped += 1,
                }
            }
        }
        self.ll = 0;
        self.overlong = false;
    }
    fn feed(&mut self, chunk: &[u8]) {
        for &c in chunk {
            if c == b'\n' || c == b'\r' {
                self.end_line();
            } else if c == 0 {
            } else if self.ll < self.line.len() {
                self.line[self.ll] = c;
                self.ll += 1;
            } else {
                self.overlong = true;
            }
        }
    }
    fn finish(mut self) -> (u32, u32, Policy) {
        self.end_line();
        (self.skipped, self.truncated, self.policy)
    }
}

fn sort_dedup(t: &mut [u64]) -> usize {
    t.sort_unstable();
    let mut w = 0usize;
    for r in 0..t.len() {
        if w == 0 || t[r] != t[w - 1] {
            t[w] = t[r];
            w += 1;
        }
    }
    w
}

fn seal_tables() {
    unsafe {
        BLEN = sort_dedup(&mut (&mut *core::ptr::addr_of_mut!(BLOCK))[..BLEN]);
        ALEN = sort_dedup(&mut (&mut *core::ptr::addr_of_mut!(ALLOW))[..ALEN]);
    }
}

fn reset_tables() {
    unsafe {
        BLEN = 0;
        ALEN = 0;
        POLICY = POLICY_DEFAULT;
    }
}

/// Load lists from memory (selftests). Returns (skipped, truncated).
pub fn load_text(block: &[u8], allow: &[u8]) -> (u32, u32) {
    reset_tables();
    let mut b = Builder::new(false, POLICY_DEFAULT);
    b.feed(block);
    let (s1, t1, p) = b.finish();
    let mut a = Builder::new(true, p);
    a.feed(allow);
    let (s2, t2, _) = a.finish();
    unsafe { POLICY = p };
    seal_tables();
    (s1 + s2, t1 + t2)
}

// ---- signatures (ADR 0049 D1 key) ------------------------------------------------------------------
// FILE.SIG (512 B): magic(8) | gen u64 | len u64 | sha256(file[..len]) | Ed25519(tag(6)|gen|len|sha256)

fn signed_message(tag: &[u8; 6], gen: u64, len: u64, digest: &[u8; 32]) -> [u8; 54] {
    let mut m = [0u8; 54];
    m[..6].copy_from_slice(tag);
    m[6..14].copy_from_slice(&gen.to_le_bytes());
    m[14..22].copy_from_slice(&len.to_le_bytes());
    m[22..].copy_from_slice(digest);
    m
}

pub(crate) fn check_sig(magic: &[u8; 8], tag: &[u8; 6], sig: &[u8], key: &[u8; 32], digest_of: &mut dyn FnMut(u64) -> Option<[u8; 32]>) -> Result<(u64, u64), LoadErr> {
    if sig.len() < 120 || &sig[..8] != magic {
        return Err(LoadErr::SigMalformed);
    }
    let gen = u64::from_le_bytes(sig[8..16].try_into().unwrap());
    let len = u64::from_le_bytes(sig[16..24].try_into().unwrap());
    if len > MAX_FILE {
        return Err(LoadErr::TooBig);
    }
    let mut want = [0u8; 32];
    want.copy_from_slice(&sig[24..56]);
    let d = digest_of(len).ok_or(LoadErr::Io)?;
    if d != want {
        return Err(LoadErr::DigestMismatch);
    }
    let pk = ed25519_compact::PublicKey::from_slice(key).map_err(|_| LoadErr::SigMalformed)?;
    let s = ed25519_compact::Signature::from_slice(&sig[56..120]).map_err(|_| LoadErr::SigMalformed)?;
    pk.verify(&signed_message(tag, gen, len, &d)[..], &s).map_err(|_| LoadErr::BadSignature)?;
    Ok((gen, len))
}

fn stream<D: BlockDev>(dev: &D, lba: u64, len: u64, f: &mut dyn FnMut(&[u8])) -> Option<()> {
    crate::store::stream_blocks(dev, lba, len, f)
}

/// Verify (when an operator key is compiled in) and stream one list file into a builder.
/// Ok(None) = no such file.
fn load_one<D: BlockDev>(dev: &D, p1: u64, txt: &[u8; 11], sig83: &[u8; 11], magic: &[u8; 8], tag: &[u8; 6], b: &mut Builder) -> Result<Option<(u64, bool)>, LoadErr> {
    let Some((lba, nsec)) = crate::artstore::locate(dev, p1, txt) else { return Ok(None) };
    let cap = nsec * 512;
    let (gen, len, signed) = match crate::policysig::key() {
        Some(key) => {
            let mut sig = [0u8; 512];
            if crate::artstore::locate(dev, p1, sig83).and_then(|(l, _)| dev.read_block(l, &mut sig).ok()).is_none() {
                return Err(LoadErr::SigMissing);
            }
            let mut digest_of = |len: u64| -> Option<[u8; 32]> {
                if len > cap {
                    return None;
                }
                let mut h = boot_abi::sha256::Hasher::new();
                stream(dev, lba, len, &mut |c| h.update(c))?;
                Some(h.finish())
            };
            let (g, l) = check_sig(magic, tag, &sig, &key, &mut digest_of)?;
            (g, l, true)
        }
        None => (0, cap.min(MAX_FILE), false),
    };
    stream(dev, lba, len, &mut |c| b.feed(c)).ok_or(LoadErr::Io)?;
    Ok(Some((gen, signed)))
}

/// Boot: BLOCK.TXT (+ directives) then ALLOW.TXT. A refused file is not loaded; the other still is.
pub fn load<D: BlockDev>(dev: &D) -> LoadInfo {
    reset_tables();
    let mut info = LoadInfo::default();
    let mut sec = [0u8; 512];
    let p1 = if dev.read_block(0, &mut sec).is_ok() { crate::store::parse_mbr(&sec)[0].start } else { 0 };
    if p1 != 0 {
        let mut b = Builder::new(false, POLICY_DEFAULT);
        let pol = match load_one(dev, p1, b"BLOCK   TXT", b"BLOCK   SIG", b"HQBSIG1\0", b"HQBLK1", &mut b) {
            Ok(Some((g, s))) => {
                info.block_file = 1;
                info.generation = g;
                info.signed = s;
                let (sk, tr, p) = b.finish();
                info.skipped_lines += sk;
                info.truncated += tr;
                p
            }
            Ok(None) => POLICY_DEFAULT,
            Err(e) => {
                info.block_file = 2;
                info.refused = Some(e);
                reset_tables();
                POLICY_DEFAULT
            }
        };
        let (bl, al) = unsafe { (BLEN, ALEN) };
        let mut a = Builder::new(true, pol);
        match load_one(dev, p1, b"ALLOW   TXT", b"ALLOW   SIG", b"HQASIG1\0", b"HQALW1", &mut a) {
            Ok(Some(_)) => {
                info.allow_file = 1;
                let (sk, tr, _) = a.finish();
                info.skipped_lines += sk;
                info.truncated += tr;
            }
            Ok(None) => {}
            Err(e) => {
                info.allow_file = 2;
                info.refused.get_or_insert(e);
                unsafe {
                    BLEN = bl;
                    ALEN = al;
                }
            }
        }
        unsafe { POLICY = pol };
    }
    seal_tables(); #[cfg(feature = "listkey")] listkey::load(dev, p1);
    unsafe { INFO = info };
    info
}

// ---------------------------------------------------------------------------------------------------
// Decisions

/// Always allowed (suffix match on a label boundary). Connectivity/captive-portal checks, time, revocation.
const FLOOR: &[&[u8]] = &[
    b"captive.apple.com", b"connectivitycheck.gstatic.com", b"connectivitycheck.android.com", b"clients3.google.com",
    b"clients1.google.com", b"msftconnecttest.com", b"msftncsi.com", b"detectportal.firefox.com", b"nmcheck.gnome.org",
    b"connectivity-check.ubuntu.com", b"network-test.debian.org", b"time.apple.com", b"time.windows.com",
    b"pool.ntp.org", b"time.google.com", b"ocsp.apple.com", b"ocsp2.apple.com", b"crl.apple.com", b"ocsp.digicert.com",
    b"crl3.digicert.com", b"ocsp.pki.goog", b"ocsp.sectigo.com", b"r3.o.lencr.org", b"x1.c.lencr.org",
    b"ocsp.globalsign.com", b"hookprobe.com",
];
const RELAY: &[&[u8]] = &[b"mask.icloud.com", b"mask-h2.icloud.com", b"mask-api.icloud.com"];
const DOH: &[&[u8]] = &[
    b"dns.google", b"dns.google.com", b"cloudflare-dns.com", b"one.one.one.one", b"dns.quad9.net", b"doh.opendns.com",
    b"dns.nextdns.io", b"dns.adguard-dns.com", b"dns.adguard.com", b"doh.cleanbrowsing.org", b"dns.mullvad.net",
    b"doh.dns.sb", b"dns.controld.com", b"doh.libredns.gr",
];

fn suffix_in(name: &[u8], list: &[&[u8]]) -> bool {
    list.iter().any(|&s| name == s || (name.len() > s.len() && name.ends_with(s) && name[name.len() - s.len() - 1] == b'.'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Allowed = 0,
    Floor = 1,
    AllowRule = 2,
    Blocked = 3,
    BlockedCname = 4,
    Ddr = 5,
    Canary = 6,
    RelaySeen = 7,
    RelayBlocked = 8,
    DohSeen = 9,
    DohBlocked = 10,
    DotRefused = 11,
    Tcp53Refused = 12,
    /// A blocklist hit for a client whose Shield is paused (ADR 0053 action, parity G22): forwarded, logged.
    Paused = 13,
    /// ADR 0057: a listed name the client's protection level does not block (answered normally, explained).
    LevelAllowed = 14,
}

/// Every verdict in discriminant order (counters, labels).
const ALL: [Verdict; 15] = [Verdict::Allowed, Verdict::Floor, Verdict::AllowRule, Verdict::Blocked, Verdict::BlockedCname, Verdict::Ddr, Verdict::Canary, Verdict::RelaySeen, Verdict::RelayBlocked, Verdict::DohSeen, Verdict::DohBlocked, Verdict::DotRefused, Verdict::Tcp53Refused, Verdict::Paused, Verdict::LevelAllowed];

impl Verdict {
    pub fn name(self) -> &'static str {
        ["allowed", "floor", "allow-rule", "blocked", "blocked-cname", "ddr", "canary", "relay-seen", "relay-blocked", "doh-seen", "doh-blocked", "dot-refused", "tcp53-refused", "paused", "level-allowed"][self as usize]
    }
    /// Answered by the AP instead of forwarded.
    pub fn answered(self) -> bool {
        matches!(self, Verdict::Blocked | Verdict::Ddr | Verdict::Canary | Verdict::RelayBlocked | Verdict::DohBlocked)
    }
    fn bypass(self) -> bool {
        matches!(self, Verdict::Ddr | Verdict::Canary | Verdict::RelaySeen | Verdict::RelayBlocked | Verdict::DohSeen | Verdict::DohBlocked | Verdict::DotRefused)
    }
}

/// The decision for one client: a blocklist hit becomes `Paused` while that client's Shield is paused.
/// Never relaxes the system floor or the bypass controls.
/// G22: the decision for a client device — its DEVICES.TXT Shield profile, then the session pause.
///   off    — the lists block nothing for it but malware / phishing (a hit becomes the pause verdict; encrypted DNS /
///            Relay only reported); the owner's own block of a name still holds
///   strict — encrypted DNS / Private Relay that the global POLICY only reports are blocked for it
pub fn decide_for_dev(name: &[u8], client: u32, mac: &[u8; 6]) -> Verdict {
    use crate::devpolicy::ShieldProfile;
    let p = policy();
    let prof = crate::devpolicy::shield_profile(mac);
    // ADR 0057 D3: the device's level (`standard` = the network default from `#! level=`)
    let lvl = match prof {
        ShieldProfile::Relaxed | ShieldProfile::Off => Level::Relaxed,
        ShieldProfile::Balanced => Level::Balanced,
        ShieldProfile::Strict => Level::Strict,
        ShieldProfile::Standard => p.level,
    };
    let (raw, cat) = classify(name);
    set_last(cat, lvl);
    let v = match (at_level(raw, cat, lvl, p.strict_adult), prof) {
        // off: no ordinary category blocks (malware / phishing still do — D4); Relay / DoH only reported
        (Verdict::Blocked, ShieldProfile::Off) if !cat_malicious(cat) => Verdict::Paused,
        (Verdict::LevelAllowed, ShieldProfile::Off) => Verdict::Paused,
        (Verdict::DohBlocked, ShieldProfile::Off) => Verdict::DohSeen,
        (Verdict::RelayBlocked, ShieldProfile::Off) => Verdict::RelaySeen,
        (Verdict::DohSeen, ShieldProfile::Strict) => Verdict::DohBlocked,
        (Verdict::RelaySeen, ShieldProfile::Strict) => Verdict::RelayBlocked,
        (v, _) => v,
    };
    // ADR 0055 D2: the owner's durable allow / block (below the floor and the encrypted-DNS / relay controls,
    // which classify() already settled). An owner allow never overrides a confirmed-malicious domain: an IOC
    // listing or a malware / phishing category (ADR 0057 D4).
    let v = match v {
        Verdict::Blocked if crate::ownerjournal::shield_allowed(name) && !cat_malicious(cat) && !crate::ioc::domain_listed(name) => Verdict::AllowRule,
        Verdict::Allowed | Verdict::LevelAllowed if crate::ownerjournal::shield_blocked(name) => Verdict::Blocked,
        // `Paused` here = the device's Shield is off. That switches the lists off, not the owner's own block of a name
        // (operator 2027-01-01); with an allow of the same name too, the allow wins, as it does for a listed name with Shield on.
        Verdict::Paused if crate::ownerjournal::shield_blocked(name) && !crate::ownerjournal::shield_allowed(name) => Verdict::Blocked,
        v => v,
    };
    // the session pause (ADR 0053) is an ordinary-category relaxation too: never for malware / phishing
    if v == Verdict::Blocked && !cat_malicious(cat) && crate::actions::shield_paused(client) { Verdict::Paused } else { v }
}

/// `[P-shield-profile]` — G22 per-client Shield profiles from the signed DEVICES.TXT.
pub fn profile_selftest() -> bool {
    load_text(b"ads.example\n", b"");
    let (a, b, c) = ([0x02, 0, 0, 0, 0, 0xa1], [0x02, 0, 0, 0, 0, 0xb2], [0x02, 0, 0, 0, 0, 0xc3]);
    let parsed = crate::devpolicy::load_text(b"02:00:00:00:00:a1 full kids-tablet shield=off\n02:00:00:00:00:b2 full shield=strict\n02:00:00:00:00:d4 full shield=lax\n02:00:00:00:00:e5 full shield=off shield=strict\n") == 2;
    let off = decide_for_dev(b"ads.example", 1, &a) == Verdict::Paused && decide_for_dev(b"mask.icloud.com", 1, &a) == Verdict::RelaySeen;
    let std = decide_for_dev(b"ads.example", 1, &c) == Verdict::Blocked && decide_for_dev(b"mask.icloud.com", 1, &c) == decide(b"mask.icloud.com");
    let strict = decide_for_dev(b"ads.example", 1, &b) == Verdict::Blocked && decide_for_dev(b"mask.icloud.com", 1, &b) == Verdict::RelayBlocked;
    let label_kept = { let mut l = [0u8; 31]; crate::devpolicy::label_of(&a, &mut l) == 11 };
    crate::devpolicy::load_text(b"");
    load_text(b"", b"");
    let pass = parsed && off && std && strict && label_kept;
    arch_aarch64::_print(format_args!(
        " [P-shield-profile] {} — G22 per-client Shield profiles (signed DEVICES.TXT shield=): parse (unknown / duplicate refused)={} off: blocks become allowed, Relay only reported={} standard unchanged={} strict: Private Relay blocked for it={} label still parsed={}\n",
        if pass { "PASS" } else { "FAIL" }, parsed, off, std, strict, label_kept
    ));
    pass
}

/// The alias rows of `[P-shield-levels]`: an answer that CNAMEs into a listed name gets the decision a direct query
/// gets. `t(device, asked, target)` = the reply was rewritten (UDP over IPv4, UDP over IPv6 and TCP agree).
/// Rows: each device's level; a pause lets ads through and neither malware nor phishing; the owner's allow of the asked
/// name, or the signed list's, lets ads through and not malware or phishing, unless the alias itself is allowed; the owner's block of the target holds, with an
/// empty signed list too.
///
/// Fifth: the switch itself, at the frame a device sends and the answer it gets. With the device set to `off`, and
/// during a pause, a listed ad name is forwarded and its answer delivered unchanged; malware and phishing names are
/// still answered here; without either, and again when the pause ends, the ad name is blocked.
///
/// Sixth: the owner's "Always block" on a device whose Shield is off.
fn alias_selftest(list: &[u8]) -> [bool; 6] {
    use crate::ownerjournal::{clear, test_rule, Kind};
    const IP: u32 = 0x0a63_000a; // 10.99.0.10, the client of the test replies
    let (r, b, s, o) = ([0x02, 0, 0, 0, 0, 0x11], [0x02, 0, 0, 0, 0, 0x22], [0x02, 0, 0, 0, 0, 0x33], [0x02, 0, 0, 0, 0, 0x44]);
    let mut port = 43000u16;
    let mut t = |m: &[u8; 6], q: &[u8], c: &[u8]| -> Option<bool> {
        let (mut f, mut f6, mut sg, mut pay) = ([0u8; 600], [0u8; 900], [0u8; 900], [0u8; 400]);
        let n = test_cname_reply(q, c, &mut f);
        f[..6].copy_from_slice(m);
        let n6 = test_v6_of(&f[..n], &mut f6);
        let d = n - 42;
        pay[..2].copy_from_slice(&(d as u16).to_be_bytes());
        pay[2..2 + d].copy_from_slice(&f[42..n]);
        port += 1;
        let nt = test_tcp53_reply(&pay[..2 + d], port, 1000, &mut sg);
        sg[..6].copy_from_slice(m);
        let v4 = on_reply_frame(&mut f, n, 1) != n;
        let v6 = on_reply_frame6(&mut f6, n6, IP, 1) != n6;
        let tcp = on_reply_frame(&mut sg, nt, 1) != nt;
        (v4 == v6 && v4 == tcp).then_some(v4)
    };
    // a query from device `m`: Some(true) = answered here (blocked), Some(false) = forwarded; IPv4 and IPv6 agree
    let ask = |m: &[u8; 6], q: &[u8]| -> Option<bool> {
        let (me, mut f, mut f6, mut out) = ([2u8, 0, 0, 0, 0, 1], [0u8; 400], [0u8; 700], [0u8; 600]);
        let n = test_query(q, 1, true, [8, 8, 8, 8], &mut f);
        f[6..12].copy_from_slice(m);
        let n6 = test_v6_of(&f[..n], &mut f6);
        let v4 = match on_client_frame(&f[..n], &me, &mut out, 1) { Act::Answer(_) => true, Act::Pass => false, _ => return None };
        let v6 = match on_client_frame6(&f6[..n6], IP, &me, &mut out, 1) { Act::Answer(_) => true, Act::Pass => false, _ => return None };
        (v4 == v6).then_some(v4)
    };
    let shop: &[u8] = b"shop.fine.example";
    let (yes, no) = (Some(true), Some(false));
    reset_flows();
    load_text(list, b"");
    let mut lv = t(&r, shop, b"ads.example") == no && t(&b, shop, b"ads.example") == yes && t(&s, shop, b"ads.example") == yes && t(&o, shop, b"ads.example") == no;
    lv &= [r, b, s, o].iter().all(|m| t(m, shop, b"c2.example") == yes && t(m, shop, b"phish.example") == yes && t(m, shop, b"cdn.fine.example") == no);
    // a network at `relaxed`: a strict device still gets its own level
    load_text(b"#! level=relaxed\n#! category=ads\nads.example\n", b"");
    lv &= t(&s, shop, b"ads.example") == yes && t(&r, shop, b"ads.example") == no && t(&[2, 0, 0, 0, 0, 0x55], shop, b"ads.example") == no;
    load_text(list, b"");
    let bad = |m: &[u8; 6]| ask(m, b"c2.example") == yes && ask(m, b"phish.example") == yes;
    let mut sw = ask(&b, b"ads.example") == yes && bad(&b) && ask(&o, b"ads.example") == no && bad(&o) && t(&o, b"ads.example", b"cdn.fine.example") == no;
    let id = crate::actions::add(crate::actions::Kind::ShieldPause, crate::actions::Target::Ip(IP), 60);
    let paused = id.is_some() && [r, b, s, o].iter().all(|m| t(m, shop, b"ads.example") == no && t(m, shop, b"c2.example") == yes && t(m, shop, b"phish.example") == yes);
    sw &= ask(&b, b"ads.example") == no && t(&b, b"ads.example", b"cdn.fine.example") == no && bad(&b) && bad(&o);
    if let Some(id) = id {
        crate::actions::revoke(id);
    }
    let after = t(&b, shop, b"ads.example") == yes; // the pause ended
    sw &= ask(&b, b"ads.example") == yes;
    clear();
    test_rule(Kind::ShieldAllow, shop, Some(1));
    let mut own = t(&b, shop, b"ads.example") == no && t(&b, shop, b"c2.example") == yes && t(&b, b"other.fine.example", b"ads.example") == yes;
    clear();
    load_text(list, b"shop.fine.example\n");
    own &= t(&b, shop, b"ads.example") == no && t(&b, shop, b"c2.example") == yes && t(&b, shop, b"phish.example") == yes;
    load_text(list, b"shop.fine.example\nc2.example\n"); // the alias itself allowed by the signed list
    own &= t(&b, shop, b"c2.example") == no && t(&b, shop, b"phish.example") == yes;
    load_text(list, b"");
    test_rule(Kind::ShieldBlock, b"cdn.fine.example", Some(1));
    let mut blk = t(&b, shop, b"cdn.fine.example") == yes && t(&r, shop, b"cdn.fine.example") == yes;
    load_text(b"", b"");
    blk &= t(&b, shop, b"cdn.fine.example") == yes && t(&b, shop, b"www.fine.example") == no;
    clear();
    // the owner's block holds on a device whose Shield is off (operator 2027-01-01), asked for directly and behind an
    // alias, and only for that name; the owner's allow of the same name still wins over it
    load_text(list, b"");
    test_rule(Kind::ShieldBlock, b"ads.example", Some(1));
    let mut off = [&b"ads.example"[..], b"cdn.ads.example"].iter().all(|n| ask(&o, n) == yes && ask(&r, n) == yes && t(&o, shop, n) == yes);
    off &= ask(&o, b"trk.example") == no && ask(&o, b"fine.example") == no && bad(&o);
    // a pause is the owner's own wish for this hour: it lifts the block, as before, and the block is back when it ends
    let id = crate::actions::add(crate::actions::Kind::ShieldPause, crate::actions::Target::Ip(IP), 60);
    off &= id.is_some() && ask(&o, b"ads.example") == no && bad(&o);
    if let Some(id) = id {
        crate::actions::revoke(id);
    }
    off &= ask(&o, b"ads.example") == yes;
    test_rule(Kind::ShieldAllow, b"cdn.ads.example", Some(1));
    off &= ask(&o, b"cdn.ads.example") == no && ask(&b, b"cdn.ads.example") == no && ask(&o, b"ads.example") == yes;
    clear();
    off &= ask(&o, b"ads.example") == no;
    reset_flows();
    [lv, paused && after, own, blk, sw, off]
}

/// `[P-shield-levels]` — ADR 0057: categories from the signed list, fixed level tables, D4 floor.
pub fn levels_selftest() -> bool {
    use crate::devpolicy::load_text as dev;
    macro_rules! lst {
        () => {
            "bad.example\n#! category=malware\nc2.example\n#! category=phishing\nphish.example\n#! category=ads\nads.example\n#! category=trackers\ntrk.example\n#! category=adult\nxxx.example\n#! category=nonsense\nodd.example\n"
        };
    }
    let list = lst!().as_bytes();

    load_text(list, b"");
    let (r, b, s, o, u) = ([0x02, 0, 0, 0, 0, 0x11], [0x02, 0, 0, 0, 0, 0x22], [0x02, 0, 0, 0, 0, 0x33], [0x02, 0, 0, 0, 0, 0x44], [0x02, 0, 0, 0, 0, 0x55]);
    let parsed = dev(b"02:00:00:00:00:11 full shield=relaxed\n02:00:00:00:00:22 full shield=balanced\n02:00:00:00:00:33 full shield=strict\n02:00:00:00:00:44 full shield=off\n") == 0; // skipped lines
    use Verdict::*;
    let cats = category_of(b"x.c2.example") == CAT_MALWARE && category_of(b"phish.example") == CAT_PHISHING && category_of(b"bad.example") == CAT_GENERAL
        && category_of(b"ads.example") == CAT_ADS && category_of(b"trk.example") == CAT_TRACKERS && category_of(b"xxx.example") == CAT_ADULT
        && category_of(b"odd.example") == CAT_GENERAL && category_of(b"fine.example") == CAT_NONE;
    let d = |n: &[u8], m: &[u8; 6]| decide_for_dev(n, 1, m);
    // relaxed: only malware / phishing
    let relaxed = d(b"c2.example", &r) == Blocked && d(b"phish.example", &r) == Blocked && d(b"ads.example", &r) == LevelAllowed
        && d(b"trk.example", &r) == LevelAllowed && d(b"bad.example", &r) == LevelAllowed && d(b"xxx.example", &r) == LevelAllowed && d(b"fine.example", &r) == Allowed;
    // balanced (explicit + the unlisted default): + general / ads / trackers, adult allowed
    let balanced = [b, u].iter().all(|m| d(b"c2.example", m) == Blocked && d(b"ads.example", m) == Blocked && d(b"trk.example", m) == Blocked && d(b"bad.example", m) == Blocked && d(b"xxx.example", m) == LevelAllowed);
    // strict: adult only once the signed list opts in
    let strict_no_adult = d(b"ads.example", &s) == Blocked && d(b"xxx.example", &s) == LevelAllowed;
    load_text(concat!(lst!(), "#! strict_adult=block\n").as_bytes(), b"");
    let strict_adult = d(b"xxx.example", &s) == Blocked && d(b"xxx.example", &b) == LevelAllowed;
    // "Allow 1 h" opens an ad name and neither malware nor phishing (D4)
    let hour_floor = {
        let names: [&[u8]; 3] = [b"ads.example", b"c2.example", b"phish.example"];
        let ids = names.map(|n| crate::actions::add(crate::actions::Kind::ShieldAllow, crate::actions::Target::Domain(fnv(n)), 3600));
        let got = names.map(|n| d(n, &b));
        ids.into_iter().flatten().for_each(|i| { crate::actions::revoke(i); });
        ids.iter().all(|i| i.is_some()) && got == [AllowRule, Blocked, Blocked] && d(b"ads.example", &b) == Blocked
    };
    // off: nothing ordinary blocks, malware / phishing still do (D4)
    let off = hour_floor && d(b"ads.example", &o) == Paused && d(b"xxx.example", &o) == Paused && d(b"c2.example", &o) == Blocked && d(b"phish.example", &o) == Blocked;
    // the network default follows `#! level=` (a device on `standard` inherits it; explicit levels do not)
    load_text(concat!("#! level=relaxed\n", lst!()).as_bytes(), b"");
    let netdef = policy().level == Level::Relaxed && d(b"ads.example", &u) == LevelAllowed && d(b"ads.example", &b) == Blocked && decide(b"ads.example") == LevelAllowed && d(b"c2.example", &u) == Blocked;
    // the query log explains: category + level
    reset_stats();
    load_text(list, b"");
    let v = d(b"ads.example", &r);
    record(1, 0x0A63_000A, 1, b"ads.example", v);
    let v = d(b"c2.example", &b);
    record(2, 0x0A63_000A, 1, b"c2.example", v);
    #[cfg(feature = "netsvc")]
    let explained = {
        let mut buf = [0u8; 4096];
        let mut w = JsonBuf::new(&mut buf);
        render(&mut w, &|t| t, 8);
        let j = core::str::from_utf8(w.bytes()).unwrap_or("");
            j.contains("\"name\":\"ads.example\",\"verdict\":\"level-allowed\",\"category\":\"ads\",\"level\":\"relaxed\"")
            && j.contains("\"name\":\"c2.example\",\"verdict\":\"blocked\",\"category\":\"malware\",\"level\":\"balanced\"")
            && j.contains("\"level\":\"balanced\",\"strict_adult\":false") && j.contains("\"level-allowed\":1")
    };
    #[cfg(not(feature = "netsvc"))]
    let explained = true; // no /api/dns in this build
    // memory: one u64 per name — the category costs no table space
    let one_per_name = block_len() == 7;
    let al = alias_selftest(list);
    let alias = al == [true; 6];
    reset_stats();
    dev(b"");
    load_text(b"", b"");
    let pass = parsed && cats && relaxed && balanced && strict_no_adult && strict_adult && off && netdef && explained && one_per_name && alias;
    arch_aarch64::_print(format_args!(
        " [P-shield-levels] {} — ADR 0057 transparent protection levels (categories from the signed list, fixed tables): categories parsed (unknown -> general)={} relaxed blocks only malware/phishing={} balanced (default) adds general/ads/trackers={} strict w/o opt-in leaves adult={} strict_adult=block blocks adult on strict only={} off never relaxes malware/phishing={} #! level= sets the network default={} query log carries category+level={} one u64 per name={} | an answer behind an alias (CNAME) gets the same decision, over UDP, IPv6 and TCP: device level={} a pause never lets malware/phishing through={} an allow by owner or signed list, not for malware/phishing={} owner block={} | off and pause reach the DNS answer: ads forwarded and answered, malware/phishing not={} the owner's block holds with Shield off={}\n",
        if pass { "PASS" } else { "FAIL" }, cats && parsed, relaxed, balanced, strict_no_adult, strict_adult, off, netdef, explained, one_per_name, al[0], al[1], al[2], al[3], al[4], al[5]
    ));
    pass
}

#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn decide_for(name: &[u8], client: u32) -> Verdict {
    let v = decide(name);
    if v == Verdict::Blocked && !cat_malicious(unsafe { LAST_CAT }) && crate::actions::shield_paused(client) { Verdict::Paused } else { v }
}

/// The decision for a normalised (lowercase, no trailing dot) name at the NETWORK level (`#! level=`).
pub fn decide(name: &[u8]) -> Verdict {
    let p = policy();
    let (v, c) = classify(name);
    set_last(c, p.level);
    at_level(v, c, p.level, p.strict_adult)
}

/// Names Shield decides before any rule of the owner (the floor, the discovery names, relays, encrypted DNS): an owner's
/// allow or block changes nothing there (`decide_for_dev`).
pub fn before_rules(v: Verdict) -> bool {
    matches!(v, Verdict::Floor | Verdict::Ddr | Verdict::Canary | Verdict::RelayBlocked | Verdict::RelaySeen | Verdict::DohBlocked | Verdict::DohSeen)
}

/// ADR 0057: a blocklist hit the level does not block becomes `LevelAllowed` (answered normally, explained).
fn at_level(v: Verdict, cat: u8, lvl: Level, strict_adult: bool) -> Verdict {
    if v == Verdict::Blocked && !lvl.blocks(cat, strict_adult) { Verdict::LevelAllowed } else { v }
}

/// The category + level behind the latest decision (single-threaded datapath), so the query log can say
/// "blocked: ads, balanced" without re-deciding.
static mut LAST_CAT: u8 = CAT_NONE;
static mut LAST_LVL: u8 = Level::Balanced as u8;
fn set_last(c: u8, l: Level) {
    unsafe {
        LAST_CAT = c;
        LAST_LVL = l as u8;
    }
}

/// The level-independent decision + the blocklist category behind a `Blocked` (CAT_NONE otherwise).
fn classify(name: &[u8]) -> (Verdict, u8) {
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty() {
        return (Verdict::Allowed, CAT_NONE);
    }
    if suffix_in(name, FLOOR) {
        return (Verdict::Floor, CAT_NONE);
    }
    if name == b"resolver.arpa" || name.ends_with(b".resolver.arpa") {
        return (Verdict::Ddr, CAT_NONE);
    }
    if name == b"use-application-dns.net" {
        return (Verdict::Canary, CAT_NONE);
    }
    let p = policy();
    if suffix_in(name, RELAY) {
        return (if p.private_relay_block { Verdict::RelayBlocked } else { Verdict::RelaySeen }, CAT_NONE);
    }
    if suffix_in(name, DOH) {
        return (if p.encrypted_dns_block { Verdict::DohBlocked } else { Verdict::DohSeen }, CAT_NONE);
    }
    // ADR 0053: a session-made, TTL-bound exception for exactly this name (never for the controls above)
    // ADR 0057 D4: never for a malware / phishing listing
    if crate::actions::shield_allowed(fnv(name)) && !cat_malicious(category_of(name)) {
        return (Verdict::AllowRule, CAT_NONE);
    }
    // longest match between ALLOW and BLOCK (ties -> allow); a bare TLD never matches
    let (bt, at) = (block_table(), allow_table());
    if bt.is_empty() && at.is_empty() {
        #[cfg(feature = "listkey")] return listkey::classify(name); #[cfg(not(feature = "listkey"))] return (Verdict::Allowed, CAT_NONE);
    }
    let mut start = 0usize;
    loop {
        let suf = &name[start..];
        if !suf.contains(&b'.') {
            #[cfg(feature = "listkey")] return listkey::classify(name); #[cfg(not(feature = "listkey"))] return (Verdict::Allowed, CAT_NONE);
        }
        let h = fnv(suf);
        if at.binary_search(&h).is_ok() {
            return (Verdict::AllowRule, CAT_NONE);
        }
        if let Some(c) = block_cat(bt, h) {
            return (Verdict::Blocked, c);
        }
        match suf.iter().position(|&c| c == b'.') {
            Some(p) => start += p + 1,
            None => { #[cfg(feature = "listkey")] return listkey::classify(name); #[cfg(not(feature = "listkey"))] return (Verdict::Allowed, CAT_NONE); }
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// DNS wire helpers

use crate::dnswire::Q;
/// The response walk result (one at a time: the AP loop is single-threaded).
static mut WALK: crate::dnswire::Walk = crate::dnswire::WALK0;

fn csum(b: &[u8], init: u32) -> u16 {
    let mut s = init;
    let mut i = 0;
    while i + 1 < b.len() {
        s += u16::from_be_bytes([b[i], b[i + 1]]) as u32;
        i += 2;
    }
    if i < b.len() {
        s += (b[i] as u32) << 8;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Recompute the IPv4 header checksum and the UDP checksum of an Ethernet/IPv4(no options)/UDP frame.
fn fix_udp4(f: &mut [u8], udp_len: usize) {
    f[24] = 0;
    f[25] = 0;
    let c = csum(&f[14..34], 0);
    f[24..26].copy_from_slice(&c.to_be_bytes());
    f[40] = 0;
    f[41] = 0;
    let mut ps = 17u32 + udp_len as u32;
    for k in (26..34).step_by(2) {
        ps += u16::from_be_bytes([f[k], f[k + 1]]) as u32;
    }
    let mut uc = csum(&f[34..34 + udp_len], ps);
    if uc == 0 {
        uc = 0xffff;
    }
    f[40..42].copy_from_slice(&uc.to_be_bytes());
}

/// Build the AP's own answer to a client query frame: NXDOMAIN (+EDE 15 when the query used EDNS) or
/// NODATA (`nodata`). Sent back as if from the resolver the client asked.
fn answer_frame(f: &[u8], u: usize, dns: &[u8], q: &Q, nodata: bool, me: &[u8; 6], out: &mut [u8]) -> Option<usize> {
    let dlen = answer_len(q, nodata);
    let total = 42 + dlen;
    if total > out.len() {
        return None;
    }
    out[0..6].copy_from_slice(&f[6..12]);
    out[6..12].copy_from_slice(me);
    out[12..14].copy_from_slice(&[0x08, 0x00]);
    out[14..34].copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out[16..18].copy_from_slice(&((20 + 8 + dlen) as u16).to_be_bytes());
    out[26..30].copy_from_slice(&f[30..34]);
    out[30..34].copy_from_slice(&f[26..30]);
    out[34..36].copy_from_slice(&f[u + 2..u + 4]);
    out[36..38].copy_from_slice(&f[u..u + 2]);
    out[38..40].copy_from_slice(&((8 + dlen) as u16).to_be_bytes());
    answer_dns(dns, q, nodata, out.get_mut(42..total)?)?;
    fix_udp4(out, 8 + dlen);
    Some(total)
}

/// Length of the AP's own answer to query `q`: the header and question, plus an OPT record when the query used EDNS
/// (11 bytes; 17 with the Extended DNS Error of an NXDOMAIN).
fn answer_len(q: &Q, nodata: bool) -> usize {
    q.qend + if q.edns && !nodata { 11 + 6 } else if q.edns { 11 } else { 0 }
}

/// The DNS message of the AP's own answer, the same for IPv4 and IPv6: `d` is exactly `answer_len` bytes, `dns` is
/// the client's query (at least up to the end of its question).
fn answer_dns(dns: &[u8], q: &Q, nodata: bool, d: &mut [u8]) -> Option<()> {
    if q.qend < 12 {
        return None;
    }
    d.get_mut(..q.qend)?.copy_from_slice(dns.get(..q.qend)?);
    d[2] = 0x80 | (d[2] & 0x01); // QR, RD echoed
    d[3] = 0x80 | if nodata { 0 } else { 3 }; // RA | RCODE
    d[6..8].copy_from_slice(&[0, 0]); // ANCOUNT
    d[8..10].copy_from_slice(&[0, 0]); // NSCOUNT (no SOA: nothing negatively cached)
    let t = d.get_mut(q.qend..)?;
    let opt = t.len() >= 11;
    if opt {
        t[0] = 0;
        t[1..3].copy_from_slice(&41u16.to_be_bytes());
        t[3..5].copy_from_slice(&1232u16.to_be_bytes());
        t[5..9].copy_from_slice(&[0, 0, 0, 0]);
        let rest = t.len() - 11;
        t[9..11].copy_from_slice(&(rest as u16).to_be_bytes());
        if let Some(e) = t.get_mut(11..17) {
            // EDE (RFC 8914): option 15, length 2, INFO-CODE 15 "Blocked"
            e.copy_from_slice(&[0, 15, 0, 2, 0, 15]);
        }
    }
    d[10..12].copy_from_slice(&(opt as u16).to_be_bytes());
    Some(())
}

/// Set the UDP checksum of an Ethernet/IPv6/UDP frame (no extension headers) whose UDP datagram runs to the end of
/// `f`. IPv6 has no "no checksum" value for UDP (RFC 8200 section 8.1): a computed 0 is sent as 0xffff.
fn fix_udp6(f: &mut [u8]) {
    let (mut s, mut d) = ([0u8; 16], [0u8; 16]);
    let (Some(a), Some(b)) = (f.get(22..38), f.get(38..54)) else { return };
    s.copy_from_slice(a);
    d.copy_from_slice(b);
    if let Some(c) = f.get_mut(60..62) {
        c.copy_from_slice(&[0, 0]);
    }
    let Some(udp) = f.get(54..) else { return };
    let mut c = hal::ip6::l4_csum(&s, &d, 17, udp);
    if c == 0 {
        c = 0xffff;
    }
    if let Some(x) = f.get_mut(60..62) {
        x.copy_from_slice(&c.to_be_bytes());
    }
}

/// F-14: the AP's own answer to a client query that came over IPv6 (`f` = Ethernet/IPv6/UDP, no extension headers;
/// `dns` = its DNS message): the same NXDOMAIN / NODATA as `answer_frame`, sent back as if from the resolver the
/// client asked, with the UDP checksum IPv6 requires.
fn answer_frame6(f: &[u8], dns: &[u8], q: &Q, nodata: bool, me: &[u8; 6], out: &mut [u8]) -> Option<usize> {
    let dlen = answer_len(q, nodata);
    let total = 62 + dlen;
    let (cmac, src, dst, ports) = (f.get(6..12)?, f.get(22..38)?, f.get(38..54)?, f.get(54..58)?);
    let o = out.get_mut(..total)?;
    o[0..6].copy_from_slice(cmac);
    o[6..12].copy_from_slice(me);
    o[12..14].copy_from_slice(&[0x86, 0xdd]);
    o[14..18].copy_from_slice(&[0x60, 0, 0, 0]);
    o[18..20].copy_from_slice(&((8 + dlen) as u16).to_be_bytes());
    o[20] = 17;
    o[21] = 64;
    o[22..38].copy_from_slice(dst);
    o[38..54].copy_from_slice(src);
    o[54..56].copy_from_slice(&ports[2..4]);
    o[56..58].copy_from_slice(&ports[0..2]);
    o[58..60].copy_from_slice(&((8 + dlen) as u16).to_be_bytes());
    answer_dns(dns, q, nodata, o.get_mut(62..)?)?;
    fix_udp6(o);
    Some(total)
}

// ---------------------------------------------------------------------------------------------------
// Frame entry points

pub enum Act {
    /// Forward as usual.
    Pass,
    /// Send `out[..n]` back to the client; do not forward.
    Answer(usize),
    /// Refuse (TCP RST / ICMP) via the caller's reject builder; do not forward.
    Reject,
    /// Drop without an answer; do not forward (F-10: the first fragment of a fragmented UDP DNS query).
    Drop,
}

/// Is Shield on for this device right now? The same two tests `decide_for_dev` applies to a blocklist hit: the
/// device's profile is not `off` (DEVICES.TXT / owner journal) and the client has no session pause (ADR 0053).
fn shield_on(client: u32, mac: &[u8; 6]) -> bool {
    crate::devpolicy::shield_profile(mac) != crate::devpolicy::ShieldProfile::Off && !crate::actions::shield_paused(client)
}

/// A client frame on its way out (Ethernet/IPv4). `now` = cntpct ticks.
pub fn on_client_frame(f: &[u8], me: &[u8; 6], out: &mut [u8], now: u64) -> Act {
    let mut smac = [0u8; 6];
    if f.len() >= 12 {
        smac.copy_from_slice(&f[6..12]); // G22: the device's Shield profile is keyed on its MAC
    }
    if f.len() < 14 + 20 + 8 || f[12..14] != [0x08, 0x00] || f[14] >> 4 != 4 {
        return Act::Pass;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if ihl < 20 || tot < ihl + 8 || 14 + tot > f.len() || u16::from_be_bytes([f[20], f[21]]) & 0x1fff != 0 {
        return Act::Pass; // malformed or a non-first fragment: not ours to judge
    }
    // The TCP arms read the data offset (byte 12) and the flags (byte 13): a TCP segment must carry its full 20-byte
    // header inside the IP total length. Without this a client's short TCP header to port 53/853 indexed past the
    // frame and panicked the kernel (parser audit 2026-12-01, F-1).
    if f[23] == 6 && tot < ihl + 20 {
        return Act::Pass;
    }
    let u = 14 + ihl;
    let client = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
    // F-10 (operator approved 2026-12-26): the FIRST fragment of a fragmented UDP DNS query (MF set; the offset is
    // 0, checked above; the UDP header is present with destination port 53) from a device whose Shield is on is
    // dropped and counted. The name cannot be judged from one fragment (`udp53` let it pass as
    // unparsable) and the resolver reassembles the query and answers it, so a blocked name got through. This is an
    // inline drop under the rule "observe by default, drop only a genuine attack": a client DNS query is never
    // legitimately fragmented (a query is a few hundred bytes at most and fits one packet), so no legitimate connection is touched.
    // Non-first fragments need no state here and pass as before: without the first fragment the resolver cannot
    // reassemble the query. A device whose Shield is off or paused is not touched (its fragment passes as before).
    if f.get(23) == Some(&17) && f.get(20).is_some_and(|b| b & 0x20 != 0) && f.get(u + 2..u + 4) == Some(&[0, 53][..]) && shield_on(client, &smac) {
        st().frag_query += 1;
        return Act::Drop;
    }
    let mut dst = [0u8; 16];
    dst[12..16].copy_from_slice(&f[30..34]);
    let s = Seg { proto: f[23], l4: &f[u..14 + tot], client, mac: smac, v6: false, src6: [0; 16], dst };
    match decide_seg(&s, now) {
        (Dec::Answer(nodata), Some(q)) => match f.get(u + 8..14 + tot).and_then(|dns| answer_frame(f, u, dns, &q, nodata, me, out)) {
            Some(n) => Act::Answer(n),
            None => Act::Pass,
        },
        (Dec::Reject, _) => Act::Reject,
        _ => Act::Pass,
    }
}

/// F-14: a client frame on its way out over IPv6. `f` is the Ethernet/IPv6 frame `V6Lan::on_lan` agreed to forward:
/// that function refuses every outbound packet whose next header is not TCP, UDP or ICMPv6 (extension headers and
/// fragments included), so the transport header is at byte 54 and a DNS query cannot be hidden behind either.
/// `client` is the device's attribution (its IPv4 lease, or its IPv6-only key: `srckey::v6_attrib`). The decision
/// is `decide_seg`, the one IPv4 uses: the same per-device verdict, the same answers. A blocked name over UDP is
/// answered in `out` (NXDOMAIN / NODATA from the resolver address the client asked); `Reject` asks the caller for
/// `reject6` (TCP RST, or ICMPv6 administratively prohibited for UDP).
/// Note: a Shield pause (ADR 0053) targets an IPv4 address. A device with a lease is paused on both families (its
/// lease is `client` here); an IPv6-only device has no address a pause can name, so it cannot be paused.
pub fn on_client_frame6(f: &[u8], client: u32, me: &[u8; 6], out: &mut [u8], now: u64) -> Act {
    let (Some(eth), Some(ip)) = (f.get(..14), f.get(14..54)) else { return Act::Pass };
    if eth[12..14] != [0x86, 0xdd] || ip[0] >> 4 != 6 || !matches!(ip[6], 6 | 17) {
        return Act::Pass;
    }
    let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let Some(l4) = f.get(54..54 + plen) else { return Act::Pass };
    if l4.len() < if ip[6] == 6 { 20 } else { 8 } {
        return Act::Pass; // no whole transport header
    }
    let (mut smac, mut src6, mut dst) = ([0u8; 6], [0u8; 16], [0u8; 16]);
    smac.copy_from_slice(&eth[6..12]);
    src6.copy_from_slice(&ip[8..24]);
    dst.copy_from_slice(&ip[24..40]);
    let s = Seg { proto: ip[6], l4, client, mac: smac, v6: true, src6, dst };
    match decide_seg(&s, now) {
        (Dec::Answer(nodata), Some(q)) => match l4.get(8..).and_then(|dns| answer_frame6(f, dns, &q, nodata, me, out)) {
            Some(n) => {
                st().x[X_V6_ANSWERED] += 1;
                Act::Answer(n)
            }
            None => Act::Pass,
        },
        (Dec::Reject, _) => {
            st().x[X_V6_REFUSED] += 1;
            Act::Reject
        }
        _ => Act::Pass,
    }
}

/// One client datagram or segment as both families hand it to the shared decision.
struct Seg<'a> {
    /// 6 (TCP) or 17 (UDP)
    proto: u8,
    /// the transport header and what follows it, cut at the IP length (at least 8 bytes; 20 for TCP)
    l4: &'a [u8],
    /// the device's attribution: its IPv4 address, or for IPv6 its lease / IPv6-only key
    client: u32,
    mac: [u8; 6],
    /// IPv6: the packet path (`packet::verdict_lan` -> `dnswatch::packet6`) has already counted this UDP query or
    /// TCP SYN for rules 146-148 before Shield is called, so Shield must not count it again
    v6: bool,
    /// the client's IPv6 address (all zero for IPv4)
    src6: [u8; 16],
    /// the destination address (IPv4: in the last four bytes)
    dst: [u8; 16],
}

/// What the shared decision asks of the caller.
enum Dec {
    Pass,
    /// refuse through the caller's reject builder
    Reject,
    /// answer the UDP query (true = NODATA, false = NXDOMAIN); the parsed question comes with it
    Answer(bool),
}

fn rd16(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize)
}

/// The decision for one client DNS datagram / segment, the same for IPv4 and IPv6: plain DNS (UDP and TCP port 53)
/// by the device's Shield decision, DNS over TLS (TCP 853) and DNS over QUIC (UDP 853, RFC 9250) by the network's
/// `encrypted_dns` setting.
fn decide_seg(s: &Seg, now: u64) -> (Dec, Option<Q>) {
    match (s.proto, rd16(s.l4, 2)) {
        (17, Some(53)) => udp53(s, now),
        (6, Some(853)) => {
            // one log entry per connection attempt (SYN without ACK); every segment is refused
            let syn = s.l4.get(13).is_some_and(|fl| fl & 0x12 == 0x02);
            (enc853(s, now, b"(DoT tcp/853)", syn), None)
        }
        (17, Some(853)) => {
            // DNS over QUIC. UDP has no SYN: every packet is counted, the log entry is written at most once per
            // device in `DOQ_LOG_S` seconds (whatever the destination). Like the DoT arm this follows the network setting only;
            // the device's Shield profile is not consulted.
            let blocked = policy().encrypted_dns_block;
            st().x[if blocked { X_DOQ_REFUSED } else { X_DOQ_SEEN }] += 1;
            (enc853(s, now, b"(DoQ udp/853)", doq_log_due(s.client, now)), None)
        }
        (6, Some(53)) => (tcp53(s, now), None),
        _ => (Dec::Pass, None),
    }
}

/// DoT / DoQ: refused while `encrypted_dns=block` (the default), passed and reported under `allow`. `log`: write
/// the query-log entry for this packet. Both transports are logged under the DoT verdicts (`dot-refused`, or
/// `doh-seen` when allowed); the entry's name says which one it was.
fn enc853(s: &Seg, now: u64, label: &[u8], log: bool) -> Dec {
    let blocked = policy().encrypted_dns_block;
    if log {
        record(now, s.client, 0, label, if blocked { Verdict::DotRefused } else { Verdict::DohSeen });
    }
    if blocked { Dec::Reject } else { Dec::Pass }
}

/// Seconds as counter ticks (`now` is in ticks).
fn secs(n: u64) -> u64 {
    n.saturating_mul(crate::clock::freq().max(1))
}

/// DoQ log entries: at most one per device in this many seconds, so at most `DOQ_LOG_N` devices' entries plus one
/// per packet of a device beyond those (each a leased device of its own; rotating destinations gains nothing).
const DOQ_LOG_S: u64 = 10;
const DOQ_LOG_N: usize = 8;
#[derive(Clone, Copy)]
struct DoqLog {
    client: u32,
    /// time of the last log entry (0 = unused)
    t: u64,
}
static mut DOQ_LOG: [DoqLog; DOQ_LOG_N] = [DoqLog { client: 0, t: 0 }; DOQ_LOG_N];

/// Is a DoQ log entry due for this device? The device not logged for the longest gives up its place.
fn doq_log_due(client: u32, now: u64) -> bool {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(DOQ_LOG) };
    let now = now.max(1);
    if let Some(e) = t.iter_mut().find(|e| e.t != 0 && e.client == client) {
        if now.wrapping_sub(e.t) < secs(DOQ_LOG_S) {
            return false;
        }
        e.t = now;
        return true;
    }
    if let Some(e) = t.iter_mut().min_by_key(|e| e.t) {
        *e = DoqLog { client, t: now };
    }
    true
}

/// Plain DNS over UDP: the device's decision; a blocked name is answered by the AP.
fn udp53(s: &Seg, now: u64) -> (Dec, Option<Q>) {
    let client = s.client;
    let ulen = rd16(s.l4, 4).unwrap_or(0);
    let Some(dns) = s.l4.get(8..ulen).filter(|d| d.len() >= 12) else {
        stat_unparsable();
        return (Dec::Pass, None);
    };
    let Some(q) = crate::lansvc::dns_query_for(client, dns) else {
        stat_unparsable();
        return (Dec::Pass, None);
    };
    let v = decide_for_dev(&q.name[..q.nl], client, &s.mac);
    record(now, client, q.qtype, &q.name[..q.nl], v);
    if !s.v6 {
        crate::dnswatch::query(client, &q.name[..q.nl], q.qtype); // audit E7: volume, events only (IPv6: `packet6` did)
    }
    // Parity G7: threat-intel domain (IOC pack) — detection only, the name is still answered.
    if crate::ioc::domain_listed(&q.name[..q.nl]) {
        st().ioc += 1;
        let _ = crate::rules::ioc_domain_verdict(client);
    }
    // Parity G8: DGA / lookalike / tunnel scoring on names Shield let through — detection only.
    if v == Verdict::Allowed && crate::dga::score(&q.name[..q.nl]) >= crate::dga::DGA_THRESHOLD {
        st().dga += 1;
        let _ = crate::rules::shield_dga_verdict(client);
    }
    if v.answered() {
        return (Dec::Answer(v == Verdict::Ddr), Some(q));
    }
    (Dec::Pass, None)
}

// ---- F-10: DNS over TCP queries that do not sit alone in one segment -------------------------------------------
//
// A TCP stream carries DNS messages one after another, each behind a 2-byte length (RFC 7766). Every message in a
// segment is judged, not only the first. A message that continues into the next segment is kept per flow (the
// length, the header and the longest possible question: `TJ_CAP` bytes; the rest of a longer message is counted,
// not kept), judged as soon as its question is whole, and the flow's position is followed to the end of the message
// so the next one is found. A blocked name anywhere gets what a single blocked query gets: the segment is refused
// (TCP RST from the resolver's address) and logged `tcp53-refused`. When that segment could only be read thanks to
// a kept part, the flow is MARKED: for `TM_S` seconds after the last hit its data segments within `TM_SPAN` of the
// kept part's first byte are refused too, so a retransmission cannot complete the query at the resolver.
// A segment that repeats bytes already taken (a retransmission) passes and changes nothing; one that repeats some
// and brings new ones has only the new bytes read. All sequence compares wrap.
// Residuals, each a way past this check that needs a new inline drop to close (operator decision pending); all pass
// as they did before this table, and `tcp_unchecked` counts them (once per kept part or segment):
//  - not joined: the next segment is AHEAD of the next byte (reordered), nothing arrives for `TJ_S` seconds, or the
//    slot was taken (one source holds at most `TJ_PER_SRC` of the `TJ_SLOTS`);
//  - more than `TJ_MSGS` questions in one segment: the rest of that segment is not judged (each question is a call
//    into the EL0 parser, and the AP loop has a time budget); the position in the stream is still followed;
//  - after an eviction, a timeout, a give-up or a refusal the flow has no slot, and so has a flow whose last
//    segment ended on a message boundary: the next segment (or a retransmitted one) is read from its byte 0. If that
//    is the middle of a message, the two bytes there are taken as a length: a wrong length of up to 64 KiB can
//    swallow every later query on that connection, counted once at most;
//  - a segment behind the next byte (a retransmission, or a new connection on the same port with a lower sequence
//    number) is read alone from its byte 0 and refused on a blocked name; the kept part stays. A retransmission
//    that starts mid-message does not parse and passes;
//  - a SYN without ACK on a flow with a kept part gives the part up (a new connection on that port). A forged SYN
//    in the middle of a connection therefore drops a kept part: the same class as "ahead of the next byte".

const TJ_SLOTS: usize = 8;
const TJ_PER_SRC: usize = 4;
/// 2 (length) + 12 (header) + 255 + 1 (name) + 4 (type, class), rounded up.
const TJ_CAP: usize = 280;
const TJ_S: u64 = 10;
/// Questions judged per segment (a 1,460-byte segment can hold about 75 minimal queries).
const TJ_MSGS: u32 = 16;
const TM_SLOTS: usize = 16;
const TM_S: u64 = 120;
const TM_SPAN: u32 = 65_536;

#[derive(Clone, Copy, PartialEq, Eq)]
struct TFlow {
    client: u32,
    src6: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    /// false: the client's own segments (queries). true: the resolver's segments on their way to the client
    /// (replies; `client` / `src6` are still the LAN device, `dst` the resolver, `sport` the client's port). The two
    /// directions keep their parts and marks in separate tables (`tj_tab`, `tm_tab`).
    rx: bool,
}
const TF0: TFlow = TFlow { client: 0, src6: [0; 16], dst: [0; 16], sport: 0, rx: false };

/// One DNS message of a TCP stream, as far as it has arrived.
#[derive(Clone, Copy)]
struct Part {
    /// stream bytes of this message seen so far, its 2-byte length included
    have: u32,
    /// its question was judged (or cannot be: not a query)
    judged: bool,
    /// the first `TJ_CAP` of those bytes
    buf: [u8; TJ_CAP],
}
const PART0: Part = Part { have: 0, judged: false, buf: [0; TJ_CAP] };

#[derive(Clone, Copy)]
struct TJoin {
    used: bool,
    fl: TFlow,
    /// sequence number of the segment the kept message began in
    seq0: u32,
    /// sequence number the next segment must carry
    next: u32,
    /// time of the last segment taken
    t0: u64,
    part: Part,
}
const TJ0: TJoin = TJoin { used: false, fl: TF0, seq0: 0, next: 0, t0: 0, part: PART0 };
static mut TJOINS: [TJoin; TJ_SLOTS] = [TJ0; TJ_SLOTS];
static mut TJ_OPEN: u32 = 0;

#[derive(Clone, Copy)]
struct TMark {
    used: bool,
    fl: TFlow,
    seq0: u32,
    /// time of the refusal or of the last refused segment
    t: u64,
}
const TM0: TMark = TMark { used: false, fl: TF0, seq0: 0, t: 0 };
static mut TMARKS: [TMark; TM_SLOTS] = [TM0; TM_SLOTS];
static mut TM_OPEN: u32 = 0;
/// The same two tables for the reply direction (`TFlow::rx`): parts of replies cut over segments, and flows whose
/// reply was refused. Kept apart so replies can never push a query's part or mark out.
static mut RJOINS: [TJoin; TJ_SLOTS] = [TJ0; TJ_SLOTS];
static mut RJ_OPEN: u32 = 0;
static mut RMARKS: [TMark; TM_SLOTS] = [TM0; TM_SLOTS];
static mut RM_OPEN: u32 = 0;

/// The part table / its count of used slots / the mark table / its count, for one direction.
// SAFETY (all four): the AP loop is the single writer, as for `TJOINS`; no caller holds two references to one table.
fn tj_tab(rx: bool) -> &'static mut [TJoin; TJ_SLOTS] {
    unsafe { if rx { &mut *core::ptr::addr_of_mut!(RJOINS) } else { &mut *core::ptr::addr_of_mut!(TJOINS) } }
}
fn tj_open(rx: bool) -> &'static mut u32 {
    unsafe { if rx { &mut *core::ptr::addr_of_mut!(RJ_OPEN) } else { &mut *core::ptr::addr_of_mut!(TJ_OPEN) } }
}
fn tm_tab(rx: bool) -> &'static mut [TMark; TM_SLOTS] {
    unsafe { if rx { &mut *core::ptr::addr_of_mut!(RMARKS) } else { &mut *core::ptr::addr_of_mut!(TMARKS) } }
}
fn tm_open(rx: bool) -> &'static mut u32 {
    unsafe { if rx { &mut *core::ptr::addr_of_mut!(RM_OPEN) } else { &mut *core::ptr::addr_of_mut!(TM_OPEN) } }
}

/// Forget every kept part, mark and DoQ log time (self-tests).
fn reset_flows() {
    for rx in [false, true] {
        for j in tj_tab(rx).iter_mut() {
            j.used = false;
        }
        for m in tm_tab(rx).iter_mut() {
            m.used = false;
        }
        *tj_open(rx) = 0;
        *tm_open(rx) = 0;
    }
    unsafe {
        for e in (*core::ptr::addr_of_mut!(DOQ_LOG)).iter_mut() {
            e.t = 0;
        }
    }
}

/// A slot of direction `rx` was given up. `unchecked`: the message it kept was never judged whole.
fn tj_closed(unchecked: bool, rx: bool) {
    let open = tj_open(rx);
    *open = open.saturating_sub(1);
    if unchecked {
        st().x[if rx { X_TCPR_UNCHECKED } else { X_TCP_UNCHECKED }] += 1;
    }
}

/// Give up the part kept for flow `fl`, if any (a SYN on its port); counted when its question was never judged.
fn tjoin_drop(fl: &TFlow) {
    let t = tj_tab(fl.rx);
    for j in t.iter_mut().filter(|j| j.used && j.fl == *fl) {
        j.used = false;
        tj_closed(!j.part.judged, fl.rx);
    }
}

/// Look up the part kept for flow `fl` for a segment of `len` data bytes at sequence number `seq`. Slots idle for
/// `TJ_S` are given up here. `next - seq` (wrapping) is how many of the segment's first bytes were taken before:
/// 0 = in order; fewer than `len` = the rest is new (the slot is freed and returned); `len` or more, within
/// `TM_SPAN` = behind the next byte (`tcp53` reads it alone, the slot stays); anything else = ahead of the next byte or another connection: given up, counted.
/// Returns (behind the next byte: the slot is not touched, the kept part to go on with: the part, its first sequence
/// number, the bytes of this segment to skip). (false, None) = read the segment alone.
fn tjoin_take(fl: &TFlow, seq: u32, len: usize, now: u64) -> (bool, Option<(Part, u32, usize)>) {
    let t = tj_tab(fl.rx);
    let mut r = (false, None);
    for j in t.iter_mut().filter(|j| j.used) {
        if now.wrapping_sub(j.t0) > secs(TJ_S) {
            j.used = false;
            tj_closed(!j.part.judged || !fl.rx, fl.rx);
        } else if j.fl == *fl {
            let seen = j.next.wrapping_sub(seq);
            if (seen as usize) < len {
                j.used = false;
                tj_closed(false, fl.rx);
                r = (false, Some((j.part, j.seq0, seen as usize)));
            } else if seen <= TM_SPAN {
                r = (true, None);
            } else {
                j.used = false;
                tj_closed(!j.part.judged || !fl.rx, fl.rx);
            }
        }
    }
    r
}

/// Keep `part` for flow `fl` until the segment with sequence number `next`. A free slot, unless the source already
/// holds `TJ_PER_SRC`: then its own oldest is given up; with no free slot, the oldest of all.
fn tjoin_put(fl: &TFlow, seq0: u32, next: u32, part: &Part, now: u64) {
    let t = tj_tab(fl.rx);
    let mine = |j: &TJoin| j.used && j.fl.client == fl.client && j.fl.src6 == fl.src6;
    let own = t.iter().filter(|&j| mine(j)).count() >= TJ_PER_SRC;
    let i = match t.iter().position(|j| !j.used).filter(|_| !own) {
        Some(i) => i,
        None => {
            let i = (0..TJ_SLOTS).filter(|&i| t[i].used && (!own || mine(&t[i]))).max_by_key(|&i| now.wrapping_sub(t[i].t0)).unwrap_or(0);
            if t[i].used {
                tj_closed(!t[i].part.judged || !fl.rx, fl.rx);
            }
            i
        }
    };
    t[i] = TJoin { used: true, fl: *fl, seq0, next, t0: now, part: *part };
    *tj_open(fl.rx) += 1;
}

/// Mark a flow whose kept query was refused. A free or expired entry, else the one hit longest ago.
fn tmark_add(fl: &TFlow, seq0: u32, now: u64) {
    let t = tm_tab(fl.rx);
    let i = t.iter().position(|m| !m.used || now.wrapping_sub(m.t) > secs(TM_S)).unwrap_or_else(|| (0..TM_SLOTS).max_by_key(|&i| now.wrapping_sub(t[i].t)).unwrap_or(0));
    if !t[i].used {
        *tm_open(fl.rx) += 1;
    }
    t[i] = TMark { used: true, fl: *fl, seq0, t: now };
}

/// A data segment of flow `fl` while marks exist. True: it belongs to a refused connection (the mark is refreshed).
/// Expired marks are freed; so is a mark whose flow sends a sequence number outside `TM_SPAN` (a new connection on
/// the same addresses and port).
fn tmark_hit(fl: &TFlow, seq: u32, now: u64) -> bool {
    let t = tm_tab(fl.rx);
    let mut hit = false;
    for m in t.iter_mut().filter(|m| m.used) {
        let same = m.fl == *fl;
        if now.wrapping_sub(m.t) > secs(TM_S) || (same && seq.wrapping_sub(m.seq0) >= TM_SPAN) {
            m.used = false;
            let open = tm_open(fl.rx);
            *open = open.saturating_sub(1);
        } else if same {
            m.t = now;
            hit = true;
        }
    }
    hit
}

/// The decision for one whole question read from a TCP stream. True = refused for this device (logged
/// `tcp53-refused`, or with its own verdict when the name is a bypass signal); otherwise logged with its verdict.
fn tcp_verdict(q: &Q, s: &Seg, now: u64) -> bool {
    // audit E7: the same tests over TCP. Both families: `packet6` counts no IPv6 TCP data segment.
    crate::dnswatch::query(s.client, &q.name[..q.nl], q.qtype);
    let v = decide_for_dev(&q.name[..q.nl], s.client, &s.mac);
    if v.answered() {
        // A bypass-class name (DDR, canary, relay, DoH resolver) keeps its own verdict, as on UDP: it is a bypass
        // signal in the totals, not a blocked site. Every other refused name is logged `tcp53-refused`.
        record(now, s.client, q.qtype, &q.name[..q.nl], if v.bypass() { v } else { Verdict::Tcp53Refused });
        return true;
    }
    record(now, s.client, q.qtype, &q.name[..q.nl], v);
    false
}

/// Questions that may still be judged in this segment; `over`: at least one was left unjudged.
struct Budget {
    left: u32,
    over: bool,
}

enum Fed {
    /// the segment ended inside the message
    More,
    /// the message ended (bytes of the next one may follow)
    Done,
    /// its name is blocked for this device
    Refuse,
}

/// Give message `p` the bytes of `pay` from `*o` on, up to the message's end. The question is judged once, as soon
/// as it parses from the bytes kept (a message cut inside its question waits for more).
fn part_feed(p: &mut Part, pay: &[u8], o: &mut usize, s: &Seg, now: u64, b: &mut Budget) -> Fed {
    for _ in 0..2 {
        if p.have >= 2 {
            break;
        }
        let Some(&b) = pay.get(*o) else { return Fed::More };
        if let Some(d) = p.buf.get_mut(p.have as usize) {
            *d = b;
        }
        p.have += 1;
        *o += 1;
    }
    let need = 2 + u16::from_be_bytes([p.buf[0], p.buf[1]]) as usize;
    let have = (p.have as usize).min(need);
    let take = pay.len().saturating_sub(*o).min(need - have);
    let keep = take.min(TJ_CAP.saturating_sub(have));
    if let (Some(d), Some(b)) = (p.buf.get_mut(have..have + keep), pay.get(*o..*o + keep)) {
        d.copy_from_slice(b);
    }
    *o += take;
    let have = have + take;
    p.have = have as u32;
    if !p.judged && have >= 2 + 17 && b.left == 0 {
        // `TJ_MSGS` questions of this segment were judged already: this one is not (the walk goes on, for the position)
        p.judged = true;
        b.over = true;
    }
    if !p.judged && have >= 2 + 17 {
        b.left -= 1;
    }
    if !p.judged {
        // 17 = the shortest query (header, root name, type, class), as the single-segment check always required
        match p.buf.get(2..have.min(TJ_CAP)).filter(|d| d.len() >= 17).and_then(|d| crate::lansvc::dns_query_for(s.client, d)) {
            Some(q) => {
                p.judged = true;
                if tcp_verdict(&q, s, now) {
                    return Fed::Refuse;
                }
            }
            None => p.judged = have >= need.min(TJ_CAP), // everything that will be kept is here: not a query
        }
    }
    if have < need { Fed::More } else { Fed::Done }
}

/// Plain DNS over TCP (see the F-10 note above).
fn tcp53(s: &Seg, now: u64) -> Dec {
    let (Some(&offb), Some(&flags), Some(sport)) = (s.l4.get(12), s.l4.get(13), rd16(s.l4, 0)) else { return Dec::Pass };
    if flags & 0x12 == 0x02 && !s.v6 {
        crate::dnswatch::tcp_syn(s.client); // audit E7: TCP/53 connections, events only (IPv6: `packet6` did)
    }
    let fl = TFlow { client: s.client, src6: s.src6, dst: s.dst, sport: sport as u16, rx: false };
    // a new connection on this port: what was kept for the old one is given up (before the empty-payload return)
    if flags & 0x12 == 0x02 && unsafe { TJ_OPEN } > 0 {
        tjoin_drop(&fl);
    }
    let doff = ((offb >> 4) as usize) * 4;
    let Some(pay) = s.l4.get(doff..).filter(|p| doff >= 20 && !p.is_empty()) else { return Dec::Pass };
    let Some(sq) = s.l4.get(4..8) else { return Dec::Pass };
    // data in a SYN segment starts one after its sequence number
    let seq = u32::from_be_bytes([sq[0], sq[1], sq[2], sq[3]]).wrapping_add((flags & 0x02 != 0) as u32);
    if unsafe { TM_OPEN } > 0 && tmark_hit(&fl, seq, now) {
        st().x[X_TCP_MARK] += 1;
        return Dec::Reject;
    }
    let (old, kept) = if unsafe { TJ_OPEN } > 0 { tjoin_take(&fl, seq, pay.len(), now) } else { (false, None) };
    // `old`: behind the next byte. Read alone from byte 0 with a fresh part (a new connection's whole query is
    // judged; an honest mid-message retransmission does not parse); the kept part stays, nothing is kept for this one.
    let cont = kept.is_some();
    let (mut part, mark0, mut o) = kept.unwrap_or((PART0, seq, 0));
    let mut seq0 = mark0;
    let mut first = cont && !part.judged;
    let mut b = Budget { left: TJ_MSGS, over: false };
    // every message takes at least its 2-byte length, so this bound is never the reason the walk ends
    for _ in 0..pay.len() / 2 + 2 {
        if o >= pay.len() {
            break;
        }
        let r = part_feed(&mut part, pay, &mut o, s, now, &mut b);
        if first && part.judged {
            st().x[X_TCP_JOINED] += 1;
        }
        first = false;
        match r {
            Fed::More => break,
            Fed::Done => {
                part = PART0;
                seq0 = seq;
            }
            Fed::Refuse => {
                if cont {
                    tmark_add(&fl, mark0, now);
                }
                return Dec::Reject;
            }
        }
    }
    if b.over {
        st().x[X_TCP_UNCHECKED] += 1;
    }
    if part.have > 0 && !old {
        tjoin_put(&fl, seq0, seq.wrapping_add(pay.len() as u32), &part, now);
    }
    Dec::Pass
}

/// A DNS reply on its way back to a client (`buf[..len]`, Ethernet/IPv4/UDP src 53, already un-NATed).
/// If its answer chain CNAMEs into a name blocked for that device (`reply_blocked`), it is rewritten in place to
/// NXDOMAIN. Returns the (possibly shorter) frame length.
pub fn on_reply_frame(buf: &mut [u8], len: usize, now: u64) -> usize {
    if buf.get(23) == Some(&6) {
        return reply_tcp4(buf, len, now); // DNS over TCP: reset, never rewritten (see `tcp53_reply`)
    }
    let f = &buf[..len.min(buf.len())];
    if f.len() < 42 + 12 || f[12..14] != [0x08, 0x00] || f[14] != 0x45 || f[23] != 17 {
        return len;
    }
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if 14 + tot > f.len() || u16::from_be_bytes([f[34], f[35]]) != 53 {
        return len;
    }
    let ulen = u16::from_be_bytes([f[38], f[39]]) as usize;
    if ulen < 8 + 12 || 34 + ulen > 14 + tot {
        return len;
    }
    let dns = &f[42..34 + ulen];
    let client = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
    let Some(qend) = reply_blocked(dns, client, &dst_mac(f), now) else { return len };
    // rewrite: header flags RCODE=3, counts 0/0/0, truncate after the question
    let d = &mut buf[42..];
    d[3] = (d[3] & 0xf0) | 3;
    d[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    let nul = 8 + qend;
    buf[16..18].copy_from_slice(&((20 + nul) as u16).to_be_bytes());
    buf[38..40].copy_from_slice(&(nul as u16).to_be_bytes());
    fix_udp4(buf, nul);
    34 + nul
}

/// The device a reply frame is delivered to: the frame's destination address, set by the un-NAT (IPv4) or the router
/// (IPv6). A frame shorter than that has no device.
fn dst_mac(f: &[u8]) -> [u8; 6] {
    f.get(..6).and_then(|m| m.try_into().ok()).unwrap_or([0; 6])
}

/// The reply check both families share. `dns` = the DNS message of a UDP reply on its way to `client`. Some(end of
/// the question) = its answer chain CNAMEs into a name that is blocked for this device: the caller rewrites the reply
/// to NXDOMAIN (already logged `blocked-cname` here). `mac` = the device the reply is delivered to.
///
/// Both names get `decide_for_dev`, the decision a direct query gets: the device's level, the owner's allow and block,
/// and a session pause, which lets ordinary categories through and never malware or phishing (ADR 0057 D4). A queried
/// name on the floor is not checked further. One that an allow (the signed list's, the owner's) or a session let
/// through still loses an answer that leads into malware or phishing (operator 2026-12-28); ordinary categories pass.
/// The way to repair a wrong malware entry behind an alias is to allow the alias itself.
fn reply_blocked(dns: &[u8], client: u32, mac: &[u8; 6], now: u64) -> Option<usize> { #[cfg(feature = "newplace")] let _ = crate::newplace::dns_reply(dns, client); #[cfg(feature = "devcounts")] crate::devcounts::dns_reply(dns, client);
    crate::dnswatch::reply(dns, client); // rule 151: a public name answered with an inside address (event only)
    let h = dns.get(..12)?;
    // the job issuer's DNS log: an upstream NXDOMAIN (rcode 3) for this client and name (observe-only)
    if h[2] & 0x80 != 0 && h[3] & 0x0f == 3 && u16::from_be_bytes([h[4], h[5]]) == 1 && !crate::actions::shield_paused(client) {
        let mut name = [0u8; 256];
        if let Some((nl, _)) = crate::dnswire::read_name(dns, 12, &mut name, false) {
            crate::dnslog::note_nx(client, &name[..nl], now);
        }
    }
    if h[2] & 0x80 == 0 || h[3] & 0x0f != 0 || u16::from_be_bytes([h[4], h[5]]) != 1 {
        return None; // not a successful response with one question
    }
    let an = u16::from_be_bytes([h[6], h[7]]) as usize;
    if an == 0 || (block_table().is_empty() && { #[cfg(feature = "listkey")] { listkey::is_empty() } #[cfg(not(feature = "listkey"))] { true } } && crate::ownerjournal::rule_count() == 0) {
        return None; // nothing can block a name
    }
    // ADR 0050 D4 step 2: the answer walk runs in the EL0 LAN-services server (in-kernel only if it is not loaded)
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WALK) };
    crate::lansvc::dns_walk_for(client, dns, w)?;
    let (qn, qnl, qend) = (&w.qname, w.qnl, w.qend);
    let qname = qn.get(..qnl)?;
    let qv = decide_for_dev(qname, client, mac);
    if qv == Verdict::Floor {
        return None;
    }
    // the owner's allow counts for a name no list blocks too: `decide_for_dev` calls that one `Allowed`, not `AllowRule`
    let allowed = qv == Verdict::AllowRule || crate::ownerjournal::shield_allowed(qname);
    let mut hit = false;
    for k in 0..w.ncname.min(crate::dnswire::MAX_CNAMES) {
        let cn = &w.cnames[k][..w.cnl[k].min(256)];
        if decide_for_dev(cn, client, mac) == Verdict::Blocked && (!allowed || cat_malicious(category_of(cn)) || crate::ioc::domain_listed(cn)) {
            hit = true;
            break;
        }
    }
    if !hit {
        return None;
    }
    let qt = dns.get(qend.checked_sub(4)?..qend)?;
    record(now, client, u16::from_be_bytes([qt[0], qt[1]]), qn.get(..qnl)?, Verdict::BlockedCname);
    Some(qend)
}

// ---- DNS over TCP replies: the CNAME check (operator 2026-12-26) ----------------------------------------------
//
// A reply on a TCP connection (source port 53, to a LAN client) gets the check a UDP reply gets (`reply_blocked`:
// the same decision for the device, the same log entry, `blocked-cname`). Every whole length-prefixed message in a segment is judged from the segment itself, whatever
// its length. A message cut over segments is joined in `RJOINS` with the query reader's helpers and rules (in-order
// bytes only, a repeated segment changes nothing, an overlapping one gives only its new bytes, `TJ_PER_SRC` parts per
// client, `TJ_S` seconds, wrapping sequence compares); a message that has only its 2-byte length in an earlier
// segment is still judged from the segment. Otherwise at most `TJ_CAP` bytes of it are kept: a longer cut message is
// not checked (`tcp_reply_unchecked`), its length is still followed to find the next one.
// Both callers hand over frames only after the NAT (IPv4) or the IPv6 flow table matched a connection a LAN client
// opened, so a host outside cannot fill the tables with segments of its own making.
// On a blocked CNAME the stream is not rewritten and no byte of it is changed. The segment that completes the
// message is not delivered; in its place the client gets a TCP RST from the resolver's address and port with that
// segment's sequence number (the one the client expects next when it has every earlier byte; RFC 9293 3.10.7.4), so
// its resolver library fails at once and does not wait for a timeout. The flow is marked (`RMARKS`, `TM_S` seconds
// after the last hit, `TM_SPAN` sequence numbers from the message's first segment): each later data segment of it
// from the resolver, a retransmission above all, is replaced by a RST with its own sequence number in the same way.
// That also resets a client that did not accept the first RST (it was missing an earlier segment). Segments without
// data pass. The resolver is not reset: it retransmits until it gives up or the client's stack answers with a RST.
// What still passes:
//  - bytes delivered before the CNAME was seen cannot be taken back: the earlier messages of the connection, and
//    the first part of the blocked message itself (the client holds an unfinished message, then the RST);
//  - a SYN-ACK that itself carried the blocked reply is not delivered, but the client is not reset by it: a RST
//    without ACK is not accepted while the client waits for the SYN-ACK (SYN-SENT);
//  - padding: a zone can pad its answer so that the TCP reply is longer than one segment and than the `TJ_CAP`
//    bytes a part keeps. The CNAME then passes, counted only. Walking the records that are in the first segment
//    (a prefix walk) would close most of this; it is a follow-up, not built;
//  - a cut message longer than `TJ_CAP` bytes, a part given up (not the next byte, `TJ_S` seconds without a segment,
//    the slot taken: 8 slots, 4 per client), and the messages after the first `TJ_MSGS` of one segment: all counted
//    in `tcp_reply_unchecked`;
//  - a whole message over 1,984 bytes (the parser's input limit) or one the parser refuses: passes uncounted, as a
//    UDP reply does;
//  - a flow without a kept part is read from byte 0 of each segment: after a give-up the reader can be in the
//    middle of a message and take two bytes there for a length (the query reader's residual, same effect);
//  - a segment wholly behind the next byte (a retransmission) passes unread;
//  - a reply that names the blocked host's address without a CNAME, and a resolver that works with the client to
//    hide the chain: the check is against CNAME cloaking by an honest resolver, on UDP too;
//  - DNS inside TLS, QUIC or HTTPS is not readable here.

/// One message of a reply stream: as `part_feed`, for the reply direction. The 2-byte length, then the message: judged
/// from the segment when all of it is here and only the length was kept, else from the bytes kept once they are all here.
fn reply_feed(p: &mut Part, pay: &[u8], o: &mut usize, client: u32, mac: &[u8; 6], now: u64, b: &mut Budget) -> Fed {
    for _ in 0..2 {
        if p.have >= 2 {
            break;
        }
        let Some(&x) = pay.get(*o) else { return Fed::More };
        if let Some(d) = p.buf.get_mut(p.have as usize) {
            *d = x;
        }
        p.have += 1;
        *o += 1;
    }
    let need = 2 + u16::from_be_bytes([p.buf[0], p.buf[1]]) as usize;
    let have = (p.have as usize).min(need);
    let rest = pay.get(*o..).unwrap_or(&[]);
    let take = rest.len().min(need - have);
    let whole = have == 2 && take == need - 2;
    let keep = if whole { 0 } else { take.min(TJ_CAP.saturating_sub(have)) };
    if let (Some(d), Some(x)) = (p.buf.get_mut(have..have + keep), rest.get(..keep)) {
        d.copy_from_slice(x);
    }
    *o += take;
    p.have = (have + take) as u32;
    if have + take < need {
        if need > TJ_CAP && !p.judged && have + take > 2 {
            // cut inside the message, and longer than a part keeps: counted now, once; only its length is followed
            // from here on (with nothing but the length here, the next segment may still bring the message whole)
            p.judged = true;
            st().x[X_TCPR_UNCHECKED] += 1;
        }
        return Fed::More;
    }
    if p.judged {
        return Fed::Done;
    }
    let Some(dns) = (if whole { rest.get(..take) } else { p.buf.get(2..need) }) else {
        st().x[X_TCPR_UNCHECKED] += 1; // not reachable: a part that is not `judged` has need <= TJ_CAP
        return Fed::Done;
    };
    if b.left == 0 {
        b.over = true; // `TJ_MSGS` messages of this segment were judged already (each can be a call into the EL0 parser)
        return Fed::Done;
    }
    b.left -= 1;
    if reply_blocked(dns, client, mac, now).is_some() { Fed::Refuse } else { Fed::Done }
}

/// One TCP segment from a resolver (`tcp` = its TCP header and data, cut at the IP length; source port 53) on its way
/// to the client of flow `fl`. Some(k): do not deliver it, reset the client (a blocked CNAME in it, or its flow is
/// marked) with the segment's sequence number plus `k`. `k` is the number of the segment's first bytes the reader had
/// taken before (an overlapping segment that continues a kept part): the client holds those bytes already, so the
/// sequence number it accepts is the reader's next byte, not the segment's first. 0 for every other segment.
fn tcp53_reply(tcp: &[u8], fl: &TFlow, mac: &[u8; 6], now: u64) -> Option<u32> {
    let (Some(&offb), Some(&flags), Some(sq)) = (tcp.get(12), tcp.get(13), tcp.get(4..8)) else { return None };
    // the resolver's SYN (SYN-ACK): a new connection on this port. What was kept for the old one is given up, and so
    // is its mark (the query side drops a kept part on the client's SYN in the same way).
    if flags & 0x02 != 0 && *tj_open(true) > 0 {
        tjoin_drop(fl);
    }
    if flags & 0x02 != 0 && *tm_open(true) > 0 {
        for m in tm_tab(true).iter_mut().filter(|m| m.used && m.fl == *fl) {
            m.used = false;
            let open = tm_open(true);
            *open = open.saturating_sub(1);
        }
    }
    let doff = ((offb >> 4) as usize) * 4;
    let pay = tcp.get(doff..).filter(|p| doff >= 20 && !p.is_empty() && flags & 0x04 == 0)?;
    // data in a SYN segment starts one after its sequence number
    let seq = u32::from_be_bytes([sq[0], sq[1], sq[2], sq[3]]).wrapping_add((flags & 0x02 != 0) as u32);
    if *tm_open(true) > 0 && tmark_hit(fl, seq, now) {
        st().x[X_TCPR_MARK] += 1;
        return Some(0);
    }
    let (old, kept) = if *tj_open(true) > 0 { tjoin_take(fl, seq, pay.len(), now) } else { (false, None) };
    if old {
        return None; // every byte of it was read before: nothing changes
    }
    let (mut part, mark0, mut o) = kept.unwrap_or((PART0, seq, 0));
    let skipped = o as u32; // fewer than the segment's length (`tjoin_take`)
    let mut seq0 = mark0;
    let mut b = Budget { left: TJ_MSGS, over: false };
    // every message takes at least its 2-byte length, so this bound is never the reason the walk ends
    for _ in 0..pay.len() / 2 + 2 {
        if o >= pay.len() {
            break;
        }
        match reply_feed(&mut part, pay, &mut o, fl.client, mac, now, &mut b) {
            Fed::More => break,
            Fed::Done => {
                part = PART0;
                seq0 = seq;
            }
            Fed::Refuse => {
                // from the first segment this one continues, so a retransmission of any of them is caught
                tmark_add(fl, mark0, now);
                st().x[X_TCPR_REFUSED] += 1;
                return Some(skipped);
            }
        }
    }
    if b.over {
        st().x[X_TCPR_UNCHECKED] += 1;
    }
    if part.have > 0 {
        tjoin_put(fl, seq0, seq.wrapping_add(pay.len() as u32), &part, now);
    }
    None
}

/// Turn the TCP segment at `t` (its first 20 bytes) into a bare RST with the segment's sequence number plus `add`
/// (and one more when it carried SYN), no ACK, no options, window 0. The caller cuts the packet after these 20 bytes
/// and sets the checksum.
fn rst_header(t: &mut [u8], add: u32) {
    let Some(t) = t.get_mut(..20) else { return };
    let q = u32::from_be_bytes([t[4], t[5], t[6], t[7]]).wrapping_add(add).wrapping_add((t[13] & 0x02 != 0) as u32);
    t[4..8].copy_from_slice(&q.to_be_bytes());
    t[8..12].fill(0);
    t[12] = 5 << 4;
    t[13] = 0x04;
    t[14..20].fill(0);
}

/// `on_reply_frame` for TCP: an un-NATed Ethernet/IPv4 frame for a LAN client. A segment from port 53 goes through
/// `tcp53_reply`; a refused one becomes the RST described there (same addresses and ports, IP length cut to the
/// headers, both checksums set) and its length is returned. Anything else, fragments included, is returned as it is.
fn reply_tcp4(buf: &mut [u8], len: usize, now: u64) -> usize {
    let Some(f) = buf.get(..len) else { return len };
    if f.get(12..14) != Some(&[0x08, 0x00][..]) || f.get(23) != Some(&6) {
        return len;
    }
    let (Some(&vihl), Some(tot), Some(frag)) = (f.get(14), rd16(f, 16), rd16(f, 20)) else { return len };
    let ihl = ((vihl & 0x0f) as usize) * 4;
    if vihl >> 4 != 4 || ihl < 20 || frag & 0x3fff != 0 || tot < ihl + 20 {
        return len;
    }
    let l4 = 14 + ihl;
    let (Some(ad), Some(tcp)) = (f.get(26..34), f.get(l4..14 + tot)) else { return len };
    let (Some(53), Some(cport)) = (rd16(tcp, 0), rd16(tcp, 2)) else { return len };
    let mut dst = [0u8; 16];
    dst[12..16].copy_from_slice(&ad[..4]);
    let fl = TFlow { client: u32::from_be_bytes([ad[4], ad[5], ad[6], ad[7]]), src6: [0; 16], dst, sport: cport as u16, rx: true };
    let Some(add) = tcp53_reply(tcp, &fl, &dst_mac(f), now) else { return len };
    // l4 + 20 <= 14 + tot <= len was checked above, so the three `else` arms below are never taken
    let Some(fr) = buf.get_mut(..l4 + 20) else { return len };
    fr[16..18].copy_from_slice(&((ihl + 20) as u16).to_be_bytes());
    fr[24..26].fill(0);
    let c = csum(&fr[14..l4], 0);
    fr[24..26].copy_from_slice(&c.to_be_bytes());
    rst_header(&mut fr[l4..], add);
    let mut ps = 6u32 + 20;
    for k in (26..34).step_by(2) {
        ps += u16::from_be_bytes([fr[k], fr[k + 1]]) as u32;
    }
    let c = csum(&fr[l4..], ps);
    fr[l4 + 16..l4 + 18].copy_from_slice(&c.to_be_bytes());
    l4 + 20
}

/// The IPv6 twin (`f` = Ethernet/IPv6, the TCP header at byte 54: the router delivers no extension headers here).
fn reply_tcp6(buf: &mut [u8], len: usize, client: u32, now: u64) -> usize {
    let Some(f) = buf.get(..len) else { return len };
    if f.get(12..14) != Some(&[0x86, 0xdd][..]) || f.get(14).map(|b| b >> 4) != Some(6) || f.get(20) != Some(&6) {
        return len;
    }
    let Some(plen) = rd16(f, 18).filter(|&p| p >= 20) else { return len };
    let (Some(rs), Some(cl), Some(tcp)) = (f.get(22..38), f.get(38..54), f.get(54..54 + plen)) else { return len };
    let (Some(53), Some(cport)) = (rd16(tcp, 0), rd16(tcp, 2)) else { return len };
    let (mut src6, mut dst) = ([0u8; 16], [0u8; 16]);
    src6.copy_from_slice(cl);
    dst.copy_from_slice(rs);
    let fl = TFlow { client, src6, dst, sport: cport as u16, rx: true };
    let Some(add) = tcp53_reply(tcp, &fl, &dst_mac(f), now) else { return len };
    // 74 <= 54 + plen <= len was checked above, so this `else` arm is never taken
    let Some(fr) = buf.get_mut(..74) else { return len };
    fr[18..20].copy_from_slice(&20u16.to_be_bytes());
    rst_header(&mut fr[54..], add);
    let c = hal::ip6::l4_csum(&dst, &src6, 6, &fr[54..74]);
    fr[70..72].copy_from_slice(&c.to_be_bytes());
    74
}

/// F-14: a DNS reply on its way back to a client over IPv6 (`buf[..len]` = the Ethernet/IPv6/UDP frame the router
/// is about to deliver, source port 53; `client` = the device's attribution). The check is `reply_blocked`, the one
/// IPv4 uses; a reply that CNAMEs into a blocked name is rewritten in place to NXDOMAIN, with the UDP checksum
/// recomputed. Returns the (possibly shorter) frame length.
pub fn on_reply_frame6(buf: &mut [u8], len: usize, client: u32, now: u64) -> usize {
    if buf.get(20) == Some(&6) {
        return reply_tcp6(buf, len, client, now); // DNS over TCP: reset, never rewritten (see `tcp53_reply`)
    }
    let Some(f) = buf.get(..len) else { return len };
    if f.get(12..14) != Some(&[0x86, 0xdd][..]) || f.get(14).map(|b| b >> 4) != Some(6) || f.get(20) != Some(&17) || f.get(54..56) != Some(&[0, 53][..]) {
        return len;
    }
    let (Some(plen), Some(ulen)) = (rd16(f, 18), rd16(f, 58)) else { return len };
    if ulen < 8 + 12 || ulen > plen || 54 + plen > f.len() {
        return len;
    }
    let Some(qend) = f.get(62..54 + ulen).and_then(|dns| reply_blocked(dns, client, &dst_mac(f), now)) else { return len };
    // rewrite: RCODE=3, counts 0/0/0, cut after the question; the IPv6 payload length and the UDP length follow
    let nul = 8 + qend;
    let Some(fr) = buf.get_mut(..54 + nul).filter(|_| qend >= 12 && nul <= ulen) else { return len };
    fr[65] = (fr[65] & 0xf0) | 3;
    fr[68..74].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    fr[18..20].copy_from_slice(&(nul as u16).to_be_bytes());
    fr[58..60].copy_from_slice(&(nul as u16).to_be_bytes());
    fix_udp6(fr);
    st().x[X_V6_CNAME] += 1;
    54 + nul
}

// ---------------------------------------------------------------------------------------------------
// Visibility (ADR 0052 D7)

const NC: usize = 16;
const C_UNPARSABLE: usize = 15;
const RING: usize = 256;
const TOPK: usize = 32;
const CLIENTS: usize = 64;
const NAME_MAX: usize = 64;

#[derive(Clone, Copy)]
struct Ent {
    t: u64,
    client: u32,
    qtype: u16,
    v: u8,
    nl: u8,
    /// ADR 0057 D5: the category + level behind a blocked / level-allowed answer (CAT_NONE otherwise)
    cat: u8,
    lvl: u8,
    name: [u8; NAME_MAX],
}
const ENT0: Ent = Ent { t: 0, client: 0, qtype: 0, v: 0, nl: 0, cat: CAT_NONE, lvl: 0, name: [0; NAME_MAX] };

#[derive(Clone, Copy)]
struct Top {
    h: u64,
    count: u32,
    err: u32,
    nl: u8,
    name: [u8; NAME_MAX],
}
const TOP0: Top = Top { h: 0, count: 0, err: 0, nl: 0, name: [0; NAME_MAX] };

#[derive(Clone, Copy)]
struct Cli {
    ip: u32,
    queries: u32,
    blocked: u32,
    bypass: u32,
    last_bypass: u8,
}
const CLI0: Cli = Cli { ip: 0, queries: 0, blocked: 0, bypass: 0, last_bypass: 0 };

struct Stats {
    c: [u64; NC],
    ring: [Ent; RING],
    rhead: usize,
    rlen: usize,
    top: [Top; TOPK],
    ntop: usize,
    cli: [Cli; CLIENTS],
    ncli: usize,
    last_blocked: Ent,
    dga: u64,
    ioc: u64,
    /// F-10: first fragments of fragmented UDP DNS queries dropped (Shield-on devices only).
    frag_query: u64,
    /// Per-transport counters (`X_*`), printed on the `[SHIELD]` status line.
    x: [u64; NX],
}
/// DNS over QUIC (UDP 853) packets refused / passed under `encrypted_dns=allow`.
const X_DOQ_REFUSED: usize = 0;
const X_DOQ_SEEN: usize = 1;
/// IPv6: queries answered by the AP (NXDOMAIN / NODATA); packets refused (TCP 53 blocked name, DoT, DoQ); replies
/// rewritten for a CNAME into a blocked name.
const X_V6_ANSWERED: usize = 2;
const X_V6_REFUSED: usize = 3;
const X_V6_CNAME: usize = 4;
/// DNS over TCP: questions judged from more than one segment; not checked (kept parts given up, and segments
/// with more than `TJ_MSGS` questions); segments refused because their flow was marked.
const X_TCP_JOINED: usize = 5;
const X_TCP_UNCHECKED: usize = 6;
const X_TCP_MARK: usize = 7;
/// DNS over TCP replies: messages refused for a CNAME into a blocked name (the client was reset); not checked (see
/// `tcp53_reply`); later data segments of a refused flow replaced by a RST.
const X_TCPR_REFUSED: usize = 8;
const X_TCPR_UNCHECKED: usize = 9;
const X_TCPR_MARK: usize = 10;
const NX: usize = 11;
// All-zero initializer (ENTZ, not ENT0's cat = CAT_NONE) keeps ST in .bss: ring rows are read only
// after push() wrote them and last_blocked.cat is never read (image budget, ~27 KB).
const ENTZ: Ent = Ent { cat: 0, ..ENT0 };
static mut ST: Stats = Stats { c: [0; NC], ring: [ENTZ; RING], rhead: 0, rlen: 0, top: [TOP0; TOPK], ntop: 0, cli: [CLI0; CLIENTS], ncli: 0, last_blocked: ENTZ, dga: 0, ioc: 0, frag_query: 0, x: [0; NX] };

fn st() -> &'static mut Stats {
    unsafe { &mut *core::ptr::addr_of_mut!(ST) }
}

fn stat_unparsable() {
    st().c[C_UNPARSABLE] += 1;
}

pub fn reset_stats() {
    let s = st();
    s.c = [0; NC];
    s.rhead = 0;
    s.rlen = 0;
    s.ntop = 0;
    s.ncli = 0;
    s.last_blocked = ENT0;
    s.dga = 0;
    s.ioc = 0;
    s.frag_query = 0;
    s.x = [0; NX];
    reset_flows();
}

/// Rule 126 enforcement (operator 2026-11-10): a TLS connection that bypassed DNS (DoH / pinned IP / stale answer)
/// to a name in a Shield BLOCK category for that device was refused. Logged in the Shield query log like a DNS
/// block — the matched category comes from the per-device decision just made — with qtype 443 marking "TLS SNI".
pub const QTYPE_TLS_SNI: u16 = 443;
pub fn record_tls_block(client: u32, name: &[u8]) {
    record(crate::clock::ticks(), client, QTYPE_TLS_SNI, name, Verdict::Blocked);
}
/// A TLS connection to a known DoH resolver name was refused under `encrypted_dns=block` (`ja4::record`): logged
/// `doh-blocked` with qtype 443, so the entry reads as a resolver refused on TLS and not as a blocked site.
pub fn record_tls_doh(client: u32, name: &[u8]) {
    record(crate::clock::ticks(), client, QTYPE_TLS_SNI, name, Verdict::DohBlocked);
}

fn record(t: u64, client: u32, qtype: u16, name: &[u8], v: Verdict) {
    // the job issuer's per-device DNS log (observe-only; a blocked name was answered NXDOMAIN by Shield)
    crate::dnslog::note_query(client, name, t, matches!(v, Verdict::Blocked | Verdict::BlockedCname));
    let s = st();
    s.c[v as usize] += 1;
    let nl = name.len().min(NAME_MAX);
    let (cat, lvl) = match v {
        Verdict::Blocked | Verdict::BlockedCname | Verdict::LevelAllowed | Verdict::Paused | Verdict::Tcp53Refused => unsafe { (LAST_CAT, LAST_LVL) },
        _ => (CAT_NONE, 0),
    };
    let mut e = Ent { t, client, qtype, v: v as u8, nl: nl as u8, cat, lvl, name: [0; NAME_MAX] };
    e.name[..nl].copy_from_slice(&name[..nl]);
    s.ring[(s.rhead + s.rlen) % RING] = e;
    if s.rlen < RING {
        s.rlen += 1;
    } else {
        s.rhead = (s.rhead + 1) % RING;
    }
    let blocked = matches!(v, Verdict::Blocked | Verdict::BlockedCname | Verdict::Tcp53Refused);
    if blocked {
        s.last_blocked = e;
        // space-saving top-K
        let h = fnv(name);
        if let Some(t) = s.top[..s.ntop].iter_mut().find(|t| t.h == h) {
            t.count += 1;
        } else if s.ntop < TOPK {
            s.top[s.ntop] = Top { h, count: 1, err: 0, nl: nl as u8, name: e.name };
            s.ntop += 1;
        } else {
            let m = (0..TOPK).min_by_key(|&i| s.top[i].count).unwrap_or(0);
            let base = s.top[m].count;
            s.top[m] = Top { h, count: base + 1, err: base, nl: nl as u8, name: e.name };
        }
    }
    // per client
    let i = match s.cli[..s.ncli].iter().position(|c| c.ip == client) {
        Some(i) => i,
        None if s.ncli < CLIENTS => {
            s.cli[s.ncli] = Cli { ip: client, ..CLI0 };
            s.ncli += 1;
            s.ncli - 1
        }
        None => {
            let m = (0..CLIENTS).min_by_key(|&i| s.cli[i].queries).unwrap_or(0);
            s.cli[m] = Cli { ip: client, ..CLI0 };
            m
        }
    };
    let c = &mut s.cli[i];
    c.queries += 1;
    if blocked {
        c.blocked += 1;
    }
    if v.bypass() {
        c.bypass += 1;
        c.last_bypass = v as u8;
    }
}

/// Totals for the Shield tile: (queries, blocked incl. CNAME/TCP, bypass signals).
pub fn totals() -> (u64, u64, u64) {
    let c = &st().c;
    let q: u64 = c[..C_UNPARSABLE].iter().sum();
    let b = c[Verdict::Blocked as usize] + c[Verdict::BlockedCname as usize] + c[Verdict::Tcp53Refused as usize];
    let by = c[Verdict::Ddr as usize] + c[Verdict::Canary as usize] + c[Verdict::RelaySeen as usize] + c[Verdict::RelayBlocked as usize]
        + c[Verdict::DohSeen as usize] + c[Verdict::DohBlocked as usize] + c[Verdict::DotRefused as usize];
    (q, b, by)
}

/// The last blocked name and its client (heartbeat).
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn last_blocked(out: &mut [u8; NAME_MAX]) -> (usize, u32) {
    let e = st().last_blocked;
    out[..e.nl as usize].copy_from_slice(&e.name[..e.nl as usize]);
    (e.nl as usize, e.client)
}

/// Queries Shield let through that scored as DGA / lookalike / tunnel (detections raised).
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn dga_hits() -> u64 {
    st().dga
}

/// F-10: fragmented UDP DNS queries dropped (first fragments, Shield-on devices).
pub fn frag_query() -> u64 {
    st().frag_query
}

/// The per-transport counters for the status line, in this order: DoQ packets refused, DoQ packets passed
/// (`encrypted_dns=allow`), IPv6 queries answered by the AP, IPv6 packets refused, IPv6 replies rewritten (CNAME),
/// TCP questions judged from more than one segment, TCP parts given up unchecked, TCP segments refused by a mark,
/// TCP replies refused (blocked CNAME), TCP replies not checked, TCP reply segments reset by a mark.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn transport_counters() -> [u64; NX] {
    st().x
}

#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn counter(v: Verdict) -> u64 {
    st().c[v as usize]
}

#[cfg(feature = "netsvc")]
fn ip4(w: &mut JsonBuf, ip: u32) {
    let _ = write!(w, "\"{}.{}.{}.{}\"", ip >> 24, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
}

/// `GET /api/dns`. `epoch` converts cntpct ticks to epoch ms.
#[cfg(feature = "netsvc")]
pub fn render(out: &mut JsonBuf, epoch: &dyn Fn(u64) -> u64, recent: usize) {
    let s = st();
    let i = info();
    let p = policy();
    let _ = write!(out, "{{\"lists\":{{\"blocked_domains\":{},\"allowed_domains\":{},\"block_file\":\"{}\",\"allow_file\":\"{}\",\"signed\":{},\"generation\":{},\"skipped_lines\":{},\"truncated\":{},\"refused\":",
        block_len(), allow_len(), ["none", "loaded", "refused"][i.block_file as usize % 3], ["none", "loaded", "refused"][i.allow_file as usize % 3],
        i.signed, i.generation, i.skipped_lines, i.truncated);
    match i.refused {
        Some(e) => {
            let _ = write!(out, "\"{:?}\"", e);
        }
        None => out.raw("null"),
    } #[cfg(feature = "listkey")] listkey::render(out);
    let _ = write!(out, "}},\"policy\":{{\"encrypted_dns\":\"{}\",\"private_relay\":\"{}\",\"level\":\"{}\",\"strict_adult\":{}}},\"counters\":{{",
        if p.encrypted_dns_block { "block" } else { "allow" }, if p.private_relay_block { "block" } else { "report" }, p.level.name(), p.strict_adult);
    for (k, n) in s.c.iter().enumerate() {
        let name = if k == C_UNPARSABLE { "unparsable" } else { ALL[k].name() };
        let _ = write!(out, "{}\"{}\":{}", if k > 0 { "," } else { "" }, name, n);
    }
    out.raw("},\"top_blocked\":[");
    let mut idx = [0usize; TOPK];
    for (k, x) in idx.iter_mut().enumerate().take(s.ntop) {
        *x = k;
    }
    hal::coldsort::sort_by(&mut idx[..s.ntop], |&a, &b| s.top[a].count > s.top[b].count);
    for (n, &k) in idx[..s.ntop].iter().enumerate() {
        let t = &s.top[k];
        out.raw(if n > 0 { ",{\"name\":" } else { "{\"name\":" });
        out.string(core::str::from_utf8(&t.name[..t.nl as usize]).unwrap_or("?"));
        let _ = write!(out, ",\"count\":{},\"max_overcount\":{}}}", t.count, t.err);
    }
    out.raw("],\"clients\":[");
    for (n, c) in s.cli[..s.ncli].iter().enumerate() {
        out.raw(if n > 0 { ",{\"ip\":" } else { "{\"ip\":" });
        ip4(out, c.ip);
        let _ = write!(out, ",\"queries\":{},\"blocked\":{},\"bypass\":{}", c.queries, c.blocked, c.bypass);
        if c.bypass > 0 {
            let _ = write!(out, ",\"last_bypass\":\"{}\"", ALL[c.last_bypass as usize % ALL.len()].name());
        }
        out.raw("}");
    }
    out.raw("],\"recent\":[");
    let n = recent.min(s.rlen);
    let mut k = 0usize;
    for j in 0..n {
        let e = &s.ring[(s.rhead + s.rlen - 1 - j) % RING];
        let m = out.mark();
        out.raw(if k > 0 { ",{\"ts\":" } else { "{\"ts\":" });
        let ms = epoch(e.t);
        let _ = write!(out, "{}.{:03},\"client\":", ms / 1000, ms % 1000);
        ip4(out, e.client);
        let _ = write!(out, ",\"qtype\":{},\"name\":", e.qtype);
        out.string(core::str::from_utf8(&e.name[..e.nl as usize]).unwrap_or("?"));
        let vn = ALL[e.v as usize % ALL.len()].name();
        let _ = write!(out, ",\"verdict\":\"{}\"", vn);
        if e.cat != CAT_NONE {
            let _ = write!(out, ",\"category\":\"{}\",\"level\":\"{}\"", cat_name(e.cat), ["relaxed", "balanced", "strict"][e.lvl as usize % 3]);
        }
        out.raw("}");
        if out.overflow || out.len + 48 > out.capacity() {
            out.rewind(m);
            break;
        }
        k += 1;
    }
    let _ = write!(out, "],\"recent_count\":{},\"dga_suspects\":{},\"ioc_domain_hits\":{}}}", k, s.dga, s.ioc);
}

// ---------------------------------------------------------------------------------------------------
// [P-shield]

/// Test helper: an Ethernet/IPv4/UDP query client 10.99.0.10:5353 -> `dst`:53.
pub fn test_query(name: &[u8], qtype: u16, edns: bool, dst: [u8; 4], out: &mut [u8]) -> usize {
    let mut d = [0u8; 320];
    d[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    d[2] = 0x01;
    d[5] = 1;
    d[11] = edns as u8;
    let mut o = 12;
    for label in name.split(|&c| c == b'.') {
        d[o] = label.len() as u8;
        d[o + 1..o + 1 + label.len()].copy_from_slice(label);
        o += 1 + label.len();
    }
    d[o] = 0;
    o += 1;
    d[o..o + 4].copy_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0, 1]);
    o += 4;
    if edns {
        d[o..o + 11].copy_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        o += 11;
    }
    let total = 42 + o;
    out[..14].copy_from_slice(&[2, 0, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 0x10, 0x08, 0x00]);
    out[14..34].copy_from_slice(&[0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 99, 0, 10, 0, 0, 0, 0]);
    out[30..34].copy_from_slice(&dst);
    out[16..18].copy_from_slice(&((20 + 8 + o) as u16).to_be_bytes());
    out[34..36].copy_from_slice(&5353u16.to_be_bytes());
    out[36..38].copy_from_slice(&53u16.to_be_bytes());
    out[38..40].copy_from_slice(&((8 + o) as u16).to_be_bytes());
    out[42..total].copy_from_slice(&d[..o]);
    fix_udp4(out, 8 + o);
    total
}

/// Test helper: the Ethernet/IPv6 twin of an Ethernet/IPv4 (no options) test frame: the same MACs and transport
/// bytes, 2001:db8::<IPv4 source> -> 2001:db8:ee::<IPv4 destination>. The transport checksum is not recomputed
/// (Shield does not verify it on the way in).
fn test_v6_of(f4: &[u8], out: &mut [u8]) -> usize {
    let l4 = &f4[34..];
    let n = 54 + l4.len();
    out[..54].fill(0);
    out[..12].copy_from_slice(&f4[..12]);
    out[12..14].copy_from_slice(&[0x86, 0xdd]);
    out[14] = 0x60;
    out[18..20].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    out[20] = f4[23];
    out[21] = 64;
    out[22..26].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    out[34..38].copy_from_slice(&f4[26..30]);
    out[38..43].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xee]);
    out[50..54].copy_from_slice(&f4[30..34]);
    out[54..n].copy_from_slice(l4);
    n
}

/// Test helper: a TCP segment client 10.99.0.10:`sport` -> 1.1.1.1:53 carrying `pay` at sequence number `seq`
/// (PSH|ACK).
fn test_tcp53(pay: &[u8], sport: u16, seq: u32, out: &mut [u8]) -> usize {
    let n = 54 + pay.len();
    out[..14].copy_from_slice(&[2, 0, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 0x10, 0x08, 0x00]);
    out[14..34].copy_from_slice(&[0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 99, 0, 10, 1, 1, 1, 1]);
    out[16..18].copy_from_slice(&((n - 14) as u16).to_be_bytes());
    out[34..54].fill(0);
    out[34..36].copy_from_slice(&sport.to_be_bytes());
    out[36..38].copy_from_slice(&53u16.to_be_bytes());
    out[38..42].copy_from_slice(&seq.to_be_bytes());
    out[46] = 0x50;
    out[47] = 0x18;
    out[54..n].copy_from_slice(pay);
    n
}

/// Test helper: a TCP segment resolver 1.1.1.1:53 -> client 10.99.0.10:`cport` carrying `pay` at sequence number
/// `seq` (PSH|ACK), as the client's leg sees it after un-NAT.
fn test_tcp53_reply(pay: &[u8], cport: u16, seq: u32, out: &mut [u8]) -> usize {
    let n = test_tcp53(pay, cport, seq, out);
    out[..12].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0, 0, 0x10, 2, 0, 0, 0, 0, 1]);
    out[26..34].copy_from_slice(&[1, 1, 1, 1, 10, 99, 0, 10]);
    out[34..36].copy_from_slice(&53u16.to_be_bytes());
    out[36..38].copy_from_slice(&cport.to_be_bytes());
    n
}

/// A bare RST from 1.1.1.1:53 to 10.99.0.10 with sequence number `seq`: 54 bytes, lengths and both checksums right.
fn rst4_ok(r: &[u8], seq: u32) -> bool {
    if r.len() != 54 {
        return false;
    }
    let mut ps = 6u32 + 20;
    for k in (26..34).step_by(2) {
        ps += u16::from_be_bytes([r[k], r[k + 1]]) as u32;
    }
    r[16..18] == [0, 40] && csum(&r[14..34], 0) == 0 && csum(&r[34..54], ps) == 0 && r[26..34] == [1, 1, 1, 1, 10, 99, 0, 10]
        && r[34..36] == [0, 53] && r[38..42] == seq.to_be_bytes() && r[46] == 0x50 && r[47] == 0x04
}

/// The `[P-shield]` rows for the CNAME check on DNS-over-TCP replies (the test lists are loaded by the caller), in
/// the order they are printed: a whole reply with a blocked CNAME is reset; a clean reply passes; a reply cut over two
/// segments is reset; a second message in one segment is judged; a segment sent again keeps the reader in step (and
/// the marked flow's retransmission is reset, a bare ACK passes); a long cut reply is counted as not checked and
/// passes; the IPv6 twin; a segment from another source port is not touched; an overlapping segment that completes a
/// blocked reply is reset with the reader's next byte as the sequence number, and the resolver's SYN-ACK clears the mark.
fn reply_tcp_selftest(t1: u64) -> [bool; 9] {
    reset_flows();
    let (mut r, mut sg, mut s6) = ([0u8; 600], [0u8; 900], [0u8; 900]);
    // B = a reply that CNAMEs into a blocked name, C = a clean one, each behind its 2-byte length
    let (mut bs, mut cs) = ([0u8; 300], [0u8; 300]);
    let rn = test_cname_reply(b"shop.example.com", b"tracker.cdn.example", &mut r);
    let b = 2 + rn - 42;
    bs[..2].copy_from_slice(&((rn - 42) as u16).to_be_bytes());
    bs[2..b].copy_from_slice(&r[42..rn]);
    let rn = test_cname_reply(b"shop.example.com", b"cdn.good.example", &mut r);
    let c = 2 + rn - 42;
    cs[..2].copy_from_slice(&((rn - 42) as u16).to_be_bytes());
    cs[2..c].copy_from_slice(&r[42..rn]);
    let (open, marks) = (|| *tj_open(true), || *tm_open(true));
    // (delivered unchanged in length, replaced by a valid RST with the segment's sequence number)
    let mut feed = |pay: &[u8], sport: u16, cport: u16, seq: u32| {
        let n = test_tcp53_reply(pay, cport, seq, &mut sg);
        sg[34..36].copy_from_slice(&sport.to_be_bytes());
        let k = on_reply_frame(&mut sg, n, t1);
        (k == n, sg.get(..k).is_some_and(|f| rst4_ok(f, seq)))
    };
    let (x0, cn0) = (transport_counters(), counter(Verdict::BlockedCname));
    let (p, rst) = feed(&bs[..b], 53, 42100, 1000);
    let whole = !p && rst && transport_counters()[X_TCPR_REFUSED] == x0[X_TCPR_REFUSED] + 1 && counter(Verdict::BlockedCname) == cn0 + 1 && marks() == 1 && open() == 0;
    let (p, _) = feed(&cs[..c], 53, 42101, 1000);
    let clean = p && transport_counters()[X_TCPR_REFUSED] == x0[X_TCPR_REFUSED] + 1 && open() == 0;
    let (p1, _) = feed(&bs[..20], 53, 42102, 500);
    let waits = p1 && open() == 1;
    let (p2, rst) = feed(&bs[20..b], 53, 42102, 520);
    let split = waits && !p2 && rst && open() == 0 && marks() == 2;
    let mut two = [0u8; 600];
    two[..c].copy_from_slice(&cs[..c]);
    two[c..c + b].copy_from_slice(&bs[..b]);
    let (p, rst) = feed(&two[..c + b], 53, 42103, 7000);
    let second = !p && rst;
    let (g1, _) = feed(&bs[..20], 53, 42104, 100);
    let (g2, _) = feed(&bs[..20], 53, 42104, 100);
    let kept = open() == 1;
    let (g3, rst) = feed(&bs[20..b], 53, 42104, 120);
    let xm = transport_counters();
    let (g4, rst2) = feed(&bs[20..b], 53, 42104, 120);
    let (g5, _) = feed(&[], 53, 42104, 120);
    let again = g1 && g2 && kept && !g3 && rst && !g4 && rst2 && g5 && transport_counters()[X_TCPR_MARK] == xm[X_TCPR_MARK] + 1;
    // the blocked reply made 600 bytes long (padding behind its records) and cut at 300: longer than a part keeps
    two[..b].copy_from_slice(&bs[..b]);
    two[b..].fill(0);
    two[..2].copy_from_slice(&598u16.to_be_bytes());
    let xl = transport_counters();
    let (l1, _) = feed(&two[..300], 53, 42105, 100);
    let (l2, _) = feed(&two[300..600], 53, 42105, 400);
    let long = l1 && l2 && open() == 0 && transport_counters()[X_TCPR_UNCHECKED] == xl[X_TCPR_UNCHECKED] + 1 && transport_counters()[X_TCPR_REFUSED] == xl[X_TCPR_REFUSED];
    let xo = transport_counters();
    let (p, _) = feed(&bs[..b], 5353, 42106, 1000);
    let other = p && transport_counters() == xo;
    let n = test_tcp53_reply(&bs[..b], 42107, 3000, &mut sg);
    let n6 = test_v6_of(&sg[..n], &mut s6);
    let k6 = on_reply_frame6(&mut s6, n6, 0x0a63_000a, t1);
    let (mut a6, mut d6) = ([0u8; 16], [0u8; 16]);
    a6.copy_from_slice(&s6[22..38]);
    d6.copy_from_slice(&s6[38..54]);
    let v6 = k6 == 74 && k6 < n6 && s6[18..20] == [0, 20] && s6[54..56] == [0, 53] && s6[58..62] == 3000u32.to_be_bytes() && s6[66] == 0x50 && s6[67] == 0x04
        && hal::ip6::l4_csum(&a6, &d6, 6, &s6[54..74]) == 0 && transport_counters()[X_TCPR_REFUSED] == xo[X_TCPR_REFUSED] + 1;
    // the second segment repeats 10 bytes the reader has and completes the blocked reply: the RST carries the
    // reader's next byte (100 + 20), the sequence number the client expects, not the segment's own (110)
    let n = test_tcp53_reply(&bs[..20], 42108, 100, &mut sg);
    let o1 = on_reply_frame(&mut sg, n, t1) == n;
    let n = test_tcp53_reply(&bs[10..b], 42108, 110, &mut sg);
    let k = on_reply_frame(&mut sg, n, t1);
    let straddle = o1 && k < n && sg.get(..k).is_some_and(|f| rst4_ok(f, 120));
    // the resolver's SYN-ACK on a marked flow clears the mark (a new connection on the client's port)
    let m1 = marks();
    let n = test_tcp53_reply(&[], 42108, 9, &mut sg);
    sg[47] = 0x12;
    let syn_clears = on_reply_frame(&mut sg, n, t1) == n && m1 > 0 && marks() == m1 - 1;
    reset_flows();
    [whole, clean, split, second, again, long, v6, other, straddle && syn_clears]
}

/// An Ethernet/IPv6/UDP frame whose lengths agree and whose UDP checksum verifies.
fn frame6_ok(r: &[u8]) -> bool {
    if r.len() < 74 || r[12..14] != [0x86, 0xdd] || r[20] != 17 {
        return false;
    }
    let (plen, ulen) = (u16::from_be_bytes([r[18], r[19]]) as usize, u16::from_be_bytes([r[58], r[59]]) as usize);
    let (mut s, mut d) = ([0u8; 16], [0u8; 16]);
    s.copy_from_slice(&r[22..38]);
    d.copy_from_slice(&r[38..54]);
    54 + plen == r.len() && ulen == plen && hal::ip6::l4_csum(&s, &d, 17, &r[54..]) == 0
}

fn frame_ok(r: &[u8]) -> bool {
    if r.len() < 54 {
        return false;
    }
    let ulen = u16::from_be_bytes([r[38], r[39]]) as usize;
    let mut ps = 17u32 + ulen as u32;
    for k in (26..34).step_by(2) {
        ps += u16::from_be_bytes([r[k], r[k + 1]]) as u32;
    }
    csum(&r[14..34], 0) == 0 && 34 + ulen == r.len() && csum(&r[34..34 + ulen], ps) == 0
}

/// A reply frame from `src`:53 to the client carrying `qname` CNAME -> `target` (+ an A record).
fn test_cname_reply(qname: &[u8], target: &[u8], out: &mut [u8]) -> usize {
    let mut d = [0u8; 400];
    d[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    d[2] = 0x81;
    d[3] = 0x80;
    d[5] = 1;
    d[7] = 2;
    let mut o = 12;
    for label in qname.split(|&c| c == b'.') {
        d[o] = label.len() as u8;
        d[o + 1..o + 1 + label.len()].copy_from_slice(label);
        o += 1 + label.len();
    }
    d[o] = 0;
    o += 1;
    d[o..o + 4].copy_from_slice(&[0, 1, 0, 1]);
    o += 4;
    // CNAME RR: name = ptr to question
    
    d[o..o + 12].copy_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 0]);
    let rdl_at = o + 10;
    o += 12;
    let tstart = o;
    for label in target.split(|&c| c == b'.') {
        d[o] = label.len() as u8;
        d[o + 1..o + 1 + label.len()].copy_from_slice(label);
        o += 1 + label.len();
    }
    d[o] = 0;
    o += 1;
    let tl = (o - tstart) as u16;
    d[rdl_at..rdl_at + 2].copy_from_slice(&tl.to_be_bytes());
    // A RR for the target (ptr to target)
    d[o..o + 16].copy_from_slice(&[0xC0, tstart as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    o += 16;
    let total = 42 + o;
    out[..14].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0, 0, 0x10, 2, 0, 0, 0, 0, 1, 0x08, 0x00]);
    out[14..34].copy_from_slice(&[0x45, 0, 0, 0, 0, 1, 0x40, 0, 60, 17, 0, 0, 1, 1, 1, 1, 10, 99, 0, 10]);
    out[16..18].copy_from_slice(&((20 + 8 + o) as u16).to_be_bytes());
    out[34..36].copy_from_slice(&53u16.to_be_bytes());
    out[36..38].copy_from_slice(&5353u16.to_be_bytes());
    out[38..40].copy_from_slice(&((8 + o) as u16).to_be_bytes());
    out[42..total].copy_from_slice(&d[..o]);
    fix_udp4(out, 8 + o);
    total
}

pub fn selftest() -> bool {
    use ed25519_compact::{KeyPair, Seed};
    let block = b"# Shield test list\n#! private_relay=block\n0.0.0.0 Ads.Tracker.example\n127.0.0.1 localhost\n||metrics.vendor.example^\n||opt.example^$third-party\n@@||good.ads.example^\nexample.org.\n*.wild.example\nads.example\ncom\n1.2.3.4\nbad/entry.example\nsome junk line here\ntracker.cdn.example\n";
    let allow = b"# allow\nexample.net\nads.example.net\n";
    let (skipped, _) = load_text(block, allow);
    let parse_ok = block_len() == 6 && allow_len() == 3 && skipped == 5 && policy().private_relay_block;
    // precedence
    use Verdict::*;
    let prec = decide(b"ads.tracker.example") == Blocked
        && decide(b"x.y.ADS.Tracker.Example.") == Blocked
        && decide(b"metrics.vendor.example") == Blocked
        && decide(b"opt.example") == Allowed // $option line skipped
        && decide(b"good.ads.example") == AllowRule // more specific allow beats ads.example
        && decide(b"other.ads.example") == Blocked
        && decide(b"z.wild.example") == Blocked
        && decide(b"example.org") == Blocked
        && decide(b"notads.example") == Allowed
        && decide(b"com") == Allowed
        && decide(b"captive.apple.com") == Floor
        && decide(b"x.pool.ntp.org") == Floor
        && decide(b"_dns.resolver.arpa") == Ddr
        && decide(b"use-application-dns.net") == Canary
        && decide(b"mask.icloud.com") == RelayBlocked
        && decide(b"dns.google") == DohBlocked
        && decide(b"example.net") == AllowRule;
    // answers
    reset_stats();
    let me = [2u8, 0, 0, 0, 0, 1];
    let mut q = [0u8; 400];
    let mut out = [0u8; 600];
    let n = test_query(b"ads.tracker.example", 1, true, [8, 8, 8, 8], &mut q);
    let nx_ede = match on_client_frame(&q[..n], &me, &mut out, 1) {
        Act::Answer(k) => frame_ok(&out[..k]) && out[26..30] == [8, 8, 8, 8] && out[30..34] == [10, 99, 0, 10]
            && out[45] & 0x0f == 3 && out[48..50] == [0, 0] && out[52..54] == [0, 1] && out[k - 6..k] == [0, 15, 0, 2, 0, 15],
        _ => false,
    };
    let n = test_query(b"ads.tracker.example", 65, false, [10, 99, 0, 1], &mut q);
    let nx_https = matches!(on_client_frame(&q[..n], &me, &mut out, 2), Act::Answer(k) if frame_ok(&out[..k]) && out[45] & 0x0f == 3 && out[52..54] == [0, 0]);
    let n = test_query(b"_dns.resolver.arpa", 64, false, [1, 1, 1, 1], &mut q);
    let ddr = matches!(on_client_frame(&q[..n], &me, &mut out, 3), Act::Answer(k) if frame_ok(&out[..k]) && out[45] & 0x0f == 0 && out[48..50] == [0, 0]);
    let n = test_query(b"use-application-dns.net", 1, false, [10, 99, 0, 1], &mut q);
    let canary = matches!(on_client_frame(&q[..n], &me, &mut out, 4), Act::Answer(k) if out[45] & 0x0f == 3 && frame_ok(&out[..k]));
    let n = test_query(b"example.com", 1, true, [10, 99, 0, 1], &mut q);
    let pass = matches!(on_client_frame(&q[..n], &me, &mut out, 5), Act::Pass);
    let n = test_query(b"captive.apple.com", 1, false, [10, 99, 0, 1], &mut q);
    let floor = matches!(on_client_frame(&q[..n], &me, &mut out, 6), Act::Pass);
    let trunc = (0..n).all(|l| !matches!(on_client_frame(&q[..l], &me, &mut out, 7), Act::Answer(_)));
    // DoT + TCP/53
    let mut t = [0u8; 120];
    t[..14].copy_from_slice(&[2, 0, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 0x10, 0x08, 0x00]);
    t[14..34].copy_from_slice(&[0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 99, 0, 10, 1, 1, 1, 1]);
    t[34..36].copy_from_slice(&40000u16.to_be_bytes());
    t[36..38].copy_from_slice(&853u16.to_be_bytes());
    t[46] = 0x50;
    t[47] = 0x02; // SYN
    let dot = matches!(on_client_frame(&t[..54], &me, &mut out, 8), Act::Reject);
    let mut tq = [0u8; 200];
    let qn = test_query(b"metrics.vendor.example", 1, false, [1, 1, 1, 1], &mut q);
    let dl = qn - 42;
    tq[..54].copy_from_slice(&t[..54]);
    tq[36..38].copy_from_slice(&53u16.to_be_bytes());
    tq[47] = 0x18; // PSH|ACK
    tq[54..56].copy_from_slice(&(dl as u16).to_be_bytes());
    tq[56..56 + dl].copy_from_slice(&q[42..qn]);
    tq[16..18].copy_from_slice(&((20 + 20 + 2 + dl) as u16).to_be_bytes());
    let tcp53 = matches!(on_client_frame(&tq[..56 + dl], &me, &mut out, 9), Act::Reject);
    // CNAME cloaking
    let mut r = [0u8; 600];
    let rn = test_cname_reply(b"shop.example.com", b"tracker.cdn.example", &mut r);
    let nl = on_reply_frame(&mut r, rn, 10);
    let cname = nl < rn && frame_ok(&r[..nl]) && r[45] & 0x0f == 3 && r[48..54] == [0, 0, 0, 0, 0, 0];
    let rn2 = test_cname_reply(b"shop.example.com", b"cdn.good.example", &mut r);
    let cname_clean = on_reply_frame(&mut r, rn2, 11) == rn2;
    // F-10: the first fragment (MF set, offset 0) of a UDP/53 query for a blocked name. The UDP length names the whole
    // datagram, so it is longer than this fragment (the form that passed as unparsable before).
    let n = test_query(b"ads.tracker.example", 1, false, [8, 8, 8, 8], &mut q);
    let mut fq = [0u8; 400];
    fq[..n].copy_from_slice(&q[..n]);
    fq[20] = 0x20; // MF, offset 0
    fq[38..40].copy_from_slice(&((n - 34 + 100) as u16).to_be_bytes());
    let fq0 = frag_query();
    let frag_drop = matches!(on_client_frame(&fq[..n], &me, &mut out, 12), Act::Drop) && frag_query() == fq0 + 1;
    // the same fragment from a device whose Shield is off passes, not counted
    let off_loaded = crate::devpolicy::load_text(b"aa:bb:cc:00:00:10 full shield=off\n") == 0 && crate::devpolicy::shield_profile(&[0xaa, 0xbb, 0xcc, 0, 0, 0x10]) == crate::devpolicy::ShieldProfile::Off;
    let frag_off = off_loaded && matches!(on_client_frame(&fq[..n], &me, &mut out, 12), Act::Pass) && frag_query() == fq0 + 1;
    crate::devpolicy::load_text(b"");
    // a first fragment to another UDP port passes
    let mut fo = fq;
    fo[36..38].copy_from_slice(&5353u16.to_be_bytes());
    let frag_other = matches!(on_client_frame(&fo[..n], &me, &mut out, 12), Act::Pass) && frag_query() == fq0 + 1;
    // the unfragmented query is answered as before
    let frag_whole = matches!(on_client_frame(&q[..n], &me, &mut out, 12), Act::Answer(k) if frame_ok(&out[..k]) && out[45] & 0x0f == 3) && frag_query() == fq0 + 1;
    // "Allow 1 h": the query for a blocked name goes on its way until the hour is over, and is answered as blocked after it.
    // A name under it is not meant, and malware and phishing stay blocked (`[P-shield-levels]`)
    let hour = {
        let ask = |out: &mut [u8; 600]| (matches!(on_client_frame(&q[..n], &me, out, 12), Act::Pass), matches!(on_client_frame(&q[..n], &me, out, 12), Act::Answer(k) if out[45] & 0x0f == 3 && frame_ok(&out[..k])));
        let before = ask(&mut out) == (false, true);
        let id = crate::actions::add(crate::actions::Kind::ShieldAllow, crate::actions::Target::Domain(fnv(b"ads.tracker.example")), 3600);
        let mut start = 0;
        crate::actions::for_each(&mut |e, now| if Some(e.id) == id { start = now });
        let open = ask(&mut out) == (true, false) && decide(b"x.ads.tracker.example") == Blocked;
        crate::actions::tick(start + 3_599_000);
        let last = ask(&mut out) == (true, false);
        crate::actions::tick(start + 3_600_000);
        let after = ask(&mut out) == (false, true);
        crate::actions::tick(start);
        id.is_some() && before && open && last && after
    };
    // ---- every DNS transport, both families (operator 2026-12-26) ----
    // DNS over QUIC (UDP 853) follows `encrypted_dns` as DoT does: refused (the caller's reject builder answers a
    // UDP packet with an ICMP error), every packet counted, one log entry per device in 10 s
    reset_flows();
    let x0 = transport_counters();
    let n = test_query(b"example.com", 1, false, [1, 1, 1, 1], &mut q);
    let mut dq = [0u8; 400];
    dq[..n].copy_from_slice(&q[..n]);
    dq[36..38].copy_from_slice(&853u16.to_be_bytes());
    let mut rj = [0u8; 1400];
    let dot0 = counter(DotRefused);
    let t1 = 21 + secs(DOQ_LOG_S);
    let doq_refused = matches!(on_client_frame(&dq[..n], &me, &mut out, 20), Act::Reject)
        && matches!(on_client_frame(&dq[..n], &me, &mut out, 21), Act::Reject)
        && transport_counters()[X_DOQ_REFUSED] == x0[X_DOQ_REFUSED] + 2
        && counter(DotRefused) == dot0 + 1
        && matches!(on_client_frame(&dq[..n], &me, &mut out, t1), Act::Reject)
        && counter(DotRefused) == dot0 + 2
        && arch_aarch64::reject::reject4(&dq[..n], &[10, 99, 0, 1], &me, &mut rj).is_some_and(|k| k >= 42 && rj[23] == 1 && rj[34..36] == [3, 13]);
    // another destination from the same device inside the 10 s: refused and counted, no new log entry
    dq[30..34].copy_from_slice(&[9, 9, 9, 9]);
    let doq_rotate = matches!(on_client_frame(&dq[..n], &me, &mut out, t1 + 1), Act::Reject) && counter(DotRefused) == dot0 + 2 && transport_counters()[X_DOQ_REFUSED] == x0[X_DOQ_REFUSED] + 4;
    // `encrypted_dns=allow`: passed, counted and reported
    reset_flows();
    unsafe { POLICY.encrypted_dns_block = false };
    let seen0 = counter(DohSeen);
    let doq_allowed = matches!(on_client_frame(&dq[..n], &me, &mut out, t1), Act::Pass) && transport_counters()[X_DOQ_SEEN] == x0[X_DOQ_SEEN] + 1 && counter(DohSeen) == seen0 + 1;
    unsafe { POLICY.encrypted_dns_block = true };
    // the neighbouring UDP port is not touched
    dq[36..38].copy_from_slice(&854u16.to_be_bytes());
    let xa = transport_counters();
    let doq_other = matches!(on_client_frame(&dq[..n], &me, &mut out, t1), Act::Pass) && transport_counters() == xa;
    // the IPv6 twin: refused, and the reject builder answers with ICMPv6 administratively prohibited
    let mut s6 = [0u8; 700];
    let c6 = 0x0a63_000au32;
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    dq[36..38].copy_from_slice(&853u16.to_be_bytes());
    let n6 = test_v6_of(&dq[..n], &mut s6);
    let doq6 = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Reject)
        && transport_counters()[X_DOQ_REFUSED] == xa[X_DOQ_REFUSED] + 1
        && transport_counters()[X_V6_REFUSED] == xa[X_V6_REFUSED] + 1
        && arch_aarch64::reject::reject6(&s6[..n6], &gua, &me, &mut rj).is_some_and(|k| k > 62 && rj[20] == 58 && rj[54..56] == [1, 1]);
    // F-14, plain DNS over IPv6 with the device's decision: a blocked name is answered NXDOMAIN (+EDE 15) from the
    // resolver address the client asked, with a valid UDP checksum
    let n = test_query(b"ads.tracker.example", 1, true, [8, 8, 8, 8], &mut q);
    let n6 = test_v6_of(&q[..n], &mut s6);
    let v6_nx = match on_client_frame6(&s6[..n6], c6, &me, &mut out, t1) {
        Act::Answer(k) => {
            frame6_ok(&out[..k]) && out[..6] == s6[6..12] && out[22..38] == s6[38..54] && out[38..54] == s6[22..38] && out[54..56] == [0, 53]
                && out[56..58] == s6[54..56] && out[65] & 0x0f == 3 && out[68..70] == [0, 0] && out[72..74] == [0, 1] && out[k - 6..k] == [0, 15, 0, 2, 0, 15]
        }
        _ => false,
    };
    let v6_nx = v6_nx && transport_counters()[X_V6_ANSWERED] == xa[X_V6_ANSWERED] + 1;
    let v6_trunc = (0..n6).all(|l| !matches!(on_client_frame6(&s6[..l], c6, &me, &mut out, t1), Act::Answer(_)));
    // the same query from a device whose Shield is off passes (the per-device decision, as on IPv4)
    let off6 = crate::devpolicy::load_text(b"aa:bb:cc:00:00:10 full shield=off\n") == 0 && matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Pass);
    crate::devpolicy::load_text(b"");
    let n = test_query(b"_dns.resolver.arpa", 64, false, [1, 1, 1, 1], &mut q);
    let n6 = test_v6_of(&q[..n], &mut s6);
    let v6_ddr = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Answer(k) if frame6_ok(&out[..k]) && out[65] & 0x0f == 0 && out[68..70] == [0, 0]);
    // an allowed name passes; another UDP port is not looked at
    let n = test_query(b"example.com", 1, true, [8, 8, 8, 8], &mut q);
    let n6 = test_v6_of(&q[..n], &mut s6);
    let xb = transport_counters();
    let v6_pass = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Pass);
    s6[56..58].copy_from_slice(&5353u16.to_be_bytes());
    let v6_other = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Pass) && transport_counters() == xb;
    // TCP 53 with a blocked name and DoT over IPv6: refused
    let n6 = test_v6_of(&tq[..56 + dl], &mut s6);
    let v6_tcp = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Reject);
    let n6 = test_v6_of(&t[..54], &mut s6);
    let v6_tcp = v6_tcp && matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Reject) && transport_counters()[X_V6_REFUSED] == xb[X_V6_REFUSED] + 2;
    // a reply over IPv6 that CNAMEs into a blocked name is rewritten to NXDOMAIN; a clean one is not touched
    let rn = test_cname_reply(b"shop.example.com", b"tracker.cdn.example", &mut r);
    let n6 = test_v6_of(&r[..rn], &mut s6);
    let k6 = on_reply_frame6(&mut s6, n6, c6, t1);
    let v6_cname = k6 < n6 && frame6_ok(&s6[..k6]) && s6[65] & 0x0f == 3 && s6[68..74] == [0, 0, 0, 0, 0, 0] && transport_counters()[X_V6_CNAME] == xb[X_V6_CNAME] + 1;
    let rn = test_cname_reply(b"shop.example.com", b"cdn.good.example", &mut r);
    let n6 = test_v6_of(&r[..rn], &mut s6);
    let v6_cname_clean = on_reply_frame6(&mut s6, n6, c6, t1) == n6;
    // F-10, DNS over TCP: a stream of [allowed query][blocked query]
    let mut strm = [0u8; 200];
    let mut sg = [0u8; 700];
    let qa = test_query(b"example.com", 1, false, [1, 1, 1, 1], &mut q);
    let b0 = 2 + qa - 42;
    strm[..2].copy_from_slice(&((qa - 42) as u16).to_be_bytes());
    strm[2..b0].copy_from_slice(&q[42..qa]);
    let qb = test_query(b"metrics.vendor.example", 1, false, [1, 1, 1, 1], &mut q);
    let end = b0 + 2 + qb - 42;
    strm[b0..b0 + 2].copy_from_slice(&((qb - 42) as u16).to_be_bytes());
    strm[b0 + 2..end].copy_from_slice(&q[42..qb]);
    // rules 146-148 count an IPv6 UDP query and an IPv6 SYN on the packet path (`dnswatch::packet6`), before Shield:
    // Shield adds nothing for them; the IPv4 twins are counted here, once each
    let dw0 = crate::dnswatch::counts(c6);
    let n = test_query(b"example.com", 16, false, [8, 8, 8, 8], &mut q);
    let n6 = test_v6_of(&q[..n], &mut s6);
    let _ = on_client_frame6(&s6[..n6], c6, &me, &mut out, t1);
    let k = test_tcp53(&[], 41020, 1, &mut sg);
    sg[47] = 0x02; // SYN
    let n6 = test_v6_of(&sg[..k], &mut s6);
    let _ = on_client_frame6(&s6[..n6], c6, &me, &mut out, t1);
    let dw_once = crate::dnswatch::counts(c6) == dw0;
    let _ = on_client_frame(&q[..n], &me, &mut out, t1);
    let _ = on_client_frame(&sg[..k], &me, &mut out, t1);
    let dw_once = dw_once && crate::dnswatch::counts(c6) == (dw0.0 + 1, dw0.1 + 1);
    let (open, marks) = (|| unsafe { TJ_OPEN }, || unsafe { TM_OPEN });
    let mut feed = |pay: &[u8], sport: u16, seq: u32, at: u64| {
        let k = test_tcp53(pay, sport, seq, &mut sg);
        matches!(on_client_frame(&sg[..k], &me, &mut out, at), Act::Reject)
    };
    // both in one segment: refused (the second name is blocked); nothing is kept, no mark is needed
    let tcp_pipe = feed(&strm[..end], 41000, 100, t1) && open() == 0 && marks() == 0;
    // two allowed queries in one segment pass
    let mut two = [0u8; 80];
    two[..b0].copy_from_slice(&strm[..b0]);
    two[b0..2 * b0].copy_from_slice(&strm[..b0]);
    let tcp_pipe_ok = !feed(&two[..2 * b0], 41000, 300, t1) && open() == 0;
    // a DoH resolver name asked over TCP is refused and keeps its own verdict: a bypass signal in the totals, as on
    // UDP, not a blocked site (one whole segment: nothing is kept and no mark is needed)
    let (d0, r0, m0) = (counter(Verdict::DohBlocked), counter(Verdict::Tcp53Refused), marks());
    let mut qd = [0u8; 128];
    let nd = test_query(b"dns.google", 1, false, [1, 1, 1, 1], &mut qd);
    let mut one = [0u8; 80];
    one[..2].copy_from_slice(&((nd - 42) as u16).to_be_bytes());
    one[2..2 + nd - 42].copy_from_slice(&qd[42..nd]);
    let tcp_pipe_ok = tcp_pipe_ok && feed(&one[..2 + nd - 42], 41030, 100, t1) && counter(Verdict::DohBlocked) == d0 + 1 && counter(Verdict::Tcp53Refused) == r0 && marks() == m0 && open() == 0;
    // cut right after the 2-byte length: the first segment waits, the second completes a blocked name and is
    // refused; the flow is marked, so the second segment sent again is refused too; a bare ACK passes; another
    // flow of the same device is not touched
    let xc = transport_counters();
    let s1 = feed(&strm[b0..b0 + 2], 41001, 500, t1);
    let waits = !s1 && open() == 1;
    let s2 = feed(&strm[b0 + 2..end], 41001, 502, t1);
    let tcp_split = waits && s2 && open() == 0 && marks() == 1 && transport_counters()[X_TCP_JOINED] == xc[X_TCP_JOINED] + 1;
    let s3 = feed(&strm[b0 + 2..end], 41001, 502, t1);
    let s4 = feed(&[], 41001, 502, t1);
    let s5 = feed(&strm[..b0], 41002, 1, t1);
    let tcp_mark = s3 && !s4 && !s5 && marks() == 1 && transport_counters()[X_TCP_MARK] == xc[X_TCP_MARK] + 1;
    // an allowed query cut inside its name passes whole; the same cut with the blocked query behind it in the
    // second segment is refused; a cut inside the 2-byte length is joined too
    let a1 = feed(&strm[..10], 41003, 9000, t1);
    let a2 = feed(&strm[10..b0], 41003, 9010, t1);
    let tcp_split_ok = !a1 && !a2 && open() == 0 && marks() == 1 && transport_counters()[X_TCP_JOINED] == xc[X_TCP_JOINED] + 2;
    let p1 = feed(&strm[..10], 41004, 100, t1);
    let p2 = feed(&strm[10..end], 41004, 110, t1);
    let h1 = feed(&strm[b0..b0 + 1], 41005, 7, t1);
    let h2 = feed(&strm[b0 + 1..end], 41005, 8, t1);
    let tcp_split_pipe = !p1 && p2 && !h1 && h2 && open() == 0 && marks() == 3;
    // not the next byte: the kept part is given up and counted, the segment is read alone as before (it passes)
    let xd = transport_counters();
    let o1 = feed(&strm[b0..b0 + 2], 41007, 500, t1);
    let o2 = feed(&strm[b0 + 2..end], 41007, 503, t1);
    let tcp_ooo = !o1 && !o2 && transport_counters()[X_TCP_UNCHECKED] == xd[X_TCP_UNCHECKED] + 1;
    // one source keeps at most TJ_PER_SRC parts: its fifth gives up its own oldest
    reset_flows();
    for i in 0..5u16 {
        let _ = feed(&strm[b0..b0 + 2], 42000 + i, 500, t1);
    }
    let tcp_cap = open() == TJ_PER_SRC as u32 && transport_counters()[X_TCP_UNCHECKED] == xd[X_TCP_UNCHECKED] + 2;
    // a segment sent again does not put the reader out of step: A = start of the allowed query, B = its rest and
    // the first 5 bytes of the blocked one, B again (passes, the kept part stays), C = the rest: refused
    reset_flows();
    let g1 = feed(&strm[..10], 41010, 100, t1);
    let g2 = feed(&strm[10..b0 + 5], 41010, 110, t1);
    let g3 = feed(&strm[10..b0 + 5], 41010, 110, t1);
    let kept = open() == 1;
    let g4 = feed(&strm[b0 + 5..end], 41010, 105 + b0 as u32, t1);
    let tcp_again = !g1 && !g2 && !g3 && kept && g4;
    // a segment that repeats 5 bytes and brings new ones: only the new ones are read
    let g1 = feed(&strm[..10], 41011, 100, t1);
    let g2 = feed(&strm[5..b0 + 5], 41011, 105, t1);
    let g3 = feed(&strm[b0 + 5..end], 41011, 105 + b0 as u32, t1);
    let tcp_straddle = !g1 && !g2 && g3;
    // at most TJ_MSGS questions are judged per segment: 15 allowed queries and the blocked one are refused; with 16
    // allowed in front the blocked one is not judged (a named residual): the segment passes and is counted
    let mut many = [0u8; 600];
    for i in 0..16 {
        many[i * b0..(i + 1) * b0].copy_from_slice(&strm[..b0]);
    }
    let mend = 16 * b0 + end - b0;
    many[16 * b0..mend].copy_from_slice(&strm[b0..end]);
    let xm = transport_counters();
    let m1 = feed(&many[b0..mend], 41012, 1, t1);
    let m2 = feed(&many[..mend], 41013, 1, t1);
    let tcp_msgs = m1 && !m2 && transport_counters()[X_TCP_UNCHECKED] == xm[X_TCP_UNCHECKED] + 1;
    // the IPv6 twin of the cut after the length: joined and refused
    reset_flows();
    let xe = transport_counters();
    let k = test_tcp53(&strm[b0..b0 + 2], 41006, 500, &mut sg);
    let n6 = test_v6_of(&sg[..k], &mut s6);
    let w1 = matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Pass) && unsafe { TJ_OPEN } == 1;
    let k = test_tcp53(&strm[b0 + 2..end], 41006, 502, &mut sg);
    let n6 = test_v6_of(&sg[..k], &mut s6);
    let tcp_split6 = w1 && matches!(on_client_frame6(&s6[..n6], c6, &me, &mut out, t1), Act::Reject) && unsafe { TM_OPEN } == 1
        && transport_counters()[X_V6_REFUSED] == xe[X_V6_REFUSED] + 1 && transport_counters()[X_TCP_JOINED] == xe[X_TCP_JOINED] + 1;
    // nothing for longer than TJ_S: the kept part is given up and counted; the late second segment passes
    reset_flows();
    let xf = transport_counters();
    let mut feed = |pay: &[u8], sport: u16, seq: u32, at: u64| {
        let k = test_tcp53(pay, sport, seq, &mut sg);
        matches!(on_client_frame(&sg[..k], &me, &mut out, at), Act::Reject)
    };
    let l1 = feed(&strm[b0..b0 + 2], 41008, 500, t1);
    let l2 = feed(&strm[b0 + 2..end], 41008, 502, t1 + secs(TJ_S) + 1);
    let tcp_late = !l1 && !l2 && transport_counters()[X_TCP_UNCHECKED] == xf[X_TCP_UNCHECKED] + 1;
    // a new connection on the same port with a LOWER sequence number while the old one's part is kept:
    // a whole blocked query behind the kept `next` is read alone and refused, the kept part stays
    reset_flows();
    let t2 = t1 + secs(TJ_S) + 1;
    let mut tx = |pay: &[u8], seq: u32, syn: bool| {
        let k = test_tcp53(pay, 41014, seq, &mut sg);
        if syn {
            sg[47] = 0x02;
        }
        matches!(on_client_frame(&sg[..k], &me, &mut out, t2), Act::Reject)
    };
    let xs = transport_counters();
    let r1 = tx(&strm[b0..b0 + 2], 2000, false);
    let r2 = tx(&strm[b0..end], 1000, false);
    let tcp_old = !r1 && r2 && unsafe { TJ_OPEN } == 1 && transport_counters()[X_TCP_UNCHECKED] == xs[X_TCP_UNCHECKED];
    // the same with the new connection's SYN seen: the old part is given up (counted), the whole query is refused
    let r3 = tx(&[], 999, true);
    let gone = !r3 && unsafe { TJ_OPEN } == 0 && transport_counters()[X_TCP_UNCHECKED] == xs[X_TCP_UNCHECKED] + 1;
    let r4 = tx(&strm[b0..end], 1000, false);
    let tcp_syn_whole = gone && r4;
    // and with the new connection's query in two segments: joined and refused
    reset_flows();
    let r1 = tx(&strm[b0..b0 + 2], 2000, false);
    let r2 = tx(&[], 999, true);
    let r3 = tx(&strm[b0..b0 + 2], 1000, false);
    let r4 = tx(&strm[b0 + 2..end], 1002, false);
    let tcp_syn_split = !r1 && !r2 && !r3 && r4;
    let transports = tcp_old && tcp_syn_whole && tcp_syn_split && doq_refused && doq_rotate && dw_once && tcp_again && tcp_straddle && tcp_msgs && doq_allowed && doq_other && doq6 && v6_nx && v6_trunc && off6 && v6_ddr && v6_pass && v6_other && v6_tcp && v6_cname && v6_cname_clean
        && tcp_pipe && tcp_pipe_ok && tcp_split && tcp_mark && tcp_split_ok && tcp_split_pipe && tcp_ooo && tcp_cap && tcp_split6 && tcp_late;
    // operator 2026-12-26: the CNAME check on DNS-over-TCP replies
    let rt = reply_tcp_selftest(t2);
    let transports = transports && rt.iter().all(|&ok| ok);
    // stats: top-K (space-saving), per-client, ring
    reset_stats();
    for i in 0..40u32 {
        let nm: &[u8] = if i % 4 == 0 { b"metrics.vendor.example" } else { b"ads.tracker.example" };
        record(i as u64, 0x0A63_000A, 1, nm, Blocked);
    }
    for i in 0..40u8 {
        let mut nm = *b"zz00.ads.example";
        nm[2] = b'a' + i / 10;
        nm[3] = b'0' + i % 10;
        record(100, 0x0A63_000B, 1, &nm, Blocked);
    }
    let s = st();
    let top = s.top[..s.ntop].iter().find(|t| &t.name[..t.nl as usize] == b"ads.tracker.example").map_or(0, |t| t.count) >= 30
        && s.ntop == TOPK;
    let cli = s.ncli == 2 && s.cli[0].blocked == 40 && s.cli[1].blocked == 40;
    let ring = s.rlen == 80;
    #[cfg(feature = "netsvc")]
    let json = {
        let mut jb = [0u8; 16384];
        let mut w = JsonBuf::new(&mut jb);
        render(&mut w, &|t| t * 1000, 5);
        let j = core::str::from_utf8(w.bytes()).unwrap_or("");
        !w.overflow && j.starts_with("{\"lists\":{\"blocked_domains\":6") && j.contains("\"recent_count\":5,\"dga_suspects\":") && j.contains("\"private_relay\":\"block\"")
    };
    #[cfg(not(feature = "netsvc"))]
    let json = true;
    // signatures
    let kp = KeyPair::from_seed(Seed::new([0x61; 32]));
    let pk: [u8; 32] = *kp.pk;
    let sign = |tag: &[u8; 6], magic: &[u8; 8], gen: u64, body: &[u8]| {
        let d = boot_abi::sha256::digest(body);
        let s = kp.sk.sign(&signed_message(tag, gen, body.len() as u64, &d)[..], None);
        let mut f = [0u8; 512];
        f[..8].copy_from_slice(magic);
        f[8..16].copy_from_slice(&gen.to_le_bytes());
        f[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
        f[24..56].copy_from_slice(&d);
        f[56..120].copy_from_slice(s.as_ref());
        f
    };
    fn dig(b: &[u8]) -> impl FnMut(u64) -> Option<[u8; 32]> + '_ {
        move |len: u64| if len as usize <= b.len() { Some(boot_abi::sha256::digest(&b[..len as usize])) } else { None }
    }
    let body: &[u8] = block;
    let good = sign(b"HQBLK1", b"HQBSIG1\0", 3, body);
    let sig_ok = check_sig(b"HQBSIG1\0", b"HQBLK1", &good, &pk, &mut dig(body)) == Ok((3, body.len() as u64));
    let mut tampered = [0u8; 512];
    tampered[..body.len()].copy_from_slice(body);
    tampered[40] ^= 0x20;
    let sig_t = check_sig(b"HQBSIG1\0", b"HQBLK1", &good, &pk, &mut dig(&tampered[..body.len()])) == Err(LoadErr::DigestMismatch);
    // a BLOCK signature presented as ALLOW.SIG is refused (domain separation)
    let mut swapped = good;
    swapped[..8].copy_from_slice(b"HQASIG1\0");
    let sig_x = check_sig(b"HQASIG1\0", b"HQALW1", &swapped, &pk, &mut dig(body)) == Err(LoadErr::BadSignature);

    // F-1 regression: a TCP header shorter than 20 bytes (IP total length = IHL + 8) to tcp/53 and tcp/853, in a frame
    // that ends right there, must pass without indexing past the frame.
    let short_tcp = [53u16, 853].iter().all(|&port| {
        let mut s = [0u8; 14 + 20 + 8];
        s[12..14].copy_from_slice(&[0x08, 0x00]);
        s[14] = 0x45;
        s[16..18].copy_from_slice(&28u16.to_be_bytes()); // IHL 20 + an 8-byte "TCP header"
        s[22] = 64;
        s[23] = 6;
        s[26..30].copy_from_slice(&[10, 99, 0, 10]);
        s[30..34].copy_from_slice(&[10, 99, 0, 1]);
        s[34..36].copy_from_slice(&40000u16.to_be_bytes());
        s[36..38].copy_from_slice(&port.to_be_bytes());
        matches!(on_client_frame(&s, &me, &mut out, 10), Act::Pass)
    });
    reset_tables();
    reset_stats();
    let empty = decide(b"ads.tracker.example") == Allowed && decide(b"_dns.resolver.arpa") == Ddr;
    let pass_all = parse_ok && prec && nx_ede && nx_https && ddr && canary && pass && floor && trunc && dot && tcp53 && cname && cname_clean && top && cli && ring && json && sig_ok && sig_t && sig_x && short_tcp && empty && frag_drop && frag_off && frag_other && frag_whole && transports && hour;
    arch_aarch64::_print(format_args!(
        " [P-shield] {} — Shield v2 (ADR 0052): \"Allow 1 h\" opens a blocked name and ends with the hour={} | lists (hosts/adblock/@@/bare/wildcard, junk+TLD+IP+$option refused, directives) ok={} | precedence floor>bypass>longest-match ok={} | NXDOMAIN+EDE15={} HTTPS-type NXDOMAIN={} DDR NODATA={} Firefox canary={} benign pass={} floor pass={} every truncation safe={} | DoT refused={} TCP/53 blocked name refused={} | CNAME cloak rewritten={} clean CNAME untouched={} | top-K={} per-client={} ring={} /api/dns json={} | BLOCK.SIG ok={} tampered refused={} cross-file signature refused={} | short TCP header to 53/853 passes without a panic={} | empty lists still answer DDR={} | F-10 fragmented UDP/53 query: first fragment dropped+counted={} Shield-off device passes={} other UDP port passes={} unfragmented answered as before={} | DoQ udp/853: refused + counted, one log entry per 10 s, ICMP error={} passed + reported under encrypted_dns=allow={} other UDP port untouched={} IPv6 twin refused (ICMPv6)={} | F-14 IPv6: blocked name NXDOMAIN+EDE15 with UDP checksum={} every truncation safe={} Shield-off device passes={} DDR NODATA={} allowed name passes={} other UDP port untouched={} TCP/53 blocked name + DoT refused={} CNAME cloak rewritten={} clean CNAME untouched={} | F-10 TCP/53: blocked name pipelined behind an allowed one refused={} two allowed pipelined pass={} cut after the length joined + refused={} retransmission refused by the mark, bare ACK and other flow pass={} allowed name cut in two passes={} cut then pipelined, cut inside the length refused={} not the next byte: given up + counted, passes={} at most 4 kept parts per source={} IPv6 twin joined + refused={} late second segment: given up + counted={} | review 2026-12-26: DoQ to another destination inside 10 s not logged again={} IPv6 UDP query + SYN not counted twice for rules 146-148={} a segment sent again keeps the reader in step={} overlapping segment: only new bytes read={} 16 questions judged per segment, the 17th passes + counted={} whole blocked query behind a kept part read alone + refused={} SYN gives the old part up, new connection's query refused={} the same in two segments={} | TCP/53 replies (2026-12-26): blocked CNAME: client reset (RST with the segment's sequence number, checksums right), flow marked={} clean reply passes={} reply cut over two segments joined + reset={} second message in one segment judged={} a segment sent again keeps the reader in step, marked retransmission reset, bare ACK passes={} long cut reply passes + counted not checked={} IPv6 twin reset={} other source port untouched={} overlapping completing segment: RST at the reader's next byte, resolver SYN-ACK clears the mark={}\n",
        if pass_all { "PASS" } else { "FAIL" }, hour, parse_ok, prec, nx_ede, nx_https, ddr, canary, pass, floor, trunc, dot, tcp53, cname, cname_clean, top, cli, ring, json, sig_ok, sig_t, sig_x, short_tcp, empty, frag_drop, frag_off, frag_other, frag_whole,
        doq_refused, doq_allowed, doq_other, doq6, v6_nx, v6_trunc, off6, v6_ddr, v6_pass, v6_other, v6_tcp, v6_cname, v6_cname_clean,
        tcp_pipe, tcp_pipe_ok, tcp_split, tcp_mark, tcp_split_ok, tcp_split_pipe, tcp_ooo, tcp_cap, tcp_split6, tcp_late,
        doq_rotate, dw_once, tcp_again, tcp_straddle, tcp_msgs, tcp_old, tcp_syn_whole, tcp_syn_split,
        rt[0], rt[1], rt[2], rt[3], rt[4], rt[5], rt[6], rt[7], rt[8]
    ));
    pass_all
}

/// BENCH ONLY: the renewed list under a key of its own (docs/research/neuro/135).
#[cfg(feature = "listkey")]
#[path = "listkey.rs"]
pub mod listkey;
