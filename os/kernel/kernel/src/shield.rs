// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Shield v2 — DNS protection on the heqk AP (ADR 0052; dnsXai model, its bugs not repeated).
//!
//! Pure, `no_std`, allocation-free. Every client DNS query the AP forwards passes `on_client_frame`; every
//! DNS reply on its way back to a client passes `on_reply_frame` (CNAME cloaking). Lists come from the boot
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
            return CAT_NONE;
        }
        if let Some(c) = block_cat(bt, fnv(suf)) {
            return c;
        }
        match suf.iter().position(|&c| c == b'.') {
            Some(p) => start += p + 1,
            None => return CAT_NONE,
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
    seal_tables();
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
///   off    — Shield never blocks for it (blocks become the pause verdict; encrypted DNS / Relay only reported)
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
    // off: nothing ordinary blocks, malware / phishing still do (D4)
    let off = d(b"ads.example", &o) == Paused && d(b"xxx.example", &o) == Paused && d(b"c2.example", &o) == Blocked && d(b"phish.example", &o) == Blocked;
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
    reset_stats();
    dev(b"");
    load_text(b"", b"");
    let pass = parsed && cats && relaxed && balanced && strict_no_adult && strict_adult && off && netdef && explained && one_per_name;
    arch_aarch64::_print(format_args!(
        " [P-shield-levels] {} — ADR 0057 transparent protection levels (categories from the signed list, fixed tables): categories parsed (unknown -> general)={} relaxed blocks only malware/phishing={} balanced (default) adds general/ads/trackers={} strict w/o opt-in leaves adult={} strict_adult=block blocks adult on strict only={} off never relaxes malware/phishing={} #! level= sets the network default={} query log carries category+level={} one u64 per name={}\n",
        if pass { "PASS" } else { "FAIL" }, cats && parsed, relaxed, balanced, strict_no_adult, strict_adult, off, netdef, explained, one_per_name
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
        return (Verdict::Allowed, CAT_NONE);
    }
    let mut start = 0usize;
    loop {
        let suf = &name[start..];
        if !suf.contains(&b'.') {
            return (Verdict::Allowed, CAT_NONE);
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
            None => return (Verdict::Allowed, CAT_NONE),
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
    let opt = if q.edns && !nodata { 11 + 6 } else if q.edns { 11 } else { 0 };
    let dlen = q.qend + opt;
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
    let d = &mut out[42..42 + dlen];
    d[..q.qend].copy_from_slice(&dns[..q.qend]);
    d[2] = 0x80 | (dns[2] & 0x01); // QR, RD echoed
    d[3] = 0x80 | if nodata { 0 } else { 3 }; // RA | RCODE
    d[6..8].copy_from_slice(&[0, 0]); // ANCOUNT
    d[8..10].copy_from_slice(&[0, 0]); // NSCOUNT (no SOA: nothing negatively cached)
    d[10..12].copy_from_slice(&((opt > 0) as u16).to_be_bytes());
    if opt > 0 {
        let o = q.qend;
        d[o] = 0;
        d[o + 1..o + 3].copy_from_slice(&41u16.to_be_bytes());
        d[o + 3..o + 5].copy_from_slice(&1232u16.to_be_bytes());
        d[o + 5..o + 9].copy_from_slice(&[0, 0, 0, 0]);
        d[o + 9..o + 11].copy_from_slice(&((opt - 11) as u16).to_be_bytes());
        if opt > 11 {
            // EDE (RFC 8914): option 15, length 2, INFO-CODE 15 "Blocked"
            d[o + 11..o + 17].copy_from_slice(&[0, 15, 0, 2, 0, 15]);
        }
    }
    fix_udp4(out, 8 + dlen);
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
    let dport = u16::from_be_bytes([f[u + 2], f[u + 3]]);
    // F-10 (operator approved 2026-12-26): the FIRST fragment of a fragmented UDP DNS query (MF set; the offset is
    // 0, checked above; the UDP header is present with destination port 53) from a device whose Shield is on is
    // dropped and counted. The name cannot be judged from one fragment (the `(17, 53)` arm below let it pass as
    // unparsable) and the resolver reassembles the query and answers it, so a blocked name got through. This is an
    // inline drop under the rule "observe by default, drop only a genuine attack": a client DNS query is never
    // legitimately fragmented (a query is a few hundred bytes at most and fits one packet), so no legitimate connection is touched.
    // Non-first fragments need no state here and pass as before: without the first fragment the resolver cannot
    // reassemble the query. A device whose Shield is off or paused is not touched (its fragment passes as before).
    if f.get(23) == Some(&17) && f.get(20).is_some_and(|b| b & 0x20 != 0) && f.get(u + 2..u + 4) == Some(&[0, 53][..]) && shield_on(client, &smac) {
        st().frag_query += 1;
        return Act::Drop;
    }
    match (f[23], dport) {
        (17, 53) => {
            let ulen = u16::from_be_bytes([f[u + 4], f[u + 5]]) as usize;
            if ulen < 8 + 12 || u + ulen > 14 + tot {
                stat_unparsable();
                return Act::Pass;
            }
            let dns = &f[u + 8..u + ulen];
            let Some(q) = crate::lansvc::dns_query(dns) else {
                stat_unparsable();
                return Act::Pass;
            };
            let v = decide_for_dev(&q.name[..q.nl], client, &smac);
            record(now, client, q.qtype, &q.name[..q.nl], v);
            crate::dnswatch::query(client, &q.name[..q.nl], q.qtype); // audit E7: volume, events only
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
                if let Some(n) = answer_frame(f, u, dns, &q, v == Verdict::Ddr, me, out) {
                    return Act::Answer(n);
                }
            }
            Act::Pass
        }
        (6, 853) => {
            if !policy().encrypted_dns_block {
                if f[u + 13] & 0x12 == 0x02 {
                    record(now, client, 0, b"(DoT tcp/853)", Verdict::DohSeen);
                }
                return Act::Pass;
            }
            if f[u + 13] & 0x12 == 0x02 {
                record(now, client, 0, b"(DoT tcp/853)", Verdict::DotRefused);
            }
            Act::Reject
        }
        (6, 53) => {
            if f[u + 13] & 0x12 == 0x02 {
                crate::dnswatch::tcp_syn(client); // audit E7: TCP/53 connections, events only
            }
            // DNS over TCP: the first data segment carries len(2) + query
            let doff = ((f[u + 12] >> 4) as usize) * 4;
            let p = u + doff;
            if doff < 20 || p + 2 + 17 > 14 + tot {
                return Act::Pass;
            }
            let dl = u16::from_be_bytes([f[p], f[p + 1]]) as usize;
            let dns = &f[p + 2..(p + 2 + dl).min(14 + tot)];
            let Some(q) = crate::lansvc::dns_query(dns) else { return Act::Pass };
            crate::dnswatch::query(client, &q.name[..q.nl], q.qtype); // audit E7: the same tests over TCP
            let v = decide_for_dev(&q.name[..q.nl], client, &smac);
            if v.answered() {
                record(now, client, q.qtype, &q.name[..q.nl], Verdict::Tcp53Refused);
                return Act::Reject;
            }
            record(now, client, q.qtype, &q.name[..q.nl], v);
            Act::Pass
        }
        _ => Act::Pass,
    }
}

/// A DNS reply on its way back to a client (`buf[..len]`, Ethernet/IPv4/UDP src 53, already un-NATed).
/// If its answer chain CNAMEs into a blocked name (and the queried name itself is not allowed by a rule
/// or the floor), it is rewritten in place to NXDOMAIN. Returns the (possibly shorter) frame length.
pub fn on_reply_frame(buf: &mut [u8], len: usize, now: u64) -> usize {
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
    // a paused client gets its answers untouched (no CNAME-cloak rewrite either)
    if crate::actions::shield_paused(u32::from_be_bytes([f[30], f[31], f[32], f[33]])) {
        return len;
    }
    // the job issuer's DNS log: an upstream NXDOMAIN (rcode 3) for this client and name (observe-only)
    if dns[2] & 0x80 != 0 && dns[3] & 0x0f == 3 && u16::from_be_bytes([dns[4], dns[5]]) == 1 {
        let mut name = [0u8; 256];
        if let Some((nl, _)) = crate::dnswire::read_name(dns, 12, &mut name, false) {
            crate::dnslog::note_nx(u32::from_be_bytes([f[30], f[31], f[32], f[33]]), &name[..nl], now);
        }
    }
    if dns[2] & 0x80 == 0 || dns[3] & 0x0f != 0 || u16::from_be_bytes([dns[4], dns[5]]) != 1 {
        return len; // not a successful response with one question
    }
    let an = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    if an == 0 || block_table().is_empty() {
        return len;
    }
    // ADR 0050 D4 step 2: the answer walk runs in the EL0 LAN-services server (in-kernel only if it is not loaded)
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WALK) };
    if crate::lansvc::dns_walk(dns, w).is_none() {
        return len;
    }
    let (qn, qnl, qend) = (&w.qname, w.qnl, w.qend);
    let qv = decide(&qn[..qnl]);
    if matches!(qv, Verdict::Floor | Verdict::AllowRule) {
        return len;
    }
    let mut hit = false;
    for k in 0..w.ncname {
        if decide(&w.cnames[k][..w.cnl[k]]) == Verdict::Blocked {
            hit = true;
            break;
        }
    }
    if !hit {
        return len;
    }
    let client = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
    let qtype = u16::from_be_bytes([dns[qend - 4], dns[qend - 3]]);
    record(now, client, qtype, &qn[..qnl], Verdict::BlockedCname);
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
}
// All-zero initializer (ENTZ, not ENT0's cat = CAT_NONE) keeps ST in .bss: ring rows are read only
// after push() wrote them and last_blocked.cat is never read (image budget, ~27 KB).
const ENTZ: Ent = Ent { cat: 0, ..ENT0 };
static mut ST: Stats = Stats { c: [0; NC], ring: [ENTZ; RING], rhead: 0, rlen: 0, top: [TOP0; TOPK], ntop: 0, cli: [CLI0; CLIENTS], ncli: 0, last_blocked: ENTZ, dga: 0, ioc: 0, frag_query: 0 };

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
}

/// Rule 126 enforcement (operator 2026-11-10): a TLS connection that bypassed DNS (DoH / pinned IP / stale answer)
/// to a name in a Shield BLOCK category for that device was refused. Logged in the Shield query log like a DNS
/// block — the matched category comes from the per-device decision just made — with qtype 443 marking "TLS SNI".
pub const QTYPE_TLS_SNI: u16 = 443;
pub fn record_tls_block(client: u32, name: &[u8]) {
    record(crate::clock::ticks(), client, QTYPE_TLS_SNI, name, Verdict::Blocked);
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
    }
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
    idx[..s.ntop].sort_unstable_by(|&a, &b| s.top[b].count.cmp(&s.top[a].count));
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
    let pass_all = parse_ok && prec && nx_ede && nx_https && ddr && canary && pass && floor && trunc && dot && tcp53 && cname && cname_clean && top && cli && ring && json && sig_ok && sig_t && sig_x && short_tcp && empty && frag_drop && frag_off && frag_other && frag_whole;
    arch_aarch64::_print(format_args!(
        " [P-shield] {} — Shield v2 (ADR 0052): lists (hosts/adblock/@@/bare/wildcard, junk+TLD+IP+$option refused, directives) ok={} | precedence floor>bypass>longest-match ok={} | NXDOMAIN+EDE15={} HTTPS-type NXDOMAIN={} DDR NODATA={} Firefox canary={} benign pass={} floor pass={} every truncation safe={} | DoT refused={} TCP/53 blocked name refused={} | CNAME cloak rewritten={} clean CNAME untouched={} | top-K={} per-client={} ring={} /api/dns json={} | BLOCK.SIG ok={} tampered refused={} cross-file signature refused={} | short TCP header to 53/853 passes without a panic={} | empty lists still answer DDR={} | F-10 fragmented UDP/53 query: first fragment dropped+counted={} Shield-off device passes={} other UDP port passes={} unfragmented answered as before={}\n",
        if pass_all { "PASS" } else { "FAIL" }, parse_ok, prec, nx_ede, nx_https, ddr, canary, pass, floor, trunc, dot, tcp53, cname, cname_clean, top, cli, ring, json, sig_ok, sig_t, sig_x, short_tcp, empty, frag_drop, frag_off, frag_other, frag_whole
    ));
    pass_all
}
