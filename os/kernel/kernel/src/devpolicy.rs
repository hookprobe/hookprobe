// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Local per-device access policy (parity gap G9 — V1 Fortress `fortress-ctl device set-policy`).
//!
//! `DEVICES.TXT` on the boot partition, operator-signed (`DEVICES.SIG`, magic HQDSIG1 / tag HQDEV1, never
//! interchangeable with the other signed files). One device per line:
//!   `aa:bb:cc:dd:ee:ff  internet_only  kids-tablet  shield=strict`   (label optional, [A-Za-z0-9._-], ≤ 31;
//!   `shield=` optional: `standard` (default) | `off` (Shield never blocks for it) | `strict` (also blocks
//!   encrypted DNS / Private Relay that the global POLICY only reports) — G22 per-client Shield profiles)
//! Policies (by MAC — a client can change its IP, the AP keys stations by MAC):
//!   full           everything (the default for unlisted devices, unless the owner's `new_devices` setting says
//!                  otherwise: finding D-01, `policy_basis`)
//!   internet_only  the internet, but not this device's management (Mission Control) nor other LAN hosts
//!   lan_only       the LAN and this device, never the internet
//!   quarantine     nothing but DHCP, ARP and DNS to the AP (so it can be told / reach a captive notice)
//! Operator intent, signed — not a suspicion-based drop (ADR 0023 governs detections, not declared policy).
//! V1 lessons: MACs are validated strictly (V1 fed unvalidated MACs into SQL/OVS); a refused file loads
//! nothing (every device stays `full`) and says so.

use hal::BlockDev;

pub const CAP: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Pol {
    Full = 0,
    InternetOnly = 1,
    LanOnly = 2,
    Quarantine = 3,
}

impl Pol {
    pub fn from_u8(v: u8) -> Option<Pol> {
        match v {
            0 => Some(Pol::Full),
            1 => Some(Pol::InternetOnly),
            2 => Some(Pol::LanOnly),
            3 => Some(Pol::Quarantine),
            _ => None,
        }
    }
    /// How restrictive (ADR 0055 D2: an owner rule may always TIGHTEN): full 0, internet_only / lan_only 1, quarantine 2.
    pub fn strictness_pub(self) -> u8 {
        self.strictness()
    }
    fn strictness(self) -> u8 {
        match self {
            Pol::Full => 0,
            Pol::InternetOnly | Pol::LanOnly => 1,
            Pol::Quarantine => 2,
        }
    }
    pub fn name(self) -> &'static str {
        ["full", "internet_only", "lan_only", "quarantine"][self as usize]
    }
}

/// G22: this device's Shield profile (from its DEVICES.TXT line; `Standard` when unlisted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShieldProfile {
    /// The network default level (`#! level=` in BLOCK.TXT, balanced unless set) — ADR 0057.
    Standard = 0,
    Off = 1,
    Strict = 2,
    Relaxed = 3,
    Balanced = 4,
}

impl ShieldProfile {
    pub fn name(self) -> &'static str {
        ["standard", "off", "strict", "relaxed", "balanced"][self as usize]
    }
    pub fn from_u8(v: u8) -> Option<ShieldProfile> {
        [ShieldProfile::Standard, ShieldProfile::Off, ShieldProfile::Strict, ShieldProfile::Relaxed, ShieldProfile::Balanced].get(v as usize).copied()
    }
    pub fn from_name(v: &[u8]) -> Option<ShieldProfile> {
        Some(match v {
            b"standard" => ShieldProfile::Standard,
            b"off" => ShieldProfile::Off,
            b"strict" => ShieldProfile::Strict,
            b"relaxed" => ShieldProfile::Relaxed,
            b"balanced" => ShieldProfile::Balanced,
            _ => return None,
        })
    }
}

/// Where a client frame is going.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    /// Forwarded to the internet (WAN or management uplink).
    Internet,
    /// Another LAN host (bridged / routed inside).
    Lan,
    /// This device's own services (Mission Control 80/443, other ports).
    DeviceMgmt,
    /// DHCP / DNS / ARP to the AP — always allowed (even in quarantine).
    Infra,
}

/// The decision.
pub fn allows(p: Pol, d: Dest) -> bool {
    matches!((p, d), (_, Dest::Infra) | (Pol::Full, _) | (Pol::InternetOnly, Dest::Internet) | (Pol::LanOnly, Dest::Lan | Dest::DeviceMgmt))
}

#[derive(Clone, Copy)]
struct Ent {
    mac: [u8; 6],
    pol: Pol,
    label: [u8; 31],
    llen: u8,
    shield: ShieldProfile,
    /// ADR 0055 D2.3: an operator-PINNED line — owner journal rules may tighten it but never loosen it
    pin: bool,
}
const E0: Ent = Ent { mac: [0; 6], pol: Pol::Full, label: [0; 31], llen: 0, shield: ShieldProfile::Standard, pin: false };
static mut T: [Ent; CAP] = [E0; CAP];
static mut N: usize = 0;
static mut DENIED: [u64; 4] = [0; 4];

#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    pub file: u8,
    pub signed: bool,
    pub generation: u64,
    pub skipped: u32,
    pub refused: Option<crate::shield::LoadErr>,
}
static mut INFO: Info = Info { file: 0, signed: false, generation: 0, skipped: 0, refused: None };

pub fn info() -> Info {
    unsafe { INFO }
}
pub fn len() -> usize {
    unsafe { N }
}

/// The SIGNED DEVICES.TXT line for `mac`: (policy, pinned by the operator), or None when the file has no line for it.
/// (D-01: it used to answer `Full` for an unlisted device, so "no line" and "a line that says full" looked alike.)
pub fn signed_policy(mac: &[u8; 6]) -> Option<(Pol, bool)> {
    let t = unsafe { &(&*core::ptr::addr_of!(T))[..N] };
    t.binary_search_by(|e| e.mac.cmp(mac)).ok().map(|i| (t[i].pol, t[i].pin))
}

/// D-01: where a device's effective policy comes from. `NewDevice` = it has neither a signed line nor an owner rule
/// and the owner's `new_devices` setting restricts it ("restricted because new", not "restricted by a rule").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Basis {
    /// no line, no rule, and no `new_devices` setting: full, as always
    Default = 0,
    Signed = 1,
    OwnerRule = 2,
    NewDevice = 3,
}

impl Basis {
    #[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
    pub fn name(self) -> &'static str {
        ["default", "signed", "owner_rule", "new_device"][self as usize]
    }
}

/// D-01: the policy the `new_devices` setting gives a device that has no line and no rule. Only `internet_only` and
/// `quarantine` restrict; an absent setting (or any other value) is `Full`.
fn new_default(v: Option<u8>) -> Pol {
    match v.and_then(Pol::from_u8) {
        Some(p @ (Pol::InternetOnly | Pol::Quarantine)) => p,
        _ => Pol::Full,
    }
}

/// D-01: what a device gets today when it has no signed line and no owner rule (the `new_devices` setting, else full).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn new_device_policy() -> Pol {
    new_default(crate::ownerjournal::new_devices())
}

/// The EFFECTIVE policy for `mac` and its basis: the signed DEVICES.TXT line, then the owner journal (ADR 0055 D2) — an
/// owner rule may always TIGHTEN; it may loosen (or move sideways) only a line the operator did not pin. D-01: only when
/// BOTH are silent does the owner's `new_devices` setting apply (absent = full, every decision as before).
pub fn policy_basis(mac: &[u8; 6]) -> (Pol, Basis) {
    let line = signed_policy(mac);
    let (rule, dflt) = crate::ownerjournal::device_rule_and_default(mac);
    if line.is_none() && rule.is_none() {
        return match new_default(dflt) {
            Pol::Full => (Pol::Full, Basis::Default),
            p => (p, Basis::NewDevice),
        };
    }
    let (signed, pinned) = line.unwrap_or((Pol::Full, false));
    match rule.and_then(Pol::from_u8) {
        Some(o) if o.strictness() > signed.strictness() || !pinned => (o, Basis::OwnerRule),
        _ => (signed, if line.is_some() { Basis::Signed } else { Basis::Default }),
    }
}

/// The EFFECTIVE policy for `mac` (see `policy_basis`).
pub fn policy_of(mac: &[u8; 6]) -> Pol {
    policy_basis(mac).0
}

// ---- D-01: one notice per new restricted device ---------------------------------------------------------------------
// RAM only, fixed size: nothing durable is written for a device the owner has not approved, so a stream of invented
// MACs can fill neither the journal nor this table. At most `SEEN_BURST` devices enter per `SEEN_WINDOW_MS`; past
// that (or for a device pushed out by newer ones) `more` says the list is not complete. The device list
// (`/api/devices`, `policy_basis: new_device`) stays the full picture of the leased devices.
pub const SEEN_N: usize = 16;
const SEEN_BURST: u8 = 8;
const SEEN_WINDOW_MS: u64 = 600_000;

#[derive(Clone, Copy)]
pub struct Seen {
    pub mac: [u8; 6],
    pub pol: Pol,
    used: bool,
    /// the alert hook has been offered this one
    pub alerted: bool,
    /// when it was first seen restricted, on `seen_now_ms`'s clock
    pub ms: u64,
}
// All-zero on purpose (.bss): Pol::Full is 0.
const SEEN0: Seen = Seen { mac: [0; 6], pol: Pol::Full, used: false, alerted: false, ms: 0 };
static mut SEEN: [Seen; SEEN_N] = [SEEN0; SEEN_N];
static mut SEEN_WIN: (u64, u8) = (0, 0);
static mut SEEN_MORE: bool = false;

/// Milliseconds since boot (the notice table's clock).
pub fn seen_now_ms() -> u64 {
    crate::clock::ticks() / (crate::clock::freq() / 1000).max(1)
}

/// Record that the new device `mac` is restricted to `pol` (called by `check`; a known one costs one short scan).
pub fn note_new(mac: &[u8; 6], pol: Pol, now_ms: u64) {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(SEEN) };
    if let Some(e) = t.iter_mut().find(|e| e.used && e.mac == *mac) {
        e.pol = pol;
        return;
    }
    let (start, n) = unsafe { SEEN_WIN };
    let (start, n) = if now_ms.saturating_sub(start) >= SEEN_WINDOW_MS { (now_ms, 0) } else { (start, n) };
    if n >= SEEN_BURST {
        unsafe { SEEN_MORE = true };
        return;
    }
    unsafe { SEEN_WIN = (start, n + 1) };
    // a free slot, else one whose device is no longer new (approved since), else the oldest
    let still = |e: &Seen| policy_basis(&e.mac).1 == Basis::NewDevice;
    let i = t.iter().position(|e| !e.used).or_else(|| t.iter().position(|e| !still(e))).unwrap_or_else(|| {
        unsafe { SEEN_MORE = true };
        (0..SEEN_N).min_by_key(|&i| t[i].ms).unwrap_or(0)
    });
    t[i] = Seen { mac: *mac, pol, used: true, alerted: false, ms: now_ms };
}

/// The new restricted devices seen (those still new: an approved one, or all of them once the setting is off, drop out).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn for_each_new(f: &mut dyn FnMut(&Seen)) {
    let t = unsafe { &*core::ptr::addr_of!(SEEN) };
    for e in t.iter().filter(|e| e.used && policy_basis(&e.mac).1 == Basis::NewDevice) {
        f(e);
    }
}

/// More new devices were seen than the table shows (rate limit reached, or older ones pushed out).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn new_more() -> bool {
    unsafe { SEEN_MORE }
}

/// The next new restricted device the alert hook has not been offered yet (marked as offered: one alert each).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn take_new_alert() -> Option<([u8; 6], Pol)> {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(SEEN) };
    let e = t.iter_mut().find(|e| e.used && !e.alerted && policy_basis(&e.mac).1 == Basis::NewDevice)?;
    e.alerted = true;
    Some((e.mac, e.pol))
}

/// The alert hook's view of a notice: a rule number outside the catalogue (operator-facing 1_200_990) and severity
/// high (2), so the hook's default threshold lets it through.
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub const NEW_ALERT_RULE: u16 = 990;
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub const NEW_ALERT_SEVERITY: u8 = 2;

/// "new device aa:bb:cc:dd:ee:ff restricted until approved" (fixed ASCII: safe in every hook format).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn new_alert_msg<'a>(mac: &[u8; 6], out: &'a mut [u8; 64]) -> &'a str {
    const H: &[u8; 16] = b"0123456789abcdef";
    let (pre, post) = (&b"new device "[..], &b" restricted until approved"[..]);
    out[..pre.len()].copy_from_slice(pre);
    let mut n = pre.len();
    for (i, b) in mac.iter().enumerate() {
        if i > 0 {
            out[n] = b':';
            n += 1;
        }
        out[n] = H[(b >> 4) as usize];
        out[n + 1] = H[(b & 15) as usize];
        n += 2;
    }
    out[n..n + post.len()].copy_from_slice(post);
    core::str::from_utf8(&out[..n + post.len()]).unwrap_or("")
}

/// Forget the notices (the owner turned the setting off or revoked everything; and the self-tests).
pub fn reset_new() {
    unsafe {
        *core::ptr::addr_of_mut!(SEEN) = [SEEN0; SEEN_N];
        SEEN_WIN = (0, 0);
        SEEN_MORE = false;
    }
}

/// G22: the device's Shield profile.
pub fn shield_profile(mac: &[u8; 6]) -> ShieldProfile {
    let t = unsafe { &(&*core::ptr::addr_of!(T))[..N] };
    let (signed, pinned) = t.binary_search_by(|e| e.mac.cmp(mac)).map_or((ShieldProfile::Standard, false), |i| (t[i].shield, t[i].pin));
    // ADR 0055: an owner profile applies unless the operator pinned this device's line
    match crate::ownerjournal::shield_profile(mac).and_then(ShieldProfile::from_u8) {
        Some(p) if !pinned => p,
        _ => signed,
    }
}

/// The label for `mac`, if any.
pub fn label_of(mac: &[u8; 6], out: &mut [u8; 31]) -> usize {
    // G47: the owner's name (Mission Control rename) wins over the signed DEVICES.TXT label — it is cosmetic
    let n = crate::ownerjournal::owner_label(mac, out);
    if n > 0 {
        return n;
    }
    let t = unsafe { &(&*core::ptr::addr_of!(T))[..N] };
    match t.binary_search_by(|e| e.mac.cmp(mac)) {
        Ok(i) => {
            out.copy_from_slice(&t[i].label);
            t[i].llen as usize
        }
        Err(_) => 0,
    }
}

/// Does the signed DEVICES.TXT give `mac` a label?
pub fn signed_label(mac: &[u8; 6]) -> bool {
    let t = unsafe { &(&*core::ptr::addr_of!(T))[..N] };
    t.binary_search_by(|e| e.mac.cmp(mac)).is_ok_and(|i| t[i].llen > 0)
}

/// Check + count: does `mac`'s policy allow `d`?
pub fn check(mac: &[u8; 6], d: Dest) -> bool {
    // ADR 0053: a session-made, TTL-bound isolation puts the device in quarantine until it expires.
    // D-01: after both of those, the owner's `new_devices` setting for a device that has no line and no rule
    let p = if crate::actions::isolated(mac) {
        Pol::Quarantine
    } else {
        let (p, basis) = policy_basis(mac);
        if basis == Basis::NewDevice {
            note_new(mac, p, seen_now_ms());
        }
        p
    };
    let ok = allows(p, d);
    if !ok {
        unsafe { DENIED[p as usize] += 1 };
    }
    ok
}

/// Frames refused per policy (full, internet_only, lan_only, quarantine).
pub fn denied() -> [u64; 4] {
    unsafe { DENIED }
}

fn parse_mac(s: &[u8]) -> Option<[u8; 6]> {
    if s.len() != 17 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, part) in s.split(|&c| c == b':' || c == b'-').enumerate() {
        if i >= 6 || part.len() != 2 {
            return None;
        }
        let h = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        m[i] = h(part[0])? << 4 | h(part[1])?;
    }
    if m == [0; 6] || m == [0xff; 6] || m[0] & 1 != 0 {
        return None; // zero / broadcast / multicast are never a station
    }
    Some(m)
}

fn parse_line(line: &[u8]) -> Result<Option<Ent>, ()> {
    let line = match line.iter().position(|&c| c == b'#') {
        Some(p) => &line[..p],
        None => line,
    };
    let mut t = line.split(|c| c.is_ascii_whitespace()).filter(|t| !t.is_empty());
    let Some(m) = t.next() else { return Ok(None) };
    let mac = parse_mac(m).ok_or(())?;
    let pol = match t.next().ok_or(())? {
        b"full" => Pol::Full,
        b"internet_only" => Pol::InternetOnly,
        b"lan_only" => Pol::LanOnly,
        b"quarantine" => Pol::Quarantine,
        _ => return Err(()),
    };
    let mut e = Ent { mac, pol, ..E0 };
    let (mut have_label, mut have_shield) = (false, false);
    for tok in t {
        if tok == b"pin" {
            e.pin = true;
            continue;
        }
        if let Some(v) = tok.strip_prefix(b"shield=") {
            if have_shield {
                return Err(());
            }
            e.shield = ShieldProfile::from_name(v).ok_or(())?;
            have_shield = true;
        } else {
            if have_label || tok.len() > 31 || !tok.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')) {
                return Err(());
            }
            e.label[..tok.len()].copy_from_slice(tok);
            e.llen = tok.len() as u8;
            have_label = true;
        }
    }
    Ok(Some(e))
}

/// Load from text (selftests + the boot loader after verification). Returns lines skipped.
pub fn load_text(text: &[u8]) -> u32 {
    unsafe { N = 0 };
    let mut skipped = 0;
    for line in text.split(|&c| c == b'\n' || c == b'\r') {
        let line = line.split(|&c| c == 0).next().unwrap_or(&[]);
        match parse_line(line) {
            Ok(Some(e)) => unsafe {
                if N < CAP {
                    (*core::ptr::addr_of_mut!(T))[N] = e;
                    N += 1;
                } else {
                    skipped += 1;
                }
            },
            Ok(None) => {}
            Err(()) => skipped += 1,
        }
    }
    unsafe {
        let t = &mut (&mut *core::ptr::addr_of_mut!(T))[..N];
        hal::coldsort::stable_by(t, |a, b| a.mac < b.mac); // stable: a later duplicate stays after the earlier one
        // duplicates: the LAST line for a MAC wins
        let mut w = 0usize;
        for r in 0..t.len() {
            if w > 0 && t[w - 1].mac == t[r].mac {
                t[w - 1] = t[r];
            } else {
                t[w] = t[r];
                w += 1;
            }
        }
        N = w;
    }
    skipped
}

fn signed_message(gen: u64, len: u64, digest: &[u8; 32]) -> [u8; 54] {
    let mut m = [0u8; 54];
    m[..6].copy_from_slice(b"HQDEV1");
    m[6..14].copy_from_slice(&gen.to_le_bytes());
    m[14..22].copy_from_slice(&len.to_le_bytes());
    m[22..].copy_from_slice(digest);
    m
}

pub(crate) fn check_sig(sig: &[u8], key: &[u8; 32], body: &[u8]) -> Result<u64, crate::shield::LoadErr> {
    use crate::shield::LoadErr;
    if sig.len() < 120 || &sig[..8] != b"HQDSIG1\0" {
        return Err(LoadErr::SigMalformed);
    }
    let gen = u64::from_le_bytes(sig[8..16].try_into().unwrap());
    let len = u64::from_le_bytes(sig[16..24].try_into().unwrap()) as usize;
    if len > body.len() {
        return Err(LoadErr::Io);
    }
    let d = boot_abi::sha256::digest(&body[..len]);
    if d[..] != sig[24..56] {
        return Err(LoadErr::DigestMismatch);
    }
    let pk = ed25519_compact::PublicKey::from_slice(key).map_err(|_| LoadErr::SigMalformed)?;
    let s = ed25519_compact::Signature::from_slice(&sig[56..120]).map_err(|_| LoadErr::SigMalformed)?;
    pk.verify(&signed_message(gen, len as u64, &d)[..], &s).map_err(|_| LoadErr::BadSignature)?;
    Ok(gen)
}

/// Boot: DEVICES.TXT (≤ 16 KiB) + DEVICES.SIG when an operator key is compiled in.
pub fn load<D: BlockDev>(dev: &D) -> Info {
    unsafe { N = 0 };
    let mut info = Info::default();
    let mut sec = [0u8; 512];
    let p1 = if dev.read_block(0, &mut sec).is_ok() { crate::store::parse_mbr(&sec)[0].start } else { 0 };
    let Some((lba, nsec)) = crate::artstore::locate(dev, p1, b"DEVICES TXT") else {
        unsafe { INFO = info };
        return info;
    };
    let mut buf = [0u8; 16384];
    let n = ((nsec as usize) * 512).min(buf.len());
    for k in 0..n / 512 {
        if dev.read_block(lba + k as u64, &mut sec).is_err() {
            info.file = 2;
            info.refused = Some(crate::shield::LoadErr::Io);
            unsafe { INFO = info };
            return info;
        }
        buf[k * 512..k * 512 + 512].copy_from_slice(&sec);
    }
    let body_len = match crate::policysig::key() {
        Some(key) => {
            let mut sig = [0u8; 512];
            let r = match crate::artstore::locate(dev, p1, b"DEVICES SIG").and_then(|(l, _)| dev.read_block(l, &mut sig).ok()) {
                None => Err(crate::shield::LoadErr::SigMissing),
                Some(()) => check_sig(&sig, &key, &buf[..n]),
            };
            match r {
                Ok(g) => {
                    info.signed = true;
                    info.generation = g;
                    u64::from_le_bytes(sig[16..24].try_into().unwrap()) as usize
                }
                Err(e) => {
                    info.file = 2;
                    info.refused = Some(e);
                    unsafe { INFO = info };
                    return info;
                }
            }
        }
        None => n,
    };
    info.skipped = load_text(&buf[..body_len.min(n)]);
    info.file = 1;
    unsafe { INFO = info };
    info
}

/// `[P-devpolicy]`
pub fn selftest() -> bool {
    use ed25519_compact::{KeyPair, Seed};
    let text = b"# devices\n02:00:00:00:00:07 internet_only kids-tablet\n02:00:00:00:00:08 lan_only printer\nAA-BB-CC-00-11-22 quarantine\n02:00:00:00:00:09 full\n02:00:00:00:00:07 quarantine kids-tablet\n01:00:5e:00:00:01 full\nff:ff:ff:ff:ff:ff full\n02:00:00:00:00:0a sometimes\n02:00:00:00:00:0b full bad;label\n0200.0000.000c full\n";
    let skipped = load_text(text);
    let parsed = len() == 4 && skipped == 5;
    let m = |b: u8| [0x02, 0, 0, 0, 0, b];
    let last_wins = policy_of(&m(7)) == Pol::Quarantine;
    let lookups = policy_of(&m(8)) == Pol::LanOnly && policy_of(&[0xaa, 0xbb, 0xcc, 0, 0x11, 0x22]) == Pol::Quarantine
        && policy_of(&m(9)) == Pol::Full && policy_of(&m(0x99)) == Pol::Full;
    let mut lb = [0u8; 31];
    let label = label_of(&m(8), &mut lb) == 7 && &lb[..7] == b"printer";
    use Dest::*;
    let matrix = allows(Pol::Full, Internet) && allows(Pol::Full, DeviceMgmt)
        && allows(Pol::InternetOnly, Internet) && !allows(Pol::InternetOnly, DeviceMgmt) && !allows(Pol::InternetOnly, Lan)
        && allows(Pol::LanOnly, Lan) && allows(Pol::LanOnly, DeviceMgmt) && !allows(Pol::LanOnly, Internet)
        && !allows(Pol::Quarantine, Internet) && !allows(Pol::Quarantine, Lan) && !allows(Pol::Quarantine, DeviceMgmt)
        && [Pol::Full, Pol::InternetOnly, Pol::LanOnly, Pol::Quarantine].iter().all(|&p| allows(p, Infra));
    let d0 = denied()[3];
    let counted = !check(&m(7), Internet) && denied()[3] == d0 + 1 && check(&m(0x99), Internet);
    // signature
    let kp = KeyPair::from_seed(Seed::new([0x81; 32]));
    let pk: [u8; 32] = *kp.pk;
    let body: &[u8] = text;
    let d = boot_abi::sha256::digest(body);
    let mut sig = [0u8; 512];
    sig[..8].copy_from_slice(b"HQDSIG1\0");
    sig[8..16].copy_from_slice(&2u64.to_le_bytes());
    sig[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
    sig[24..56].copy_from_slice(&d);
    sig[56..120].copy_from_slice(kp.sk.sign(&signed_message(2, body.len() as u64, &d)[..], None).as_ref());
    let sig_ok = check_sig(&sig, &pk, body) == Ok(2);
    let mut tb = [0u8; 600];
    tb[..body.len()].copy_from_slice(body);
    tb[30] ^= 1;
    let sig_t = check_sig(&sig, &pk, &tb[..body.len()]).is_err();
    let mut x = sig;
    x[..8].copy_from_slice(b"HQBSIG1\0");
    let sig_x = check_sig(&x, &pk, body).is_err();
    let _ = load_text(b"");
    let empty = policy_of(&m(7)) == Pol::Full;
    let pass = parsed && last_wins && lookups && label && matrix && counted && sig_ok && sig_t && sig_x && empty;
    arch_aarch64::_print(format_args!(
        " [P-devpolicy] {} — local per-device policy (parity G9, V1 fortress-ctl set-policy): DEVICES.TXT parse (strict MACs: multicast/broadcast/zero/bad format refused, labels sanitised, unknown policy refused) ok={} last line for a MAC wins={} lookups (unlisted=full)={} labels={} | policy matrix (internet_only: no LAN, no device mgmt; lan_only: no internet; quarantine: only DHCP/DNS/ARP) ={} denials counted={} | DEVICES.SIG ok={} tampered refused={} other-file signature refused={} | empty file = everyone full={}\n",
        if pass { "PASS" } else { "FAIL" }, parsed, last_wins, lookups, label, matrix, counted, sig_ok, sig_t, sig_x, empty
    ));
    pass
}
