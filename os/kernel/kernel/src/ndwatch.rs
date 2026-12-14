// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Audit E3 (Neuro doc 104, operator go 2026-12-14): ICMP redirects and IPv6 neighbour spoofing, EVENT-ONLY.
//!
//! | rule | detector | level (doc 104 §4) | benign |
//! |---|---|---|---|
//! | 143 | an ICMP Redirect (IPv4 type 5, ICMPv6 type 137) sent by a LAN station: the AP is the only router | 1 | 0 |
//! | 144 | an IPv6 address claimed (NS source or NA target link-layer address) by a new MAC while another MAC claimed it in the last 10 min | 1 | 0 |
//! | 145 | unsolicited override NAs from one station for addresses bound to other MACs, 60 s | ≥ 3 | 0 |
//!
//! The IPv4 half of 144 already exists: rule 127 (ARP cache poisoning) uses the same 10 min window on every LAN
//! address (`rules::arp_binding_conflict`), so doc 104's "ARP spoof on the LAN" is not built twice.
//!
//! * Nothing is dropped and no neighbour cache is changed. A claim against a live binding does not take the
//!   binding over (as for rule 127): the owner keeps it until it has been silent for 10 min.
//! * `src` = the low 32 bits of `ratelimit::mac_hash` of the sending station (the claimer for 144), as the RA rules
//!   and E1; the exporter replaces it with the device-keyed pseudonym.
//! * The ND claims are learned from NS (source link-layer option, never from DAD's `::`) and NA (target link-layer
//!   option, else the frame's source MAC). 128 addresses; a full table replaces the one claimed longest ago.
#![cfg_attr(not(feature = "apmode"), allow(dead_code))] // called from the AP loop only (and its gate)

const N: usize = 128;
const BIND_SECS: u64 = 600;
const STORM_SECS: u64 = 60;
const STORM_N: usize = 16;
pub const LEVEL_STORM: u32 = 3;

pub const RULE_LAN_REDIRECT: u16 = 143;
pub const RULE_ND_SPOOF: u16 = 144;
pub const RULE_NA_OVERRIDE_STORM: u16 = 145;

#[derive(Clone, Copy)]
struct Bind {
    addr: [u8; 16],
    mac: [u8; 6],
    at: u64,
    used: bool,
}
const B0: Bind = Bind { addr: [0; 16], mac: [0; 6], at: 0, used: false };

#[derive(Clone, Copy)]
struct Storm {
    mac: [u8; 6],
    from: u64,
    n: u32,
}
const S0: Storm = Storm { mac: [0; 6], from: 0, n: 0 };

struct Tab {
    b: [Bind; N],
    s: [Storm; STORM_N],
    /// events raised per rule 143..=145
    fired: [u32; 3],
}
// SAFETY: one writer and reader, the AP loop on core 0 (as `dhcpwatch` and `lanport`).
static mut TAB: Tab = Tab { b: [B0; N], s: [S0; STORM_N], fired: [0; 3] };
fn tab() -> &'static mut Tab {
    unsafe { &mut *core::ptr::addr_of_mut!(TAB) }
}

/// Events raised so far, per rule 143..=145.
pub fn fired() -> [u32; 3] {
    tab().fired
}

fn raise(t: &mut Tab, rule: u16, sev: u32, mac: &[u8; 6], now: u64) {
    let src = crate::ratelimit::mac_hash(mac) as u32;
    if !crate::rules::refire_ok(rule, crate::dhcpwatch::refire_key(mac), now) {
        return;
    }
    t.fired[(rule - RULE_LAN_REDIRECT) as usize] += 1;
    crate::rules::lan_station_event(rule, sev, crate::verdict::Verdict::Observe, src, 0);
}

/// Link-layer address option `want` (1 = source, 2 = target) in the ND options from `o`.
fn lla(f: &[u8], mut o: usize, want: u8) -> Option<[u8; 6]> {
    for _ in 0..8 {
        let (ty, len) = (*f.get(o)?, *f.get(o + 1)? as usize * 8);
        if len == 0 {
            return None;
        }
        if ty == want && len >= 8 {
            let mut m = [0u8; 6];
            m.copy_from_slice(f.get(o + 2..o + 8)?);
            return Some(m);
        }
        o += len;
    }
    None
}

/// A claim of `addr` by `mac`: true when it conflicts with another MAC's claim of the last 10 min.
fn claim(t: &mut Tab, addr: &[u8; 16], mac: &[u8; 6], now: u64) -> bool {
    if is_own(addr) {
        return true; // the router's own address, claimed by a station
    }
    if let Some(b) = t.b.iter_mut().find(|b| b.used && b.addr == *addr) {
        if b.mac != *mac && now.saturating_sub(b.at) < BIND_SECS {
            return true; // the owner keeps the binding
        }
        b.mac = *mac;
        b.at = now;
        return false;
    }
    let i = t.b.iter().position(|b| !b.used).unwrap_or_else(|| {
        let mut o = 0;
        for (k, b) in t.b.iter().enumerate() {
            if b.at < t.b[o].at {
                o = k;
            }
        }
        o
    });
    t.b[i] = Bind { addr: *addr, mac: *mac, at: now, used: true };
    false
}

fn storm(t: &mut Tab, mac: &[u8; 6], now: u64) -> bool {
    let i = t.s.iter().position(|s| s.n > 0 && s.mac == *mac).unwrap_or_else(|| {
        let mut o = 0;
        for (k, s) in t.s.iter().enumerate() {
            if s.n == 0 || s.from < t.s[o].from {
                o = k;
                if s.n == 0 {
                    break;
                }
            }
        }
        t.s[o] = Storm { mac: *mac, from: now, n: 0 };
        o
    });
    let s = &mut t.s[i];
    if now.saturating_sub(s.from) >= STORM_SECS {
        s.from = now;
        s.n = 0;
    }
    s.n += 1;
    s.n >= LEVEL_STORM
}

/// Audit E3b: the AP's own IPv6 addresses (link-local, global). A station claiming one of them is rule 144 at once:
/// the AP never claims through this table (it only reads received frames), so no earlier claim would exist.
static mut OWN: [[u8; 16]; 2] = [[0; 16]; 2];

/// The AP loop sets them before an IPv6 frame is observed (cheap; the global address changes with the delegation).
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn set_own(ll: &[u8; 16], gua: &[u8; 16]) {
    unsafe { *core::ptr::addr_of_mut!(OWN) = [*ll, *gua] };
}

fn is_own(a: &[u8; 16]) -> bool {
    *a != [0; 16] && unsafe { (*core::ptr::addr_of!(OWN)).contains(a) }
}

/// Every LAN frame the AP's DHCP / ARP core was handed (Wi-Fi and the wired port).
pub fn observe(frame: &[u8]) {
    observe_at(frame, crate::behavioral::now_secs());
}

pub fn observe_at(f: &[u8], now: u64) {
    if f.len() < 42 {
        return;
    }
    use crate::rules::{SEV_HIGH, SEV_MED};
    let mut sm = [0u8; 6];
    sm.copy_from_slice(&f[6..12]);
    match (f[12], f[13]) {
        (0x08, 0x00) => {
            // IPv4 ICMP type 5 (Redirect)
            let ihl = ((f[14] & 0x0f) as usize) * 4;
            if f[23] == 1 && ihl >= 20 && f.get(14 + ihl) == Some(&5) {
                raise(tab(), RULE_LAN_REDIRECT, SEV_HIGH, &sm, now);
            }
        }
        (0x86, 0xdd) | (0x81, 0x00) | (0x88, 0xa8) => {
            if f.len() >= 21 && f[12] == 0x86 && matches!(f[20], 6 | 17) {
                return; // TCP / UDP: skip the parse
            }
            let Some((l3, o)) = crate::net::icmpv6_at(f) else { return };
            let t = tab();
            match f.get(o) {
                Some(&137) => raise(t, RULE_LAN_REDIRECT, SEV_HIGH, &sm, now),
                Some(&135) if f.len() >= o + 24 => {
                    // NS: the sender claims its source address, through its source link-layer option
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&f[l3 + 8..l3 + 24]);
                    if a == [0; 16] {
                        return; // DAD: no claim yet
                    }
                    if let Some(m) = lla(f, o + 24, 1) {
                        if claim(t, &a, &m, now) {
                            raise(t, RULE_ND_SPOOF, SEV_HIGH, &m, now);
                        }
                    }
                }
                Some(&136) if f.len() >= o + 24 => {
                    // NA: the target address, claimed by the target link-layer option (else the frame's source)
                    let flags = f[o + 4];
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&f[o + 8..o + 24]);
                    let m = lla(f, o + 24, 2).unwrap_or(sm);
                    if claim(t, &a, &m, now) {
                        raise(t, RULE_ND_SPOOF, SEV_HIGH, &m, now);
                        // unsolicited (S = 0) with override (O = 1): the cache-poisoning shape
                        if flags & 0x60 == 0x20 && storm(t, &m, now) {
                            raise(t, RULE_NA_OVERRIDE_STORM, SEV_MED, &m, now);
                        }
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn reset() {
    let t = tab();
    t.b = [B0; N];
    t.s = [S0; STORM_N];
}

/// `[P-nd-watch]` — audit E3 (Neuro doc 104), event-only.
pub fn selftest() -> bool {
    let m = |i: u8| [0x02, i, 0xe3, 0, 0, i]; // distinct in the first four octets (the event's `src`)
    let addr = |i: u8| {
        let mut a = [0u8; 16];
        a[..2].copy_from_slice(&[0xfd, 0x00]);
        a[15] = i;
        a
    };
    // an ICMPv6 ND frame from `mac`: NS (135) for `who`'s address with a source LLA, or NA (136) for target `who`
    // with flags and a target LLA `lla_mac`
    fn nd(ty: u8, mac: [u8; 6], src: [u8; 16], target: [u8; 16], flags: u8, lla_mac: [u8; 6]) -> [u8; 86] {
        let mut f = [0u8; 86];
        f[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
        f[6..12].copy_from_slice(&mac);
        f[12..14].copy_from_slice(&[0x86, 0xdd]);
        f[14] = 0x60;
        f[18..20].copy_from_slice(&32u16.to_be_bytes());
        f[20] = 58;
        f[21] = 255;
        f[22..38].copy_from_slice(&src);
        f[38] = 0xff;
        f[39] = 0x02;
        f[53] = 1;
        f[54] = ty;
        f[58] = flags;
        f[62..78].copy_from_slice(&target);
        f[78] = if ty == 135 { 1 } else { 2 };
        f[79] = 1;
        f[80..86].copy_from_slice(&lla_mac);
        f
    }
    let na = |mac: [u8; 6], target: [u8; 16], flags: u8| nd(136, mac, target, target, flags, mac);
    let ns = |mac: [u8; 6], src: [u8; 16]| nd(135, mac, src, addr(99), 0, mac);
    let d = |r: u16| fired()[(r - RULE_LAN_REDIRECT) as usize];
    let last_src = |r: u16| crate::events::peek_last().filter(|e| e.rule_id == r).map(|e| e.src);
    let src_of = |mac: [u8; 6]| crate::ratelimit::mac_hash(&mac) as u32;
    let t0 = 2_000_000u64;
    reset();
    let f0 = fired();

    // benign: addresses claimed by their own MACs again and again, DAD, solicited answers, a printer's own
    // unsolicited override NAs, and an address reused by a new device 41 h later (doc 104's shortest benign gap)
    for k in 0..5 {
        observe_at(&ns(m(1), addr(1)), t0 + k);
        observe_at(&na(m(1), addr(1), 0x60), t0 + k);
        observe_at(&na(m(2), addr(2), 0x20), t0 + k); // the printer announcing itself
    }
    observe_at(&nd(135, m(3), [0; 16], addr(3), 0, m(3)), t0 + 6); // DAD
    observe_at(&na(m(4), addr(1), 0x60), t0 + 6 + 41 * 3600);
    let benign = fired() == f0;

    // 144: m(5) claims m(4)'s address inside 10 min (a solicited NA): one event naming m(5); m(4) keeps the binding
    reset();
    observe_at(&na(m(4), addr(4), 0x60), t0 + 100);
    observe_at(&na(m(5), addr(4), 0x60), t0 + 200);
    let spoof_na = d(144) == f0[1] + 1 && last_src(144) == Some(src_of(m(5)));
    observe_at(&na(m(4), addr(4), 0x60), t0 + 210); // the owner answers: no event
    let owner_kept = d(144) == f0[1] + 1;
    // and through an NS source link-layer option, from another station
    observe_at(&ns(m(6), addr(4)), t0 + 220);
    let spoof_ns = d(144) == f0[1] + 2 && last_src(144) == Some(src_of(m(6)));
    let spoof = spoof_na && owner_kept && spoof_ns;

    // 145: m(7) sends unsolicited override NAs for three addresses bound to others in 60 s: the third raises it
    reset();
    let s0 = d(145);
    for i in 10..13 {
        observe_at(&na(m(i), addr(i), 0x60), t0 + 1000);
    }
    observe_at(&na(m(7), addr(10), 0x20), t0 + 1010);
    observe_at(&na(m(7), addr(11), 0x20), t0 + 1020);
    let two = d(145) == s0;
    observe_at(&na(m(7), addr(12), 0x20), t0 + 1030);
    let storm_ok = two && d(145) == s0 + 1 && last_src(145) == Some(src_of(m(7)));

    // 143: an ICMPv4 Redirect and an ICMPv6 Redirect from LAN stations; an echo request raises nothing
    reset();
    let r0 = d(143);
    let mut v4 = [0u8; 42];
    v4[6..12].copy_from_slice(&m(20));
    v4[12..14].copy_from_slice(&[0x08, 0x00]);
    v4[14] = 0x45;
    v4[23] = 1;
    v4[34] = 8;
    observe_at(&v4, t0 + 2000);
    let echo = d(143) == r0;
    v4[34] = 5;
    observe_at(&v4, t0 + 2001);
    let r_v4 = d(143) == r0 + 1 && last_src(143) == Some(src_of(m(20)));
    observe_at(&nd(137, m(21), addr(21), addr(22), 0, m(21)), t0 + 2002);
    let r_v6 = d(143) == r0 + 2 && last_src(143) == Some(src_of(m(21)));
    let redirect = echo && r_v4 && r_v6;

    // E3b: a station's NA for the AP's own link-local address raises 144 at once; the AP's addresses unset, nothing
    reset();
    let o0 = d(144);
    let ap_ll = {
        let mut a = [0u8; 16];
        a[..2].copy_from_slice(&[0xfe, 0x80]);
        a[15] = 1;
        a
    };
    observe_at(&na(m(30), ap_ll, 0x20), t0 + 3000);
    let unset_silent = d(144) == o0;
    reset(); // no earlier claim in the table: only the own-address rule can raise it
    set_own(&ap_ll, &[0; 16]);
    observe_at(&na(m(31), ap_ll, 0x20), t0 + 3001);
    let own = unset_silent && d(144) == o0 + 1 && last_src(144) == Some(src_of(m(31)));
    set_own(&[0; 16], &[0; 16]);

    reset();
    let pass = benign && spoof && storm_ok && redirect && own;
    arch_aarch64::_print(format_args!(
        " [P-nd-watch] {} — audit E3 (Neuro doc 104, event-only): own re-claims, DAD, a printer's own override NAs and an address reused 41 h later raise nothing={} | 144: another MAC claiming an address inside 10 min (NA, and NS source option) raises one event naming the claimer, and the owner keeps the binding={} | 145: three unsolicited override NAs from one station for others' addresses in 60 s raise it on the third={} | 143: an ICMP and an ICMPv6 Redirect from LAN stations raise one event each, an echo request none={} | E3b: a station claiming the AP's own address raises 144 at once={} | the IPv4 half (ARP) is rule 127; nothing is dropped or changed\n",
        if pass { "PASS" } else { "FAIL" }, benign, spoof, storm_ok, redirect, own
    ));
    pass
}
