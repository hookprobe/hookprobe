// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Audit E1 (Neuro doc 103, operator go 2026-12-14): DHCP starvation and rogue DHCP servers, EVENT-ONLY.
//!
//! The AP is the LAN's only DHCP server. These detectors read what the server already decided (its action for
//! the frame, its A1 refusal counter) plus a cheap look at the frame's UDP ports. They never drop, block,
//! rate-limit or change a lease: each one raises an event with the station that caused it, and nothing else.
//!
//! | rule | detector | level (doc 103 §5) | benign peak |
//! |---|---|---|---|
//! | 137 | distinct clients with a DISCOVER, whole LAN, 10 min | ≥ 32 | 6 |
//! | 138 | distinct clients whose DISCOVER was not acknowledged within 60 s, 10 min | ≥ 16 | 3 |
//! | 139 | the pool is exhausted (a client message the server could not give an address) | any | — |
//! | 140 | client messages from one station, 60 s | ≥ 100 | 13 |
//! | 141 | a DHCP (port 67) or DHCPv6 (port 547) server reply sent by a LAN station | 1 | 0 |
//! | 142 | A1 refusals (`chaddr` not the sender's MAC) from one station, 10 min | ≥ 8 | 1 in 156 days |
//!
//! * Clients are counted, never messages (doc 103: one weather station sent 95,068 DISCOVERs).
//! * Every event's `src` is the low 32 bits of `ratelimit::mac_hash` of the station's MAC, as for the RA rules
//!   (a starving client has no lease to name it by); the exporter replaces it with the device-keyed pseudonym.
//!   For the LAN-wide rules 137 to 139 it names the station that crossed the level.
//! * The LAN-wide rules raise at most one event per 10 min; the per-station rules use the behavioural refire.
//! * 64 stations are tracked; a full table replaces the one heard longest ago. A random-MAC flood therefore keeps
//!   the 64 most recent clients, all inside the window, which is still over the level of 32.
#![cfg_attr(not(feature = "apmode"), allow(dead_code))] // called from the AP loop only (and its gate)

const N: usize = 64;
const WINDOW: u64 = 600;
const ACK_WAIT: u64 = 60;
const FLOOD_WINDOW: u64 = 60;

pub const LEVEL_DISCOVER: usize = 32;
pub const LEVEL_UNACKED: usize = 16;
pub const LEVEL_FLOOD: u32 = 100;
pub const LEVEL_SPOOF: u32 = 8;

pub const RULE_DHCP_STARVATION: u16 = 137;
pub const RULE_DHCP_UNACKED: u16 = 138;
pub const RULE_DHCP_POOL_FULL: u16 = 139;
pub const RULE_DHCP_CLIENT_FLOOD: u16 = 140;
pub const RULE_ROGUE_DHCP: u16 = 141;
pub const RULE_DHCP_CHADDR_SPOOF: u16 = 142;

#[derive(Clone, Copy)]
struct Ent {
    mac: [u8; 6],
    used: bool,
    seen: u64,
    /// the first DISCOVER of the current attempt, the last DISCOVER, and whether an ACK followed
    disc_at: u64,
    last_disc: u64,
    disc: bool,
    acked: bool,
    /// client messages in the current 60 s window
    msg_from: u64,
    msgs: u32,
    /// A1 refusals in the current 10 min window
    spoof_from: u64,
    spoofs: u32,
}
const E0: Ent = Ent { mac: [0; 6], used: false, seen: 0, disc_at: 0, last_disc: 0, disc: false, acked: false, msg_from: 0, msgs: 0, spoof_from: 0, spoofs: 0 };

struct Tab {
    e: [Ent; N],
    /// last event of the LAN-wide rules 137, 138, 139 (0 = never)
    lan_at: [u64; 3],
    /// events raised per rule 137..=142
    fired: [u32; 6],
}
// SAFETY: one writer and reader, the AP loop on core 0 (as the lease table and `lanport`).
static mut TAB: Tab = Tab { e: [E0; N], lan_at: [0; 3], fired: [0; 6] };
fn tab() -> &'static mut Tab {
    unsafe { &mut *core::ptr::addr_of_mut!(TAB) }
}

/// Events raised so far, per rule 137..=142 (evidence and the gate).
pub fn fired() -> [u32; 6] {
    tab().fired
}

fn src_of(mac: &[u8; 6]) -> u32 {
    crate::ratelimit::mac_hash(mac) as u32
}

/// The refire key: all six octets folded. `src` alone is the first four, so two stations of one vendor could share it
/// and one's cooldown would hold the other's event.
pub(crate) fn refire_key(mac: &[u8; 6]) -> u32 {
    let h = crate::ratelimit::mac_hash(mac);
    (h ^ (h >> 32).rotate_left(16)) as u32
}

fn slot(t: &mut Tab, mac: &[u8; 6], now: u64) -> usize {
    if let Some(i) = t.e.iter().position(|e| e.used && e.mac == *mac) {
        t.e[i].seen = now;
        return i;
    }
    let i = t.e.iter().position(|e| !e.used).unwrap_or_else(|| {
        let mut o = 0;
        for (k, e) in t.e.iter().enumerate() {
            if e.seen < t.e[o].seen {
                o = k;
            }
        }
        o
    });
    t.e[i] = Ent { mac: *mac, used: true, seen: now, ..E0 };
    i
}

fn raise(t: &mut Tab, rule: u16, sev: u32, v: crate::verdict::Verdict, mac: &[u8; 6], dport: u16, now: u64) {
    let src = src_of(mac);
    let lan = (RULE_DHCP_STARVATION..=RULE_DHCP_POOL_FULL).contains(&rule);
    if lan {
        let k = (rule - RULE_DHCP_STARVATION) as usize;
        if t.lan_at[k] != 0 && now.saturating_sub(t.lan_at[k]) < WINDOW {
            return;
        }
        t.lan_at[k] = now.max(1);
    } else if !crate::rules::refire_ok(rule, refire_key(mac), now) {
        return;
    }
    t.fired[(rule - RULE_DHCP_STARVATION) as usize] += 1;
    crate::rules::lan_station_event(rule, sev, v, src, dport);
}

/// What the frame is, from its UDP ports only (no DHCP option is parsed here: the server parsed the client's
/// message already, in EL0 when the LAN-services server is loaded).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Other,
    /// IPv4 UDP to port 67: a client message to the AP's server
    Client,
    /// IPv4 UDP 67 -> 68 with BOOTP op 2: a DHCP server's reply
    RogueV4,
    /// IPv6 UDP 547 -> 546, ADVERTISE (2) or REPLY (7): a DHCPv6 server's reply
    RogueV6,
}

pub fn kind(f: &[u8]) -> Kind {
    if f.len() < 42 {
        return Kind::Other;
    }
    match (f[12], f[13]) {
        (0x08, 0x00) => {
            let ihl = ((f[14] & 0x0f) as usize) * 4;
            let u = 14 + ihl;
            if f[23] != 17 || ihl < 20 || f.len() < u + 9 {
                return Kind::Other;
            }
            let (sp, dp) = (u16::from_be_bytes([f[u], f[u + 1]]), u16::from_be_bytes([f[u + 2], f[u + 3]]));
            if sp == 67 && dp == 68 && f[u + 8] == 2 {
                Kind::RogueV4
            } else if dp == 67 {
                Kind::Client
            } else {
                Kind::Other
            }
        }
        (0x86, 0xdd) => {
            if f.len() < 63 || f[20] != 17 {
                return Kind::Other;
            }
            let (sp, dp) = (u16::from_be_bytes([f[54], f[55]]), u16::from_be_bytes([f[56], f[57]]));
            if sp == 547 && dp == 546 && matches!(f[62], 2 | 7) {
                Kind::RogueV6
            } else {
                Kind::Other
            }
        }
        _ => Kind::Other,
    }
}

/// After the AP's DHCP core handled a LAN frame: `act` is its action (`b'O'` OFFER for a DISCOVER, `b'K'` ACK,
/// `b'N'` NAK, `b'F'` pool exhausted, 0 nothing), `spoofed` = its A1 refusal counter moved for this frame.
pub fn observe(frame: &[u8], act: u8, spoofed: bool) {
    observe_at(frame, act, spoofed, crate::behavioral::now_secs());
}

pub fn observe_at(frame: &[u8], act: u8, spoofed: bool, now: u64) {
    let k = kind(frame);
    if k == Kind::Other && !spoofed {
        return; // every other LAN frame: two compares
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    let t = tab();
    use crate::rules::{SEV_HIGH, SEV_LOW, SEV_MED};
    use crate::verdict::Verdict;
    match k {
        Kind::RogueV4 => return raise(t, RULE_ROGUE_DHCP, SEV_HIGH, Verdict::Observe, &mac, 67, now),
        Kind::RogueV6 => return raise(t, RULE_ROGUE_DHCP, SEV_HIGH, Verdict::Observe, &mac, 547, now),
        _ => {}
    }
    let i = slot(t, &mac, now);
    if spoofed {
        // A1 already dropped the frame unanswered; this is the evidence for it
        let e = &mut t.e[i];
        if now.saturating_sub(e.spoof_from) >= WINDOW || e.spoofs == 0 {
            e.spoof_from = now;
            e.spoofs = 0;
        }
        e.spoofs += 1;
        if e.spoofs >= LEVEL_SPOOF {
            raise(t, RULE_DHCP_CHADDR_SPOOF, SEV_LOW, Verdict::FrameDrop, &mac, 67, now);
        }
        return;
    }
    // a client message (k == Client)
    {
        let e = &mut t.e[i];
        if now.saturating_sub(e.msg_from) >= FLOOD_WINDOW || e.msgs == 0 {
            e.msg_from = now;
            e.msgs = 0;
        }
        e.msgs += 1;
        match act {
            b'O' => {
                // a new attempt (first DISCOVER, or one after an ACK or a quiet window) starts the 60 s clock; a
                // client retrying its DISCOVER keeps it, so a stuck client still counts as unacknowledged
                if !e.disc || e.acked || now.saturating_sub(e.last_disc) >= WINDOW {
                    e.acked = false;
                    e.disc_at = now;
                }
                e.disc = true;
                e.last_disc = now;
            }
            b'K' => e.acked = true,
            _ => {}
        }
    }
    if t.e[i].msgs >= LEVEL_FLOOD {
        raise(t, RULE_DHCP_CLIENT_FLOOD, SEV_LOW, Verdict::Observe, &mac, 67, now);
    }
    if act == b'F' {
        raise(t, RULE_DHCP_POOL_FULL, SEV_MED, Verdict::Observe, &mac, 67, now);
    }
    let live = |e: &Ent| e.used && e.disc && now.saturating_sub(e.last_disc) < WINDOW;
    if act == b'O' && t.e.iter().filter(|e| live(e)).count() >= LEVEL_DISCOVER {
        raise(t, RULE_DHCP_STARVATION, SEV_MED, Verdict::Observe, &mac, 67, now);
    }
    let unacked = t.e.iter().filter(|e| live(e) && !e.acked && now.saturating_sub(e.disc_at) >= ACK_WAIT).count();
    if unacked >= LEVEL_UNACKED {
        raise(t, RULE_DHCP_UNACKED, SEV_MED, Verdict::Observe, &mac, 67, now);
    }
}

/// Clear the table (the gate only).
fn reset() {
    let t = tab();
    t.e = [E0; N];
    t.lan_at = [0; 3];
}

/// `[P-dhcp-watch]` — audit E1 (Neuro doc 103), event-only: each detector stays silent at its benign peak and
/// one below its level, and raises one event at its level, naming the station.
pub fn selftest() -> bool {
    // a station's IPv4 UDP frame sport -> dport (BOOTP op `op`), or a DHCPv6 one (msg type `op`)
    fn frame(mac: [u8; 6], v6: bool, sport: u16, dport: u16, op: u8) -> [u8; 80] {
        let mut f = [0u8; 80];
        f[..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&mac);
        if v6 {
            f[12..14].copy_from_slice(&[0x86, 0xdd]);
            f[14] = 0x60;
            f[20] = 17;
            f[54..56].copy_from_slice(&sport.to_be_bytes());
            f[56..58].copy_from_slice(&dport.to_be_bytes());
            f[62] = op;
        } else {
            f[12..14].copy_from_slice(&[0x08, 0x00]);
            f[14] = 0x45;
            f[23] = 17;
            f[34..36].copy_from_slice(&sport.to_be_bytes());
            f[36..38].copy_from_slice(&dport.to_be_bytes());
            f[42] = op;
        }
        f
    }
    let m = |i: u8| [0x02, i, 0xd1, 0, 0, i]; // distinct in the first four octets (the event's `src`)
    let client = |i: u8| frame(m(i), false, 68, 67, 1);
    let d = |r: u16| fired()[(r - RULE_DHCP_STARVATION) as usize];
    let last_src = |r: u16| crate::events::peek_last().filter(|e| e.rule_id == r).map(|e| e.src);
    let t0 = 1_000_000u64;

    // a normal exchange, and the benign peaks of doc 103: nothing
    reset();
    let f0 = fired();
    observe_at(&client(1), b'O', false, t0);
    observe_at(&client(1), b'K', false, t0 + 1);
    for i in 2..=7 {
        observe_at(&client(i), b'O', false, t0 + 10);
    }
    for k in 0..13 {
        observe_at(&client(9), 0, false, t0 + 20 + k);
    }
    let not_dhcp = kind(&frame(m(1), false, 5353, 5353, 0)) == Kind::Other && kind(&frame(m(1), true, 546, 547, 1)) == Kind::Other;
    let benign = fired() == f0 && not_dhcp;

    // 137: 31 distinct DISCOVER clients in 10 min are silent; the 32nd raises one event naming it; more raise none
    reset();
    for i in 1..=31 {
        observe_at(&client(i), b'O', false, t0 + i as u64);
    }
    let s31 = d(137) == f0[0];
    observe_at(&client(32), b'O', false, t0 + 40);
    let s32 = d(137) == f0[0] + 1 && last_src(137) == Some(src_of(&m(32)));
    for i in 33..=40 {
        observe_at(&client(i), b'O', false, t0 + 41);
    }
    let once = d(137) == f0[0] + 1;
    // the same clients spread beyond 10 min never reach the level
    reset();
    let b0 = d(137);
    for i in 1..=40u8 {
        observe_at(&client(i), b'O', false, t0 + 100_000 + i as u64 * 20);
    }
    let spread = d(137) == b0;
    let starvation = s31 && s32 && once && spread;

    // 138: 15 clients without an ACK after 60 s are silent; 16 raise it; acknowledged clients never count
    reset();
    let u0 = d(138);
    for i in 1..=15 {
        observe_at(&client(i), b'O', false, t0 + 200_000);
    }
    for i in 20..=30 {
        observe_at(&client(i), b'O', false, t0 + 200_000);
        observe_at(&client(i), b'K', false, t0 + 200_001);
    }
    observe_at(&client(50), 0, false, t0 + 200_061);
    let u15 = d(138) == u0;
    observe_at(&client(16), b'O', false, t0 + 200_030);
    observe_at(&client(16), b'O', false, t0 + 200_060); // a retry keeps its attempt's clock
    observe_at(&client(50), 0, false, t0 + 200_062);
    let u16 = d(138) == u0;
    observe_at(&client(50), 0, false, t0 + 200_091);
    let unacked = u15 && u16 && d(138) == u0 + 1;

    // 139: the server could not give an address: one event, and one per 10 min
    reset();
    let p0 = d(139);
    observe_at(&client(60), b'F', false, t0 + 300_000);
    observe_at(&client(61), b'F', false, t0 + 300_010);
    let pool = d(139) == p0 + 1 && last_src(139) == Some(src_of(&m(60)));

    // 140: 99 messages from one station in 60 s are silent; the 100th raises it
    reset();
    let c0 = d(140);
    for k in 0..99 {
        observe_at(&client(70), 0, false, t0 + 400_000 + k / 2);
    }
    let c99 = d(140) == c0;
    observe_at(&client(70), 0, false, t0 + 400_050);
    let flood = c99 && d(140) == c0 + 1 && last_src(140) == Some(src_of(&m(70)));

    // 141: a station's DHCP OFFER, and another's DHCPv6 ADVERTISE: one event each, naming the station
    reset();
    let r0 = d(141);
    observe_at(&frame(m(80), false, 67, 68, 2), 0, false, t0 + 500_000);
    let r_v4 = d(141) == r0 + 1 && last_src(141) == Some(src_of(&m(80)));
    observe_at(&frame(m(81), true, 547, 546, 2), 0, false, t0 + 500_001);
    let r_v6 = d(141) == r0 + 2 && last_src(141) == Some(src_of(&m(81)));
    let rogue = r_v4 && r_v6;

    // 142: 7 A1 refusals from one station in 10 min are silent; the 8th raises it
    reset();
    let a0 = d(142);
    for k in 0..7 {
        observe_at(&client(90), 0, true, t0 + 600_000 + k);
    }
    let a7 = d(142) == a0;
    observe_at(&client(90), 0, true, t0 + 600_100);
    let spoof = a7 && d(142) == a0 + 1;

    reset();
    let pass = benign && starvation && unacked && pool && flood && rogue && spoof;
    arch_aarch64::_print(format_args!(
        " [P-dhcp-watch] {} — audit E1 (Neuro doc 103, event-only): a normal exchange and the benign peaks raise nothing={} | 137 starvation: 31 DISCOVER clients in 10 min silent, the 32nd raises one event naming it, then none for 10 min; 40 spread over 13 min none={} | 138: 15 unacknowledged clients silent, 16 raise it, acknowledged clients never count={} | 139 pool exhausted, once per 10 min={} | 140: 99 messages from one station in 60 s silent, the 100th raises it={} | 141 rogue server: a station's DHCP OFFER and another's DHCPv6 ADVERTISE, one event each naming the station={} | 142: 7 A1 refusals silent, the 8th raises it={} | nothing is dropped or changed by these rules\n",
        if pass { "PASS" } else { "FAIL" }, benign, starvation, unacked, pool, flood, rogue, spoof
    ));
    pass
}
