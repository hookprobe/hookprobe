// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D7 / K-NIR KN-7 on the datapath (bench feature `quictap`): a LAN client's QUIC Initials (UDP to port 443)
//! are assembled by `hal::quicinit` and their ClientHello is recorded like a TCP one: the `/api/tls` ring, the
//! device's TLS stacks (`ja4id`), and the JA4-IOC (rule 125) and Shield-bypass (rule 126) alerts. JA4 starts with `q`.
//!
//! **Observe only.** Rule 126 drops a TCP ClientHello to a name the device's Shield blocks; a QUIC one is recorded
//! and alerted, never dropped (operator, 2026-12-20). The device's own decision is evaluated in shadow and counted
//! (`would_block`), so a soak can compare it with TCP before enforcement is ever proposed.
//!
//! Cost on the frames that are not QUIC Initials: the protocol, port and first-byte compares in `observe`.

use hal::quicinit::{Assembler, Feed};

/// First flights assembled at once (about 7 KB each). The oldest is evicted.
pub const SLOTS: usize = 4;
/// A first flight not complete in this time is dropped.
const STALE_MS: u64 = 3_000;

#[derive(Clone, Copy)]
struct Key {
    src: u32,
    src6: [u8; 16],
    sport: u16,
    dcid: [u8; 20],
    dcid_len: u8,
    last_ms: u64,
    used: bool,
}
const K0: Key = Key { src: 0, src6: [0; 16], sport: 0, dcid: [0; 20], dcid_len: 0, last_ms: 0, used: false };

struct Tap {
    keys: [Key; SLOTS],
    asm: [Assembler; SLOTS],
}
static mut TAP: Tap = Tap { keys: [K0; SLOTS], asm: [const { Assembler::new() }; SLOTS] };

/// Counters for the self-test and the bench log.
pub struct Stats {
    pub datagrams: u64,
    pub hellos: u64,
    /// Broke the rules (malformed, too large) or failed its tag in the middle of a first flight.
    pub refused: u64,
    pub evicted: u64,
    /// No client Initial in it (Handshake, 0-RTT): a connection's packets after its first flight. No slot taken.
    pub later: u64,
    /// A new Initial no key opens: a client's later Initial (it carries the server's connection ID, and Initial keys
    /// come from the first one, RFC 9001 section 5.2), or a forgery. Not a refusal: every connection sends some.
    pub unopened: u64,
    /// The last refusal: (reason: 1 malformed, 2 too large, 3 tag failed mid-flight, 4 another connection), the
    /// version and first byte of its first packet, the datagram length.
    pub last_refusal: (u8, u32, u8, u16),
}
pub static mut STATS: Stats = Stats { datagrams: 0, hellos: 0, refused: 0, evicted: 0, later: 0, unopened: 0, last_refusal: (0, 0, 0, 0) };

fn ms() -> u64 {
    let (c, f) = (crate::clock::ticks(), crate::clock::freq());
    c.saturating_mul(1000) / f.max(1)
}

/// The destination of the datagram `datagram` is handling, for the evidence graph's feed (bench `graphsrv`): set by
/// `observe` / `observe6` around their call, so a hello completed by that datagram is said to its own address. The
/// self-test calls `datagram` directly and leaves it unset: nothing reaches the feed.
#[cfg(feature = "graphsrv")]
static mut DST: Option<([u8; 16], bool)> = None;
#[cfg(feature = "graphsrv")]
fn set_dst(d: Option<([u8; 16], bool)>) {
    // SAFETY: core 0 only, as `TAP` (the datapath and its self-test).
    unsafe { *core::ptr::addr_of_mut!(DST) = d };
}

/// From `packet::verdict`, for every frame it classifies (IPv4 path).
#[inline(always)]
pub fn observe(frame: &[u8], m: &crate::net::PacketMeta, src: u32) {
    if m.ip_proto != crate::net::IPPROTO_UDP || m.dst_port != 443 {
        return;
    }
    let (p, end) = (m.l4_off + 8, m.payload_off.min(frame.len()));
    if p >= end || frame[p] & 0xc0 != 0xc0 || frame.len() < 12 || crate::packet::ingress_side() == Some(false) {
        return; // not a long header, or from the WAN side
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    // the LAN side as rule 126 judges it for TCP (`ja4::lan_src`): the ingress port, else the address
    let lan = crate::packet::ingress_side().unwrap_or_else(|| crate::net::is_lan_v4(src));
    #[cfg(feature = "graphsrv")]
    set_dst(match frame.get(12..14) {
        // the IPv4 destination: after an untagged or a single 802.1Q header
        Some([0x08, 0x00]) if frame.len() >= 34 => Some((v4_in_16(&frame[30..34]), false)),
        Some([0x81, 0x00]) if frame.len() >= 38 && frame[16..18] == [0x08, 0x00] => Some((v4_in_16(&frame[34..38]), false)),
        _ => None,
    });
    datagram(&frame[p..end], src, [0; 16], m.src_port, &mac, lan, ms());
    #[cfg(feature = "graphsrv")]
    set_dst(None);
}
#[cfg(feature = "graphsrv")]
fn v4_in_16(a: &[u8]) -> [u8; 16] {
    let mut d = [0u8; 16];
    d[..4].copy_from_slice(a);
    d
}

/// From `apcore`'s client-IPv6 path (a LAN device, no extension headers): `attrib` is the device's attribution
/// (its IPv4 lease, or its 248/5 identity), as `ja4::observe6` takes it.
#[inline(always)]
pub fn observe6(frame: &[u8], attrib: u32) {
    if frame.len() < 63 || frame[12..14] != [0x86, 0xdd] || frame[20] != 17 || frame[56..58] != [0x01, 0xbb] || frame[62] & 0xc0 != 0xc0 {
        return; // not IPv6/UDP to port 443 with a long header
    }
    let end = (54 + u16::from_be_bytes([frame[18], frame[19]]) as usize).min(frame.len());
    if end <= 62 {
        return;
    }
    let (mut mac, mut s6) = ([0u8; 6], [0u8; 16]);
    mac.copy_from_slice(&frame[6..12]);
    s6.copy_from_slice(&frame[22..38]);
    #[cfg(feature = "graphsrv")]
    set_dst({
        let mut d = [0u8; 16];
        d.copy_from_slice(&frame[38..54]);
        Some((d, true))
    });
    datagram(&frame[62..end], attrib, s6, u16::from_be_bytes([frame[54], frame[55]]), &mac, true, ms()); // a LAN client by contract
    #[cfg(feature = "graphsrv")]
    set_dst(None);
}

/// One UDP payload from a LAN client to port 443.
pub fn datagram(d: &[u8], src: u32, src6: [u8; 16], sport: u16, mac: &[u8; 6], lan: bool, now: u64) {
    let dl = match d.get(5) {
        Some(&l) if l <= 20 && d.len() >= 6 + l as usize => l as usize,
        _ => return,
    };
    let dcid = &d[6..6 + dl];
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TAP) };
    let st = unsafe { &mut *core::ptr::addr_of_mut!(STATS) };
    st.datagrams += 1;
    if !hal::quicinit::has_initial(d) {
        st.later += 1;
        return; // Handshake / 0-RTT only: never given a slot (headers only, no key derived)
    }
    let mut fresh = false;
    let i = match t.keys.iter().position(|k| k.used && k.src == src && k.src6 == src6 && k.sport == sport && &k.dcid[..k.dcid_len as usize] == dcid) {
        Some(i) => i,
        None => {
            let i = t.keys.iter().position(|k| !k.used || now.saturating_sub(k.last_ms) > STALE_MS)
                .unwrap_or_else(|| {
                    st.evicted += 1;
                    (0..SLOTS).min_by_key(|&j| t.keys[j].last_ms).unwrap_or(0)
                });
            let mut k = Key { src, src6, sport, dcid: [0; 20], dcid_len: dl as u8, last_ms: now, used: true };
            k.dcid[..dl].copy_from_slice(dcid);
            t.keys[i] = k;
            t.asm[i].reset();
            fresh = true;
            i
        }
    };
    t.keys[i].last_ms = now;
    match t.asm[i].feed(d) {
        Feed::Complete => {
            if let Some(rec) = t.asm[i].record() {
                if crate::ja4::observe_quic(rec, src, src6, mac, lan) {
                    st.hellos += 1;
                }
                // the server name this connection said, to the evidence graph (bench graphsrv; observe only)
                #[cfg(feature = "graphsrv")]
                if let Some((dst, v6)) = unsafe { *core::ptr::addr_of!(DST) } {
                    crate::graphfeed::said_quic(mac, &dst, v6, rec);
                }
            }
            t.keys[i].used = false;
        }
        Feed::Incomplete => {}
        Feed::AuthFailed | Feed::NotInitial if fresh => {
            st.unopened += 1; // nothing was assembled under this connection ID
            t.keys[i].used = false;
        }
        r => {
            let reason = match r {
                Feed::Malformed => 1,
                Feed::TooLarge => 2,
                Feed::AuthFailed => 3,
                _ => 4,
            };
            st.refused += 1;
            st.last_refusal = (reason, u32::from_be_bytes([d[1], d[2], d[3], d[4]]), d[0], d.len().min(u16::MAX as usize) as u16);
            t.keys[i].used = false;
        }
    }
}

/// `[P-quictap]` (QEMU, bench): RFC 9001's client Initial from a LAN client is recorded as a `q` ClientHello for
/// example.com; the same first flight split across two datagrams is recorded once both arrived; a tampered datagram
/// is refused and records nothing.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    fn hex(s: &str, out: &mut [u8]) -> usize {
        let mut n = 0;
        let b: &[u8] = s.as_bytes();
        let mut i = 0;
        while i + 1 < b.len() && n < out.len() {
            let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            match (v(b[i]), v(b[i + 1])) {
                (Some(h), Some(l)) => {
                    out[n] = h << 4 | l;
                    n += 1;
                    i += 2;
                }
                _ => i += 1,
            }
        }
        n
    }
    let found = |src: u32| {
        let mut hit = false;
        crate::ja4::for_each(&mut |e| hit |= e.client == src && e.ja4[0] == b'q' && &e.sni[..e.sni_len as usize] == b"example.com");
        hit
    };
    let mac = [2, 0, 0, 0, 0, 0x51];
    let s0 = unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    let mut d = [0u8; 1300];
    let n = hex(include_str!("../../hal/testdata/quic/rfc9001_pkt.hex"), &mut d);
    let (a, b) = (0x0a63_0051, 0x0a63_0052);
    datagram(&d[..n], a, [0; 16], 50_001, &mac, true, 1_000);
    let rfc = found(a);
    let mut d2 = [0u8; 1300];
    let n1 = hex(include_str!("../../hal/testdata/quic/split_d1.hex"), &mut d);
    let n2 = hex(include_str!("../../hal/testdata/quic/split_d2.hex"), &mut d2);
    datagram(&d[..n1], b, [0; 16], 50_002, &mac, true, 1_000);
    let half = !found(b);
    datagram(&d2[..n2], b, [0; 16], 50_002, &mac, true, 1_100);
    let split = half && found(b);
    let n = hex(include_str!("../../hal/testdata/quic/rfc9001_pkt.hex"), &mut d);
    d[700] ^= 1;
    let c = 0x0a63_0053;
    datagram(&d[..n], c, [0; 16], 50_003, &mac, true, 1_200);
    let s1 = unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    let tamper = !found(c) && s1.unopened == s0.unopened + 1 && s1.refused == s0.refused;
    let counted = s1.hellos == s0.hellos + 2 && s1.datagrams == s0.datagrams + 4;
    // an IPv6 client: the RFC Initial in an Ethernet/IPv6/UDP frame through `observe6`, recorded under its address
    let v = 0x0a63_0054;
    let n = hex(include_str!("../../hal/testdata/quic/rfc9001_pkt.hex"), &mut d);
    let mut f = [0u8; 62 + 1300];
    f[6..12].copy_from_slice(&mac);
    f[12] = 0x86;
    f[13] = 0xdd;
    f[14] = 0x60;
    f[18..20].copy_from_slice(&((8 + n) as u16).to_be_bytes());
    f[20] = 17;
    f[21] = 64;
    f[22] = 0xfd;
    f[37] = 0x54; // fd00::54
    f[38] = 0x20;
    f[53] = 0x01; // 2000::1
    f[54..56].copy_from_slice(&50_004u16.to_be_bytes());
    f[56..58].copy_from_slice(&443u16.to_be_bytes());
    f[58..60].copy_from_slice(&((8 + n) as u16).to_be_bytes());
    f[62..62 + n].copy_from_slice(&d[..n]);
    #[cfg(feature = "graphsrv")]
    crate::graphfeed::know(&mac); // as the feed's tap makes it, on the same frame, first
    #[cfg(feature = "graphsrv")]
    let said0 = crate::graphfeed::said_count();
    observe6(&f[..62 + n], v);
    // with the graph's feed built in: the hello's name is said to the device's destination (2000::1), once
    #[cfg(feature = "graphsrv")]
    let to_graph = crate::graphfeed::said_count() == said0 + 1;
    #[cfg(not(feature = "graphsrv"))]
    let to_graph = true;
    let mut v6 = false;
    crate::ja4::for_each(&mut |e| v6 |= e.client == v && e.client6[0] == 0xfd && e.client6[15] == 0x54 && e.ja4[0] == b'q');
    let s2 = unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    let ipv6 = v6 && s2.hellos == s1.hellos + 1 && to_graph;
    let st = || unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    let (mut d1, mut d2) = ([0u8; 1300], [0u8; 1300]);
    let n1 = hex(include_str!("../../hal/testdata/quic/split_d1.hex"), &mut d1);
    let n2 = hex(include_str!("../../hal/testdata/quic/split_d2.hex"), &mut d2);
    let (d1, d2) = (&d1[..n1], &d2[..n2]);
    let cl = |k: u32| 0x0a63_0060 + k; // clients .96 .. .111 (each a distinct source; the flights share one DCID)
    let sp = |k: u32| 51_000 + k as u16;
    // Concurrency: SLOTS first flights at once, their halves interleaved, then completed in reverse order
    let s3 = st();
    for k in 0..SLOTS as u32 {
        datagram(d1, cl(k), [0; 16], sp(k), &mac, true, 2_000 + k as u64);
    }
    let none_early = (0..SLOTS as u32).all(|k| !found(cl(k)));
    for k in (0..SLOTS as u32).rev() {
        datagram(d2, cl(k), [0; 16], sp(k), &mac, true, 2_100 + k as u64);
    }
    let s4 = st();
    let concurrent = none_early && (0..SLOTS as u32).all(|k| found(cl(k))) && s4.hellos == s3.hellos + SLOTS as u64 && s4.evicted == s3.evicted;
    // A retransmitted half counts once
    datagram(d1, cl(4), [0; 16], sp(4), &mac, true, 2_200);
    datagram(d1, cl(4), [0; 16], sp(4), &mac, true, 2_210);
    datagram(d2, cl(4), [0; 16], sp(4), &mac, true, 2_220);
    let s5 = st();
    let retransmit = found(cl(4)) && s5.hellos == s4.hellos + 1 && s5.refused == s4.refused;
    // Full table: a fifth first flight evicts the oldest; the other four still complete, the evicted one does not
    for k in 5..10u32 {
        datagram(d1, cl(k), [0; 16], sp(k), &mac, true, 2_300 + k as u64);
    }
    let s6 = st();
    for k in 6..10u32 {
        datagram(d2, cl(k), [0; 16], sp(k), &mac, true, 2_400 + k as u64);
    }
    datagram(d2, cl(5), [0; 16], sp(5), &mac, true, 2_410); // its first half is gone: a new, incomplete flight
    let s7 = st();
    let evict = s6.evicted == s5.evicted + 1 && !found(cl(5)) && (6..10u32).all(|k| found(cl(k))) && s7.hellos == s6.hellos + 4;
    clear();
    // Stale: a first flight older than STALE_MS gives its slot up without an eviction
    for k in 10..14u32 {
        datagram(d1, cl(k), [0; 16], sp(k), &mac, true, 3_000);
    }
    let s8 = st();
    datagram(d1, cl(14), [0; 16], sp(14), &mac, true, 3_000 + STALE_MS + 1);
    datagram(d2, cl(14), [0; 16], sp(14), &mac, true, 3_000 + STALE_MS + 2);
    let s9 = st();
    let stale = s9.evicted == s8.evicted && found(cl(14)) && s9.hellos == s8.hellos + 1;
    clear();
    // Isolation: a second client sends the same first flight's second half (same DCID); it opens its own slot and
    // cannot complete the first client's flight. A tampered half refuses only its own flight; a runt is refused.
    datagram(d1, cl(15), [0; 16], sp(15), &mac, true, 4_000);
    datagram(d2, cl(0) + 0x20, [0; 16], sp(15), &mac, true, 4_010); // another source, same port and DCID
    let mut bad = [0u8; 1300];
    bad[..n2].copy_from_slice(d2);
    bad[n2 / 2] ^= 1;
    datagram(d1, cl(0) + 0x21, [0; 16], sp(15), &mac, true, 4_020);
    datagram(&bad[..n2], cl(0) + 0x21, [0; 16], sp(15), &mac, true, 4_030);
    let s10 = st();
    datagram(&d1[..12], cl(0) + 0x22, [0; 16], sp(15), &mac, true, 4_040);
    let s11 = st();
    let other_incomplete = !found(cl(0) + 0x20) && !found(cl(0) + 0x21);
    datagram(d2, cl(15), [0; 16], sp(15), &mac, true, 4_050);
    let isolated = other_incomplete && found(cl(15)) && s10.refused > s9.refused && s11.refused == s10.refused && s11.datagrams == s10.datagrams && st().hellos == s10.hellos + 1;
    clear();
    // Cost: one first flight through the tap (QEMU: a path check, not a metal number)
    let n = hex(include_str!("../../hal/testdata/quic/rfc9001_pkt.hex"), &mut d);
    let t0 = crate::clock::ticks();
    datagram(&d[..n], cl(0) + 0x23, [0; 16], 52_000, &mac, true, 5_000);
    let flight_us = (crate::clock::ticks() - t0).saturating_mul(1_000_000) / crate::clock::freq().max(1);
    // A connection's later packets (bench CM5 2026-12-20: an iPhone's 184 ClientHellos came with 55 "refused"):
    // a Handshake-only datagram takes no slot; the client's later Initial under the server's connection ID opens
    // with no key; neither is a refusal
    let s13 = st();
    let mut hs = [0u8; 37];
    hs[..17].copy_from_slice(&[0xe0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x40, 20]);
    datagram(&hs, cl(0) + 0x24, [0; 16], 52_001, &mac, true, 5_100);
    let no_slot = unsafe { (*core::ptr::addr_of!(TAP)).keys.iter().all(|k| !k.used) };
    let mut later_ini = [0u8; 1300];
    later_ini[..n].copy_from_slice(&d[..n]);
    later_ini[6] ^= 0x5a; // the same Initial under another DCID (as the server's): its keys do not open it
    datagram(&later_ini[..n], cl(0) + 0x24, [0; 16], 52_001, &mac, true, 5_110);
    let s14 = st();
    let benign = no_slot && s14.later == s13.later + 1 && s14.unopened == s13.unopened + 1 && s14.refused == s13.refused
        && s14.hellos == s13.hellos && unsafe { (*core::ptr::addr_of!(TAP)).keys.iter().all(|k| !k.used) };
    // Rule 126 in shadow, paired with the TCP path: same device, same name, same Shield state -> the same decision
    let (pair, pair_note) = policy_pair(&d[..n]);
    let s12 = st();
    // leave the live tables as they were: /api/tls and the device's TLS stacks never show a self-test client
    let mut clients = [0u32; 24];
    clients[..4].copy_from_slice(&[a, b, c, v]);
    for k in 0..16u32 {
        clients[4 + k as usize] = cl(k);
    }
    for k in 0..4u32 {
        clients[20 + k as usize] = cl(0) + 0x20 + k;
    }
    crate::ja4::forget_selftest(&clients, s12.hellos - s0.hellos, 0);
    crate::ja4id::forget(&mac);
    clear();
    let clean = !found(a) && !found(b) && !found(v) && (0..16u32).all(|k| !found(cl(k)));
    let pass = rfc && split && tamper && counted && ipv6 && concurrent && retransmit && evict && stale && isolated && benign && pair && clean;
    arch_aarch64::_print(format_args!(
        " [P-quictap-load] {} — {} first flights interleaved, all recovered={} | a retransmitted half counted once={} | a fifth flight evicts the oldest, the rest complete={} | a stale flight frees its slot without eviction={} | another source cannot complete or spoil a flight, tamper and runt refused={} | a Handshake packet takes no slot and a later Initial is not a refusal={} | state {} bytes, one flight {} us (QEMU) | rule 126 shadow paired with TCP: {}={}\n",
        if concurrent && retransmit && evict && stale && isolated && benign && pair { "PASS" } else { "FAIL" },
        SLOTS, concurrent, retransmit, evict, stale, isolated, benign, core::mem::size_of::<Tap>(), flight_us, pair_note, pair
    ));
    arch_aarch64::_print(format_args!(
        " [P-quictap] {} — ADR 0089 D7 / KN-7 on the datapath (bench, observe only): RFC 9001's client Initial recorded as a q ClientHello for example.com={} | a first flight split across two datagrams recorded once complete={} | a tampered Initial refused, nothing recorded={} | counters={} | an IPv6 client's Initial recorded under its address (and, with graphsrv, its name said to the graph's feed)={} | the live /api/tls ring left without a self-test client={}\n",
        if pass { "PASS" } else { "FAIL" }, rfc, split, tamper, counted, ipv6, clean
    ));
    pass
}

/// `GET /api/quictap` (bench `quictap`, owner session): the QUIC Initial tap's counters, its state size, and
/// `would_block_126`: QUIC ClientHellos the device's Shield decision blocks (rule 126 in shadow: nothing was dropped).
/// The ClientHellos themselves are in `/api/tls` (JA4 starting with `q`).
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let s = unsafe { &*core::ptr::addr_of!(STATS) };
    let t = unsafe { &*core::ptr::addr_of!(TAP) };
    let open = t.keys.iter().filter(|k| k.used).count();
    let _ = write!(w, "{{\"mode\":\"observe\",\"slots\":{},\"state_bytes\":{},\"in_progress\":{},\"datagrams\":{},\"hellos\":{},\"refused\":{},\"evicted\":{},\"later\":{},\"unopened\":{},\"would_block_126\":{}",
        SLOTS, core::mem::size_of::<Tap>(), open, s.datagrams, s.hellos, s.refused, s.evicted, s.later, s.unopened, crate::ja4::quic_would_block());
    let (r, v, b0, len) = s.last_refusal;
    if r == 0 {
        w.raw(",\"last_refusal\":null}");
    } else {
        let why = ["", "malformed", "too_large", "tag_failed_mid_flight", "other_connection"][r as usize];
        let _ = write!(w, ",\"last_refusal\":{{\"reason\":\"{}\",\"version\":\"{:08x}\",\"first_byte\":\"{:02x}\",\"len\":{}}}}}", why, v, b0, len);
    }
}

/// Free every assembly slot (the self-test's clean-up between its cases).
#[cfg(not(feature = "cm5"))]
fn clear() {
    for k in unsafe { (*core::ptr::addr_of_mut!(TAP)).keys.iter_mut() } {
        k.used = false;
    }
}

/// `[P-quictap-load]`'s rule-126 pairs: the same ClientHello (RFC 9001's, example.com) through the TCP path
/// (`ja4::observe_dev`, which enforces) and through the tap (which counts `would_block`), for the same device and
/// Shield state. With no Shield list and no DEVICES.TXT loaded (a fresh boot) it loads fixtures and clears them;
/// with live lists it loads nothing and checks the pair on the live state.
#[cfg(not(feature = "cm5"))]
fn policy_pair(pkt: &[u8]) -> (bool, &'static str) {
    let fixtures = crate::shield::block_len() == 0 && crate::shield::allow_len() == 0 && crate::devpolicy::len() == 0;
    if fixtures {
        // the network level (relaxed) allows the name, so no rule-126 alert fires; balanced and strict devices block
        // it: only the per-device decision tells them apart from the network one
        crate::shield::load_text(b"#! level=relaxed\n#! category=ads\nexample.com\n", b"");
        let _ = crate::devpolicy::load_text(b"02:00:00:00:00:a1 full shield=off\n02:00:00:00:00:b2 full shield=strict\n02:00:00:00:00:d4 full shield=balanced\n");
    }
    let tcp_blocks0 = crate::ja4::sni_blocks();
    let wb0 = crate::ja4::quic_would_block();
    static mut PAIR: Assembler = Assembler::new();
    let asm = unsafe { &mut *core::ptr::addr_of_mut!(PAIR) };
    asm.reset();
    let rec_ok = matches!(asm.feed(pkt), Feed::Complete);
    let rec = asm.record().unwrap_or(&[]);
    // (MAC, client, LAN?) -> TCP's verdict and the tap's shadow verdict must agree
    let cases: [([u8; 6], u32, bool); 7] = [
        ([2, 0, 0, 0, 0, 0xc3], 0x0a63_0070, true),  // standard: the network level (relaxed) allows
        ([2, 0, 0, 0, 0, 0xa1], 0x0a63_0071, true),  // Shield off for the device
        ([2, 0, 0, 0, 0, 0xb2], 0x0a63_0072, true),  // strict: blocks
        ([2, 0, 0, 0, 0, 0xd4], 0x0a63_0074, true),  // balanced: blocks
        ([2, 0, 0, 0, 0, 0xb2], 0x0808_0808, false), // strict, but not a LAN source
        ([2, 0, 0, 0, 0, 0xb2], 0xf800_0073, true),  // strict, a v6-only device's 248/5 identity
        ([2, 0, 0, 0, 0, 0xb2], 0, true),            // strict, no attribution
    ];
    let mut agree = rec_ok;
    let mut blocked = 0;
    for (i, &(m, src, lan)) in cases.iter().enumerate() {
        let tcp = if lan { crate::packet::with_ingress(crate::packet::ING_LAN, || crate::ja4::observe_dev(rec, src, &m)) } else { crate::packet::with_ingress(crate::packet::ING_WAN, || crate::ja4::observe_dev(rec, src, &m)) };
        let before = crate::ja4::quic_would_block();
        datagram(pkt, src, [0; 16], 53_000 + i as u16, &m, lan, 6_000 + i as u64);
        let quic = crate::ja4::quic_would_block() == before + 1;
        agree &= tcp == quic;
        blocked += tcp as u32;
    }
    // with fixtures the decisions are known: strict, balanced and the v6-only strict device blocked; standard (network
    // level), off, WAN and unattributed pass. The network decision allows the name: no rule-126 alert was raised.
    let expected = !fixtures || blocked == 3;
    let wb = crate::ja4::quic_would_block() - wb0;
    let tcp_blocks = crate::ja4::sni_blocks() - tcp_blocks0;
    if fixtures {
        crate::shield::load_text(b"", b"");
        let _ = crate::devpolicy::load_text(b"");
        crate::shield::reset_stats();
    }
    crate::ja4::forget_selftest(&[0x0a63_0070, 0x0a63_0071, 0x0a63_0072, 0x0a63_0074, 0x0808_0808, 0xf800_0073, 0], 0, wb);
    crate::ja4::restore_sni_blocks(tcp_blocks);
    for (m, _, _) in cases.iter() {
        crate::ja4id::forget(m);
    }
    (agree && expected, if fixtures { "network-level allow, off, strict, balanced, WAN, v6-only, unattributed (fixtures, no alert raised)" } else { "7 cases on the live Shield state" })
}
