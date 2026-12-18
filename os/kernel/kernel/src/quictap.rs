// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D7 / K-NIR KN-7 on the datapath (bench feature `quictap`): a LAN client's QUIC Initials (UDP to port 443)
//! are assembled by `hal::quicinit` and their ClientHello is recorded like a TCP one: the `/api/tls` ring, the
//! device's TLS stacks (`ja4id`), and the JA4-IOC (rule 125) and Shield-bypass (rule 126) alerts. JA4 starts with `q`.
//!
//! **Observe only.** Rule 126 drops a TCP ClientHello to a name the device's Shield blocks; a QUIC one is recorded
//! and alerted, never dropped. Turning enforcement on for QUIC is a separate decision.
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
    pub refused: u64,
    pub evicted: u64,
}
pub static mut STATS: Stats = Stats { datagrams: 0, hellos: 0, refused: 0, evicted: 0 };

fn ms() -> u64 {
    let (c, f) = (crate::clock::ticks(), crate::clock::freq());
    c.saturating_mul(1000) / f.max(1)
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
    datagram(&frame[p..end], src, [0; 16], m.src_port, &mac, ms());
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
    datagram(&frame[62..end], attrib, s6, u16::from_be_bytes([frame[54], frame[55]]), &mac, ms());
}

/// One UDP payload from a LAN client to port 443.
pub fn datagram(d: &[u8], src: u32, src6: [u8; 16], sport: u16, mac: &[u8; 6], now: u64) {
    let dl = match d.get(5) {
        Some(&l) if l <= 20 && d.len() >= 6 + l as usize => l as usize,
        _ => return,
    };
    let dcid = &d[6..6 + dl];
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TAP) };
    let st = unsafe { &mut *core::ptr::addr_of_mut!(STATS) };
    st.datagrams += 1;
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
            i
        }
    };
    t.keys[i].last_ms = now;
    match t.asm[i].feed(d) {
        Feed::Complete => {
            if let Some(rec) = t.asm[i].record() {
                if crate::ja4::observe_quic(rec, src, src6, mac) {
                    st.hellos += 1;
                }
            }
            t.keys[i].used = false;
        }
        Feed::Incomplete => {}
        _ => {
            st.refused += 1;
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
    datagram(&d[..n], a, [0; 16], 50_001, &mac, 1_000);
    let rfc = found(a);
    let mut d2 = [0u8; 1300];
    let n1 = hex(include_str!("../../hal/testdata/quic/split_d1.hex"), &mut d);
    let n2 = hex(include_str!("../../hal/testdata/quic/split_d2.hex"), &mut d2);
    datagram(&d[..n1], b, [0; 16], 50_002, &mac, 1_000);
    let half = !found(b);
    datagram(&d2[..n2], b, [0; 16], 50_002, &mac, 1_100);
    let split = half && found(b);
    let n = hex(include_str!("../../hal/testdata/quic/rfc9001_pkt.hex"), &mut d);
    d[700] ^= 1;
    let c = 0x0a63_0053;
    datagram(&d[..n], c, [0; 16], 50_003, &mac, 1_200);
    let s1 = unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    let tamper = !found(c) && s1.refused == s0.refused + 1;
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
    observe6(&f[..62 + n], v);
    let mut v6 = false;
    crate::ja4::for_each(&mut |e| v6 |= e.client == v && e.client6[0] == 0xfd && e.client6[15] == 0x54 && e.ja4[0] == b'q');
    let s2 = unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) };
    // leave the live tables as they were: /api/tls and the device's TLS stacks never show a self-test client
    crate::ja4::forget_selftest(&[a, b, c, v], s2.hellos - s0.hellos);
    crate::ja4id::forget(&mac);
    let clean = !found(a) && !found(b) && !found(v);
    let ipv6 = v6 && s2.hellos == s1.hellos + 1;
    let pass = rfc && split && tamper && counted && ipv6 && clean;
    arch_aarch64::_print(format_args!(
        " [P-quictap] {} — ADR 0089 D7 / KN-7 on the datapath (bench, observe only): RFC 9001's client Initial recorded as a q ClientHello for example.com={} | a first flight split across two datagrams recorded once complete={} | a tampered Initial refused, nothing recorded={} | counters={} | an IPv6 client's Initial recorded under its address={} | the live /api/tls ring left without a self-test client={}\n",
        if pass { "PASS" } else { "FAIL" }, rfc, split, tamper, counted, ipv6, clean
    ));
    pass
}

/// `GET /api/quictap` (bench `quictap`, owner session): the QUIC Initial tap's counters. The ClientHellos themselves
/// are in `/api/tls` (JA4 starting with `q`).
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let s = unsafe { &*core::ptr::addr_of!(STATS) };
    let t = unsafe { &*core::ptr::addr_of!(TAP) };
    let open = t.keys.iter().filter(|k| k.used).count();
    let _ = write!(w, "{{\"mode\":\"observe\",\"slots\":{},\"in_progress\":{},\"datagrams\":{},\"hellos\":{},\"refused\":{},\"evicted\":{}}}",
        SLOTS, open, s.datagrams, s.hellos, s.refused, s.evicted);
}
