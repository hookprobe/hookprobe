// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Passive TLS client fingerprint (FoxIO JA4) + SNI from a ClientHello — detection + device identity.
//!
//! Ported from the linux-tier `napse-capture` dpi.rs (whose JA4 was cross-checked against the FoxIO
//! reference implementation, including its two documented reference-vs-prose choices: JA4_a's extension
//! count includes SNI/ALPN, and the ALPN field collapses to "99" when the first byte is non-ASCII), to a
//! no_std, fixed-buffer form: at most 64 ciphers / 32 extensions / 32 signature algorithms are kept (a
//! longer hello is still fingerprinted, flagged `truncated`). Nothing allocates; every read is bounded.
//! Legacy V1's JA3 capture was never started; this runs inline on every TLS ClientHello heqk forwards.

pub use crate::tlshello::*;

/// `[P-ja4]`: the linux-tier / FoxIO-reference vector, GREASE handling, and hostile input.
pub fn selftest() -> bool {
    // the exact ClientHello of linux-tier dpi.rs `client_hello_record()`
    fn ext(t: u16, d: &[u8], out: &mut [u8], n: &mut usize) {
        out[*n..*n + 2].copy_from_slice(&t.to_be_bytes());
        out[*n + 2..*n + 4].copy_from_slice(&(d.len() as u16).to_be_bytes());
        out[*n + 4..*n + 4 + d.len()].copy_from_slice(d);
        *n += 4 + d.len();
    }
    let build = |grease_too: bool, out: &mut [u8; 256]| -> usize {
        let mut exts = [0u8; 128];
        let mut en = 0;
        if grease_too {
            ext(0x1a1a, &[], &mut exts, &mut en);
        }
        ext(0x0000, b"\x00\x0e\x00\x00\x0bexample.com", &mut exts, &mut en);
        ext(0x002b, b"\x02\x03\x04", &mut exts, &mut en);
        ext(0x000d, b"\x00\x02\x04\x03", &mut exts, &mut en);
        ext(0x0010, b"\x00\x03\x02h2", &mut exts, &mut en);
        let mut body = [0u8; 200];
        let mut b = 0;
        body[0..2].copy_from_slice(&0x0303u16.to_be_bytes());
        b += 2 + 32; // random
        body[b] = 0; // session id length
        b += 1;
        let cs: &[u16] = if grease_too { &[0x2a2a, 0x1302, 0x1301] } else { &[0x1302, 0x1301] };
        body[b..b + 2].copy_from_slice(&((cs.len() * 2) as u16).to_be_bytes());
        b += 2;
        for c in cs {
            body[b..b + 2].copy_from_slice(&c.to_be_bytes());
            b += 2;
        }
        body[b] = 1;
        body[b + 1] = 0;
        b += 2;
        body[b..b + 2].copy_from_slice(&(en as u16).to_be_bytes());
        b += 2;
        body[b..b + en].copy_from_slice(&exts[..en]);
        b += en;
        out[0] = 22;
        out[1..3].copy_from_slice(&0x0301u16.to_be_bytes());
        out[3..5].copy_from_slice(&((4 + b) as u16).to_be_bytes());
        out[5] = 1;
        out[6] = 0;
        out[7..9].copy_from_slice(&(b as u16).to_be_bytes());
        out[9..9 + b].copy_from_slice(&body[..b]);
        9 + b
    };
    let mut rec = [0u8; 256];
    let n = build(false, &mut rec);
    let kat = client_hello(&rec[..n]).is_some_and(|h| h.ja4_str() == "t13d0204h2_62ed6f6ca7ad_3953dc75acc4" && h.sni_str() == "example.com" && !h.truncated);
    // GREASE in ciphers and extensions changes nothing
    let mut rg = [0u8; 256];
    let ng = build(true, &mut rg);
    let gr = client_hello(&rg[..ng]).is_some_and(|h| h.ja4_str() == "t13d0204h2_62ed6f6ca7ad_3953dc75acc4");
    // hostile input: every truncation, a non-handshake record, garbage — never a panic, never a wrong Some
    let mut safe = true;
    for cut in 0..n {
        if let Some(h) = client_hello(&rec[..cut]) {
            safe &= h.ja4[0] == b't';
        }
    }
    let mut junk = rec;
    junk[0] = 23;
    safe &= client_hello(&junk[..n]).is_none() && client_hello(&[0xff; 300]).is_none();
    // IPv6 leg: the same hello inside Ethernet/IPv6/TCP is fingerprinted under its v6 source + lease.
    let mut f = [0u8; 74 + 256];
    f[12] = 0x86;
    f[13] = 0xdd;
    f[14] = 0x60;
    f[18..20].copy_from_slice(&((20 + n) as u16).to_be_bytes());
    f[20] = 6;
    f[21] = 64;
    f[22] = 0x20;
    f[23] = 0x01;
    f[37] = 0x77; // src 2001::77
    f[66] = 0x50; // TCP data offset 5
    f[67] = 0x18;
    f[74..74 + n].copy_from_slice(&rec[..n]);
    let before = hellos();
    observe6(&f[..74 + n], 0x0a63_0042);
    let mut seen6 = false;
    for_each(&mut |e| seen6 |= e.client6[0] == 0x20 && e.client6[15] == 0x77 && e.client == 0x0a63_0042);
    let v6 = hellos() == before + 1 && seen6;
    // leave the live table as it was: the device's /api/tls must never show a selftest client
    for e in unsafe { (*core::ptr::addr_of_mut!(SEEN)).iter_mut() } {
        if e.client6[0] == 0x20 && e.client6[15] == 0x77 && e.client == 0x0a63_0042 {
            *e = S0;
        }
    }
    // Rule 126 enforcement (operator 2026-11-10): block a DNS bypass ONLY to a name the device's Shield blocks.
    crate::shield::load_text(b"example.com\n", b"");
    let _ = crate::devpolicy::load_text(b"02:00:00:00:00:a1 full shield=off\n");
    let (std_mac, off_mac) = ([0x02u8, 0, 0, 0, 0, 0xc3], [0x02u8, 0, 0, 0, 0, 0xa1]);
    let blocks0 = sni_blocks();
    let enforced = observe_dev(&rec[..n], 0x0a63_0050, &std_mac);
    let logged = sni_blocks() == blocks0 + 1;
    // the event says what was done: refused here, only observed for the device whose Shield is off
    let says = |src: u32, wire: u16| crate::events::peek_last().is_some_and(|e| (e.rule_id, e.src, e.verdict as u16) == (crate::rules::RULE_TLS_BYPASS, src, wire));
    let said = says(0x0a63_0050, crate::packet::DROP);
    let off_passes = !observe_dev(&rec[..n], 0x0a63_0051, &off_mac); // Shield off for that device
    let said = said && says(0x0a63_0051, crate::packet::PASS);
    let wan_passes = !observe_dev(&rec[..n], 0x0808_0808, &std_mac); // not a LAN source (unscoped path: by address)
    // PS-14: the ingress port decides, not the address — an RFC 1918 source on the WAN port (double NAT) passes, a
    // public source on a LAN port is judged, and a v6-only LAN device (248/5 identity, not private IPv4) is judged
    use crate::packet::{with_ingress, ING_LAN, ING_WAN};
    let wan_port_passes = !with_ingress(ING_WAN, || observe_dev(&rec[..n], 0x0a64_0053, &std_mac));
    let lan_port_judged = with_ingress(ING_LAN, || observe_dev(&rec[..n], 0x2d00_0054, &std_mac));
    let v6only_judged = observe6(&f[..74 + n], 0xf800_0055);
    let ingress = wan_port_passes && lan_port_judged && v6only_judged;
    crate::shield::load_text(b"", b"");
    let allowed_passes = !observe_dev(&rec[..n], 0x0a63_0052, &std_mac); // bypass to an allowed name
    let _ = crate::devpolicy::load_text(b"");
    for e in unsafe { (*core::ptr::addr_of_mut!(SEEN)).iter_mut() } {
        if (0x0a63_0050..=0x0a63_0052).contains(&e.client) || [0x0808_0808, 0x0a64_0053, 0x2d00_0054, 0xf800_0055].contains(&e.client) {
            *e = S0;
        }
    }
    unsafe { SNI_BLOCKS = blocks0 };
    let sni = enforced && logged && off_passes && wan_passes && ingress && allowed_passes && said;
    arch_aarch64::_print(format_args!(
        " [P-sni-block] {} — rule 126 enforcement (operator 2026-11-10): DNS bypass to a Shield-blocked name refused + logged={} a device whose Shield is off passes={} a non-LAN source passes={} a bypass to an allowed name passes={} | PS-14 scoped by ingress port: RFC 1918 source on the WAN port passes={} public source on a LAN port judged={} v6-only LAN device judged={} | the event says refused or observed as it was={}\n",
        if sni { "PASS" } else { "FAIL" }, enforced && logged, off_passes, wan_passes, allowed_passes, wan_port_passes, lan_port_judged, v6only_judged, said));
    unsafe { HELLOS = before };
    // F-09: a name longer than the 64 bytes kept. Padding labels in front must not hide the domain at the end: the
    // stored part is the END from a label boundary; a short name is stored whole; a 64-byte name is not "cut".
    let long = {
        let mut name = [b'a'; 98]; // eight 9-character labels, then the domain
        for i in [9usize, 19, 29, 39, 49, 59, 69, 79] {
            name[i] = b'.';
        }
        name[80..98].copy_from_slice(b"ads.Tracker-x.test");
        let mut o = [0u8; 64];
        let (n, cut) = crate::tlshello::sni_keep(&name, &mut o);
        let kept = &o[..n as usize];
        let mut o2 = [0u8; 64];
        let (n2, cut2) = crate::tlshello::sni_keep(b"Example.COM", &mut o2);
        let mut o3 = [0u8; 64];
        let (n3, cut3) = crate::tlshello::sni_keep(&name[34..98], &mut o3);
        cut && n == 58 && kept.ends_with(b".ads.tracker-x.test") && kept[0] == b'a' && name[98 - n as usize - 1] == b'.'
            && &o2[..n2 as usize] == b"example.com" && !cut2 && n3 == 64 && !cut3
    };
    // H-10: a ClientHello of 1,750 bytes whose key_share (the X25519MLKEM768 shape: 1,216 + 32 bytes) comes BEFORE
    // server_name, cut at 1,460 bytes as TCP cuts it. Shield is empty here, so nothing below is a rule 126 case.
    fn tally(src: u32, want: &[u8; 36]) -> (u32, u32) {
        // (hellos recorded for `src` with the name and the whole hello's JA4, hellos recorded with no name)
        let mut r = (0u32, 0u32);
        for_each(&mut |e| {
            if e.client == src && e.sni_len == 0 {
                r.1 += e.count;
            } else if e.client == src && &e.sni[..e.sni_len as usize] == b"split.join.test" && e.ja4 == *want {
                r.0 += e.count;
            }
        });
        r
    }
    let open = || JOIN_OPEN.load(Relaxed);
    let mut big = [0u8; 1750];
    let mut bn = 52;
    ext(0x0033, &[0u8; 1258], &mut big, &mut bn); // key_share: list length, then two entries (filled in below)
    ext(0x002b, b"\x02\x03\x04", &mut big, &mut bn);
    ext(0x0015, &[0u8; 200], &mut big, &mut bn); // padding: server_name starts at byte 1,525, in the second segment
    ext(0x0000, b"\x00\x12\x00\x00\x0fsplit.join.test", &mut big, &mut bn);
    ext(0x0010, b"\x00\x03\x02h2", &mut big, &mut bn);
    ext(0x0015, &[0u8; 188], &mut big, &mut bn);
    big[0] = 22;
    big[1..3].copy_from_slice(&0x0301u16.to_be_bytes());
    big[3..5].copy_from_slice(&((bn - 5) as u16).to_be_bytes());
    big[5] = 1;
    big[7..9].copy_from_slice(&((bn - 9) as u16).to_be_bytes());
    big[9..11].copy_from_slice(&0x0303u16.to_be_bytes());
    big[44..46].copy_from_slice(&2u16.to_be_bytes()); // after a zero random and an empty session id: one cipher
    big[46..48].copy_from_slice(&0x1301u16.to_be_bytes());
    big[48] = 1; // one compression method (null)
    big[50..52].copy_from_slice(&((bn - 52) as u16).to_be_bytes());
    big[56..58].copy_from_slice(&1256u16.to_be_bytes());
    big[58..60].copy_from_slice(&0x11ecu16.to_be_bytes()); // X25519MLKEM768
    big[60..62].copy_from_slice(&1216u16.to_be_bytes());
    big[1278..1280].copy_from_slice(&0x001du16.to_be_bytes()); // x25519
    big[1280..1282].copy_from_slice(&32u16.to_be_bytes());
    const CUT: usize = 1460;
    let want = client_hello(&big[..bn]).filter(|h| h.sni_str() == "split.join.test").map_or([0u8; 36], |h| h.ja4);
    let shape = bn == 1750 && want[0] == b't' && client_hello(&big[..CUT]).is_some_and(|h| h.sni_len == 0);
    for s in unsafe { (*core::ptr::addr_of_mut!(JOINS)).iter_mut() } {
        s.used = false;
    }
    JOIN_OPEN.store(0, Relaxed);
    let st0 = join_stats();
    let feed = |p: &[u8], src: u32, seq: u32| observe_at(p, src, [0; 16], None, true, Some(Flow::v4(0x0808_0404, 40000, 443, seq)));
    // two segments: nothing is recorded for the first part; the second completes ONE hello, with the name
    let (a, h0) = (0x0a63_0060u32, hellos());
    let r1 = feed(&big[..CUT], a, 1000);
    let waits = hellos() == h0 && open() == 1 && tally(a, &want) == (0, 0);
    let r2 = feed(&big[CUT..bn], a, 1000 + CUT as u32);
    let two = shape && !r1 && !r2 && waits && hellos() == h0 + 1 && open() == 0 && tally(a, &want) == (1, 0) && join_stats().1 == st0.1 + 1;
    // three segments, in order
    let _ = feed(&big[..600], a + 1, 9);
    let _ = feed(&big[600..CUT], a + 1, 609);
    let _ = feed(&big[CUT..bn], a + 1, 9 + CUT as u32);
    let three = open() == 0 && tally(a + 1, &want) == (1, 0);
    // the second part alone: nothing
    let (h1, st1) = (hellos(), join_stats());
    let _ = feed(&big[CUT..bn], a + 2, 1000 + CUT as u32);
    let alone = hellos() == h1 && join_stats() == st1 && open() == 0 && tally(a + 2, &want) == (0, 0);
    // a second part that is not the next byte: the join is given up, the first part is recorded as it was before
    let _ = feed(&big[..CUT], a + 3, 1000);
    let _ = feed(&big[CUT..bn], a + 3, 1001 + CUT as u32);
    let ooo = open() == 0 && tally(a + 3, &want) == (0, 1) && join_stats().3 == st1.3 + 1 && hellos() == h1 + 1;
    // a join older than JOIN_MS (its start moved back): given up when the next flow segment arrives, same record
    let _ = feed(&big[..CUT], a + 4, 1000);
    for s in unsafe { (*core::ptr::addr_of_mut!(JOINS)).iter_mut() } {
        if s.used && s.src == a + 4 {
            s.t0 = s.t0.wrapping_sub(JOIN_MS + 1);
        }
    }
    let _ = feed(&big[CUT..bn], a + 4, 1000 + CUT as u32);
    let timed = open() == 0 && tally(a + 4, &want) == (0, 1) && join_stats().2 == st1.2 + 1;
    // nine flows at once: the ninth takes the oldest join's slot (that one is recorded without a name); the other
    // seven and the ninth still join
    let st2 = join_stats();
    for i in 0..8u32 {
        let _ = feed(&big[..CUT], a + 8 + i, 1000);
    }
    for s in unsafe { (*core::ptr::addr_of_mut!(JOINS)).iter_mut() } {
        if s.used && s.src == a + 8 {
            s.t0 = s.t0.wrapping_sub(JOIN_MS / 2); // the oldest, not yet timed out
        }
    }
    let full = open() == 8;
    let _ = feed(&big[..CUT], a + 16, 1000);
    let evicted = open() == 8 && tally(a + 8, &want) == (0, 1) && join_stats().2 == st2.2 + 1;
    let mut joined = 0;
    for i in 0..9u32 {
        let _ = feed(&big[CUT..bn], a + 8 + i, 1000 + CUT as u32);
        joined += (tally(a + 8 + i, &want) == (1, 0)) as u32;
    }
    let nine = full && evicted && joined == 8 && open() == 0 && tally(a + 8, &want) == (0, 1) && join_stats().1 == st2.1 + 8;
    // a hello in one segment: recorded at once, as before; no join starts
    let (h3, st3) = (hellos(), join_stats());
    let _ = observe_at(&rec[..n], a + 5, [0; 16], None, true, Some(Flow::v4(0x0808_0404, 40001, 443, 1)));
    let mut one = hellos() == h3 + 1 && join_stats() == st3 && open() == 0;
    for_each(&mut |e| one &= e.client != a + 5 || (&e.sni[..e.sni_len as usize] == b"example.com" && !e.sni_cut));
    // IPv6: `observe6` takes the flow from the frame; the same table joins it
    let mut g = [0u8; 74 + CUT];
    g[12] = 0x86;
    g[13] = 0xdd;
    g[14] = 0x60;
    g[18..20].copy_from_slice(&((20 + CUT) as u16).to_be_bytes());
    g[20] = 6;
    g[21] = 64;
    g[22] = 0x20;
    g[23] = 0x01;
    g[37] = 0x78; // src 2001::78
    g[38] = 0x20;
    g[53] = 0x01; // dst 2000::1
    g[54..56].copy_from_slice(&40002u16.to_be_bytes());
    g[56..58].copy_from_slice(&443u16.to_be_bytes());
    g[58..62].copy_from_slice(&7000u32.to_be_bytes());
    g[66] = 0x50;
    g[67] = 0x18;
    g[74..74 + CUT].copy_from_slice(&big[..CUT]);
    let h4 = hellos();
    let v6a = !observe6(&g, a + 6) && hellos() == h4;
    g[18..20].copy_from_slice(&((20 + bn - CUT) as u16).to_be_bytes());
    g[58..62].copy_from_slice(&(7000 + CUT as u32).to_be_bytes());
    g[74..74 + bn - CUT].copy_from_slice(&big[CUT..bn]);
    let v6b = !observe6(&g[..74 + bn - CUT], a + 6);
    let mut v6named = false;
    for_each(&mut |e| v6named |= e.client == a + 6 && e.client6[15] == 0x78 && &e.sni[..e.sni_len as usize] == b"split.join.test" && e.ja4 == want && e.count == 1);
    let split6 = v6a && v6b && v6named && hellos() == h4 + 1 && open() == 0;
    // operator 2026-12-26: a joined hello to a name the device's Shield blocks is refused as a hello in one segment
    // is: the completing segment is dropped and the flow is marked; its retransmission, the first segment again and
    // later data inside the span are dropped, a bare ACK passes; a retransmission 100 s later is still dropped (each
    // hit refreshes the mark) and one after the mark's lifetime is not; the same addresses and ports with a sequence
    // number outside the span are a new connection: an allowed name there passes whole and the mark is gone
    crate::shield::load_text(b"split.join.test\n", b"");
    let _ = crate::devpolicy::load_text(b"02:00:00:00:00:a1 full shield=off\n");
    let (std_mac, off_mac) = ([0x02u8, 0, 0, 0, 0, 0xc3], [0x02u8, 0, 0, 0, 0, 0xa1]);
    let feedm = |p: &[u8], src: u32, mac: &[u8; 6], sport: u16, seq: u32| observe_at(p, src, [0; 16], Some(*mac), true, Some(Flow::v4(0x0808_0404, sport, 443, seq)));
    let marks = || MARK_OPEN.load(Relaxed);
    let age = |by: u64| {
        for m in unsafe { (*core::ptr::addr_of_mut!(MARKS)).iter_mut() } {
            m.t = m.t.wrapping_sub(by);
        }
    };
    for m in unsafe { (*core::ptr::addr_of_mut!(MARKS)).iter_mut() } {
        m.used = false;
    }
    MARK_OPEN.store(0, Relaxed);
    let blocks1 = sni_blocks();
    let b1 = feedm(&big[..CUT], a + 9, &std_mac, 41000, 5000);
    let b2 = feedm(&big[CUT..bn], a + 9, &std_mac, 41000, 5000 + CUT as u32);
    let marked = open() == 0 && marks() == 1 && sni_blocks() == blocks1 + 1;
    let b3 = feedm(&big[CUT..bn], a + 9, &std_mac, 41000, 5000 + CUT as u32); // retransmitted
    let b4 = feedm(&big[..100], a + 9, &std_mac, 41000, 5000 + bn as u32); // later data
    let b5 = feedm(&[], a + 9, &std_mac, 41000, 5000 + bn as u32); // a bare ACK
    let b6 = feedm(&big[..CUT], a + 9, &std_mac, 41000, 5000); // the first segment again: no new join either
    age(100_000);
    let b7 = feedm(&big[CUT..bn], a + 9, &std_mac, 41000, 5000 + CUT as u32); // 100 s later: refreshed by the hit
    age(100_000);
    let b8 = feedm(&big[CUT..bn], a + 9, &std_mac, 41000, 5000 + CUT as u32); // 100 s after that hit: still inside
    let held = b3 && b4 && !b5 && b6 && b7 && b8 && marks() == 1 && open() == 0;
    // a new connection on the same addresses and ports (a far sequence number), to an allowed name: passes
    let n1 = feedm(&rec[..n], a + 9, &std_mac, 41000, 5000 + 0x0020_0000);
    let fresh = !n1 && marks() == 0;
    // the mark's lifetime: refused again, then nothing for longer than MARK_MS: the next segment passes
    let _ = feedm(&big[..CUT], a + 9, &std_mac, 41002, 9000);
    let c2 = feedm(&big[CUT..bn], a + 9, &std_mac, 41002, 9000 + CUT as u32);
    age(MARK_MS + 1);
    let c3 = feedm(&big[CUT..bn], a + 9, &std_mac, 41002, 9000 + CUT as u32);
    let expired = c2 && !c3 && marks() == 0;
    // a device whose Shield is off: joined, recorded, passes
    let o1 = feedm(&big[..CUT], a + 10, &off_mac, 41001, 5000);
    let o2 = feedm(&big[CUT..bn], a + 10, &off_mac, 41001, 5000 + CUT as u32);
    crate::shield::load_text(b"", b"");
    let _ = crate::devpolicy::load_text(b"");
    // a first segment from a source that is not on the LAN side opens no join (it is read alone, as before)
    let w0 = join_stats().0;
    let _ = observe_at(&big[..CUT], a + 11, [0; 16], None, false, Some(Flow::v4(0x0a63_0001, 443, 40000, 1)));
    let wan = open() == 0 && join_stats().0 == w0;
    // one source holds at most JOIN_PER_SRC joins: its fifth gives up its own oldest, another source's join stays
    let _ = feed(&big[..CUT], a + 13, 1);
    for k in 0..JOIN_PER_SRC as u32 + 1 {
        let _ = observe_at(&big[..CUT], a + 12, [0; 16], None, true, Some(Flow::v4(0x0808_0404, 42000 + k as u16, 443, 1)));
    }
    let jt = unsafe { &*core::ptr::addr_of!(JOINS) };
    let capped = jt.iter().filter(|s| s.used && s.src == a + 12).count() == JOIN_PER_SRC && jt.iter().any(|s| s.used && s.src == a + 13) && open() == JOIN_PER_SRC as u32 + 1;
    // the whole hello in one segment on a flow with an open join: recorded once, the join is dropped unrecorded
    let h5 = hellos();
    let _ = feed(&rec[..n], a + 13, 1);
    let whole = hellos() == h5 + 1 && !jt.iter().any(|s| s.used && s.src == a + 13);
    let refused = !b1 && b2 && marked && held && fresh && expired && !o1 && !o2 && wan && capped && whole;
    // operator 2026-12-26: a hello to a known DoH resolver name under `encrypted_dns=block` (the default) is refused
    // by the same path, counted apart from rule 126; a split one is joined, refused and its flow marked; a Shield-off
    // device, `encrypted_dns=allow` and an ordinary site pass. The 1,750-byte hello gets a resolver name of the
    // same length as its own.
    let at = big[..bn].windows(15).position(|w| w == b"split.join.test").unwrap_or(0);
    big[at..at + 15].copy_from_slice(b"dns.adguard.com");
    let _ = crate::devpolicy::load_text(b"02:00:00:00:00:a1 full shield=off\n");
    let (d0, blocks2, m0) = (doh_blocks(), sni_blocks(), marks());
    let d1 = at > 0 && feedm(&big[..bn], a + 14, &std_mac, 43000, 100) && doh_blocks() == d0 + 1 && sni_blocks() == blocks2;
    let d2 = feedm(&big[..CUT], a + 14, &std_mac, 43001, 5000);
    let d3 = feedm(&big[CUT..bn], a + 14, &std_mac, 43001, 5000 + CUT as u32);
    let d4 = feedm(&big[CUT..bn], a + 14, &std_mac, 43001, 5000 + CUT as u32); // retransmitted: refused by the mark
    let doh_split = !d2 && d3 && d4 && marks() == m0 + 1 && doh_blocks() == d0 + 2 && sni_blocks() == blocks2;
    let doh_off = !feedm(&big[..bn], a + 15, &off_mac, 43002, 100) && doh_blocks() == d0 + 2;
    let doh_site = !feedm(&rec[..n], a + 14, &std_mac, 43004, 100);
    crate::shield::load_text(b"#! encrypted_dns=allow\n", b"");
    let doh_allow = !feedm(&big[..bn], a + 14, &std_mac, 43003, 100) && doh_blocks() == d0 + 2;
    crate::shield::load_text(b"", b"");
    let _ = crate::devpolicy::load_text(b"");
    unsafe { DOH_BLOCKS = d0 };
    let doh = d1 && doh_split && doh_off && doh_site && doh_allow;
    for s in unsafe { (*core::ptr::addr_of_mut!(JOINS)).iter_mut() } {
        s.used = false;
    }
    JOIN_OPEN.store(0, Relaxed);
    for m in unsafe { (*core::ptr::addr_of_mut!(MARKS)).iter_mut() } {
        m.used = false;
    }
    MARK_OPEN.store(0, Relaxed);
    unsafe { SNI_BLOCKS = blocks1 };
    // leave the live state as it was: no selftest client in /api/tls, no selftest joins in the counters
    for e in unsafe { (*core::ptr::addr_of_mut!(SEEN)).iter_mut() } {
        if (a..=a + 16).contains(&e.client) {
            *e = S0;
        }
    }
    unsafe { HELLOS = before };
    JOIN_STARTED.store(st0.0, Relaxed);
    JOIN_SNI.store(st0.1, Relaxed);
    JOIN_LOST.store(st0.2, Relaxed);
    JOIN_OOO.store(st0.3, Relaxed);
    let split = two && three && alone && ooo && timed && nine && one && split6 && refused;
    let pass = kat && gr && safe && v6 && sni && long && split && doh;
    arch_aarch64::_print(format_args!(
        " [P-ja4] {} — passive TLS ClientHello fingerprint (FoxIO JA4, linux-tier/reference vector) t13d0204h2_62ed6f6ca7ad_3953dc75acc4 + SNI={} | GREASE ignored={} | every truncation + non-handshake + garbage safe={} | IPv6 client fingerprinted={} | a name over 64 bytes keeps its end from a label boundary={} | H-10 a ClientHello split over TCP segments (1,750 bytes, key share before the name, cut at 1,460) is read as one hello with its name: two segments={} three={} IPv6={} | the second part alone records nothing={} | an out-of-order second part={} and a timed-out join={} record the first part without a name, as before | a ninth flow takes the oldest slot, the other eight join={} | a one-segment hello starts no join={} | a joined hello to a Shield-blocked name is refused like a one-segment one, its retransmissions for the life of the mark, a new connection on the same ports passes, joins start for LAN sources only, at most 4 per source={} | DoH over TLS to a known resolver name under encrypted_dns=block: refused + counted apart from rule 126={} split hello joined, refused, flow marked={} Shield-off device passes={} encrypted_dns=allow passes={} an ordinary site passes={}\n",
        if pass { "PASS" } else { "FAIL" }, kat, gr, safe, v6, long, two, three, split6, alone, ooo, timed, nine, one, refused, d1, doh_split, doh_off, doh_allow, doh_site
    ));
    pass
}


// ---- observation: the last TLS clients seen (per client + fingerprint), served at /api/tls ----

#[derive(Clone, Copy)]
pub struct Seen {
    /// IPv4 client (for an IPv6 client: the same device's IPv4 lease, 0 if it has none)
    pub client: u32,
    /// IPv6 client address (all-zero for an IPv4 observation)
    pub client6: [u8; 16],
    pub ja4: [u8; 36],
    pub sni: [u8; 64],
    pub sni_len: u8,
    /// A hello counted in this entry had a name longer than `sni` holds: `sni` is its end (`tlshello::sni_keep`).
    pub sni_cut: bool,
    pub count: u32,
    pub first_ms: u64,
    pub last_ms: u64,
    pub ioc: bool,
    pub bypass: bool,
}
const S0: Seen = Seen { client: 0, client6: [0; 16], ja4: [0; 36], sni: [0; 64], sni_len: 0, sni_cut: false, count: 0, first_ms: 0, last_ms: 0, ioc: false, bypass: false };
const RING: usize = 64;
static mut SEEN: [Seen; RING] = [S0; RING];
static mut HELLOS: u64 = 0;

fn ms() -> u64 {
    let (c, f) = (crate::clock::ticks(), crate::clock::freq());
    c.saturating_mul(1000) / f.max(1)
}

/// Every forwarded TCP segment from `src`: if its payload is a TLS ClientHello, fingerprint + record it.
/// Rule 125 (a known-bad JA4 from the signed IOC pack) and rule 126 (SNI is a name Shield blocks — the
/// device reached it without Shield: DoH, a hard-coded IP or a stale answer) fire observe-only.
/// Cost on every other segment: two byte compares.
/// Returns true when the ClientHello must be DROPPED (rule 126 enforcement, operator 2026-11-10): the device
/// bypassed DNS to a name its Shield decision BLOCKS (a block category / owner block, per device — never a device
/// whose Shield is off for that category, never an owner allow, never a non-LAN source). The bypass itself is
/// always only observed (rule 126 alert); a bypass to an allowed name always passes (ADR 0023).
pub fn observe(payload: &[u8], src: u32) -> bool {
    observe_at(payload, src, [0; 16], None, lan_src(src), None)
}

/// As `observe`, with the client's MAC (its DEVICES.TXT Shield profile decides).
pub fn observe_dev(payload: &[u8], src: u32, mac: &[u8; 6]) -> bool {
    observe_at(payload, src, [0; 16], Some(*mac), lan_src(src), None)
}

/// As `observe_dev`, for an IPv4 segment whose flow the caller knows (`Flow::v4`): a ClientHello that spans TCP
/// segments is joined before it is read (H-10, the join table below).
pub fn observe_dev_flow(payload: &[u8], src: u32, mac: &[u8; 6], flow: Flow) -> bool {
    observe_at(payload, src, [0; 16], Some(*mac), lan_src(src), Some(flow))
}

/// An IPv6 TCP frame from a LAN client (Ethernet/IPv6, no extension headers on the TLS path). `attrib` is the
/// device's IPv4 lease (by MAC) so detections land on the device the owner knows; 0 when it has none.
pub fn observe6(frame: &[u8], attrib: u32) -> bool {
    let Some(m) = crate::net::parse(frame) else { return false };
    if m.ethertype != crate::net::ETHERTYPE_IPV6 || m.ip_proto != crate::net::IPPROTO_TCP || frame.len() < 38 {
        return false;
    }
    let Some(&off) = frame.get(m.l4_off + 12) else { return false };
    let pay = m.l4_off + ((off >> 4) as usize) * 4;
    if pay >= frame.len() {
        return false;
    }
    let mut s6 = [0u8; 16];
    s6.copy_from_slice(&frame[22..38]);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    // a LAN client by contract (apcore's client IPv6 path): `attrib` may be a v6-only device's 248/5 identity, which
    // is not a private IPv4 address, so the side must not come from it (PS-14)
    // H-10: the flow, for the split-hello join (destination address, ports, TCP sequence number); without all of
    // them the segment is read alone, as before
    let flow = match (frame.get(38..54), frame.get(m.l4_off + 4..m.l4_off + 8)) {
        (Some(d), Some(q)) => {
            let mut dst = [0u8; 16];
            dst.copy_from_slice(d);
            Some(Flow { dst, sport: m.src_port, dport: m.dst_port, seq: u32::from_be_bytes([q[0], q[1], q[2], q[3]]) })
        }
        _ => None,
    };
    observe_at(&frame[pay..], attrib, s6, Some(mac), true, flow)
}

/// Is this a protected-network device (rule 126 enforcement only ever judges the LAN's own devices)? PS-14: the
/// ingress PORT decides (`packet::verdict_lan` / `verdict_wan`) — a WAN-side RFC 1918 / CGNAT neighbour behind double
/// NAT, or a spoofed private source on the WAN, is not a LAN device. Only a path with no port distinction (the
/// single-NIC sensor, benches) falls back to the address.
fn lan_src(ip: u32) -> bool {
    crate::packet::ingress_side().unwrap_or_else(|| crate::net::is_lan_v4(ip))
}

static mut SNI_BLOCKS: u64 = 0;
/// TLS connections refused by rule 126 enforcement since boot.
pub fn sni_blocks() -> u64 {
    unsafe { SNI_BLOCKS }
}

fn observe_at(payload: &[u8], src: u32, src6: [u8; 16], mac: Option<[u8; 6]>, lan: bool, flow: Option<Flow>) -> bool {
    // H-10: with a join open, a segment of a known flow may be the rest of a split ClientHello (one atomic load
    // on every segment when no join is open)
    // a flow whose joined hello rule 126 refused: its retransmissions are refused too
    if flow.is_some_and(|f| MARK_OPEN.load(Relaxed) > 0 && !payload.is_empty() && mark_hit(src, src6, &f)) {
        return true;
    }
    if let Some(drop) = flow.filter(|_| JOIN_OPEN.load(Relaxed) > 0).and_then(|f| join_next(payload, src, src6, &f)) {
        return drop; // taken by a join: still waiting, or recorded there and judged by rule 126 as a whole hello is
    }
    if payload.len() < 43 || payload[0] != 22 || payload[5] != 1 {
        return false;
    }
    let h = client_hello(payload);
    // H-10: the record is longer than this segment and no name was read: wait for the rest instead of recording now
    if h.as_ref().is_none_or(|h| h.sni_len == 0) && flow.is_some_and(|f| join_start(payload, src, src6, mac, lan, &f)) {
        return false;
    }
    let Some(h) = h else { return false };
    // the whole hello in one segment (also a first segment sent again together with the rest): a join this flow
    // still has open is dropped unrecorded, or it would time out into a second, nameless hello
    if let Some(f) = flow.filter(|_| JOIN_OPEN.load(Relaxed) > 0) {
        let t = unsafe { &mut *core::ptr::addr_of_mut!(JOINS) };
        if let Some(i) = t.iter().position(|s| s.used && s.src == src && s.src6 == src6 && s.dst == f.dst && s.sport == f.sport && s.dport == f.dport) {
            join_close(t, i, false);
        }
    }
    unsafe { HELLOS += 1 };
    record(&h, src, src6, mac, lan, true)
}

/// Record one parsed ClientHello: the ring, `ja4id`, the rule 125 / rule 126 alerts. `enforce`: also evaluate rule
/// 126 enforcement and return its decision (the caller drops the segment). With `enforce` false nothing is
/// evaluated for a drop, nothing is counted or logged as blocked, and the result is false.
fn record(h: &Hello, src: u32, src6: [u8; 16], mac: Option<[u8; 6]>, lan: bool, enforce: bool) -> bool {
    let ioc = crate::ioc::ja4_listed(&h.ja4);
    let bypass = h.sni_len > 0 && crate::shield::decide(&h.sni[..h.sni_len as usize]) == crate::shield::Verdict::Blocked;
    let now = ms();
    let t = unsafe { &mut *core::ptr::addr_of_mut!(SEEN) };
    let slot = t.iter().position(|e| e.count > 0 && e.client == src && e.client6 == src6 && e.ja4 == h.ja4 && e.sni[..e.sni_len as usize] == h.sni[..h.sni_len as usize])
        .or_else(|| t.iter().position(|e| e.count == 0))
        .unwrap_or_else(|| (0..RING).min_by_key(|&i| t[i].last_ms).unwrap_or(0));
    let e = &mut t[slot];
    if e.count == 0 || e.client != src || e.client6 != src6 || e.ja4 != h.ja4 {
        *e = Seen { client: src, client6: src6, ja4: h.ja4, sni: h.sni, sni_len: h.sni_len, sni_cut: false, count: 0, first_ms: now, last_ms: now, ioc, bypass };
    }
    e.sni_cut |= h.sni_cut;
    e.count = e.count.saturating_add(1);
    e.last_ms = now;
    if let Some(m) = mac {
        crate::ja4id::note(&m, &h.ja4, now); // G32: the device's set of TLS stacks (a rotation hint)
    }
    if ioc {
        crate::rules::tls_ioc_verdict(src);
    }
    // Enforcement: only a name the DEVICE's Shield decision blocks (category / owner block), only a LAN source.
    let v = if enforce && h.sni_len > 0 && src != 0 && lan {
        let sni = &h.sni[..h.sni_len as usize];
        match mac {
            Some(m) => crate::shield::decide_for_dev(sni, src, &m),
            None => crate::shield::decide_for(sni, src),
        }
    } else {
        crate::shield::Verdict::Allowed
    };
    let block = v == crate::shield::Verdict::Blocked;
    if bypass {
        crate::rules::tls_bypass_verdict(src, block);
    }
    if block {
        unsafe { SNI_BLOCKS += 1 };
        if e.count == 1 {
            // once per (device, fingerprint, name): the retransmitted ClientHellos are refused silently
            crate::shield::record_tls_block(src, &h.sni[..h.sni_len as usize]);
        }
    }
    // DNS over HTTPS to a known resolver (operator 2026-12-26). The name in the hello is one of Shield's DoH resolver
    // names (`shield::DOH`, the list the DNS side answers NXDOMAIN for) and the network setting `encrypted_dns` is
    // block: the hello is refused by the mechanism above (the segment is dropped; a joined hello marks its flow), with
    // its own counter and its own log entry (`doh-blocked`, type 443), never counted as a rule 126 block. The decision
    // is the device's, as on the DNS side: a Shield-off device gets `DohSeen` from `decide_for_dev` and passes; a
    // session pause does not lift it (it does not lift the DNS answer either). Under `encrypted_dns=allow` nothing is
    // refused, also for a `strict` device (the DNS side answers that device NXDOMAIN: TLS is the weaker of the two
    // there). An owner allow rule does not lift a DoH name, on DNS or on TLS (`classify` settles the encrypted-DNS
    // controls before the allow rules are read): only `shield=off` on the device does. Matched on the name only, never on the address (ADR 0052 D3: a resolver's address also serves ordinary
    // sites).
    // What still passes: a hello without a server name, a hello whose name is hidden (ECH), a resolver whose name is
    // not on the list, a resolver reached under another name or by address alone, DoH over HTTP/3 (QUIC, UDP 443:
    // observed only), and every hello this path cannot read (see "Not joined" below).
    let doh = v == crate::shield::Verdict::DohBlocked && crate::shield::policy().encrypted_dns_block;
    if doh {
        unsafe { DOH_BLOCKS += 1 };
        if e.count == 1 {
            crate::shield::record_tls_doh(src, &h.sni[..h.sni_len as usize]);
        }
    }
    block || doh
}

static mut DOH_BLOCKS: u64 = 0;
/// TLS connections to a known DoH resolver name refused under `encrypted_dns=block` since boot (not in `sni_blocks`).
pub fn doh_blocks() -> u64 {
    unsafe { DOH_BLOCKS }
}

// ---- H-10: a ClientHello that spans TCP segments (a post-quantum key share makes it about 1.75 KB) ----
//
// The first segment is kept per flow; the in-order segments that follow are appended up to the TLS record length,
// and the joined bytes are parsed and recorded as ONE hello, judged by rule 126 enforcement exactly as a hello in one
// segment is (operator 2026-12-26, in the kernel session). When it is refused, the segment that completed it is
// dropped and the flow gets a MARK (its own small table, no buffer): for `MARK_MS` after the last hit, a data segment
// of that flow whose sequence number lies within `MARK_SPAN` after the refused hello's start is dropped too, so no
// retransmission can complete the hello at the server. A segment of the same addresses and ports with a sequence
// number outside that span is a new connection: it clears the mark and is judged on its own.
// A join that does not complete (2 s, eviction, a segment out of order) records what was collected, without
// enforcement, which for a lone first segment is what was recorded before this table existed; only later (when
// the join is given up) and once. Joins start for LAN sources only (rule 126 judges nothing else), and one source
// holds at most `JOIN_PER_SRC` slots.
// Not joined: a hello over `JOIN_CAP` bytes, a first segment under 43 bytes, a hello split over several TLS records,
// a first segment that also carries SYN (its data starts one after its sequence number), segments that arrive in
// the wrong order, and every path that gives no flow (`observe`, `observe_dev`).

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// One TCP segment's flow, as the caller's headers give it. The source address is `observe_at`'s `src` / `src6`.
#[derive(Clone, Copy)]
pub struct Flow {
    /// Destination address (IPv4: in the last four bytes, the rest zero).
    pub dst: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    /// TCP sequence number of this segment.
    pub seq: u32,
}

impl Flow {
    pub fn v4(dst: u32, sport: u16, dport: u16, seq: u32) -> Flow {
        let mut d = [0u8; 16];
        d[12..16].copy_from_slice(&dst.to_be_bytes());
        Flow { dst: d, sport, dport, seq }
    }
}

const JOIN_SLOTS: usize = 8;
/// Bytes kept per join: the whole TLS record (5-byte header included) must fit.
const JOIN_CAP: usize = 2048;
/// A join not complete this long after its first segment is given up.
const JOIN_MS: u64 = 2000;
/// Slots one source may hold: a fifth join of the same source gives up that source's own oldest.
const JOIN_PER_SRC: usize = 4;
/// A refused flow's mark lasts this long after its last hit (TCP's retransmission gaps grow to about a minute).
const MARK_MS: u64 = 120_000;
/// Sequence numbers this far after the refused hello's start belong to the refused connection.
const MARK_SPAN: u32 = 65_536;
const MARK_SLOTS: usize = 32;

#[derive(Clone, Copy)]
struct Join {
    used: bool,
    lan: bool,
    /// the device's MAC, when the caller gave one (two plain fields, so the empty table is all zero bytes and
    /// takes no room in the image)
    has_mac: bool,
    mac: [u8; 6],
    src: u32,
    src6: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    /// sequence number of the first segment
    seq0: u32,
    /// sequence number the next segment must carry
    next: u32,
    /// time of the first segment
    t0: u64,
    /// record length + 5: the join is complete at this many bytes (<= JOIN_CAP)
    need: u16,
    have: u16,
    buf: [u8; JOIN_CAP],
}
const J0: Join = Join { used: false, lan: false, has_mac: false, mac: [0; 6], src: 0, src6: [0; 16], dst: [0; 16], sport: 0, dport: 0, seq0: 0, next: 0, t0: 0, need: 0, have: 0, buf: [0; JOIN_CAP] };
static mut JOINS: [Join; JOIN_SLOTS] = [J0; JOIN_SLOTS];
/// Slots in use. Written only next to `JOINS` (same context as `SEEN`).
static JOIN_OPEN: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct Mark {
    used: bool,
    src: u32,
    src6: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    /// sequence number of the refused hello's first segment
    seq0: u32,
    /// time of the refusal or of the last dropped segment
    t: u64,
}
const M0: Mark = Mark { used: false, src: 0, src6: [0; 16], dst: [0; 16], sport: 0, dport: 0, seq0: 0, t: 0 };
static mut MARKS: [Mark; MARK_SLOTS] = [M0; MARK_SLOTS];
/// Marks in use. Written only next to `MARKS` (same context as `JOINS`).
static MARK_OPEN: AtomicU32 = AtomicU32::new(0);

/// Mark a flow whose joined hello was refused. A free or expired entry, else the one hit longest ago.
fn mark_add(src: u32, src6: [u8; 16], f: &Flow, seq0: u32) {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(MARKS) };
    let now = ms();
    let i = t.iter().position(|m| !m.used || now.wrapping_sub(m.t) > MARK_MS).unwrap_or_else(|| (0..MARK_SLOTS).max_by_key(|&i| now.wrapping_sub(t[i].t)).unwrap_or(0));
    if let Some(m) = t.get_mut(i) {
        if !m.used {
            MARK_OPEN.fetch_add(1, Relaxed);
        }
        *m = Mark { used: true, src, src6, dst: f.dst, sport: f.sport, dport: f.dport, seq0, t: now };
    }
}

/// A data segment of flow `f` while marks exist. True: it belongs to a refused connection and is dropped (the mark
/// is refreshed). Expired marks are freed; a mark whose flow sends a sequence number outside `MARK_SPAN` is freed
/// (a new connection on the same addresses and ports).
fn mark_hit(src: u32, src6: [u8; 16], f: &Flow) -> bool {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(MARKS) };
    let now = ms();
    let mut hit = false;
    for m in t.iter_mut().filter(|m| m.used) {
        let same = m.src == src && m.src6 == src6 && m.dst == f.dst && m.sport == f.sport && m.dport == f.dport;
        if now.wrapping_sub(m.t) > MARK_MS || (same && f.seq.wrapping_sub(m.seq0) >= MARK_SPAN) {
            m.used = false;
            MARK_OPEN.store(MARK_OPEN.load(Relaxed).saturating_sub(1), Relaxed);
        } else if same {
            m.t = now;
            hit = true;
        }
    }
    hit
}
static JOIN_STARTED: AtomicU32 = AtomicU32::new(0);
static JOIN_SNI: AtomicU32 = AtomicU32::new(0);
static JOIN_LOST: AtomicU32 = AtomicU32::new(0);
static JOIN_OOO: AtomicU32 = AtomicU32::new(0);

/// Split-hello joins since boot: (started, joined and read with a server name, timed out or evicted, given up on
/// an out-of-order segment). No status line prints them yet; `[P-ja4]` reads them.
pub fn join_stats() -> (u32, u32, u32, u32) {
    (JOIN_STARTED.load(Relaxed), JOIN_SNI.load(Relaxed), JOIN_LOST.load(Relaxed), JOIN_OOO.load(Relaxed))
}

/// Close slot `i`. With `give_up`, what it collected is parsed and recorded (one hello), without enforcement.
fn join_close(t: &mut [Join; JOIN_SLOTS], i: usize, give_up: bool) {
    let Some(s) = t.get_mut(i) else { return };
    if !s.used {
        return;
    }
    s.used = false;
    JOIN_OPEN.store(JOIN_OPEN.load(Relaxed).saturating_sub(1), Relaxed);
    if !give_up {
        return;
    }
    if let Some(h) = s.buf.get(..s.have as usize).and_then(client_hello) {
        unsafe { HELLOS += 1 };
        let _ = record(&h, s.src, s.src6, s.has_mac.then_some(s.mac), s.lan, false);
    }
}

/// A segment of flow `f` while joins are open. Gives up the joins that are too old; then, if this flow has a join
/// and the segment is its in-order continuation, appends it and, at the record length, parses and records the joined
/// hello. Returns true when the segment was taken as a continuation.
fn join_next(payload: &[u8], src: u32, src6: [u8; 16], f: &Flow) -> Option<bool> {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(JOINS) };
    let now = ms();
    for i in 0..JOIN_SLOTS {
        if t[i].used && now.wrapping_sub(t[i].t0) > JOIN_MS {
            JOIN_LOST.fetch_add(1, Relaxed);
            join_close(t, i, true);
        }
    }
    let i = t.iter().position(|s| s.used && s.src == src && s.src6 == src6 && s.dst == f.dst && s.sport == f.sport && s.dport == f.dport)?;
    if payload.is_empty() {
        return None; // a bare ACK: the join waits
    }
    let s = &mut t[i];
    if f.seq != s.next {
        // A segment that itself starts a hello (the first segment again, or a new one) is left to `join_start`, which
        // restarts this flow's slot. Anything else is out of order: give up the join.
        if !(payload.len() >= 43 && payload[0] == 22 && payload[5] == 1) {
            JOIN_OOO.fetch_add(1, Relaxed);
            join_close(t, i, true);
        }
        return None;
    }
    let (have, need) = (s.have as usize, s.need as usize);
    let take = payload.len().min(need.saturating_sub(have));
    if let (Some(d), Some(p)) = (s.buf.get_mut(have..have + take), payload.get(..take)) {
        d.copy_from_slice(p);
    }
    s.have = (have + take) as u16; // <= need <= JOIN_CAP
    s.next = s.next.wrapping_add(payload.len() as u32);
    if have + take >= need {
        let h = s.buf.get(..need).and_then(client_hello);
        let (lan, mac, seq0) = (s.lan, s.has_mac.then_some(s.mac), s.seq0);
        let mut refused = false;
        if let Some(h) = h {
            unsafe { HELLOS += 1 };
            if h.sni_len > 0 {
                JOIN_SNI.fetch_add(1, Relaxed);
            }
            refused = record(&h, src, src6, mac, lan, true);
        }
        join_close(t, i, false);
        if refused {
            mark_add(src, src6, f, seq0);
            return Some(true);
        }
    }
    Some(false)
}

/// The first segment of a ClientHello whose TLS record is longer than the segment: keep it, if the whole record
/// fits a slot. The flow's own slot is reused, else a free one (`join_next` has freed the expired ones when any was
/// open), else the oldest join is given up. Returns true when the segment was kept (the caller records nothing now).
fn join_start(payload: &[u8], src: u32, src6: [u8; 16], mac: Option<[u8; 6]>, lan: bool, f: &Flow) -> bool {
    let Some(need) = be16(payload, 3).map(|l| l as usize + 5) else { return false };
    if !lan || need <= payload.len() || need > JOIN_CAP {
        return false; // not a LAN source, or the record is whole or would not fit: read this segment alone, as before
    }
    let t = unsafe { &mut *core::ptr::addr_of_mut!(JOINS) };
    let now = ms();
    let same = t.iter().position(|s| s.used && s.src == src && s.src6 == src6 && s.dst == f.dst && s.sport == f.sport && s.dport == f.dport);
    let free = t.iter().position(|s| !s.used);
    let i = match same {
        Some(i) => {
            join_close(t, i, false); // the first segment again: the join restarts, nothing is recorded for the old one
            i
        }
        None => match free.filter(|_| t.iter().filter(|s| s.used && s.src == src && s.src6 == src6).count() < JOIN_PER_SRC) {
            Some(i) => i,
            None => {
                // this source's own oldest join when it is at its cap, else the oldest join of all
                let own = t.iter().filter(|s| s.used && s.src == src && s.src6 == src6).count() >= JOIN_PER_SRC;
                let i = (0..JOIN_SLOTS).filter(|&i| t[i].used && (!own || (t[i].src == src && t[i].src6 == src6))).max_by_key(|&i| now.wrapping_sub(t[i].t0)).unwrap_or(0);
                JOIN_LOST.fetch_add(1, Relaxed);
                join_close(t, i, true);
                i
            }
        },
    };
    let Some(s) = t.get_mut(i) else { return false };
    // payload.len() < need <= JOIN_CAP, so the copy fits
    let Some(d) = s.buf.get_mut(..payload.len()) else { return false };
    d.copy_from_slice(payload);
    s.used = true;
    s.lan = lan;
    s.has_mac = mac.is_some();
    s.mac = mac.unwrap_or([0; 6]);
    s.src = src;
    s.src6 = src6;
    s.dst = f.dst;
    s.sport = f.sport;
    s.dport = f.dport;
    s.seq0 = f.seq;
    s.next = f.seq.wrapping_add(payload.len() as u32);
    s.t0 = now;
    s.need = need as u16;
    s.have = payload.len() as u16;
    JOIN_OPEN.fetch_add(1, Relaxed);
    JOIN_STARTED.fetch_add(1, Relaxed);
    true
}

pub fn hellos() -> u64 {
    unsafe { HELLOS }
}

/// Visit the ring, most recent first.
pub fn for_each(f: &mut dyn FnMut(&Seen)) {
    let t = unsafe { &*core::ptr::addr_of!(SEEN) };
    let mut idx: [usize; RING] = core::array::from_fn(|i| i);
    hal::coldsort::sort_by(&mut idx, |&a, &b| t[a].last_ms > t[b].last_ms);
    for &i in idx.iter() {
        if t[i].count > 0 {
            f(&t[i]);
        }
    }
}

/// ADR 0089 D7 / KN-7 (bench `quictap`): a ClientHello reassembled from a LAN client's QUIC Initials (`src6` all-zero
/// for an IPv4 client; for an IPv6 one, `src` is its attribution, as in `observe6`). Recorded as a
/// TCP one is (the ring, `ja4id`, rule 125 / rule 126 alerts) with a `q` JA4, but **observe only**: never dropped.
/// A copy of `observe_at`'s recording half, kept apart so the shipping path is unchanged until the soak.
///
/// Shadow of rule 126 enforcement: the TCP path's own drop predicate (a LAN source with an attribution, a name the
/// DEVICE's Shield decision blocks: `decide_for_dev`, profile, owner allow / block, pause) is evaluated and counted
/// in `quic_would_block`, and nothing more. The alert above stays on the network decision, as for TCP.
#[cfg(feature = "quictap")]
pub fn observe_quic(record: &[u8], src: u32, src6: [u8; 16], mac: &[u8; 6], lan: bool) -> bool {
    let Some(h) = crate::tlshello::quic_client_hello(record) else { return false };
    unsafe { HELLOS += 1 };
    let ioc = crate::ioc::ja4_listed(&h.ja4);
    let bypass = h.sni_len > 0 && crate::shield::decide(&h.sni[..h.sni_len as usize]) == crate::shield::Verdict::Blocked;
    let now = ms();
    let t = unsafe { &mut *core::ptr::addr_of_mut!(SEEN) };
    let slot = t.iter().position(|e| e.count > 0 && e.client == src && e.client6 == src6 && e.ja4 == h.ja4 && e.sni[..e.sni_len as usize] == h.sni[..h.sni_len as usize])
        .or_else(|| t.iter().position(|e| e.count == 0))
        .unwrap_or_else(|| (0..RING).min_by_key(|&i| t[i].last_ms).unwrap_or(0));
    let e = &mut t[slot];
    if e.count == 0 || e.client != src || e.client6 != src6 || e.ja4 != h.ja4 {
        *e = Seen { client: src, client6: src6, ja4: h.ja4, sni: h.sni, sni_len: h.sni_len, sni_cut: h.sni_cut, count: 0, first_ms: now, last_ms: now, ioc, bypass };
    }
    e.count = e.count.saturating_add(1);
    e.last_ms = now;
    crate::ja4id::note(mac, &h.ja4, now);
    if ioc {
        crate::rules::tls_ioc_verdict(src);
    }
    if bypass {
        crate::rules::tls_bypass_verdict(src, false);
    }
    let would = h.sni_len > 0 && src != 0 && lan
        && crate::shield::decide_for_dev(&h.sni[..h.sni_len as usize], src, mac) == crate::shield::Verdict::Blocked;
    if would {
        unsafe { QUIC_WOULD_BLOCK += 1 };
    }
    true
}

#[cfg(feature = "quictap")]
static mut QUIC_WOULD_BLOCK: u64 = 0;
/// QUIC ClientHellos rule 126 would have dropped, were it enforced on QUIC (it is not: observe only).
#[cfg(feature = "quictap")]
pub fn quic_would_block() -> u64 {
    unsafe { QUIC_WOULD_BLOCK }
}

/// `[P-quictap]`'s clean-up (bench `quictap`): forget the self-test's IPv4 clients and give back the hellos it counted,
/// so `/api/tls` never shows a self-test client.
#[cfg(all(feature = "quictap", not(feature = "cm5")))]
pub fn forget_selftest(clients: &[u32], hellos: u64, would_block: u64) {
    for e in unsafe { (*core::ptr::addr_of_mut!(SEEN)).iter_mut() } {
        if e.count > 0 && clients.contains(&e.client) {
            *e = S0;
        }
    }
    unsafe { HELLOS = HELLOS.saturating_sub(hellos) };
    unsafe { QUIC_WOULD_BLOCK = QUIC_WOULD_BLOCK.saturating_sub(would_block) };
}

/// `[P-quictap-load]`'s clean-up (bench `quictap`): give back the TCP blocks its paired cases counted.
#[cfg(all(feature = "quictap", not(feature = "cm5")))]
pub fn restore_sni_blocks(counted: u64) {
    unsafe { SNI_BLOCKS = SNI_BLOCKS.saturating_sub(counted) };
}
