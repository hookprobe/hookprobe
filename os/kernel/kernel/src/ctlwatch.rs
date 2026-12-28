// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! "Mirai control channel" (Neuro docs 113 and 114, operator go 2026-12-27): a bot inside the home that only waits
//! for orders makes no scan and no flood. Two signs on one TCP connection from a LAN client to a public server, any
//! port, on the WHOLE payload of one segment (no reassembly):
//!   hello: the client's payload is exactly 00 00 00 01;
//!   ping:  the client's payload is exactly 00 00, and later the server's payload on that connection is exactly 00 00.
//! Either is enough; the ping needs no hello first. One hit per connection and kind.
//!
//! BENCH ONLY (feature `ctlwatch`), counters and a console line: no event, no alert, no verdict, nothing shown to the
//! owner, no payload kept, and no caller reads a result, so it can never change what a frame does. Reference:
//! `tools/neuro-research/bench/ctlscan/ctlscan.rs`; the self-test runs the 35 cases of its `gate_cases.rs` with the
//! figures written there by hand.
//!
//! The payload is what the IP length says (`PacketMeta::payload_off`), never the frame's: Ethernet pads short frames
//! with zeros and the ping is two zero bytes. Later IP fragments are not looked at.
//!
//! Hooked for IPv4 on the packet path. The core takes either family (the cases hold IPv6 ones), but no IPv6 caller
//! exists yet.
//!
//! Memory of "this connection was seen": `SLOTS` connections, each kept `KEEP_S` seconds after its last sign. A full
//! table drops the new mark and counts it (`dropped`); a hello is still counted then, without the once-only memory.

/// One connection: client address, server address (IPv4 in the first four bytes), ports, the signs seen, last use.
#[derive(Clone, Copy)]
struct Conn {
    c: [u8; 16],
    s: [u8; 16],
    cp: u16,
    sp: u16,
    flags: u8,
    t: u64,
}
const ASKED: u8 = 1;
const HELLO: u8 = 2;
const PING: u8 = 4;
/// Connections remembered at once.
pub const SLOTS: usize = 64;
/// A connection is forgotten this long after its last sign (Mirai pings once a minute).
pub const KEEP_S: u64 = 300;

pub struct Watch {
    t: [Option<Conn>; SLOTS],
    /// TCP segments with a payload of 2 or 4 bytes that were compared.
    pub compared: u64,
    pub hello: u64,
    pub ping: u64,
    /// Marks not kept because every slot was in use.
    pub dropped: u64,
}

/// What one segment added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    None,
    Hello,
    Ping,
}

impl Watch {
    pub const fn new() -> Self {
        Watch { t: [None; SLOTS], compared: 0, hello: 0, ping: 0, dropped: 0 }
    }

    fn find(&mut self, now: u64, c: &[u8; 16], cp: u16, s: &[u8; 16], sp: u16, make: bool) -> Option<&mut Conn> {
        let mut free = None;
        let mut at = None;
        for (i, e) in self.t.iter_mut().enumerate() {
            match e {
                Some(x) if now.saturating_sub(x.t) >= KEEP_S => {
                    *e = None;
                    free = free.or(Some(i));
                }
                Some(x) if x.c == *c && x.s == *s && x.cp == cp && x.sp == sp => at = Some(i),
                Some(_) => {}
                None => free = free.or(Some(i)),
            }
        }
        if at.is_none() && make {
            match free {
                Some(i) => {
                    self.t[i] = Some(Conn { c: *c, s: *s, cp, sp, flags: 0, t: now });
                    at = Some(i);
                }
                None => self.dropped += 1,
            }
        }
        at.and_then(move |i| self.t[i].as_mut())
    }

    /// One TCP segment that is not a later fragment. `from_client`: a LAN source to a public destination;
    /// `from_server`: a public source to a LAN destination. Every other pair of addresses is ignored.
    #[allow(clippy::too_many_arguments)]
    pub fn segment(&mut self, now: u64, src: &[u8; 16], sport: u16, dst: &[u8; 16], dport: u16, from_client: bool, from_server: bool, payload: &[u8]) -> Hit {
        if !(from_client || from_server) || !matches!(payload.len(), 2 | 4) {
            return Hit::None;
        }
        self.compared += 1;
        if from_client && *payload == [0, 0, 0, 1] {
            return match self.find(now, src, sport, dst, dport, true) {
                Some(e) if e.flags & HELLO != 0 => {
                    e.t = now;
                    Hit::None
                }
                Some(e) => {
                    (e.flags, e.t) = (e.flags | HELLO, now);
                    self.hello += 1;
                    Hit::Hello
                }
                // every slot in use: counted, without the once-only memory
                None => {
                    self.hello += 1;
                    Hit::Hello
                }
            };
        }
        if *payload != [0, 0] {
            return Hit::None;
        }
        if from_client {
            if let Some(e) = self.find(now, src, sport, dst, dport, true) {
                (e.flags, e.t) = (e.flags | ASKED, now);
            }
            return Hit::None;
        }
        // the server's 00 00: a ping only if this connection's client sent 00 00 before, and once
        match self.find(now, dst, dport, src, sport, false) {
            Some(e) if e.flags & (ASKED | PING) == ASKED => {
                (e.flags, e.t) = (e.flags | PING, now);
                self.ping += 1;
                Hit::Ping
            }
            _ => Hit::None,
        }
    }
}

/// A LAN device's address: RFC 1918 for IPv4; unique-local or link-local for IPv6.
pub fn lan(a: &[u8; 16], v6: bool) -> bool {
    if v6 {
        return a[0] & 0xfe == 0xfc || (a[0] == 0xfe && a[1] & 0xc0 == 0x80);
    }
    a[0] == 10 || (a[0] == 172 && a[1] & 0xf0 == 16) || (a[0] == 192 && a[1] == 168)
}

/// An address on the internet: not a LAN one, not unspecified, loopback, link-local or multicast.
pub fn public(a: &[u8; 16], v6: bool) -> bool {
    if lan(a, v6) {
        return false;
    }
    if v6 {
        return a[0] != 0xff && a[..15].iter().any(|x| *x != 0);
    }
    !(a[0] == 0 || a[0] == 127 || a[0] >= 224 || (a[0] == 169 && a[1] == 254))
}

/// The TCP payload of an IPv4 datagram: `dgram` ends where the IP length says, `l4` is the TCP header's offset.
/// None for a later fragment, a header that does not fit, or a data offset under 5.
pub fn tcp_payload_v4(dgram: &[u8], l4: usize) -> Option<&[u8]> {
    // the IPv4 header ends at `l4`: find its start from its own length field
    let ip = (20..=60).step_by(4).filter_map(|n| l4.checked_sub(n)).find(|&i| dgram.get(i).is_some_and(|b| b >> 4 == 4 && (b & 15) as usize * 4 == l4 - i))?;
    if u16::from_be_bytes([*dgram.get(ip + 6)?, *dgram.get(ip + 7)?]) & 0x1fff != 0 {
        return None;
    }
    let off = (*dgram.get(l4 + 12)? >> 4) as usize * 4;
    if off < 20 {
        return None;
    }
    dgram.get(l4 + off..)
}

static mut W: Watch = Watch::new();

/// The packet path's call: one IPv4 TCP frame (`dgram` cut at the IP length). Addresses as the path has them
/// (host order). Never returns anything: the frame goes on as it would without this module.
pub fn frame_v4(dgram: &[u8], l4: usize, src: u32, dst: u32, sport: u16, dport: u16) {
    let Some(p) = tcp_payload_v4(dgram, l4) else { return };
    if !matches!(p.len(), 2 | 4) {
        return;
    }
    let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
    a[..4].copy_from_slice(&src.to_be_bytes());
    b[..4].copy_from_slice(&dst.to_be_bytes());
    // a frame known to have come in on the WAN side is never a LAN client's, whatever its source address says
    let wan_in = crate::packet::ingress_side() == Some(false);
    let from_client = !wan_in && lan(&a, false) && public(&b, false);
    let from_server = public(&a, false) && lan(&b, false);
    // SAFETY: the packet path runs on one core, one frame at a time.
    let w = unsafe { &mut *core::ptr::addr_of_mut!(W) };
    let hit = w.segment(crate::behavioral::now_secs(), &a, sport, &b, dport, from_client, from_server, p);
    if hit != Hit::None || (w.compared >= 4096 && w.compared.is_power_of_two()) {
        let (c, cp, sp) = if from_client { (src, sport, dport) } else { (dst, dport, sport) };
        arch_aarch64::_print(format_args!(
            " [CTLWATCH] {} | client {}.{}.{}.{}:{} server port {} | compared {} hello {} ping {} dropped {}\n",
            match hit { Hit::Hello => "mirai_hello", Hit::Ping => "mirai_ping", Hit::None => "counters" },
            c >> 24, (c >> 16) & 255, (c >> 8) & 255, c & 255, cp, sp, w.compared, w.hello, w.ping, w.dropped
        ));
    }
}

/// (compared, hello, ping, dropped) since boot.
#[allow(dead_code)]
pub fn stats() -> (u64, u64, u64, u64) {
    // SAFETY: as in `frame_v4`.
    let w = unsafe { &*core::ptr::addr_of!(W) };
    (w.compared, w.hello, w.ping, w.dropped)
}

/// `[P-ctlwatch]`: Neuro's 35 cases (`tools/neuro-research/bench/ctlscan/gate_cases.rs`), the expected figures copied
/// from that file, through `Watch::segment`; the payload taken from built frames; the table's bounds.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    // (source, source port, destination, destination port, data, protocol, later fragment)
    #[derive(Clone, Copy)]
    struct F { src: u8, sp: u16, dst: u8, dp: u16, data: &'static [u8], proto: u8, frag: bool }
    // addresses of the cases: 0 the LAN device, 1 another LAN device, 2 the public server, 3 another public server,
    // 4 the device's IPv6 address, 5 the server's, 6 a link-local IPv4 address
    const ADDR: [([u8; 16], bool); 7] = [
        ([10, 99, 0, 66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false),
        ([10, 99, 0, 67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false),
        ([45, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false),
        ([45, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false),
        ([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66], true),
        ([0x2a, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9], true),
        ([169, 254, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], false),
    ];
    const H: &[u8] = &[0, 0, 0, 1];
    const P: &[u8] = &[0, 0];
    const fn c(data: &'static [u8]) -> F { F { src: 0, sp: 40000, dst: 2, dp: 23, data, proto: 6, frag: false } }
    const fn back(f: F) -> F { F { src: f.dst, sp: f.dp, dst: f.src, dp: f.sp, data: f.data, proto: f.proto, frag: f.frag } }
    const fn s(data: &'static [u8]) -> F { back(c(data)) }
    const fn other(f: F) -> F { F { sp: 40001, ..f } }
    const fn v6(data: &'static [u8]) -> F { F { src: 4, dst: 5, ..c(data) } }
    const fn lan_only(data: &'static [u8]) -> F { F { dst: 1, ..c(data) } }
    const fn from_wan(data: &'static [u8]) -> F { F { src: 2, dst: 0, ..c(data) } }
    static LONG: [u8; 204] = { let mut b = [7u8; 204]; b[0] = 0; b[1] = 0; b[2] = 0; b[3] = 1; b };
    // the model's cases in its order; the frame-level ones (not padded, TCP options, VLAN tag) are the same segment
    // here and are covered by the frame rows below
    let cases: [(&[F], (u64, u64)); 35] = [
        (&[c(H)], (1, 0)), (&[c(H)], (1, 0)), (&[F { dp: 443, ..c(H) }], (1, 0)), (&[c(H)], (1, 0)), (&[c(H)], (1, 0)),
        (&[v6(H)], (1, 0)),
        (&[c(P), s(P)], (0, 1)),
        (&[v6(P), back(v6(P))], (0, 1)),
        (&[c(P), s(b"abc"), c(b"x"), s(P)], (0, 1)),
        (&[c(H), c(&[4]), c(b"mips"), c(P), s(P)], (1, 1)),
        (&[c(H), c(H)], (1, 0)),
        (&[c(H), other(c(H))], (2, 0)),
        (&[c(P), s(P), c(P), s(P), c(P), s(P), c(P), s(P), c(P), s(P)], (0, 1)),
        (&[c(&[]), s(&[]), c(&[]), s(&[])], (0, 0)),
        (&[c(&[0]), s(&[0])], (0, 0)),
        (&[c(P), s(&[])], (0, 0)),
        (&[c(P), c(P), c(P)], (0, 0)),
        (&[s(P), s(P)], (0, 0)),
        (&[s(P), c(P)], (0, 0)),
        (&[c(P), other(s(P)), back(other(c(P)))], (0, 0)),
        (&[c(P), F { src: 3, ..s(P) }], (0, 0)),
        (&[c(P), s(&[0, 0, 0])], (0, 0)),
        (&[c(P), s(&[0, 1])], (0, 0)),
        (&[c(&[0, 0, 0, 1, 0])], (0, 0)),
        (&[c(&LONG)], (0, 0)),
        (&[c(&[0, 0, 0])], (0, 0)),
        (&[c(&[0, 0, 0, 2])], (0, 0)),
        (&[c(&[1, 0, 0, 0])], (0, 0)),
        (&[c(&[0, 0, 0]), c(&[1])], (0, 0)),
        (&[s(H)], (0, 0)),
        (&[lan_only(H), lan_only(P), back(lan_only(P))], (0, 0)),
        (&[from_wan(H), from_wan(P), back(from_wan(P))], (0, 0)),
        (&[F { dst: 6, ..c(H) }], (0, 0)),
        (&[F { proto: 17, ..c(H) }, F { proto: 17, ..c(P) }, F { proto: 17, ..s(P) }], (0, 0)),
        (&[F { frag: true, ..c(H) }], (0, 0)),
    ];
    let (mut same, mut alerting) = (0, 0);
    for (fr, want) in cases.iter() {
        let mut w = Watch::new();
        for (t, f) in fr.iter().enumerate() {
            // what the packet path does before the call: TCP only, no later fragment
            if f.proto != 6 || f.frag {
                continue;
            }
            let ((a, a6), (b, b6)) = (ADDR[f.src as usize], ADDR[f.dst as usize]);
            let _ = w.segment(100 + t as u64, &a, f.sp, &b, f.dp, lan(&a, a6) && public(&b, b6), public(&a, a6) && lan(&b, b6), f.data);
        }
        same += ((w.hello, w.ping) == *want) as u32;
        alerting += (*want != (0, 0)) as u32;
    }
    let model = same == 35 && alerting == 13;
    // ---- frames: the payload is what the IP length says ----
    // Ethernet + IPv4 (20) + TCP (20 + options) + data, then zero padding to 60 bytes when asked
    let build = |out: &mut [u8; 96], data: &[u8], opts: usize, pad: bool, frag: u16| -> (usize, usize, usize) {
        out.fill(0);
        (out[12], out[13], out[14]) = (0x08, 0x00, 0x45);
        let ip_len = 20 + 20 + opts + data.len();
        out[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
        out[20..22].copy_from_slice(&frag.to_be_bytes());
        out[23] = 6;
        out[34 + 12] = (((20 + opts) / 4) << 4) as u8;
        out[54..54 + opts].fill(1);
        out[54 + opts..54 + opts + data.len()].copy_from_slice(data);
        let end = 14 + ip_len;
        (34, end, if pad { end.max(60) } else { end })
    };
    let mut b = [0u8; 96];
    let pay = |b: &[u8; 96], (l4, end, _): (usize, usize, usize)| tcp_payload_v4(&b[..end], l4).map(|p| p.len());
    let m = build(&mut b, H, 0, true, 0);
    let hello_padded = pay(&b, m) == Some(4) && m.2 == 60 && m.1 == 58;
    let m = build(&mut b, H, 12, false, 0);
    let hello_opts = pay(&b, m) == Some(4);
    // a bare ACK padded with six zero bytes: no payload by the IP length; read to the frame's end it would be 6 bytes
    let m = build(&mut b, &[], 0, true, 0);
    let ack_padded = pay(&b, m) == Some(0) && tcp_payload_v4(&b[..m.2], m.0).map(|p| p.len()) == Some(6);
    let m = build(&mut b, P, 0, true, 0);
    let ping_padded = pay(&b, m) == Some(2);
    let m = build(&mut b, H, 0, true, 185);
    let later_fragment = pay(&b, m).is_none();
    let frames = hello_padded && hello_opts && ack_padded && ping_padded && later_fragment;
    // ---- the table: full, the new mark is dropped and counted; a hello is still counted; an old connection is
    //      forgotten and its slot taken; a ping after KEEP_S needs a new 00 00 from the client ----
    let mut w = Watch::new();
    let (dev, srv) = (ADDR[0].0, ADDR[2].0);
    for i in 0..SLOTS as u16 {
        let _ = w.segment(1000, &dev, 30000 + i, &srv, 23, true, false, P);
    }
    let full = w.dropped == 0 && w.segment(1000, &dev, 31000, &srv, 23, true, false, P) == Hit::None && w.dropped == 1
        && w.segment(1001, &srv, 23, &dev, 31000, false, true, P) == Hit::None
        && w.segment(1001, &dev, 31001, &srv, 23, true, false, H) == Hit::Hello && w.dropped == 2 && w.hello == 1;
    let kept = w.segment(1000 + KEEP_S - 1, &srv, 23, &dev, 30000, false, true, P) == Hit::Ping;
    let forgotten = w.segment(1000 + KEEP_S, &srv, 23, &dev, 30001, false, true, P) == Hit::None
        && w.segment(1000 + KEEP_S, &dev, 31002, &srv, 23, true, false, P) == Hit::None && w.dropped == 2
        && w.segment(1000 + KEEP_S + 1, &srv, 23, &dev, 31002, false, true, P) == Hit::Ping;
    let table = full && kept && forgotten;
    let pass = model && frames && table;
    arch_aarch64::_print(format_args!(
        " [P-ctlwatch] {} — Neuro docs 113/114, the Mirai control channel (bench, counters only: no event, no verdict): the model's 35 cases match its hand-written figures {}/35 ({} must alert) | the payload is what the IP length says: hello in a padded frame={} with 12 bytes of TCP options={} a padded bare ACK has none (6 bytes if read to the frame's end)={} a padded ping has 2={} a later fragment is not read={} | the table of {} connections: full, a mark is dropped and counted and a hello still counts={} a connection is kept {} s after its last sign={} then forgotten and its slot reused={}\n",
        if pass { "PASS" } else { "FAIL" }, same, alerting, hello_padded, hello_opts, ack_padded, ping_padded, later_fragment, SLOTS, full, KEEP_S, kept, forgotten
    ));
    pass
}
