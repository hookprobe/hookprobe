// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `[P-ridtap-recv]`: ship, aircraft and navigation-module messages built here, bit by bit, and read by `el0-ridtap`
//! (backlog U-3, U-4, U-5). Every number and place is made up: no message was recorded, and the published examples in the
//! readers' own tests are not used, since they name real senders. The layouts are those `os/rf/{ais-decoder,adsb-decoder,
//! navigation-health}` state with their sources. **No driver is in front of this:** the bytes go straight to the server.

use super::el0;
use hal::ridtap::*;

const S: u64 = 1_000_000;

fn give(source: Source, bytes: &[u8], t_us: u64) -> Decoded {
    el0::read(CMD_EVENT, source, bytes, t_us, 0).map(|r| r.decoded).unwrap_or_default()
}

/// Bits, the first one highest.
struct Bits<const N: usize>([u8; N], usize);

impl<const N: usize> Bits<N> {
    fn put(&mut self, value: i64, count: usize) {
        for i in (0..count).rev() {
            self.0[self.1 / 8] |= ((value >> i & 1) as u8) << (7 - self.1 % 8);
            self.1 += 1;
        }
    }
}

/// A position report of message type 1 as a receiver's line: sender `who`, whole degrees north and east.
fn ship(who: u32, lat: i64, lon: i64) -> [u8; 47] {
    let mut b = Bits([0u8; 21], 0);
    // type, repeat, number, status, turn | speed, accuracy, east, north, course, heading, second | manoeuvre, spare, RAIM, 19 bits
    for (value, count) in [(1, 6), (0, 2), (who as i64, 30), (0, 4), (0, 8), (100, 10), (0, 1), (lon * 600_000, 28), (lat * 600_000, 27), (900, 12), (90, 9), (30, 6), (0, 2), (0, 3), (0, 1), (0, 19)] {
        b.put(value, count);
    }
    let mut line = *b"!AIVDM,1,1,,A,0000000000000000000000000000,0*00";
    for i in 0..28 {
        let six = (0..6).fold(0u8, |v, k| v << 1 | b.0[(6 * i + k) / 8] >> (7 - (6 * i + k) % 8) & 1);
        line[14 + i] = if six < 40 { six + 48 } else { six + 56 };
    }
    let sum = line[1..44].iter().fold(0u8, |s, c| s ^ c);
    line[45] = b"0123456789ABCDEF"[sum as usize >> 4];
    line[46] = b"0123456789ABCDEF"[sum as usize & 15];
    line
}

/// An airborne position report from the made-up address `who`, whole degrees north, on the zero meridian.
fn aircraft(who: u32, lat: i64, odd: bool) -> [u8; 14] {
    let mut b = Bits([0u8; 14], 0);
    // the place within its zone of latitude, 17 bits: 60 zones to the turn in the even format, 59 in the odd
    let zones = if odd { 59 } else { 60 };
    let coded = ((lat * zones).rem_euclid(360) * 131_072 + 180) / 360;
    for (value, count) in [(17, 5), (5, 3), (who as i64, 24), (11, 5), (0, 2), (0, 1), (0x310, 12), (0, 1), (odd as i64, 1), (coded, 17), (0, 17)] {
        b.put(value, count);
    }
    let mut rest = 0u32;
    for byte in &b.0[..11] {
        rest ^= (*byte as u32) << 16;
        for _ in 0..8 {
            rest <<= 1;
            if rest & 1 << 24 != 0 {
                rest ^= 0x1FF_F409;
            }
        }
    }
    b.put(rest as i64, 24);
    b.0
}

/// The serial bytes of a made-up module.
struct Line([u8; 256], usize);

impl Line {
    fn frame(&mut self, class: u8, id: u8, payload: &[u8]) {
        let (start, n) = (self.1, payload.len());
        self.0[start..start + 6].copy_from_slice(&[0xB5, 0x62, class, id, n as u8, 0]);
        self.0[start + 6..start + 6 + n].copy_from_slice(payload);
        let (mut a, mut b) = (0u8, 0u8);
        for x in &self.0[start + 2..start + 6 + n] {
            a = a.wrapping_add(*x);
            b = b.wrapping_add(a);
        }
        self.0[start + 6 + n..start + 8 + n].copy_from_slice(&[a, b]);
        self.1 += n + 8;
    }

    /// One second: gain and antenna, four satellites of one carrier, and the fix. No message with a position exists here.
    fn second(gain: u16, carrier: u8, fix: bool) -> Line {
        let mut l = Line([0; 256], 0);
        let mut hardware = [0u8; 60];
        hardware[18..20].copy_from_slice(&gain.to_le_bytes());
        hardware[20] = 2; // antenna in order
        l.frame(0x0A, 0x09, &hardware);
        let mut list = [0u8; 8 + 4 * 12];
        (list[4], list[5]) = (1, 4);
        for s in list[8..].as_chunks_mut::<12>().0 {
            (s[2], s[8]) = (carrier, 7);
        }
        l.frame(0x01, 0x35, &list);
        let mut status = [0u8; 16];
        (status[4], status[5]) = if fix { (3, 1) } else { (0, 0) };
        l.frame(0x01, 0x03, &status);
        l
    }
}

fn ships() -> (bool, bool, bool) {
    let t = |s: u64| s * S;
    // two ships that stay, then one of them ten degrees further north a minute later
    give(Source::ShipLine, &ship(1, 0, 0), t(1));
    give(Source::ShipLine, &ship(2, 10, 20), t(2));
    give(Source::ShipLine, &ship(1, 0, 0), t(60));
    let stay = give(Source::ShipLine, &ship(2, 10, 20), t(61)).ship == [4, 0, 2, 0];
    let jump = give(Source::ShipLine, &ship(1, 10, 0), t(120)).ship == [5, 0, 2, 1];
    // cut anywhere, and with each character changed: refused, and nothing else counted
    let line = ship(1, 10, 0);
    let mut d = Decoded::default();
    for n in 0..line.len() {
        d = give(Source::ShipLine, &line[..n], t(121));
    }
    for i in 0..line.len() {
        let mut bad = line;
        bad[i] ^= 1;
        d = give(Source::ShipLine, &bad, t(122));
    }
    (stay, jump, d.ship == [5, 2 * line.len() as u16, 2, 1])
}

fn planes() -> (bool, bool, bool) {
    let pair = |lat: i64, s: u64| {
        give(Source::AirFrame, &aircraft(1, lat, false), s * S);
        give(Source::AirFrame, &aircraft(1, lat, true), s * S + S / 2)
    };
    // an even and an odd report make a place; from the second pair on each report makes one
    let first = pair(10, 200);
    let stay = first.air == [2, 0, 1, 0] && pair(10, 202).air == [4, 0, 3, 0];
    // after a silence longer than a pair may last: thirty seconds later and ten degrees further south
    let jump = pair(0, 232).air == [6, 0, 4, 1];
    let frame = aircraft(1, 10, false);
    let mut d = Decoded::default();
    for n in 0..frame.len() {
        d = give(Source::AirFrame, &frame[..n], 240 * S);
    }
    for bit in 0..112 {
        let mut bad = frame;
        bad[bit / 8] ^= 0x80 >> (bit % 8);
        d = give(Source::AirFrame, &bad, 240 * S);
    }
    (stay, jump, d.air == [6, 14 + 112, 4, 1])
}

fn module() -> (bool, bool, bool) {
    let mut now = 1_000;
    // seconds of the module, its bytes cut into pieces of 50 without regard to where a message ends
    let mut run = |seconds: u64, gain: u16, carrier: u8, fix: bool| {
        let mut d = Decoded::default();
        for _ in 0..seconds {
            let l = Line::second(gain, carrier, fix);
            for piece in l.0[..l.1].chunks(50) {
                d = give(Source::NavBytes, piece, now * S);
            }
            now += 1;
        }
        d.nav
    };
    let usual = run(12, 4_000, 41, true) == [36, 0, 3, 1, 2, 2];
    // both fell: not said while it is short, said once it has held; then the gain fallen with the carrier risen
    let short = run(5, 1_000, 25, true)[3] == 1;
    let both = run(3, 1_000, 25, true)[2..4] == [4, 2];
    let rose = run(8, 1_000, 50, true)[2..4] == [5, 3];
    let lost = run(8, 1_000, 50, false)[2..] == [6, 3, 1, 2];
    // a message with one bit changed is refused, and so is one of a wrong length whose checksum holds
    let mut l = Line::second(4_000, 41, true);
    l.0[30] ^= 1;
    let bad = give(Source::NavBytes, &l.0[..l.1], now * S).nav;
    let mut l = Line([0; 256], 0);
    l.frame(0x01, 0x03, &[0; 15]);
    let refused = bad[1] == 1 && give(Source::NavBytes, &l.0[..l.1], now * S).nav[1] == 2;
    (usual, short && both && rose && lost, refused)
}

pub fn receivers() -> bool {
    el0::restart();
    let before = super::st().h.restarts;
    let (s, a, m) = (ships(), planes(), module());
    let whole = super::st().h.restarts == before;
    // a reset leaves nothing of the senders behind
    el0::restart();
    let gone = give(Source::ShipLine, &ship(1, 0, 0), S).ship == [1, 0, 1, 0];
    let pass = s == (true, true, true) && a == (true, true, true) && m == (true, true, true) && whole && gone;
    arch_aarch64::_print(format_args!(
        " [P-ridtap-recv] {} — bench: made-up messages straight to el0-ridtap, no driver in front, counts only | U-3 ships: reports read={}, implausible track={}, every cut or changed line refused={} | U-4 aircraft: places from pairs={}, implausible track={}, every cut or changed frame refused={} | U-5 navigation module: usual state={}, both figures fallen told apart from gain fallen with carrier risen, and a lost fix={}, damaged messages refused={} (no alert is raised) | no fault={}, a reset forgets the senders={}\n",
        if pass { "PASS" } else { "FAIL" }, s.0, s.1, s.2, a.0, a.1, a.2, m.0, m.1, m.2, whole, gone
    ));
    pass
}
