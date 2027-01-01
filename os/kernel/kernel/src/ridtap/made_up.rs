// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `[P-ridtap-recv]`: ship, aircraft, navigation-module and 868 MHz messages built here, bit by bit, and read by
//! `el0-ridtap` (backlog U-3, U-4, U-5, matrix A-2), and made-up joins and leaves of our own clients (matrix H-2). Every number and place is made up: no message was recorded, and the published examples in the
//! readers' own tests are not used, since they name real senders. The layouts are those `os/rf/{ais-decoder,adsb-decoder,
//! navigation-health,adsl-decoder}` state with their sources. **No driver is in front of this:** the bytes go straight to the server.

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
    b.put(check(&b.0[..11]) as i64, 24);
    b.0
}

/// The check sequence of aircraft frames, at 1090 and at 868 MHz.
fn check(bytes: &[u8]) -> u32 {
    let mut rest = 0u32;
    for byte in bytes {
        rest ^= (*byte as u32) << 16;
        for _ in 0..8 {
            rest <<= 1;
            if rest & 1 << 24 != 0 {
                rest ^= 0x1FF_F409;
            }
        }
    }
    rest
}

/// A traffic report at 868 MHz from the made-up address `who`, whole degrees north and east, scrambled as a sender does.
/// `header`: 1 = Issue 2, scrambled under the printed key of zeros.
fn light(header: u8, who: u32, relayed: bool, lat: i64, lon: i64) -> [u8; 25] {
    let (mut words, mut at) = ([0u32; 5], 0);
    // each field with its lowest bit first. kind, table (one of the makers'), address, spare, relayed | quarter second, in
    // flight, glider, no emergency, north, east, speed, altitude, climb, track, quality, spare
    for (value, count) in [(2, 8), (9, 6), (who as i64, 24), (0, 1), (relayed as i64, 1), (17, 6), (2, 2), (4, 5), (1, 3), (lat * 93_206, 24), (lon * 46_603, 24), (0x45, 8), (0x528, 14), (0, 9), (128, 9), (0, 15), (1, 1)] {
        for i in 0..count {
            words[at / 32] |= ((value >> i & 1) as u32) << (at % 32);
            at += 1;
        }
    }
    let (mut sum, mut z) = (0u32, words[4]);
    for _ in 0..6 {
        sum = sum.wrapping_add(0x9E37_79B9);
        for p in 0..5 {
            let y = words[(p + 1) % 5];
            z = words[p].wrapping_add(((z >> 5 ^ y << 2).wrapping_add(y >> 3 ^ z << 4)) ^ (sum ^ y).wrapping_add(z));
            words[p] = z;
        }
    }
    let mut b = [0u8; 25];
    (b[0], b[1]) = (24, header);
    b[2..22].as_chunks_mut::<4>().0.iter_mut().zip(words).for_each(|(four, w)| *four = w.to_le_bytes());
    let rest = check(&b[1..22]);
    b[22..].copy_from_slice(&rest.to_be_bytes()[1..]);
    b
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

fn lights() -> (bool, bool, bool) {
    let t = |s: u64| s * S;
    let give = |p: &[u8], s: u64| give(Source::LightPacket, p, t(s)).light;
    // two senders far out in the South Atlantic that stay, then one ten degrees further north a minute later
    give(&light(1, 1, false, -40, -20), 1);
    give(&light(1, 2, false, -45, -10), 2);
    give(&light(1, 1, false, -40, -20), 30);
    let stay = give(&light(1, 2, false, -45, -10), 31) == [4, 0, 4, 2, 0];
    let jump = give(&light(1, 1, false, -30, -20), 85) == [5, 0, 5, 2, 1];
    // one that somebody else sent on is read, and its place is not held against the sender's own
    let relayed = give(&light(1, 2, true, -20, -10), 86) == [6, 0, 5, 2, 1];
    // cut anywhere, each bit changed, and a key set aside for encryption whose check sequence holds: refused
    let packet = light(1, 1, false, -30, -20);
    for n in 0..packet.len() {
        give(&packet[..n], 87);
    }
    for bit in 0..8 * packet.len() {
        let mut bad = packet;
        bad[bit / 8] ^= 1 << (bit % 8);
        give(&bad, 87);
    }
    let refused = give(&light(0x21, 1, false, -30, -20), 88);
    (stay, jump && relayed, refused == [6, 9 * packet.len() as u16 + 1, 5, 2, 1])
}

/// Seconds in a window of the watch over our own clients (the service's made-up set-up).
const WINDOW: u64 = 300;

fn client(what: u8, n: u8, s: u64) -> [u16; 8] {
    give(Source::OwnClient, &[what, 0x02, 0, 0x5E, 0, 0, n], s * S).own
}

/// `count` returns of five clients from second `from` on, each gone for two seconds.
fn returns(from: u64, count: u64) -> [u16; 8] {
    (0..count).fold([0; 8], |_, k| {
        client(CLIENT_LEFT, (k % 5) as u8, from + 1 + 5 * k);
        client(CLIENT_JOINED, (k % 5) as u8, from + 3 + 5 * k)
    })
}

/// A service that knows five clients and one return in each of three windows; the next one starts at `3 * WINDOW`.
fn usual_home() -> [u16; 8] {
    el0::restart();
    (0..5).for_each(|n| {
        client(CLIENT_JOINED, n, 0);
    });
    (0..3).for_each(|w| {
        returns(w * WINDOW, 1);
    });
    client(CLIENT_TIME, 0, 3 * WINDOW)
}

fn clients() -> (bool, bool, bool) {
    let from = 3 * WINDOW;
    let quiet = usual_home() == [8, 3, 0, 3, 0, 0, 0, 0];
    // the eighth return says it, and no later one; the end is said once a whole window stayed under the limit
    let seven = returns(from, 7)[4..7] == [0, 0, 0];
    let eighth = returns(from + 35, 1)[3..7] == [11, 1, 0, 1];
    let once = returns(from + 40, 12)[3..7] == [23, 1, 0, 1] && returns(from + WINDOW, 9)[3..7] == [32, 1, 0, 1] && returns(from + 2 * WINDOW, 2)[3..7] == [34, 1, 0, 1];
    let end = client(CLIENT_TIME, 0, from + 3 * WINDOW)[3..7] == [34, 1, 1, 0] && client(CLIENT_TIME, 0, from + 9 * WINDOW)[3..7] == [34, 1, 1, 0];
    // as after a reset of the radio: a hundred leaves of one that is not connected, then it joins
    let before = usual_home();
    (0..100).for_each(|k| {
        client(CLIENT_LEFT, 200, from + k / 10);
    });
    let d = client(CLIENT_JOINED, 200, from + 11);
    let strangers = d == [before[0] + 1, before[1], 100, before[3], 0, 0, 0, 0];
    // the same seventeen returns, once with the node's own reset before the last ten and once without it
    let run = |reset: bool| {
        usual_home();
        returns(from, 7);
        if reset {
            client(CLIENT_OWN_DOING, 0, from + 100);
        }
        (0..5).for_each(|n| {
            client(CLIENT_JOINED, n, from + 101);
        });
        returns(from + 105, 10);
        client(CLIENT_TIME, 0, from + WINDOW)
    };
    let (told, untold) = (run(true), run(false));
    let own = told[3..] == [10, 0, 0, 0, 1] && untold[3..] == [20, 1, 0, 1, 0];
    (quiet && seven && eighth && once && end, strangers, own)
}

pub fn receivers() -> bool {
    el0::restart();
    let before = super::st().h.restarts;
    let (s, a, m, l, c) = (ships(), planes(), module(), lights(), clients());
    let whole = super::st().h.restarts == before;
    // a reset leaves nothing of the senders behind
    el0::restart();
    let gone = give(Source::ShipLine, &ship(1, 0, 0), S).ship == [1, 0, 1, 0]
        && give(Source::LightPacket, &light(1, 1, false, -40, -20), S).light == [1, 0, 1, 1, 0]
        && client(CLIENT_LEFT, 1, 1) == [0, 0, 1, 0, 0, 0, 0, 0];
    let pass = s == (true, true, true) && a == (true, true, true) && m == (true, true, true) && l == (true, true, true) && c == (true, true, true) && whole && gone;
    arch_aarch64::_print(format_args!(
        " [P-ridtap-recv] {} — bench: made-up messages straight to el0-ridtap, no driver in front, counts only | U-3 ships: reports read={}, implausible track={}, every cut or changed line refused={} | U-4 aircraft: places from pairs={}, implausible track={}, every cut or changed frame refused={} | U-5 navigation module: usual state={}, both figures fallen told apart from gain fallen with carrier risen, and a lost fix={}, damaged messages refused={} (no alert is raised) | A-2 light aircraft: reports read={}, implausible track and none from a relayed place={}, every cut or changed packet and a key for encryption refused={} | H-2 our own clients: far above usual said once and its end once={}, leaves of clients not connected count for nothing={}, not said after the node's own reset and said without it={} | no fault={}, a reset forgets the senders={}\n",
        if pass { "PASS" } else { "FAIL" }, s.0, s.1, s.2, a.0, a.1, a.2, m.0, m.1, m.2, l.0, l.1, l.2, c.0, c.1, c.2, whole, gone
    ));
    pass
}
