// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! KR-15 (bench feature `evqueue`): detections as records for the event store HSDE. The record and its checks are the
//! store's own (`hsde_store::intake::Event`, 64 bytes); this module fills them in and keeps them until somebody takes them.
//! **Nobody does yet:** the store does not run on a device.
//!
//! - **Numbers without gaps:** 1, 2, 3 for each start of the device. A detection that finds the queue full is dropped and
//!   its number is used up, so the store sees how many are missing.
//! - **0 means unknown,** for the start (no disk, or before the count was read) and for the device (no lease, or a source on
//!   the internet).
//! - **The time** is left out until the clock is known, and says whether the network confirmed it.
//! - A detection read back from the disk after a start is not sent again.

use crate::events::Event;
use crate::mcstate::McState;
use hsde_store::intake::{self, Clock, Kind, RECORD};

/// Records that wait at most.
const ROOM: usize = 64;

struct Queue {
    at: [[u8; RECORD]; ROOM],
    head: usize,
    len: usize,
    /// The last number given.
    seq: u64,
    lost: u64,
    start: u32,
}
impl Queue {
    const NEW: Queue = Queue { at: [[0; RECORD]; ROOM], head: 0, len: 0, seq: 0, lost: 0, start: 0 };

    fn put(&mut self, mut e: intake::Event) {
        self.seq += 1;
        (e.seq, e.start) = (self.seq, self.start);
        if self.len == ROOM {
            self.lost += 1;
            return;
        }
        self.at[(self.head + self.len) % ROOM] = e.write();
        self.len += 1;
    }

    fn take(&mut self) -> Option<[u8; RECORD]> {
        if self.len == 0 {
            return None;
        }
        let r = self.at[self.head];
        self.head = (self.head + 1) % ROOM;
        self.len -= 1;
        Some(r)
    }
}
static mut QUEUE: Queue = Queue::NEW;

fn queue() -> &'static mut Queue {
    // SAFETY: detections are taken out of the event ring by the core that runs Mission Control, one after the other; no
    // reference outlives a call.
    unsafe { &mut *core::ptr::addr_of_mut!(QUEUE) }
}

/// The number of this start: the sealed count of starts, its low 32 bits.
#[allow(dead_code)] // the access point calls it
pub fn set_start(boots: u64) {
    queue().start = u32::try_from(boots).unwrap_or(0);
}

/// Who brings these records. The store asks for it with each one, and it is never in the record.
#[allow(dead_code)] // for the store
pub fn writer() -> intake::Writer {
    intake::Writer::new(0, 0, true, &[Kind::Detection])
}

/// The oldest record that waits.
#[allow(dead_code)] // for the store
pub fn take() -> Option<[u8; RECORD]> {
    queue().take()
}

/// What `body[1]` is.
#[derive(Clone, Copy)]
#[repr(u32)]
enum Source {
    None = 0,
    V4 = 1,
    /// A stand-in number for an IPv6 source, made with a key of this start: the same source has another one tomorrow.
    V6 = 2,
    /// Not an address (`rulecat::src_is_mac_hash`).
    Mark = 3,
}

/// | Number | |
/// |---|---|
/// | 0 | the rule alone: the store finds the detections of one rule by it |
/// | 1 | the source, see 5 |
/// | 2 | the destination, IPv4, 0 = not said |
/// | 3 | source port, destination port << 16, 0 = not said |
/// | 4 | protocol, class of the verdict << 8, severity points << 16, what was done with the frame << 24 (1 passed, 2 dropped) |
/// | 5 | what the source is (`Source`) |
/// | 6, 7 | 0 |
fn body(ev: &Event) -> [u32; intake::BODY] {
    let what = match ev.src {
        0 => Source::None,
        _ if crate::rulecat::src_is_mac_hash(ev.rule_id) => Source::Mark,
        s if s >> 28 == 15 => Source::V6, // 240.0.0.0/4 is no source on a network: `srckey::v6_peer`, `v6_only`
        _ => Source::V4,
    };
    [
        ev.rule_id as u32,
        ev.src,
        ev.dst,
        ev.sport as u32 | (ev.dport as u32) << 16,
        ev.proto as u32 | (ev.class as u32) << 8 | (ev.severity as u32) << 16 | (ev.verdict as u32) << 24,
        what as u32,
        0,
        0,
    ]
}

/// A detection of now, as Mission Control lists it at `ms`.
pub fn detection(st: &McState, ev: &Event, ms: u64) {
    put(queue(), st, ev, ms);
}

fn put(q: &mut Queue, st: &McState, ev: &Event, ms: u64) {
    let clock = match ms / 1000 >= crate::mcstate::NTP_FLOOR_UNIX {
        false => Clock::Unknown,
        true if st.clock_synced => Clock::Network,
        true => Clock::Own,
    };
    q.put(intake::Event {
        kind: Kind::Detection,
        schema: 1,
        clock,
        start: 0,
        seq: 0,
        occurred: if clock == Clock::Unknown { 0 } else { ms },
        device: st.explain_mac(ev.src, ev.rule_id, 0).map_or(0, |m| crate::devnums::number(&m)),
        body: body(ev),
    });
}

/// `[P-evqueue]`: the store takes what this side writes.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use hsde_store::intake::{Intake, Taken, Why};
    static mut Q: Queue = Queue::NEW;
    // four times what comes: one device may fill a quarter of a lane, and all of these have none
    static mut IN: Intake<{ 4 * (ROOM + 10) }> = Intake::new();
    // SAFETY: the boot runs this once, on one core.
    let (q, inn) = unsafe { (&mut *core::ptr::addr_of_mut!(Q), &mut *core::ptr::addr_of_mut!(IN)) };
    let st = unsafe {
        static mut ST: McState = McState::new();
        &mut *core::ptr::addr_of_mut!(ST)
    };
    let ev = Event { ts: 0, src: 0xC633_6407, rule_id: 113, severity: 5, verdict: 2, class: 4, dst: 0x0a63_0001, dport: 443, proto: 6, sport: 50_000 };
    let mut ok = true;
    let mut check = |name: &str, good: bool| {
        arch_aarch64::_print(format_args!("   [P-evqueue] {} {}\n", if good { "ok  " } else { "FAIL" }, name));
        ok &= good;
    };
    // before the clock and the start are known
    put(q, st, &ev, 5_000);
    let first = q.take().and_then(|r| intake::Event::read(&r));
    check("without a clock the record has no time; start and device are 0", first
        == Some(intake::Event { kind: Kind::Detection, schema: 1, clock: Clock::Unknown, start: 0, seq: 1, occurred: 0, device: 0, body: [113, 0xC633_6407, 0x0a63_0001, 50_000 | 443 << 16, 6 | 4 << 8 | 5 << 16 | 2 << 24, 1, 0, 0] }));
    // the board's clock, then the network's
    let now = 1_798_000_000_000u64;
    q.start = 41;
    st.set_clock_provisional(now, 0);
    put(q, st, &ev, now);
    let own = q.take().and_then(|r| intake::Event::read(&r)).is_some_and(|e| (e.clock, e.occurred, e.start, e.seq) == (Clock::Own, now, 41, 2));
    st.sync_clock(now, 0);
    put(q, st, &ev, now + 1);
    let net = q.take().and_then(|r| intake::Event::read(&r)).is_some_and(|e| (e.clock, e.occurred, e.seq) == (Clock::Network, now + 1, 3));
    check("the board's clock and the network's are told apart", own && net);
    let kind = |src, rule_id| body(&Event { src, rule_id, ..ev })[5];
    let v6 = crate::srckey::v6_peer(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    check("an address, a stand-in for IPv6, a mark that is no address, and nothing are told apart", (kind(ev.src, 113), kind(v6, 113), kind(0x1122_3344, 122), kind(0, 113)) == (1, 2, 3, 0));
    // full: ten more than there is room for, then ten that find room again
    *q = Queue::NEW;
    q.start = 7;
    for _ in 0..ROOM + 10 {
        put(q, st, &ev, now);
    }
    let lost = q.lost;
    let who = writer();
    let mut kept = 0;
    let mut give = |q: &mut Queue| {
        while let Some(r) = q.take() {
            kept += usize::from(inn.take(&who, &r, 0) == Taken::Kept);
        }
    };
    give(q);
    for _ in 0..10 {
        put(q, st, &ev, now);
    }
    give(q);
    inn.cut(0);
    let losses = inn.losses().map(|l| (l.source, l.why, l.count, l.first, l.last)).eq([(0, Why::Missing, 10, (7, ROOM as u64 + 1), (7, ROOM as u64 + 10))]);
    check("the store keeps every record and names the ten that found no room", lost == 10 && kept == ROOM + 10 && losses);
    set_start(1 << 32);
    let too_many = queue().start == 0;
    set_start(9);
    let set = queue().start == 9;
    set_start(0);
    check("a count of starts above 32 bits is unknown", too_many && set);
    arch_aarch64::_print(format_args!(" [P-evqueue] {} — KR-15: detections as records of the event store, numbered without gaps for each start\n", if ok { "PASS" } else { "FAIL" }));
    ok
}
