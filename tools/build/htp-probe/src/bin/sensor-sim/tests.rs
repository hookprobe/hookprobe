// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The simulated unit against the service itself, with no kernel and no network between them.
use super::*;
use hal::sensorsvc::*;

#[path = "../../../../../../os/kernel/el0-ridtap/src/sensor.rs"]
mod service;
use service::Service;

struct Direct {
    service: Service,
    answers: std::collections::VecDeque<Vec<u8>>,
    now_us: u64,
    sent: Vec<Vec<u8>>,
}

impl Link for Direct {
    fn send(&mut self, d: &[u8]) {
        self.sent.push(d.to_vec());
        self.service.on_datagram(d, self.now_us, |a| {
            self.answers.push_back(a.to_vec());
            true
        });
    }
    fn answer(&mut self) -> Option<Vec<u8>> {
        self.answers.pop_front()
    }
    fn wait(&mut self, ms: u64) {
        self.now_us += ms * 1_000;
    }
    fn now_us(&self) -> u64 {
        self.now_us
    }
}

fn start(fresh: u8) -> Direct {
    let service = Service::new(&Setup { fresh: [fresh; 32], ..TEST_SETUP }, 0).unwrap();
    Direct { service, answers: Default::default(), now_us: 0, sent: Vec::new() }
}

/// The counts that are about datagrams, without the conditions.
fn counted(l: &mut Direct) -> Expect {
    let mut c = l.service.counts().0;
    (c[CONDITIONS], c[HAPPENED]) = (0, 0);
    Expect(c)
}

fn with(mut e: Expect, more: &[(&str, u32)]) -> Expect {
    more.iter().for_each(|(k, n)| e.add(k, *n));
    e
}

#[test]
fn the_service_knows_the_simulated_unit() {
    assert_eq!(*KeyPair::from_seed(ed25519_compact::Seed::new(TEST_UNIT_SEED)).pk, TEST_SETUP.unit);
}

#[test]
fn an_ordinary_unit_is_taken_whole_and_shows_no_condition() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    let e = ordinary(&mut l, &mut ch, 1, 600);
    assert!(e.0[ACCEPTED] > 6_000);
    assert_eq!(counted(&mut l), with(e, &[("channels", 1)]));
    let c = l.service.counts();
    assert_eq!((c.0[CONDITIONS], c.0[HAPPENED]), (0, 0));
    // it falls silent: OP-01, and the next record ends it
    l.wait(3_001);
    l.service.on_datagram(&[], l.now_us, |_| false);
    assert_eq!(l.service.counts().0[CONDITIONS], 1 << 1);
    ch.send(&mut l, &good(2, 0));
    assert_eq!(l.service.counts().0[CONDITIONS], 0);
    assert_eq!(l.service.counts().0[UNIT_RESTARTS], 1);
}

#[test]
fn every_kind_of_bad_record_is_refused_and_counted_as_what_it_is() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    let e = hostile(&mut l, &mut ch, 1);
    assert_eq!(counted(&mut l), with(e, &[("channels", 1)]));
    assert_eq!(l.service.counts().0[HAPPENED] & 1 << 2, 1 << 2, "OP-02");
}

#[test]
fn above_the_rate_nothing_more_is_taken_and_afterwards_it_is() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    quota(&mut l, &mut ch, 1, 1_000, 1); // 1,000 in a second: 20 at once and 50 a second
    let c = counted(&mut l).0;
    assert_eq!(c[ACCEPTED] + c[OVER_RATE], 1_000);
    assert!((69..=70).contains(&c[ACCEPTED]), "{}", c[ACCEPTED]);
    l.wait(1_000);
    ch.send(&mut l, &good(1, 1_000));
    assert_eq!(counted(&mut l).0[ACCEPTED], c[ACCEPTED] + 1);
}

#[test]
fn a_recorded_exchange_opens_nothing_in_this_life_or_the_next() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    (0..5).for_each(|seq| drop(ch.send(&mut l, &good(1, seq))));
    let recorded = core::mem::take(&mut l.sent);
    // the same life: the handshake is answered again, and its channel stays unused
    l.wait(5_000);
    recorded.iter().for_each(|d| l.send(d));
    let c = counted(&mut l).0;
    assert_eq!((c[ACCEPTED], c[DATAGRAM_REPLAYED], c[CHANNELS]), (5, 5, 2));
    // the channel in use was not ended by it
    ch.send(&mut l, &good(1, 5));
    assert_eq!(counted(&mut l).0[ACCEPTED], 6);
    // a new life of the service knows neither the channel nor the unit's numbers, and takes none of it
    let mut next = start(2);
    recorded.iter().for_each(|d| next.send(d));
    let c = counted(&mut next).0;
    assert_eq!((c[ACCEPTED], c[NOT_OURS], c[CHANNELS]), (0, 5, 1));
    // what the secret of a start is for: with the old one the recording is taken
    let mut same = start(1);
    recorded.iter().for_each(|d| same.send(d));
    assert_eq!(counted(&mut same).0[ACCEPTED], 5);
}

#[test]
fn a_new_channel_takes_over_with_its_first_record() {
    let mut l = start(1);
    let mut a = open(&mut l, TEST_UNIT_SEED).unwrap();
    a.send(&mut l, &good(1, 0));
    let mut b = open(&mut l, TEST_UNIT_SEED).unwrap();
    a.send(&mut l, &good(1, 1));
    b.send(&mut l, &good(1, 2));
    assert_eq!(counted(&mut l).0[ACCEPTED], 3);
    a.send(&mut l, &good(1, 3));
    let c = counted(&mut l).0;
    assert_eq!((c[ACCEPTED], c[NOT_OURS]), (3, 1));
}

#[test]
fn handshakes_are_computed_at_a_bounded_rate() {
    let mut l = start(1);
    let n = (0..20).filter(|_| open(&mut l, TEST_UNIT_SEED).is_some()).count();
    assert_eq!(n as u64, service::HANDSHAKES);
    let c = counted(&mut l).0;
    assert_eq!((c[CHANNELS], c[HANDSHAKE_OVER_RATE]), (4, 16));
    l.wait(service::HANDSHAKE_EVERY_US / 1_000);
    assert!(open(&mut l, TEST_UNIT_SEED).is_some());
}

#[test]
fn bytes_of_any_kind_are_counted_and_taken_by_nobody() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    let whole = ch.send(&mut l, &good(1, 0));
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..60_000u64 {
        let mut d = if i % 2 == 0 { forged(i) } else { whole.clone() };
        for _ in 0..1 + next() % 3 {
            let at = next() as usize % d.len();
            d[at] ^= 1 << (next() % 8);
        }
        if i % 5 == 0 {
            d.truncate(next() as usize % (d.len() + 1));
        }
        l.now_us += 100;
        l.service.on_datagram(&d, l.now_us, |_| panic!("an answer to noise"));
    }
    let c = counted(&mut l).0;
    assert_eq!(c[ACCEPTED], 1);
    assert!(c[NOT_AUTHENTIC] > 1_000 && c[NOT_OURS] > 1_000 && c[HANDSHAKE_REFUSED] > 1_000, "{c:?}");
    // changed twice at one place, a datagram is the genuine one again: that is a replay and nothing else
    ch.send(&mut l, &good(1, 1));
    assert_eq!(counted(&mut l).0[ACCEPTED], 2);
}

#[test]
fn what_the_unit_drops_and_a_changed_measurement_show() {
    let mut l = start(1);
    let mut ch = open(&mut l, TEST_UNIT_SEED).unwrap();
    let other = BootReport { firmware_version: 1, version_counter: 1, measurement: [0; 32], reason: Reason::PowerOn };
    ch.send(&mut l, &record(TEST_SETUP.key_ref, 1, 0, Body::Boot(other)));
    ch.send(&mut l, &record(TEST_SETUP.key_ref, 1, 1, Body::Heartbeat(Heartbeat { dropped: 3, buffered: 0 })));
    let c = l.service.counts();
    assert_eq!((c.0[CONDITIONS], c.0[HAPPENED]), (1 << 3, 1 << 8));
}
