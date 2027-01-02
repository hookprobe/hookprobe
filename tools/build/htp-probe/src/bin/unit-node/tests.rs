// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The firmware's main loop against the node, with no emulator between them and one clock for both.
use super::*;
use htp_noise::{KeyPair, ResponderPub};
use sensor_ingest::{Health, Observation, OpSet, Unit};
use sensor_unit::{Action, Firmware, Tables};
use std::collections::VecDeque;
use unit_firmware::{Board, Main, Setup};

const MS: u64 = 1_000;
const TURN_US: u64 = 200 * MS;

struct Host {
    now_us: u64,
    acquired_us: u64,
    sent: VecDeque<Vec<u8>>,
    arrived: VecDeque<Vec<u8>>,
    fed: u64,
    no_entropy: bool,
}

fn host() -> Host {
    Host { now_us: 0, acquired_us: 0, sent: VecDeque::new(), arrived: VecDeque::new(), fed: 0, no_entropy: false }
}

impl EntropySource for Host {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if self.no_entropy {
            return Err(EntropyError::Unavailable);
        }
        OsEntropy.fill(out)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

impl Board for Host {
    fn now_us(&mut self) -> u64 {
        self.now_us += 1;
        self.now_us
    }
    fn send(&mut self, d: &[u8]) {
        self.sent.push_back(d.to_vec());
    }
    fn receive(&mut self, into: &mut [u8]) -> Option<usize> {
        let d = self.arrived.pop_front()?;
        into.get_mut(..d.len())?.copy_from_slice(&d);
        Some(d.len())
    }
    fn acquire(&mut self, mut take: impl FnMut(u64, &Observation<'_>)) {
        if self.now_us - self.acquired_us >= 5 * MS {
            self.acquired_us = self.now_us;
            let detail = Detail::Burst { offset_us: 0, duration_us: 400 };
            let unit = Unit::CentiDbfs;
            take(self.now_us, &Observation { gain: 1, uncertainty_cdb: 200, centre_khz: 868_300, width_khz: 600, window_us: 5_000, value_cdb: -7_000, unit, detail });
        }
    }
    fn apply(&mut self, action: Action) {
        if action == Action::SelfTest {
            self.now_us += 2 * TURN_US;
        }
    }
    fn feed_watchdog(&mut self) {
        self.fed += 1;
    }
}

fn firmware(seed: [u8; 32], node: &[u8], boot: u32, reason: Reason, now_us: u64) -> Main<64> {
    let setup = Setup {
        key: KeyPair::from_seed(ed25519_compact::Seed::new(seed)),
        node: ResponderPub::from_provisioned(node[..32].try_into().unwrap(), &node[32..]).unwrap(),
        stream: STREAM,
        telemetry: sensor_unit::Config {
            key_ref: TEST_SETUP.key_ref,
            max_record: 320,
            rate_per_s: 400,
            burst: 20,
            heartbeat_period_us: 50 * MS,
            health_period_us: 500 * MS,
            bursts_per_record: 12,
        },
        firmware: Firmware { version: 1, version_counter: 1, measurement: TEST_SETUP.measurement },
        tables: Tables { band_plans: 1, gain_modes: 1, max_round_trip_us: 100_000, drift_ppm: 100 },
        clock: evidence_time::Config { drift_ppm: 100, max_resync_step_us: evidence_time::UNBOUNDED, limit_us: 50_000 },
        link: unit_link::Config { answer_within_us: 300 * MS, first_wait_us: 50 * MS, longest_wait_us: 400 * MS, silence_us: 250 * MS, renew_after_us: 0 },
        turn_within_us: TURN_US,
    };
    let mut m = Main::new(setup, boot, reason, now_us).unwrap();
    m.unit_mut().set_health(Health { conditions: OpSet::EMPTY, temperature_dc: 400, band_plan: 0, gain_mode: 0 });
    m
}
const UNIT: [u8; 32] = hal::sensorsvc::TEST_UNIT_SEED;

#[path = "../../../unit-firmware/src/zynq/test_keys.rs"]
mod carried;

#[test]
fn the_firmware_carries_the_benchs_test_values() {
    assert!(public() == carried::NODE, "write it again: unit-node key FILE");
    assert_eq!((carried::STREAM, carried::UNIT_SEED, carried::KEY_REF), (STREAM, UNIT, TEST_SETUP.key_ref));
    assert_eq!(carried::MEASUREMENT, TEST_SETUP.measurement);
}

#[test]
fn every_scene_ends_as_it_should() {
    let (mut h, mut node, mut boot) = (host(), Node::new(), 1);
    let mut m = firmware(UNIT, &public(), boot, Reason::PowerOn, 0);
    let mut links = Vec::new();
    while node.scene != Scene::Done {
        assert!(h.now_us < 20_000 * MS, "{}", node.line());
        h.now_us += 200;
        if let Some(reason) = m.turn(&mut h) {
            assert!(!m.unit().linked());
            links.push(m.link().stats());
            boot += 1;
            m = firmware(UNIT, &public(), boot, reason, h.now_us);
        }
        while let Some(d) = h.sent.pop_front() {
            let answers = node.on_datagram(&d, h.now_us);
            h.arrived.extend(answers);
        }
    }
    node.check().unwrap();
    assert_eq!(node.wrong_times, 0);
    // the first life: a call with no answer, a channel, and after the silence another
    assert_eq!((links[0].asked, links[0].unanswered, links[0].opened, links[0].closed), (3, 1, 2, 1));
    // a forged answer to each of the two calls, and the three datagrams that were no command
    assert_eq!(links[0].refused, 5);
    // a forged answer, and the node's answer to the last heartbeat of the life before, which is for a channel that is gone
    assert_eq!((links[1].asked, links[1].opened, links[1].refused), (1, 1, 2));
    assert!(h.fed > 1_000);
}

#[test]
fn a_node_with_other_keys_opens_no_channel() {
    // the unit was given another node's keys: what the node cannot read it does not answer, so its answer is made by hand
    let (x, d, z) = ([1; 32], [2; 32], [3; 32]);
    let other = ResponderStatic::from_seeds(&x, &d, &z).public();
    let mut h = host();
    let mut m = firmware(UNIT, &[&other.x_pk()[..], other.k_ek_bytes()].concat(), 1, Reason::PowerOn, 0);
    assert_eq!(m.turn(&mut h), None);
    let first = h.sent.pop_front().unwrap();
    let (_, index, _, _) = htp_hs::parse(&first).unwrap();
    htp_hs::chunk(htp_hs::RESPONSE, index, Some(9), &[7; 1_136], |d| {
        h.arrived.push_back(d.to_vec());
        true
    });
    h.sent.clear();
    for _ in 0..10 {
        assert_eq!(m.turn(&mut h), None);
    }
    assert!(!m.link().open() && !m.unit().linked());
    assert_eq!(m.link().stats().refused, 1);
    assert!(h.sent.is_empty(), "nothing is sent without a channel");
}

#[test]
fn no_call_is_made_without_random_numbers() {
    let mut h = Host { no_entropy: true, ..host() };
    let mut m = firmware(UNIT, &public(), 1, Reason::PowerOn, 0);
    for _ in 0..10_000 {
        h.now_us += 200;
        assert_eq!(m.turn(&mut h), None);
    }
    let s = m.link().stats();
    assert!(h.sent.is_empty());
    assert!(s.asked > 3 && s.asked == s.unanswered, "{s:?}");
    // observations went on into the buffer all the while
    assert!(m.unit().buffered() == 64 && m.unit().stats().dropped > 0);
}

#[test]
fn the_signed_images_are_taken_and_anything_changed_is_not() {
    use super::signed::*;
    for i in 0..IMAGES {
        let m = message(i);
        assert!(ed25519(SIGNED, i, &m) && slhdsa(SIGNED, i, &m), "write it again: unit-node sign FILE");
        assert!(!ed25519(SIGNED, i, &message(i + 1)) && !slhdsa(SIGNED, i, &message(i + 1)));
        // one bit of each signature, and of each key
        let sig = 64 + i * EACH;
        for (at, ed_holds, slh_holds) in [(sig + 5, false, true), (sig + 64, true, false), (sig + EACH - 1, true, false), (3, false, true), (40, true, false)] {
            let mut s = *SIGNED;
            s[at] ^= 1;
            assert_eq!((ed25519(&s, i, &m), slhdsa(&s, i, &m)), (ed_holds, slh_holds), "byte {at}");
        }
    }
}
