// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The firmware's main loop against the node, with no emulator between them and one clock for both.
use super::*;
use htp_noise::{KeyPair, ResponderPub};
use sensor_ingest::{Health, Observation, OpSet, Unit, UpdateStatus};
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
    flash: Option<update::Flash>,
}

fn host() -> Host {
    Host { now_us: 0, acquired_us: 0, sent: VecDeque::new(), arrived: VecDeque::new(), fed: 0, no_entropy: false, flash: None }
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
    fn image_begin(&mut self, version_counter: u32, length: u32) -> Option<UpdateStatus> {
        self.flash.as_mut()?.begin(version_counter, length)
    }
    fn image_write(&mut self, offset: u32, bytes: &[u8]) -> bool {
        self.flash.as_mut().is_some_and(|f| f.write(offset, bytes))
    }
    fn image_end(&mut self, version_counter: u32) -> Option<UpdateStatus> {
        self.flash.as_mut()?.end(version_counter)
    }
    fn linked(&mut self) -> Option<UpdateStatus> {
        self.flash.as_mut()?.linked()
    }
    fn feed_watchdog(&mut self) {
        self.fed += 1;
    }
}

fn firmware(seed: [u8; 32], node: &[u8], boot: u32, reason: Reason, now_us: u64) -> Main<64> {
    image(1, seed, node, boot, reason, now_us)
}
/// The firmware of the image with this version counter.
fn image(version_counter: u32, seed: [u8; 32], node: &[u8], boot: u32, reason: Reason, now_us: u64) -> Main<64> {
    let setup = Setup {
        key: KeyPair::from_seed(ed25519_compact::Seed::new(seed)),
        node: ResponderPub::from_provisioned(node[..32].try_into().unwrap(), &node[32..]).unwrap(),
        stream: STREAM,
        image_stream: IMAGE_STREAM,
        // together the tries last longer than the silence after which the channel is given up
        image: image_fetch::Config { block: 1024, answer_within_us: 20 * MS, tries: 20, gap_us: 2 * MS },
        telemetry: sensor_unit::Config {
            key_ref: TEST_SETUP.key_ref,
            max_record: 320,
            rate_per_s: 400,
            burst: 20,
            heartbeat_period_us: 50 * MS,
            health_period_us: 500 * MS,
            bursts_per_record: 12,
        },
        firmware: Firmware { version: 1, version_counter, measurement: TEST_SETUP.measurement },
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
    use signed::*;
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

#[path = "../../../unit-firmware/src/zynq/scenes.rs"]
mod scenes;

#[test]
fn the_first_stage_ends_every_scene_as_it_should() {
    let (mut wrong, mut all) = (Vec::new(), 0);
    scenes::play(&mut scenes::Memory::factory(), |name, good| {
        all += 1;
        if !good {
            wrong.push(name);
        }
    });
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(all, scenes::SCENES);
}

mod first_stage {
    //! What the scenes do not reach: a slot of any bytes, one signature without the other, and a store that fails.
    use sensor_update::store::{Write, COPY_LEN};
    use sensor_update::{store, Found, Start, Stored};
    use unit_firmware::first::*;

    /// Takes a signature whose first byte is 1, so that each half can be refused alone.
    struct Halves;
    impl Verifier for Halves {
        fn holds(&self, _: &[u8; 32], ed: &[u8; 64], slh: &[u8; 7_856]) -> bool {
            ed[0] == 1 && slh[0] == 1
        }
    }
    fn image(counter: u32, body: usize) -> Vec<u8> {
        let mut v = vec![0; HEADER + body];
        v[..4].copy_from_slice(&counter.to_le_bytes());
        v[4..8].copy_from_slice(&(body as u32).to_le_bytes());
        (v[8], v[72]) = (1, 1);
        v
    }

    #[test]
    fn a_slot_is_read_only_as_far_as_it_goes() {
        let good = image(7, 10);
        assert_eq!(found(&good, &Halves), Found::Verified { version_counter: 7 });
        for cut in 0..good.len() {
            assert_eq!(found(&good[..cut], &Halves), Found::Refused, "{cut}");
        }
        for len in [0, 11, u32::MAX] {
            let mut v = good.clone();
            v[4..8].copy_from_slice(&len.to_le_bytes());
            assert_eq!(found(&v, &Halves), Found::Refused, "{len}");
        }
        for at in [8, 72] {
            let mut v = good.clone();
            v[at] = 0;
            assert_eq!(found(&v, &Halves), Found::Refused);
        }
    }

    struct Worn {
        copies: [[u8; COPY_LEN]; 2],
        writes: u32,
        fails: bool,
    }
    impl Store for Worn {
        fn read(&self) -> [[u8; COPY_LEN]; 2] {
            self.copies
        }
        fn write(&mut self, w: &Write) {
            self.writes += 1;
            if !self.fails {
                self.copies[w.copy as usize] = w.bytes;
            }
        }
    }
    fn worn() -> Worn {
        let first = store::next(&store::Read::Nothing, &Stored::first(1)).unwrap();
        Worn { copies: [first.bytes, [0; COPY_LEN]], writes: 0, fails: false }
    }

    #[test]
    fn a_state_both_copies_hold_is_not_written_again() {
        let (mut s, kept) = (worn(), image(1, 5));
        for writes in [1, 1, 1] {
            assert_eq!(choose(&mut s, [&kept, &[]], &Halves).start, Start::Slot { slot: 0, version_counter: 1, on_trial: false });
            assert_eq!(s.writes, writes);
        }
    }

    #[test]
    fn a_good_kept_image_is_the_only_one_checked() {
        struct Counts(std::cell::Cell<u32>);
        impl Verifier for Counts {
            fn holds(&self, m: &[u8; 32], ed: &[u8; 64], slh: &[u8; 7_856]) -> bool {
                self.0.set(self.0.get() + 1);
                Halves.holds(m, ed, slh)
            }
        }
        let (kept, spare, mut damaged) = (image(1, 5), image(1, 6), image(1, 5));
        damaged[8] = 0;
        for (slots, slot, checks) in [([&kept, &spare], 0, 1), ([&damaged, &spare], 1, 2)] {
            let counts = Counts(0.into());
            let start = choose(&mut worn(), slots.map(|s| s.as_slice()), &counts).start;
            assert_eq!(start, Start::Slot { slot, version_counter: 1, on_trial: false });
            assert_eq!(counts.0.get(), checks);
        }
    }

    #[test]
    fn nothing_starts_on_trial_from_a_store_that_does_not_keep_it() {
        // otherwise a trial would never run out of starts
        let (mut s, kept, new) = (worn(), image(1, 5), image(2, 5));
        take(&mut s, 2, 3, |slot| slot == 1).unwrap();
        s.fails = true;
        assert_eq!(choose(&mut s, [&kept, &new], &Halves).start, Start::Recovery);
        assert_eq!(confirm(&mut s, Start::Slot { slot: 1, version_counter: 2, on_trial: true }, true, true), None);
        assert_eq!(give_up(&mut s, Start::Slot { slot: 1, version_counter: 2, on_trial: true }), None);
    }

    #[test]
    fn no_byte_is_written_before_the_slot_is_marked_and_a_failed_write_is_no_trial() {
        let mut s = Worn { fails: true, ..worn() };
        assert_eq!(take(&mut s, 2, 3, |_| panic!("written")), Err(Refused::Store));
        s.fails = false;
        assert_eq!(take(&mut s, 2, 3, |_| false), Err(Refused::Write));
        assert_eq!(take(&mut s, 2, 0, |_| true), Err(Refused::NotStaged));
        let (kept, new) = (image(1, 5), image(2, 5));
        assert_eq!(choose(&mut s, [&kept, &new], &Halves).start, Start::Slot { slot: 0, version_counter: 1, on_trial: false });
        // never kept and never staged: not started when the kept one is gone
        assert_eq!(choose(&mut s, [&[], &new], &Halves).start, Start::Recovery);
    }
}

mod update {
    //! A whole update over the channel: offered, fetched, started on trial, and kept or given up. The images are those of
    //! `signed.rs`, with TEST keys. None is run: after a restart the same firmware says it is the image the first stage chose.
    use super::scenes::{put, TestKeys, SLOT, STARTS};
    use super::*;
    use sensor_update::store::{self, Write, COPY_LEN};
    use sensor_update::{OfferRefusal, Start, Stored};
    use unit_firmware::first::{begin, choose, confirm, finish, give_up, Refused, Store};
    use UpdateState::*;

    struct Copies([[u8; COPY_LEN]; 2]);
    impl Store for Copies {
        fn read(&self) -> [[u8; COPY_LEN]; 2] {
            self.0
        }
        fn write(&mut self, w: &Write) {
            self.0[w.copy as usize] = w.bytes;
        }
    }

    pub struct Flash {
        copies: Copies,
        slots: [[u8; SLOT]; 2],
        /// The slot an image is being written to, and how much of it was.
        open: Option<(u8, usize)>,
        running: Start,
        self_test: bool,
        /// Writes that work before one does not.
        good_writes: usize,
        begun: u32,
    }

    impl Flash {
        pub fn begin(&mut self, version_counter: u32, length: u32) -> Option<UpdateStatus> {
            let told = |state, slot| Some(UpdateStatus { state, slot, version_counter });
            if length as usize > SLOT {
                return None;
            }
            match begin(&mut self.copies, version_counter) {
                Ok(slot) => {
                    self.begun += 1;
                    self.open = Some((slot, 0));
                    told(Offered, slot)
                }
                Err(Refused::Offer(OfferRefusal::BelowFloor { .. })) => told(RefusedVersion, 0),
                Err(_) => None,
            }
        }
        pub fn write(&mut self, offset: u32, bytes: &[u8]) -> bool {
            let (slot, at) = self.open.as_mut().expect("begun");
            assert_eq!(offset as usize, *at, "in order, each byte once");
            if self.good_writes == 0 {
                return false;
            }
            self.good_writes -= 1;
            self.slots[*slot as usize][*at..][..bytes.len()].copy_from_slice(bytes);
            *at += bytes.len();
            true
        }
        pub fn end(&mut self, version_counter: u32) -> Option<UpdateStatus> {
            finish(&mut self.copies, version_counter, STARTS).ok()
        }
        pub fn linked(&mut self) -> Option<UpdateStatus> {
            if self.self_test {
                confirm(&mut self.copies, self.running, true, true)
            } else {
                give_up(&mut self.copies, self.running)
            }
        }
    }

    fn bytes(i: usize) -> Vec<u8> {
        let mut slot = [0; SLOT];
        put(&mut slot, i);
        slot.to_vec()
    }

    /// A unit that runs image 1 and is offered `image`.
    struct Bench {
        h: Host,
        node: Node,
        /// What was started, one for each start.
        starts: Vec<Start>,
        /// Loses this datagram of the node's, counted from the first block.
        lose: fn(u32) -> bool,
        /// At this block the node forgets its channel.
        forget: u32,
        /// At this block the node has another image to offer: its version counter and its bytes.
        change: Option<(u32, u32, Vec<u8>)>,
        blocks: u32,
    }

    impl Bench {
        fn new(counter: u32, image: Vec<u8>) -> Bench {
            let first = store::next(&store::Read::Nothing, &Stored::first(1)).unwrap();
            let mut slots = [[0; SLOT]; 2];
            put(&mut slots[0], 1);
            let flash = Flash { copies: Copies([first.bytes, [0; COPY_LEN]]), slots, open: None, running: Start::Recovery, self_test: true, good_writes: usize::MAX, begun: 0 };
            let measurement = boot_abi::sha256::digest(&image);
            let node = Node { scene: Scene::Updating, image: (counter, image, measurement), ..Node::new() };
            Bench { h: Host { flash: Some(flash), ..host() }, node, starts: Vec::new(), lose: |_| false, forget: 0, change: None, blocks: 0 }
        }
        fn flash(&mut self) -> &mut Flash {
            self.h.flash.as_mut().unwrap()
        }

        /// Runs the unit, as often as it starts, until `until` or for `ms` milliseconds.
        fn run(&mut self, ms: u64, until: impl Fn(&Node) -> bool) -> bool {
            let end = self.h.now_us + ms * MS;
            let mut reason = Reason::PowerOn;
            loop {
                let f = self.flash();
                let d = choose(&mut f.copies, [&f.slots[0], &f.slots[1]], &TestKeys);
                (f.running, f.open) = (d.start, None);
                self.starts.push(d.start);
                let Start::Slot { version_counter, .. } = d.start else { panic!("recovery") };
                let mut m = image(version_counter, UNIT, &public(), self.starts.len() as u32, reason, self.h.now_us);
                if let Some(report) = d.report {
                    m.unit_mut().set_update(report);
                }
                reason = loop {
                    if until(&self.node) {
                        return true;
                    }
                    if self.h.now_us > end {
                        return false;
                    }
                    self.h.now_us += 200;
                    let again = m.turn(&mut self.h);
                    while let Some(d) = self.h.sent.pop_front() {
                        for a in self.node.on_datagram(&d, self.h.now_us) {
                            let block = htp_hs::parse(&a).is_none() && a.len() > 300;
                            self.blocks += block as u32;
                            if self.change.as_ref().is_some_and(|c| block && c.0 == self.blocks) {
                                let (_, counter, image) = self.change.take().unwrap();
                                let measurement = boot_abi::sha256::digest(&image);
                                self.node.image = (counter, image, measurement);
                            }
                            if block && self.blocks == self.forget {
                                self.node.channel = None;
                                continue;
                            }
                            if !(block && (self.lose)(self.blocks)) {
                                self.h.arrived.push_back(a);
                            }
                        }
                    }
                    if let Some(reason) = again {
                        break reason;
                    }
                };
            }
        }
        fn told(&self) -> Vec<(UpdateState, u32)> {
            let mut t = self.node.updates.clone();
            t.dedup();
            t
        }
    }

    const fn slot(slot: u8, version_counter: u32, on_trial: bool) -> Start {
        Start::Slot { slot, version_counter, on_trial }
    }
    const OLD: Start = slot(0, 1, false);

    #[test]
    fn an_image_is_fetched_started_on_trial_and_kept() {
        for lose in [(|_| false) as fn(u32) -> bool, |n| n % 3 != 0] {
            let mut b = Bench { lose, ..Bench::new(2, bytes(2)) };
            assert!(b.run(5_000, |n| n.updates.last() == Some(&(Kept, 2))), "{:?}", b.told());
            assert_eq!(b.starts, [OLD, slot(1, 2, true)]);
            assert_eq!(b.told().iter().filter(|t| t.0 != Trial).copied().collect::<Vec<_>>(), [(Offered, 2), (Verifying, 2), (Kept, 2)]);
            assert!(b.blocks >= if lose(1) { 20 } else { 8 }, "{}", b.blocks);
            assert_eq!((b.flash().begun, b.flash().slots[1].to_vec()), (1, bytes(2)));
            assert_eq!(b.node.boots, [(1, Reason::PowerOn), (2, Reason::Commanded)]);
            // and it is what starts from now on
            b.starts.clear();
            b.run(10, |_| false);
            assert_eq!(b.starts, [slot(1, 2, false)]);
        }
    }

    #[test]
    fn a_new_image_that_fails_its_self_test_is_given_up() {
        let mut b = Bench::new(2, bytes(2));
        b.flash().self_test = false;
        assert!(b.run(5_000, |n| n.updates.last() == Some(&(ReturnedToPrevious, 2))), "{:?}", b.told());
        b.run(10, |_| false);
        assert_eq!(b.starts, [OLD, slot(1, 2, true), OLD]);
    }

    #[test]
    fn a_changed_image_arrives_whole_and_is_refused_at_the_start() {
        let mut image = bytes(2);
        *image.last_mut().unwrap() ^= 1;
        let mut b = Bench::new(2, image);
        assert!(b.run(5_000, |n| n.updates.last() == Some(&(RefusedSignature, 2))), "{:?}", b.told());
        assert_eq!(b.starts, [OLD, OLD]);
    }

    #[test]
    fn an_older_image_and_one_too_long_are_not_fetched() {
        let mut b = Bench::new(1, [bytes(1), vec![0]].concat());
        b.run(1_000, |_| false);
        assert_eq!((b.blocks, b.told(), b.starts.len()), (0, vec![], 1));
        // kept: 2. The unit says it runs 1, so that the store and not the unit is asked
        let mut b = Bench::new(1, bytes(1));
        let f = b.flash();
        f.copies.0[0] = store::next(&store::Read::Nothing, &Stored::first(2)).unwrap().bytes;
        put(&mut f.slots[0], 2);
        assert_eq!(b.flash().begin(1, 10).unwrap().state, RefusedVersion);
        b.run(1_000, |_| false);
        assert_eq!((b.blocks, b.starts.clone()), (0, vec![slot(0, 2, false)]));
    }

    #[test]
    fn bytes_that_are_not_the_offered_ones_are_not_staged() {
        let mut b = Bench::new(2, bytes(2));
        b.node.image.2[31] ^= 1;
        b.run(1_000, |_| false);
        assert_eq!(b.flash().slots[1].to_vec(), bytes(2), "all of it was written");
        assert_eq!((b.told(), b.starts.len()), (vec![(Offered, 2)], 1));
        b.run(10, |_| false);
        assert_eq!(b.starts, [OLD, OLD]);
    }

    #[test]
    fn a_fetch_that_fails_leaves_the_unit_as_it_was_and_a_new_offer_starts_a_new_one() {
        // nothing comes for a while: the tries run out, and the next offer begins again
        let mut b = Bench { lose: |n| (4..40).contains(&n), ..Bench::new(2, bytes(2)) };
        assert!(b.run(20_000, |n| n.updates.last() == Some(&(Kept, 2))), "{:?}", b.told());
        assert!(b.flash().begun > 1);
        // and a slot that cannot be written
        let mut b = Bench::new(2, bytes(2));
        b.flash().good_writes = 3;
        b.run(2_000, |_| false);
        assert_eq!((b.told(), b.starts.len()), (vec![(Offered, 2)], 1));
        assert!(b.flash().begun > 1);
    }

    #[test]
    fn a_fetch_goes_on_over_a_new_channel() {
        // the node forgets its channel at the third block, and the unit finds out by the silence
        let mut b = Bench { forget: 3, ..Bench::new(2, bytes(2)) };
        assert!(b.run(20_000, |n| n.updates.last() == Some(&(Kept, 2))), "{:?}", b.told());
        assert_eq!(b.node.calls, 3, "two channels in the first life, one in the second");
        assert_eq!(b.flash().begun, 1);
    }

    #[test]
    fn a_new_offer_takes_the_place_of_the_one_under_way() {
        // the same bytes under another counter are another image, and so are others under the same counter
        for (counter, image) in [(3, bytes(2)), (2, bytes(3))] {
            let mut b = Bench::new(2, bytes(2));
            b.change = Some((3, counter, image.clone()));
            b.run(1_000, |n| n.updates.last() == Some(&(Verifying, counter)));
            assert_eq!(b.node.updates.last(), Some(&(Verifying, counter)), "{:?}", b.told());
            assert_eq!((b.flash().begun, b.flash().slots[1].to_vec()), (2, image));
        }
    }

    #[test]
    fn a_board_without_slots_takes_no_offer() {
        let mut b = Bench::new(2, bytes(2));
        let (mut h, mut m) = (host(), firmware(UNIT, &public(), 1, Reason::PowerOn, 0));
        for _ in 0..5_000 {
            h.now_us += 200;
            assert_eq!(m.turn(&mut h), None);
            while let Some(d) = h.sent.pop_front() {
                h.arrived.extend(b.node.on_datagram(&d, h.now_us));
            }
        }
        assert!(m.unit().last_command().is_some() && b.node.updates.is_empty());
    }
}
