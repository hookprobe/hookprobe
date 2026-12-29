// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The checks, run without a fuzzer: every seed, a fixed number of mutations of every
//! seed, and random bytes. The generator is seeded with a constant, so a run is the
//! same every time and a failure can be repeated. `RF_FUZZ_ITERS` sets the number of
//! mutations per target (default 500 000 in a release build, 20 000 otherwise).
//!
//! This is not coverage-guided: it tries what the mutations below happen to make. The
//! libFuzzer targets in `tools/fuzz/heqk-rf` call the same checks with coverage
//! feedback.

mod support;

use rf_evidence::Provenance;
use radio_environment::{Baseline, Census, Change, Class, Config, Environment, Event as Counted, Key};
use rf_fuzz::{events, sensor_commands_under, COMMAND_BOOT, COMMAND_TABLES, SENSOR_KEYS, SENSOR_LIMITS, SENSOR_MEASUREMENT, TARGETS};
use sensor_unit::{Action, CommandRefusal};
use sensor_ingest::{Class as Refused, Op, OpSet, Refusal};
use rid_ingest::replay::STEPS;

const PROV: Provenance = Provenance { sensor_id: 1, rx_time_us: 1, time_uncertainty_us: 50 };

/// How far an input gets: 0 if the code under test refuses it at once, more the deeper
/// it reaches. Only for the figures the tests print, to show the mutations are not all
/// thrown out at the first length check.
fn depth(target: &str, b: &[u8]) -> u32 {
    match target {
        "rid_message" => remoteid_decoder::messages(b).flatten().count() as u32,
        "rid_framing" => {
            [remoteid_decoder::from_bt_service_data(b), remoteid_decoder::from_wifi_beacon_ies(b), rid_ingest::remote_id_from_nan_body(b)]
                .iter()
                .flatten()
                .count() as u32
                + rid_ingest::hci::le_reports(b).filter(|r| rid_ingest::remote_id_from_adv(r).is_some()).count() as u32
                + rid_ingest::escan::bss_from_escan_result(b).is_some_and(|bss| rid_ingest::remote_id_from_bss(&bss).is_some()) as u32
        }
        "rid_ingest" => {
            let mut ingest: rid_ingest::Ingest<8> = rid_ingest::Ingest::new(1, 50, 2_000_000);
            events(b)
                .map(|e| match e.entry {
                    0 => ingest.on_hci_event(e.bytes, e.now_us, |_| {}),
                    1 => ingest.on_escan_result(e.bytes, e.now_us, |_| {}),
                    2 => ingest.on_nan_action_frame(e.bytes, e.now_us, |_| {}),
                    _ => 0,
                } as u32)
                .sum()
        }
        "radio_environment" => events(b)
            .map(|e| match e.entry {
                0 => rid_ingest::hci::le_reports(e.bytes).filter(|r| Class::of_bluetooth(r.addr_type, &r.addr).is_some()).count() as u32,
                1 => rid_ingest::escan::bss_from_escan_result(e.bytes).is_some() as u32,
                _ => 0,
            })
            .sum(),
        "sensor_ingest" => sensor_verdicts(b, SENSOR_LIMITS[1]).iter().filter(|v| v.is_ok()).count() as u32,
        "sensor_command" => command_answers(b, 1).iter().filter(|a| a.is_ok()).count() as u32,
        "sensor_detect" => path_events(b, 0).len() as u32 + path_events(b, 1).len() as u32,
        "burst_list" => sorted_list(b, 0).0.len() as u32,
        "spectra" => {
            let run = rf_fuzz::spectra_under(b, 0, 0);
            run.bursts as u32 + run.spans
        }
        "correlate" => rf_fuzz::correlate_under(b, 0, false).formed.iter().sum(),
        "iq_samples" => rf_fuzz::iq_replay(b, 0).report.frames as u32,
        "emitter_area" => {
            let run = rf_fuzz::area_under(b, false, false);
            run.paired.0 + run.within
        }
        "update_store" => {
            let run = rf_fuzz::update_under(b);
            run.staged + run.kept + run.cut
        }
        "track_pair" => {
            let run = rf_fuzz::track_under(b);
            run.metres.is_some() as u32 + (run.verdict != track_check::Verdict::Unknown) as u32
        }
        "clock_life" => {
            let run = rf_fuzz::clock_under(b);
            run.taken + run.provisional + run.refused.iter().sum::<u32>()
        }
        "airtime" => {
            let run = rf_fuzz::airtime_under(b);
            run.counted + run.again + (run.above + run.no_longer) as u32
        }
        "airtime_meter" => {
            let run = rf_fuzz::meter_under(b);
            run.measured + run.on_frames.iter().sum::<u32>()
        }
        "node_restarts" => {
            let run = rf_fuzz::restart_under(b);
            run.taken + run.taken_of_it + run.lives
        }
        "station_peers" => {
            let run = rf_fuzz::peers_under(b);
            run.taken + run.enrolled + run.lives
        }
        "channel_occupancy" => {
            let run = rf_fuzz::channels_under(b);
            run.counted + run.by_reading + run.when_asked
        }
        "channel_change" => {
            let run = rf_fuzz::changes_under(b);
            run.used + run.occupied + run.quiet
        }
        "navigation_health" => {
            let run = rf_fuzz::navigation_under(b);
            run.reports + run.said.iter().sum::<u32>()
        }
        "channel_cut" => rf_fuzz::channel_cut_run(b).out as u32,
        "ship_samples" => rf_fuzz::ship_samples_run(b).tries as u32,
        "aircraft_samples" => rf_fuzz::aircraft_samples_run(b).tries as u32,
        "tracks_several" => {
            let run = rf_fuzz::several_under(b);
            run.reports + run.implausible
        }
        "two_nodes" => {
            let run = rf_fuzz::pair_under(b);
            run.taken[0] + run.taken[1] + run.proposals[0] + run.proposals[1]
        }
        "peer_clock" => {
            let run = rf_fuzz::link_under(b);
            run.measured + run.unusable + run.placed
        }
        "heard_by_both" => {
            let run = rf_fuzz::both_under(b);
            run.pairs + run.proposals + run.late + run.crowded_out
        }
        "node_exchange" => {
            let run = rf_fuzz::exchange_under(b);
            run.taken + run.set_aside + run.missing + run.repeated + run.early + run.restarts + run.lies
        }
        "band_lookup" => {
            let run = rf_fuzz::spans_under(b);
            run.contained + run.met + run.covered + run.clipped
        }
        "graph_ledger" => {
            let run = rf_fuzz::ledger_under(b);
            run.stored + run.seen + run.replaced + run.evicted + run.expired
        }
        "adsb_frame" => b.chunks(14).filter(|frame| adsb_decoder::read(frame).is_ok()).count() as u32,
        "ais_line" => b.split_inclusive(|c| *c == b'\n').filter(|l| ais_decoder::parse(l).is_ok_and(|l| matches!(ais_decoder::decode(&l), Ok(ais_decoder::Report::ClassA(_) | ais_decoder::Report::ClassB(_))))).count() as u32,
        "droneid_levels" => rf_fuzz::droneid_levels_run(b).rounds as u32,
        "droneid_samples" => rf_fuzz::droneid_samples_run(b).places,
        // with the CRC that belongs to the bytes, as the check tries them too
        _ => dji_droneid_decoder::decode(rf_fuzz::dji_summed(b).as_ref().map_or(b, |s| &s[..])).is_ok_and(|d| rf_evidence::from_dji_droneid(&d, PROV).is_some()) as u32,
    }
}

/// What the count of the scans reports for an input, at the starting values: the
/// baselines, the changes, and the census of every pass.
fn counted(input: &[u8]) -> (Vec<Baseline>, Vec<Change>, Vec<Census>) {
    let mut env = Environment::new(Config::default(), Key::new(11, 12), 1, 50).unwrap();
    let (mut baselines, mut changes, mut censuses, mut last) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for e in events(input) {
        match e.entry {
            0 => rid_ingest::hci::le_reports(e.bytes).for_each(|r| env.on_advertising_report(&r)),
            1 => {
                if let Some(bss) = rid_ingest::escan::bss_from_escan_result(e.bytes) {
                    env.on_bss(&bss)
                }
            }
            2 => env.discard(),
            _ => {
                env.close(last, e.now_us, |ev| match ev {
                    Counted::Baseline(b) => baselines.push(b),
                    Counted::Change(c) => changes.push(c),
                    Counted::Census(c) => censuses.push(c),
                });
                last = e.now_us;
            }
        }
    }
    (baselines, changes, censuses)
}

/// What a table of two sensors answers to each record of an input, with the conditions
/// and happenings of slot 0 at the end.
fn sensor_table(input: &[u8], limits: sensor_ingest::Limits) -> (Vec<Result<u64, Refusal>>, OpSet, OpSet) {
    let mut table: sensor_ingest::Ingest<2> = sensor_ingest::Ingest::new(limits).unwrap();
    table.enroll(0, SENSOR_KEYS[0], Some(SENSOR_MEASUREMENT), 0);
    table.enroll(1, SENSOR_KEYS[1], None, 0);
    let mut verdicts = Vec::new();
    for e in events(input) {
        match e.entry {
            0 | 1 => verdicts.push(match table.on_record(e.entry as usize, e.bytes, e.now_us) {
                sensor_ingest::Verdict::Accepted(a) => Ok(a.record.header.seq),
                sensor_ingest::Verdict::Refused(why) => Err(why),
            }),
            2 => table.on_auth_failure(e.bytes.first().map_or(0, |b| (*b & 3) as usize)),
            _ => table.tick(e.now_us, |_| {}),
        }
    }
    (verdicts, table.conditions(0), table.take_events(0))
}

/// What a unit answers to each datagram of an input, under one of the two tables.
fn command_answers(input: &[u8], tables: usize) -> Vec<Result<Action, CommandRefusal>> {
    let mut answers = Vec::new();
    sensor_commands_under(input, &COMMAND_TABLES[tables], &mut |a| answers.push(*a));
    answers
}

/// What the path from a sensor's records reports for an input, under one of the two set-ups.
fn path_events(input: &[u8], setup: usize) -> Vec<sensor_detect::Event> {
    let mut found = Vec::new();
    let cfg = rf_fuzz::detect_configs()[setup];
    if setup == 0 {
        rf_fuzz::sensor_events_under::<256>(input, &cfg, &mut |e| found.push(*e));
    } else {
        rf_fuzz::sensor_events_under::<4>(input, &cfg, &mut |e| found.push(*e));
    }
    found
}

fn sensor_verdicts(input: &[u8], limits: sensor_ingest::Limits) -> Vec<Result<u64, Refusal>> {
    sensor_table(input, limits).0
}

/// The usual constants of a 64-bit linear congruential generator.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
    fn at(&mut self, len: usize) -> usize {
        self.next(len as u64) as usize
    }
}

/// What the sorter and the detectors make of an input read as a list of bursts, under
/// one of the two set-ups: each group as (bursts, interval), then how many groups were
/// recognised as ExpressLRS and as a hopper of unknown protocol.
fn sorted_list(input: &[u8], setup: usize) -> (Vec<(u16, u32)>, u32, u32) {
    let mut list = [burst_sorter::Burst { t_us: 0, freq_hz: 0 }; rf_fuzz::LIST_BURSTS];
    let n = rf_fuzz::bursts_of(input, &mut list);
    let cfg = rf_fuzz::sorter_configs()[setup];
    let groups = burst_sorter::sort(&list[..n], &cfg).groups().iter().map(|g| (g.bursts, g.interval_us)).collect();
    let (mut elrs, mut unknown) = (0, 0);
    burst_sorter::classify_all(&list[..n], &cfg, &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| match c {
        hop_detector::Classification::ExpressLrs(_) => elrs += 1,
        hop_detector::Classification::UnknownHopper(_) => unknown += 1,
    });
    (groups, elrs, unknown)
}

/// The sorter's check costs some hundred times what a parser's does: it gets a
/// fiftieth of the inputs here. The fuzzer has no such limit.
fn iters_for(target: &str) -> u64 {
    match target {
        "burst_list" => iters() / 50,
        // some thousand frames of 64 bins, four times over
        "spectra" => iters() / 200,
        // up to 300 steps, four times over
        "correlate" => iters() / 20,
        // a recording through the pipeline five times
        "iq_samples" => iters() / 50,
        // every burst located four times over, at up to 24 cuts
        "emitter_area" => iters() / 50,
        // a unit's life twice over, with the store read several times a step
        "update_store" => iters() / 20,
        // every kept moment stamped twelve ways and every pair compared, at each step, twice
        "clock_life" => iters() / 50,
        // three slices counted a second way after every step, twice
        "airtime" => iters() / 50,
        // up to forty windows of forty spectra, twice
        "airtime_meter" => iters() / 50,
        // every edge held is compared with every one before, after every write, twice
        "graph_ledger" => iters() / 100,
        // the whole table several times for each of up to 64 spans, twice
        "band_lookup" => iters() / 20,
        // up to 256 steps of two nodes and the rounds after them, twice
        "node_exchange" => iters() / 20,
        // up to 64 windows, each against every one kept, twice
        "heard_by_both" => iters() / 50,
        // up to 128 steps, each placing four records, twice
        "peer_clock" => iters() / 10,
        // two whole nodes over up to 80 seconds of air, twice
        "two_nodes" => iters() / 200,
        // up to 128 steps of two nodes, with a store read at every start
        "node_restarts" => iters() / 50,
        // up to 128 steps of a node and three peers, with a store read at every start
        "station_peers" => iters() / 50,
        // up to 4096 samples read three times, and every sum made anew
        "aircraft_samples" => iters() / 50,
        // up to 4096 samples read three times, and every average made anew for five offsets
        "ship_samples" => iters() / 100,
        // up to 2000 samples cut three times, and four averages made anew for each
        "channel_cut" => iters() / 50,
        // the code of 1408 bits, decoded in up to eight rounds, twice
        "droneid_levels" => iters() / 500,
        // up to 12,000 samples with a burst made by the check, read three times
        "droneid_samples" => iters() / 1_000,
        _ => iters(),
    }
}

fn iters() -> u64 {
    let default = if cfg!(debug_assertions) { 20_000 } else { 500_000 };
    std::env::var("RF_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn seeds_of(target: &str) -> Vec<Vec<u8>> {
    support::seeds().into_iter().filter(|s| s.target == target).map(|s| s.bytes).collect()
}

/// The longest input the fuzz targets are run with.
const MAX_LEN: usize = 4096;
/// Values that sit on the edge of something: a length, a count, a sign.
const EDGES: [u8; 12] = [0, 1, 2, 8, 9, 10, 16, 23, 25, 0x7F, 0x80, 0xFF];

/// One change to `b`. `others` are inputs to take pieces from.
fn mutate(rng: &mut Lcg, b: &mut Vec<u8>, others: &[Vec<u8>]) {
    match rng.next(10) {
        0 if !b.is_empty() => {
            let i = rng.at(b.len());
            b[i] ^= 1 << rng.next(8);
        }
        1 if !b.is_empty() => {
            let i = rng.at(b.len());
            b[i] = rng.next(256) as u8;
        }
        2 if !b.is_empty() => {
            let i = rng.at(b.len());
            b[i] = EDGES[rng.at(EDGES.len())];
        }
        3 if !b.is_empty() => b.truncate(rng.at(b.len())),
        4 if !b.is_empty() => {
            let from = rng.at(b.len());
            let n = 1 + rng.at(core::cmp::min(32, b.len() - from));
            b.drain(from..from + n);
        }
        5 => {
            let at = rng.at(b.len() + 1);
            for _ in 0..1 + rng.next(8) {
                b.insert(at, rng.next(256) as u8);
            }
        }
        6 if !b.is_empty() => {
            // a piece of it once more, somewhere else: a repeated message, element or event
            let from = rng.at(b.len());
            let n = 1 + rng.at(core::cmp::min(64, b.len() - from));
            let piece = b[from..from + n].to_vec();
            let at = rng.at(b.len() + 1);
            b.splice(at..at, piece);
        }
        7 if !others.is_empty() => {
            // the start of this one and the end of another
            let other = &others[rng.at(others.len())];
            b.truncate(rng.at(b.len() + 1));
            b.extend_from_slice(&other[rng.at(other.len() + 1)..]);
        }
        8 if b.len() >= 2 => {
            // a 16-bit field at its extremes
            let i = rng.at(b.len() - 1);
            let v: u16 = [0, 1, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0xFFFF][rng.at(7)];
            b[i..i + 2].copy_from_slice(&v.to_le_bytes());
        }
        _ => {
            let fill = EDGES[rng.at(EDGES.len())];
            if !b.is_empty() {
                let from = rng.at(b.len());
                let n = 1 + rng.at(core::cmp::min(16, b.len() - from));
                b[from..from + n].fill(fill);
            }
        }
    }
    b.truncate(MAX_LEN);
}

#[test]
fn there_is_a_seed_corpus_for_every_target_and_it_is_what_it_says() {
    let seeds = support::seeds();
    for (target, _) in TARGETS {
        let mine: Vec<_> = seeds.iter().filter(|s| s.target == target).collect();
        assert!(mine.len() >= 5, "{target}: {} seeds", mine.len());
        for (i, s) in mine.iter().enumerate() {
            assert!(!s.bytes.is_empty() && s.bytes.len() <= MAX_LEN, "{target}/{}", s.name);
            assert!(s.name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'), "a file name: {}", s.name);
            assert!(mine[..i].iter().all(|o| o.name != s.name && o.bytes != s.bytes), "{target}/{} twice", s.name);
        }
    }
    assert_eq!(seeds.iter().filter(|s| !TARGETS.iter().any(|(t, _)| *t == s.target)).count(), 0);

    // the replay seed is the replay: the same events, in order, at the same times
    let replay = &seeds.iter().find(|s| s.target == "rid_ingest" && s.name == "replay").unwrap().bytes;
    let read: Vec<_> = events(replay).collect();
    assert_eq!(read.len(), STEPS.len());
    for (e, s) in read.iter().zip(STEPS.iter()) {
        assert_eq!((e.entry, e.now_us, e.bytes), (support::entry_of(s.source), s.t_us, s.bytes), "{}", s.what);
    }

    // message seeds decode, and the kinds of message the replay sends are all among them
    let mut kinds = [false; 6];
    for s in seeds.iter().filter(|s| s.target == "rid_message") {
        let n = remoteid_decoder::messages(&s.bytes).flatten().count();
        assert!(n >= 1, "{} decodes to nothing", s.name);
        for m in remoteid_decoder::messages(&s.bytes).flatten() {
            kinds[match m {
                remoteid_decoder::Message::BasicId(_) => 0,
                remoteid_decoder::Message::Location(_) => 1,
                remoteid_decoder::Message::Auth(_) => 2,
                remoteid_decoder::Message::SelfId(_) => 3,
                remoteid_decoder::Message::System(_) => 4,
                remoteid_decoder::Message::OperatorId(_) => 5,
                // a pack inside a pack is not opened, and no seed holds one
                remoteid_decoder::Message::MessagePack => panic!("{}: a pack inside a pack", s.name),
            }] = true;
        }
    }
    assert_eq!(kinds, [true; 6], "every kind of message is among the seeds");
    // the pack of every kind is what it says: seven messages, and its two pages make a whole set
    let pack = support::pack_of_every_kind();
    assert_eq!(remoteid_decoder::pack_messages(&pack).unwrap().flatten().count(), 7);
    let mut set = remoteid_decoder::AuthAssembler::new();
    for m in remoteid_decoder::messages(&pack).flatten() {
        if let remoteid_decoder::Message::Auth(page) = m {
            set.push(&page).unwrap();
        }
    }
    assert_eq!(set.data().map(|d| d.len()), Some(30));
    let ev = rf_evidence::from_remote_id_payload(&pack, PROV).unwrap();
    assert_eq!(ev.aircraft_id.unwrap().as_bytes(), b"HP-SEED-EVERY");
    assert_eq!(ev.operator_id.unwrap().as_bytes(), b"HP-SEED-OPER");
    assert!(ev.drone_position.is_some() && ev.operator_position.is_some());
    // the packs with more than one value of a kind: the first is the record's, and every
    // other value is counted, where one that comes again unchanged is not
    let [two_of_each, again_between] = support::packs_with_values_beside();
    let (ev, beside) = rf_evidence::from_remote_id_payload_counted(&two_of_each, PROV).unwrap();
    assert_eq!((ev.aircraft_id.unwrap().as_bytes(), ev.operator_id.unwrap().as_bytes()), (&b"HP-SEED-FIRST"[..], &b"HP-SEED-OPER"[..]));
    assert_eq!(beside, rf_evidence::Unreported { aircraft_ids: 1, drone_positions: 1, operator_positions: 1, operator_ids: 1 });
    let (_, beside) = rf_evidence::from_remote_id_payload_counted(&again_between, PROV).unwrap();
    assert_eq!(beside, rf_evidence::Unreported { aircraft_ids: 0, drone_positions: 2, operator_positions: 0, operator_ids: 0 });
    assert_eq!(rf_evidence::from_remote_id_payload_counted(&pack, PROV).unwrap().1.total(), 0);
    // and it reaches the ingest path whole, through a legacy report
    let twice = &seeds.iter().find(|s| s.target == "rid_ingest" && s.name == "every-kind-twice").unwrap().bytes;
    let mut ingest: rid_ingest::Ingest<4> = rid_ingest::Ingest::new(1, 50, 2_000_000);
    let mut tracks = Vec::new();
    for e in events(twice) {
        ingest.on_hci_event(e.bytes, e.now_us, |t| tracks.push(*t));
    }
    assert_eq!(tracks.len(), 2);
    assert_eq!((tracks[1].frames, tracks[1].auth.map(|a| a.complete)), (2, Some(true)));
    assert_eq!(tracks[1].evidence.aircraft_id.unwrap().as_bytes(), b"HP-SEED-EVERY");

    // signature pages before the identifier: (name, sets that joined their sender's first
    // track, whole ones among them, most senders waiting at once)
    let early: Vec<_> = seeds
        .iter()
        .filter(|s| s.target == "rid_ingest" && s.name.starts_with("pages-"))
        .map(|s| {
            let run = rf_fuzz::early_pages_under::<8>(&s.bytes);
            (s.name.as_str(), run.joined, run.joined_whole, run.most_waiting)
        })
        .collect();
    assert_eq!(
        early,
        [
            ("pages-before-the-identifier", 1, 1, 1),
            ("pages-of-two-senders-mixed", 2, 0, 2),
            ("pages-of-five-senders", 4, 0, 4),
            ("pages-that-waited-as-long-as-they-may", 1, 0, 1),
            ("pages-that-waited-too-long", 0, 0, 1),
        ]
    );

    // each transport is among the reader seeds with a payload in it
    let framing: Vec<_> = seeds.iter().filter(|s| s.target == "rid_framing").collect();
    assert!(framing.iter().any(|s| remoteid_decoder::from_bt_service_data(&s.bytes).is_some()));
    assert!(framing.iter().any(|s| remoteid_decoder::from_wifi_beacon_ies(&s.bytes).is_some()));
    assert!(framing.iter().any(|s| rid_ingest::remote_id_from_nan_body(&s.bytes).is_some()));
    assert!(framing.iter().any(|s| rid_ingest::hci::le_reports(&s.bytes).any(|r| !r.is_complete())), "a fragment");

    // the DJI seeds are frames, and the first is one a record is made from
    for s in seeds.iter().filter(|s| s.target == "dji_droneid") {
        let d = dji_droneid_decoder::decode(&s.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", s.name));
        // all pass the plausibility gate but the one that is off the globe by one unit, and
        // the ones whose check word is not theirs or that have none and no serial number
        let refused = ["frame-past-the-pole", "frame-with-a-bit-changed", "frame-without-serial-or-check-word"].contains(&s.name.as_str());
        assert_eq!(d.is_plausible(), !refused, "{}", s.name);
        assert_eq!((d.frame_len, d.msg_type, d.sequence_number, d.yaw_cdeg()), (88, 16, 417, -4_500));
    }
    let frame = &seeds.iter().find(|s| s.target == "dji_droneid" && s.name == "frame").unwrap().bytes;
    let d = dji_droneid_decoder::decode(frame).unwrap();
    assert_eq!(d.serial_bytes(), b"HPSEEDDJI0000001");
    assert_eq!((d.uuid_bytes(), d.crc_holds, d.height_raw, d.altitude_raw), (&b"HP-SEED0"[..], Some(true), 120, 310));
    let (lat, lon) = d.drone_position_e7().unwrap();
    assert!((lat - 444_268_000).abs() < 100 && (lon - 261_025_000).abs() < 100, "{lat} {lon}");
    assert!(d.operator_position_e7().is_some() && d.home_position_e7().is_some());
}

#[test]
fn the_seeds_for_the_count_hold_the_scenes_they_are_named_for() {
    let seeds = support::seeds();
    let of = |name: &str| counted(&seeds.iter().find(|s| s.target == "radio_environment" && s.name == name).unwrap().bytes);
    let seen = |c: &Census| c.seen.map(|n| n.addresses);

    // the builders give what the readers read
    let event = support::adv_event(&[(1, support::sender(support::STATIC, 7)), (0, support::sender(0, 8))]);
    let reports: Vec<_> = rid_ingest::hci::le_reports(&event).map(|r| (r.addr_type, r.addr, r.data.len())).collect();
    assert_eq!(reports, [(1, support::sender(support::STATIC, 7), 0), (0, support::sender(0, 8), 0)]);
    let scan = support::scan_result(3, 0xD024);
    let bss = rid_ingest::escan::bss_from_escan_result(&scan).unwrap();
    assert_eq!((bss.bssid, bss.chanspec), ([0x02, 0x00, 0x5E, 0xED, 0x00, 3], 0xD024));

    let (baselines, changes, censuses) = of("steady");
    assert_eq!((baselines.len(), changes.len(), censuses.len()), (7, 0, 4));
    assert!(censuses.iter().all(|c| seen(c) == [3, 6, 0, 0, 1, 1, 0] && c.window_us == 400_300), "{:?}", seen(&censuses[0]));

    let (_, changes, censuses) = of("arrivals");
    assert_eq!(censuses.len(), 5);
    assert_eq!(changes.iter().map(|c| (c.class, c.before, c.now, c.appeared, c.vanished)).collect::<Vec<_>>(), [(Class::BtPublic, 3, 10, Some(7), Some(0))]);
    let (_, changes, _) = of("departures");
    assert_eq!(changes.iter().map(|c| (c.class, c.before, c.now, c.appeared, c.vanished)).collect::<Vec<_>>(), [(Class::BtStatic, 10, 2, Some(0), Some(8))]);
    let (_, changes, _) = of("as-many-others");
    assert_eq!(changes.iter().map(|c| (c.class, c.before, c.now, c.appeared, c.vanished)).collect::<Vec<_>>(), [(Class::BtStatic, 6, 6, Some(6), Some(6))]);
    let (baselines, changes, _) = of("rotating");
    // eight and then twenty, give or take the ones that share a place
    let level = baselines[Class::BtResolvable.index()].count.addresses;
    assert!((7..=8).contains(&level), "{level}");
    assert_eq!(changes.iter().map(|c| (c.class, c.before, c.appeared, c.vanished)).collect::<Vec<_>>(), [(Class::BtResolvable, level, None, None)]);
    assert!((18..=20).contains(&changes[0].now), "{}", changes[0].now);

    // the smaller scenes are under the starting thresholds; the census shows them
    let (_, changes, censuses) = of("networks");
    assert!(changes.is_empty());
    assert_eq!(censuses.iter().map(seen).collect::<Vec<_>>(), [[0, 0, 0, 0, 2, 0, 0], [0, 0, 0, 0, 2, 0, 0], [0, 0, 0, 0, 2, 2, 0], [0, 0, 0, 0, 2, 2, 0]]);
    let (_, changes, censuses) = of("given-up");
    assert!(changes.is_empty());
    assert_eq!(censuses.iter().map(|c| (seen(c)[0], c.reports)).collect::<Vec<_>>(), [(5, 5); 3], "the pass given up left nothing");
    let (_, _, censuses) = of("nothing-to-count");
    assert!(censuses.iter().all(|c| (c.reports, c.uncounted) == (7, 3) && seen(c) == [1, 1, 0, 1, 0, 0, 1]), "{:?}", censuses[0]);
    let (_, _, censuses) = of("replay");
    assert_eq!(censuses.len(), 2);
    assert!(censuses[0].reports >= 9 && censuses[0].seen[Class::Wifi2G4.index()].addresses + censuses[0].seen[Class::Wifi5G.index()].addresses == 2, "{:?}", censuses[0]);
    assert_eq!(seen(&censuses[0]), seen(&censuses[1]));
    let (_, _, censuses) = of("clock-back");
    assert_eq!(censuses.iter().map(|c| c.window_us).collect::<Vec<_>>(), [400_100, 0]);
}

#[test]
fn the_seeds_for_the_sensor_table_hold_the_scenes_they_are_named_for() {
    let seeds = support::seeds();
    let of = |name: &str| sensor_table(&seeds.iter().find(|s| s.target == "sensor_ingest" && s.name == name).unwrap().bytes, SENSOR_LIMITS[0]);
    let classes = |v: &[Result<u64, Refusal>]| v.iter().map(|r| r.map_err(|why| why.class()).map(|_| ())).collect::<Vec<_>>();

    // one record of every kind, all taken, nothing to show for it
    let (verdicts, conditions, happened) = of("session");
    assert_eq!(verdicts, (0..7).map(Ok).collect::<Vec<_>>());
    assert_eq!((conditions, happened), (OpSet::EMPTY, OpSet::EMPTY));
    // and the message it carries is the pack of every kind, whole
    let session = support::SensorUnit::new(0).session();
    let sensor_ingest::Body::Observation(o) = sensor_ingest::decode(&session[5]).unwrap().body else { panic!() };
    let sensor_ingest::Detail::Message { bytes, .. } = o.detail else { panic!() };
    assert!(o.identifying() && bytes == support::pack_of_every_kind());

    let (verdicts, _, happened) = of("replayed");
    assert_eq!(classes(&verdicts), [[Ok(()); 7], [Err(Refused::Replay); 7]].concat());
    assert_eq!(happened, OpSet::of(Op::TelemetryRefused));

    let (verdicts, _, happened) = of("restart");
    assert_eq!(classes(&verdicts[7..]), [Ok(()), Ok(()), Err(Refused::Replay), Err(Refused::Replay), Err(Refused::Replay)]);
    assert_eq!(verdicts[9], Err(Refusal::OldBoot { boot: 1 }));
    assert_eq!(happened, OpSet::of(Op::Restarted).with(Op::TelemetryRefused));

    let (verdicts, ..) = of("two-sensors");
    assert_eq!(verdicts.iter().filter(|v| v.is_ok()).count(), 10);
    assert_eq!(verdicts[10], Err(Refusal::WrongSensor { named: SENSOR_KEYS[1] }));

    let (verdicts, ..) = of("out-of-order");
    assert_eq!(verdicts.len(), 70);
    assert_eq!((verdicts[68], verdicts[69]), (Ok(59), Err(Refusal::TooOld)));

    let (verdicts, ..) = of("flood");
    assert_eq!(classes(&verdicts), [vec![Ok(()); 20], vec![Err(Refused::Quota); 40]].concat());

    // the silence ends with the next heartbeat; one failed datagram named this slot, one a slot with no sensor
    let (verdicts, conditions, happened) = of("silence");
    assert_eq!(verdicts, [Ok(0), Ok(1)]);
    assert_eq!((conditions, happened), (OpSet::EMPTY, OpSet::of(Op::TelemetryRefused)));
    let bytes = &seeds.iter().find(|s| s.target == "sensor_ingest" && s.name == "silence").unwrap().bytes;
    let until_quiet: Vec<u8> = events(bytes).take(2).flat_map(|e| support::event(e.entry | 0x04, (e.now_us / 100_000) as u16, e.bytes)).collect();
    assert_eq!(sensor_table(&until_quiet, SENSOR_LIMITS[0]).1, OpSet::of(Op::Silent));

    let (verdicts, conditions, happened) = of("conditions");
    assert!(verdicts.iter().all(|v| v.is_ok()));
    assert_eq!(conditions, OpSet::of(Op::MeasurementDiffers).with(Op::ClockUnsynchronised).with(Op::Tamper));
    assert_eq!(happened, OpSet::of(Op::RecordsDropped));

    let (verdicts, ..) = of("later-minor");
    assert_eq!(verdicts, [Ok(0), Ok(1)]);

    // three lists taken, the second exactly at this table's limit; then four no reader
    // takes, each for its own reason, and one a burst over the limit
    let (verdicts, conditions, happened) = of("lists");
    let length = Err(Refusal::Malformed(sensor_ingest::Field::Length));
    let content = Err(Refusal::Malformed(sensor_ingest::Field::Observation));
    assert_eq!(verdicts, [Ok(0), Ok(1), Ok(2), length, length, content, content, Err(Refusal::TooLarge { len: 336 })]);
    // (the list has no condition for a record that cannot be read; one over the size limit is a record dropped)
    assert_eq!((conditions, happened), (OpSet::EMPTY, OpSet::of(Op::RecordsDropped)));
    // the table with the layout's own limit takes the long one
    let bytes = &seeds.iter().find(|s| s.target == "sensor_ingest" && s.name == "lists").unwrap().bytes;
    assert_eq!(sensor_verdicts(bytes, SENSOR_LIMITS[1])[7], Ok(7));

    // a reading of a band's noise floor is taken; one from none of its window or from
    // more than all of it, one with a reserved byte set and one of another length are not
    let (verdicts, conditions, happened) = of("floor");
    let reserved = Err(Refusal::Malformed(sensor_ingest::Field::Reserved));
    assert_eq!(verdicts, [Ok(0), content, content, reserved, length, length, Ok(6)]);
    // The table raises nothing for a floor, whatever it reads: whether reception is
    // degraded is a matter of a range and a time the table does not have.
    assert_eq!((conditions, happened), (OpSet::EMPTY, OpSet::EMPTY));

    // a span that stays on air is taken, measured or not; one the layout cannot hold is not
    let (verdicts, conditions, happened) = of("span");
    assert_eq!(verdicts, [Ok(0), content, reserved, content, length, length, Ok(6)]);
    assert_eq!((conditions, happened), (OpSet::EMPTY, OpSet::EMPTY));
}

#[test]
fn the_seed_with_spans_fires_both_rules_for_what_stays_on_air() {
    use sensor_detect::Event;
    let seeds = support::seeds();
    let bytes = &seeds.iter().find(|s| s.target == "sensor_detect" && s.name == "stays-on-air").unwrap().bytes;
    for setup in 0..2 {
        let events = path_events(bytes, setup);
        let ms = |us: u64| us / 1_000;
        let spans: Vec<_> = events.iter().filter_map(|e| if let Event::Span(s) = e { Some((ms(s.stamp.mono_us), s.span.centre_hz / 1_000_000, s.span.windows, s.followed)) } else { None }).collect();
        // every span is passed on but the one of a window long passed
        assert_eq!(spans.len(), 12);
        assert_eq!(spans[..4], [(0, 5_801, 1, true), (400, 5_801, 2, true), (400, 5_820, 1, true), (800, 5_801, 3, true)]);
        // the carrier's seventh window never came: its eighth is the first of a new row
        assert_eq!(spans[11], (2_800, 5_801, 1, true));
        let steady: Vec<_> = events
            .iter()
            .filter_map(|e| if let Event::Steady(s) = e { Some((ms(s.stamp.mono_us), s.detection.found.steady_windows, s.detection.found.first_seen_us, s.detection.found.centre_hz)) } else { None })
            .collect();
        assert_eq!(steady, [(1_200, 3, 0, 5_801_000_000), (1_600, 4, 0, 5_801_000_000), (2_000, 5, 0, 5_801_000_000)]);
        let periodic: Vec<_> = events
            .iter()
            .filter_map(|e| if let Event::Periodic(p) = e { Some((ms(p.stamp.mono_us), p.detection.found.periodic_windows, p.detection.found.period_us, p.detection.found.first_seen_us)) } else { None })
            .collect();
        assert_eq!(periodic, [(1_600, 3, 800, 400_000), (2_000, 4, 800, 400_000)]);
        // a rule comes straight after the span it fired on
        for (at, e) in events.iter().enumerate() {
            if matches!(e, Event::Steady(_) | Event::Periodic(_)) {
                assert!(matches!(events[at - 1], Event::Span(_)));
            }
        }
    }
}

#[test]
fn the_seed_with_a_noise_floor_says_reception_is_degraded_and_restored_once_each() {
    use sensor_detect::reception::{Change, Side};
    let seeds = support::seeds();
    let bytes = &seeds.iter().find(|s| s.target == "sensor_detect" && s.name == "floor").unwrap().bytes;
    let floors: Vec<_> = path_events(bytes, 0).iter().filter_map(|e| if let sensor_detect::Event::Floor(f) = e { Some((f.stamp.mono_us / 1_000, f.floor_cdb, f.covered_pm)) } else { None }).collect();
    // every reading the table took is passed on, the thin one, the other band's and the late one too
    assert_eq!(floors.len(), 13);
    assert_eq!(floors[6..8], [(600, -10_400, 100), (600, -8_000, 1_000)]);
    assert_eq!(floors[12], (300, -8_000, 1_000));

    let changes = |setup: usize| {
        let mut out = Vec::new();
        let cfg = rf_fuzz::detect_configs()[setup];
        rf_fuzz::reception_under::<256>(bytes, &cfg, setup, &mut |c| out.push(*c));
        out
    };
    // Outside from 0.2 s; longer than 300 ms with the reading from 0.5 s. The thin
    // reading and the other band's change nothing. Inside from 0.7 s; longer than
    // 300 ms with the reading from 1.0 s. The late reading is not used.
    let usual = changes(0);
    let [Change::Degraded(d), Change::Restored(r)] = usual[..] else { panic!("{usual:?}") };
    assert_eq!((d.side, d.since.mono_us, d.at.mono_us, d.floor_cdb), (Side::Above, 200_000, 500_000, -8_000));
    assert_eq!((r.since.mono_us, r.at.mono_us, r.lasted_us), (700_000, 1_000_000, Some(500_000)));
    assert_eq!(d.since.wall_us, Some(1_800_000_000_000_000 + 200_000));

    // With a range of one value and no time to wait, the first reading is outside, 4 dB
    // under it, and says so at once; no reading sure to within 2 dB can be shown inside
    // a range of one value, so nothing is restored.
    let wide = changes(1);
    let [Change::Degraded(d)] = wide[..] else { panic!("{wide:?}") };
    assert_eq!((d.side, d.since.mono_us, d.at.mono_us), (Side::Below, 0, 0));
}

#[test]
fn the_seeds_for_the_path_from_records_hold_the_scenes_they_are_named_for() {
    use sensor_detect::{Event as Found, UNBOUNDED};
    let seeds = support::seeds();
    let of = |name: &str, setup: usize| path_events(&seeds.iter().find(|s| s.target == "sensor_detect" && s.name == name).unwrap().bytes, setup);
    // (bursts, firings) of each window, in order
    let windows = |events: &[Found]| events.iter().filter_map(|e| if let Found::Window(w) = e { Some((w.bursts, w.detections)) } else { None }).collect::<Vec<_>>();
    let firings = |events: &[Found]| events.iter().filter_map(|e| if let Found::Detection(f) = e { Some(*f) } else { None }).collect::<Vec<_>>();

    // twenty packets in one window: the rule fires once, with the link's own interval
    let link = of("link", 0);
    assert_eq!(windows(&link), [(20, 1)]);
    let f = firings(&link)[0];
    assert_eq!((f.detection.group.interval_us, f.detection.window.start_us, f.stamp.mono_us), (4_000, 400_000, 400_000));
    assert_eq!(f.stamp.uncertainty_us, 4_000 + 64, "the record's own bound and one frame");
    // in windows of 50 ms and at most four bursts no rule can fire: thirteen packets in
    // the first stretch of the grid, seven in the second
    assert_eq!(windows(&of("link", 1)), [(4, 0), (4, 0), (4, 0), (1, 0), (4, 0), (3, 0)]);

    // the order of arrival inside a window changes nothing
    let said = |events: &[Found]| firings(events).iter().map(|f| (f.detection.group, f.detection.evidence, f.stamp)).collect::<Vec<_>>();
    assert_eq!(said(&of("swapped", 0)), said(&link));

    // The same twenty packets in three records, one of them late: the same firing, said
    // of the same moment with the same bound, and no record is counted as missing.
    let lists = of("lists", 0);
    assert_eq!(windows(&lists), [(20, 1)]);
    assert_eq!(said(&lists), said(&link));
    let whole = |events: &[Found]| events.iter().all(|e| !matches!(e, Found::Window(w) if w.gaps.any()));
    assert!(whole(&lists) && whole(&link));
    // A list is not held to one window. Its bursts at 0.390, 0.395 and 0.405 s fall
    // either side of a window's end, the one at 0.805 s in the window after, the one
    // at 1.29 s in the one after that. Of the second list, the bursts at 0.700 and
    // 0.795 s are for a window that has ended.
    let over = of("list-over-windows", 0);
    assert_eq!(windows(&over), [(2, 0), (1, 0), (1, 0), (2, 0)]);
    let starts: Vec<_> = over.iter().filter_map(|e| if let Found::Window(w) = e { Some(w.window.start_us) } else { None }).collect();
    assert_eq!(starts, [0, 400_000, 800_000, 1_200_000]);

    // ten packets either side of a window's end, too few for the rule; of the three
    // stragglers one is late for the first window and one for a stretch that never opened
    let late = of("late", 0);
    assert_eq!(windows(&late), [(10, 0), (10, 0), (1, 0)]);

    // Records that did not arrive. The first window is three bursts short and says
    // so. The second window is whole, but before it ended the unit said it had dropped
    // nine observations made between the last one it sent before its heartbeat at 0.6 s
    // and its heartbeat at 1.0 s. The third began after that stretch.
    let thinned = of("thinned", 0);
    let gaps = |events: &[Found]| events.iter().filter_map(|e| if let Found::Window(w) = e { Some((w.bursts, w.gaps.records_missing, w.gaps.unit_dropped)) } else { None }).collect::<Vec<_>>();
    assert_eq!(gaps(&thinned), [(17, 3, false), (20, 0, true), (1, 0, false)]);
    let reports: Vec<_> = thinned.iter().filter_map(|e| if let Found::Dropped(d) = e { Some((d.from_us, d.until_us, d.observations)) } else { None }).collect();
    // (the stretch starts at that record's own time; its burst began half a millisecond in)
    assert_eq!(reports, [(475_500, 1_000_000, 9)]);
    assert_eq!(windows(&thinned), [(17, 1), (20, 1), (1, 0)], "the rule fires on the thinned list too");
    assert!(firings(&thinned).iter().all(|f| f.gaps.any()));

    // each boot has its window, and the second starts again near zero
    let restart = of("restart", 0);
    assert_eq!(windows(&restart), [(20, 1), (20, 1)]);
    assert_eq!(firings(&restart).iter().map(|f| (f.boot, f.detection.window.start_us)).collect::<Vec<_>>(), [(1, 60_000_000), (2, 0)]);

    // one record with a clock gives its window a time; the window after it has none
    let unset = firings(&of("no-clock", 0));
    assert_eq!(unset.len(), 2);
    assert_eq!((unset[0].stamp.wall_us, unset[0].stamp.uncertainty_us), (Some(1_800_000_000_400_000), 4_000 + 9 + 64), "carried 80 ms");
    assert_eq!((unset[1].stamp.wall_us, unset[1].stamp.uncertainty_us), (None, UNBOUNDED));
    assert_eq!(unset[1].detection.evidence.provenance.time_uncertainty_us, u32::MAX);

    // two broadcasts decoded, one message alone, and the aggregate; the rest is counted, not reported
    for setup in [0, 1] {
        let found = of("broadcasts", setup);
        let sources: Vec<_> = found.iter().filter_map(|e| if let Found::Broadcast(b) = e { Some(b.evidence) } else { None }).collect();
        assert_eq!(sources.iter().map(|e| e.source).collect::<Vec<_>>(), [rf_evidence::Source::RemoteId, rf_evidence::Source::DjiDroneId, rf_evidence::Source::RemoteId]);
        assert_eq!(sources.iter().map(|e| e.contains_personal_data()).collect::<Vec<_>>(), [setup == 1; 3]);
        assert!(sources[0].drone_position.is_some() && sources[1].drone_position.is_some());
        assert_eq!(found.iter().filter(|e| matches!(e, Found::Band(_))).count(), 1);
        assert_eq!(found.len(), 4);
    }

    // at the end of the clock's range every burst is still in a window
    let end = of("end-of-range", 0);
    assert_eq!(windows(&end).iter().map(|w| w.0 as u32).sum::<u32>(), 6);
}

#[test]
fn every_seed_passes_every_check() {
    // its own check, and the others too: any bytes are an input to any of them
    for (k, s) in support::seeds().iter().enumerate() {
        for (target, check) in TARGETS {
            // these two put a whole burst together for each input: every tenth of the others'
            if !target.starts_with("droneid_") || s.target == target || k % 10 == 0 {
                check(&s.bytes);
            }
        }
    }
}

#[test]
fn mutations_of_every_seed_pass_their_check() {
    for (k, (target, check)) in TARGETS.iter().enumerate() {
        let n = iters_for(target);
        let seeds = seeds_of(target);
        let mut rng = Lcg(2026 + k as u64);
        let (mut longest, mut reached) = (0, 0u64);
        for i in 0..n {
            let mut b = seeds[(i % seeds.len() as u64) as usize].clone();
            for _ in 0..1 + rng.next(6) {
                mutate(&mut rng, &mut b, &seeds);
            }
            longest = longest.max(b.len());
            reached += (depth(target, &b) > 0) as u64;
            check(&b);
        }
        println!("{target}: {n} mutations of {} seeds, longest {longest} bytes; {reached} still gave a result", seeds.len());
        // most mutations break the input; enough must still get through to test what lies behind
        assert!(reached * 20 >= n, "{target}: only {reached} of {n} mutations got past the first refusal");
    }
}

#[test]
fn mutations_that_pile_up_pass_their_check() {
    // each input is a change to the one before, so it drifts far from every seed
    for (k, (target, check)) in TARGETS.iter().enumerate() {
        let n = iters_for(target);
        let seeds = seeds_of(target);
        let mut rng = Lcg(77 + k as u64);
        let mut b = seeds[0].clone();
        for i in 0..n {
            if i % 500 == 0 || b.is_empty() {
                b = seeds[rng.at(seeds.len())].clone();
            }
            mutate(&mut rng, &mut b, &seeds);
            check(&b);
        }
    }
}

#[test]
fn random_bytes_pass_every_check() {
    let mut rng = Lcg(9);
    let mut buf = [0u8; 512];
    for i in 0..iters() / 2 {
        let len = rng.at(buf.len() + 1);
        for b in buf[..len].iter_mut() {
            *b = rng.next(256) as u8;
        }
        for (target, check) in TARGETS {
            if i % (iters() / iters_for(target).max(1)).max(1) == 0 {
                check(&buf[..len]);
            }
        }
    }
    for (_, check) in TARGETS {
        check(&[]);
        for len in 0..=MAX_LEN.min(600) {
            check(&vec![0u8; len]);
            check(&vec![0xFFu8; len]);
        }
    }
}

#[test]
fn bytes_are_read_as_events_the_same_way_every_time() {
    // kind, step and length as documented; a length past the end takes what is left
    let mut input = support::event(1, 10_000, b"abc"); // a scan result at 1 s
    input.extend(support::event(0x04 | 2, 2, b"")); // a NAN frame 200 ms later
    input.extend(support::event(0x08, 5_000, b"xy")); // an HCI event, the clock 0.5 s back
    input.extend(support::event(0x10 | 3, 7, b"")); // nothing fed, the clock near its end
    input.extend([0, 0xFF, 0xFF, 0xFF, 0xFF, 9, 9]); // 6.5 s on, which the clock has no room for; declares 65 535 bytes, has two
    input.extend([1, 2, 3, 4]); // too short to be an event
    let read: Vec<_> = events(&input).map(|e| (e.entry, e.now_us, e.bytes.to_vec())).collect();
    assert_eq!(
        read,
        vec![
            (1, 1_000_000, b"abc".to_vec()),
            (2, 1_200_000, vec![]),
            (0, 700_000, b"xy".to_vec()),
            (3, u64::MAX - 700, vec![]),
            (0, u64::MAX, vec![9, 9, 1, 2, 3, 4]),
        ]
    );
    assert_eq!(events(&[]).count(), 0);
    assert_eq!(events(&[0; 4]).count(), 0);
}

#[test]
fn the_seeds_for_the_units_commands_hold_the_scenes_they_are_named_for() {
    use sensor_command::Refusal as Unreadable;
    use sensor_ingest::TimeSource;
    let seeds = support::seeds();
    let of = |name: &str| command_answers(&seeds.iter().find(|s| s.target == "sensor_command" && s.name == name).unwrap().bytes, 0);
    let taken = |answers: &[Result<Action, CommandRefusal>]| answers.iter().filter(|a| a.is_ok()).count();

    // one of every kind but the restart, each taken; the time answers the heartbeat 1 ms after it left
    let session = of("session");
    let Ok(Action::SetTime(fix)) = session[0] else { panic!("{:?}", session[0]) };
    assert_eq!((fix.round_trip_us, fix.wall_us, fix.uncertainty_us, fix.source), (1_000, support::NOON + 500, 20_000 + 500 + 1, TimeSource::Sntp));
    assert_eq!(session[1..4], [Ok(Action::SelectBandPlan(2)), Ok(Action::SelectGainMode(1)), Ok(Action::SelfTest)]);
    assert!(matches!(session[4], Ok(Action::ConsiderUpdate { version_counter: 4, length: 900_000, .. })));

    let replayed = of("replayed");
    assert_eq!((replayed.len(), taken(&replayed)), (10, 5));
    assert!(replayed[5..].iter().enumerate().all(|(seq, a)| *a == Err(CommandRefusal::NotNewer { seq: seq as u64 })));

    let restart = of("restart");
    assert_eq!(restart[2], Ok(Action::Restart));
    assert!(restart[3..6].iter().all(|a| *a == Err(CommandRefusal::WrongBoot { boot: COMMAND_BOOT })), "{restart:?}");
    assert_eq!(restart[6], Ok(Action::SelectBandPlan(3)));
    assert!(matches!(restart[7], Ok(Action::SetTime(_))), "the new boot's heartbeat is number 1 again");

    assert_eq!(
        of("own-restart"),
        [Ok(Action::SelectBandPlan(2)), Err(CommandRefusal::WrongBoot { boot: COMMAND_BOOT }), Ok(Action::SelectBandPlan(3))]
    );
    assert_eq!(
        of("channel"),
        [Err(CommandRefusal::NotLinked), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: 1 }), Ok(Action::SelectBandPlan(2))]
    );
    assert_eq!(
        of("refused"),
        [
            Err(CommandRefusal::OutOfTable { value: 4, entries: 4 }),
            Err(CommandRefusal::OutOfTable { value: 200, entries: 3 }),
            Err(CommandRefusal::OlderImage { offered: 2, running: 3 }),
            Err(CommandRefusal::WrongSensor { named: SENSOR_KEYS[0] ^ 3 }),
            Ok(Action::SelfTest),
            Err(CommandRefusal::NotNewer { seq: 3 }),
        ]
    );
    assert_eq!(of("time-late"), [Err(CommandRefusal::TooSlow { round_trip_us: 200_000 })]);
    let answers = of("time-answers");
    assert_eq!(answers[0], Err(CommandRefusal::NoSuchHeartbeat { echo_seq: 0 }), "number 0 was the boot report");
    assert!(matches!(answers[1], Ok(Action::SetTime(_))));
    assert_eq!(answers[2], Err(CommandRefusal::NoSuchHeartbeat { echo_seq: 1 }), "answered once");
    assert_eq!(of("numbers-used-up"), [Ok(Action::SelfTest), Err(CommandRefusal::NotNewer { seq: 0 })]);
    assert_eq!(of("later-minor"), [Ok(Action::SelectBandPlan(1)), Ok(Action::SelfTest)]);

    let wide = |name: &str| command_answers(&seeds.iter().find(|s| s.target == "sensor_command" && s.name == name).unwrap().bytes, 1);
    // Under the wide tables the first selection is taken, so the next, with the same number, is not.
    assert_eq!(wide("refused")[..2], [Ok(Action::SelectBandPlan(4)), Err(CommandRefusal::NotNewer { seq: 0 })]);
    assert_eq!(wide("time-late"), [Err(CommandRefusal::NoBound)], "200 ms measured on an oscillator that may be almost stopped bounds nothing");
    // A datagram that is no command at all.
    assert_eq!(command_answers(&support::event(0, 1, &[0u8; 5]), 0), [Err(CommandRefusal::Unreadable(Unreadable::Truncated))]);
}

#[test]
fn the_seeds_for_ships_lines_hold_the_scenes_they_are_named_for() {
    use ais_decoder::track::{verdict, Limits, Verdict};
    use ais_decoder::{decode, parse, Error, LineError, Report, Speed};
    let seeds = support::seeds();
    let seed = |name: &str| seeds.iter().find(|s| s.target == "ais_line" && s.name == name).unwrap_or_else(|| panic!("{name}")).bytes.clone();
    let read = |name: &str| decode(&parse(&seed(name)).unwrap_or_else(|e| panic!("{name}: {e:?}")));

    let Ok(Report::ClassA(large)) = read("large-vessel") else { panic!("not a large vessel's report") };
    assert_eq!((large.mmsi, large.fix.speed, large.fix.place().map(|p| (p.lon, p.lat))), (219_000_001, Speed::Knots10(87), Some((16_839_000, 26_410_500))));
    let Ok(Report::ClassB(small)) = read("small-craft") else { panic!("not a small craft's report") };
    assert_eq!((small.mmsi, small.carrier_sense, small.fix.place().map(|p| (p.lon, p.lat))), (219_000_002, true, Some((-3_120_000, 31_000_000))));
    let Ok(Report::ClassA(none)) = read("no-position") else { panic!() };
    assert_eq!((none.fix.says_no_position(), none.fix.place(), none.fix.speed), (true, None, Speed::NotAvailable));
    let Ok(Report::ClassA(past)) = read("past-the-pole") else { panic!() };
    assert_eq!((past.fix.says_no_position(), past.fix.place()), (false, None));
    assert_eq!(read("another-message"), Ok(Report::Other { message_type: 5 }));
    assert_eq!(read("report-in-two-lines"), Err(Error::Fragmented));
    // its last field, 19 bits, is missing
    assert_eq!(read("report-too-short"), Err(Error::Length { bits: 149 }));
    assert_eq!(parse(&seed("wrong-checksum")).map(|_| ()), Err(LineError::BadChecksum));

    // three lines of one sender: 0.2 minutes north, then half a degree east
    let places: Vec<_> = seed("track-with-a-jump")
        .split_inclusive(|c| *c == b'\n')
        .map(|line| match decode(&parse(line).unwrap()) {
            Ok(Report::ClassA(a)) => a.fix.place().unwrap(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(places.len(), 3);
    let limits = Limits { max_knots10: 600, place_error_m: 10 };
    assert!(matches!(verdict(places[0], places[1], 60_000, &limits), Verdict::Possible { .. }));
    assert!(matches!(verdict(places[1], places[2], 60_000, &limits), Verdict::ImplausibleTrack { .. }));

    // lines of several ships mixed, a second a line, through the tracker of several senders:
    // what each line with a place came to, and how many were together after it
    use ais_decoder::track::{Setup, Step, Tracker};
    let setup = Setup { limits: Limits { max_knots10: 600, place_error_m: 10 }, time_slack_ms: 2_000, forget_after_ms: u64::MAX, together_ms: 60_000 };
    let through = |name: &str| {
        let mut tracker = Tracker::<8>::new(setup).unwrap();
        let said: Vec<_> = seed(name)
            .split_inclusive(|c| *c == b'\n')
            .enumerate()
            .filter_map(|(n, line)| decode(&parse(line).unwrap()).unwrap().sighting(n as u64 * 1_000))
            .map(|sighting| {
                let step = tracker.report(&sighting).unwrap();
                (sighting.key % 10, match step {
                    Step::First => 'f',
                    Step::Possible { .. } => 'p',
                    Step::Implausible { .. } => 'i',
                    Step::Unknown => 'u',
                }, tracker.together())
            })
            .collect();
        (said, tracker.stats().most_together)
    };
    // ten lines: the first and the second ship are put half a degree east a second apart,
    // the third goes on, and the first goes on from where it was put
    let (said, most) = through("three-ships-two-jump-together");
    assert_eq!(said, [(1, 'f', 0), (2, 'f', 0), (3, 'f', 0), (1, 'p', 0), (2, 'p', 0), (3, 'p', 0), (1, 'i', 1), (2, 'i', 2), (3, 'p', 2), (1, 'p', 2)]);
    assert_eq!(most, 2);
    // the second ship's jump is found though two other ships' lines and a line that is no
    // report lie between its two: seven lines with a place of eight
    let (said, most) = through("one-ship-jumps-between-the-lines-of-two-others");
    assert_eq!(said, [(1, 'f', 0), (2, 'f', 0), (3, 'f', 0), (2, 'i', 1), (1, 'p', 1), (3, 'p', 1), (2, 'p', 1)]);
    assert_eq!(most, 1);
    // a line that says "no position" is not handed over: three of four
    assert_eq!(through("no-position-between-two-reports").0, [(1, 'f', 0), (1, 'p', 0), (2, 'f', 0)]);
}

#[test]
fn the_seeds_for_aircraft_frames_hold_the_scenes_they_are_named_for() {
    use adsb_decoder::track::{verdict, Limits, Verdict};
    use adsb_decoder::{cpr, read, Airspeed, Altitude, Component, Difference, FrameError, Message, Motion, Sender, VerticalRate};
    let seeds = support::seeds();
    let seed = |name: &str| seeds.iter().find(|s| s.target == "adsb_frame" && s.name == name).unwrap_or_else(|| panic!("{name}")).bytes.clone();
    // the places the pairs in a seed give, each from its even and its odd report with the odd one last
    let places = |name: &str| -> Vec<Option<adsb_decoder::track::Place>> {
        seed(name)
            .chunks(28)
            .map(|pair| {
                let reports: Vec<_> = pair
                    .chunks(14)
                    .map(|frame| match read(frame) {
                        Ok(adsb_decoder::Squitter { message: Message::AirbornePosition(p), address: 0x00_0101, .. }) => p,
                        other => panic!("{name}: {other:?}"),
                    })
                    .collect();
                assert_eq!((reports[0].altitude, reports[0].coded.odd, reports[1].coded.odd), (Altitude::Feet(38_000), false, true));
                cpr::global(reports[0].coded, reports[1].coded, true)
            })
            .collect()
    };
    let near = |place: Option<adsb_decoder::track::Place>, lat: f64, lon: f64| {
        let place = place.unwrap_or_else(|| panic!("no place for {lat} {lon}"));
        assert!((place.lat as f64 / 1e7 - lat).abs() < 3e-5 && (place.lon as f64 / 1e7 - lon).abs() < 2e-3, "{place:?} for {lat} {lon}");
        place
    };
    near(places("position-pair")[0], 52.2572, 3.9194);
    near(places("pair-in-the-south")[0], -33.9, -151.2);
    near(places("pair-beyond-87-north")[0], 89.5, 100.0);
    assert_eq!(places("pair-across-a-zone-change"), [None]);

    let limits = Limits { max_knots10: 7_000, place_error_m: 100 };
    let on = places("pair-then-three-kilometres-on");
    assert!(matches!(verdict(near(on[0], 52.2572, 3.9194), near(on[1], 52.2842, 3.9194), 10_000, &limits), Verdict::Possible { .. }));
    let jump = places("pair-then-a-jump");
    assert!(matches!(verdict(near(jump[0], 52.2572, 3.9194), near(jump[1], 48.1, 11.5), 10_000, &limits), Verdict::ImplausibleTrack { .. }));

    let message = |name: &str| read(&seed(name)).unwrap_or_else(|e| panic!("{name}: {e:?}")).message;
    let Message::AirbornePosition(height) = message("height-from-navigation") else { panic!() };
    assert_eq!((height.type_code, height.altitude), (20, Altitude::HeightMetres(3_500)));
    let Message::AirborneVelocity(v) = message("velocity-over-ground") else { panic!() };
    assert_eq!(v.motion, Motion::OverGround { east: Component::Knots(-8), north: Component::Knots(-159) });
    assert_eq!((v.vertical_rate, v.height_difference), (VerticalRate::FeetPerMinute(-832), Difference::Feet(550)));
    let Message::AirborneVelocity(v) = message("velocity-supersonic-full-fields") else { panic!() };
    assert_eq!(v.motion, Motion::OverGround { east: Component::MoreThan(4_086), north: Component::NotAvailable });
    assert_eq!((v.vertical_rate, v.height_difference), (VerticalRate::MoreThan(32_608), Difference::MoreThan(-3_137)));
    let Message::AirborneVelocity(v) = message("velocity-through-air") else { panic!() };
    assert_eq!(v.motion, Motion::ThroughAir { heading: Some(694), true_airspeed: true, airspeed: Airspeed::Knots(375) });
    assert_eq!((v.vertical_rate, v.height_difference), (VerticalRate::FeetPerMinute(-2_304), Difference::NotAvailable));
    assert_eq!(message("another-message"), Message::Other { type_code: 28 });

    let own = read(&seed("format-18-own-address")).unwrap();
    assert_eq!((own.sender, own.address), (Sender::Other, 0x00_0102));
    assert_eq!(read(&seed("format-18-not-read")), Err(FrameError::NotRead { downlink_format: 18, control: 2 }));
    assert_eq!(read(&seed("another-format")), Err(FrameError::NotRead { downlink_format: 20, control: 0 }));
    assert_eq!(read(&seed("wrong-parity")), Err(FrameError::Parity));
    assert_eq!(read(&seed("half-a-frame")), Err(FrameError::Length { bytes: 7 }));

    // the frames of two aircraft mixed, a second a frame, through the keeper of several
    // senders with a pair within three seconds: which aircraft each frame was, and
    // whether it gave a place ('p'), none yet ('w') or no pair ('n')
    use adsb_decoder::places::{Keeper, Placed, Setup};
    let through = |name: &str| {
        let bytes = seeds.iter().find(|s| s.target == "adsb_frame" && s.name == name).unwrap_or_else(|| panic!("{name}")).bytes.clone();
        let mut keeper = Keeper::<4>::new(Setup { pair_within_ms: 3_000, forget_after_ms: u64::MAX }).unwrap();
        bytes
            .chunks(14)
            .enumerate()
            .map(|(n, f)| {
                let squitter = read(f).unwrap();
                match keeper.frame(&squitter, n as u64 * 1_000).unwrap() {
                    Placed::Place(place) => (squitter.address & 0xF, 'p', place.lat / 1_000_000),
                    Placed::Waiting => (squitter.address & 0xF, 'w', 0),
                    Placed::NoPair => (squitter.address & 0xF, 'n', 0),
                }
            })
            .collect::<Vec<_>>()
    };
    // an even of each and then an odd of each: each is paired with its own, 46.5° and 52.2° north
    assert_eq!(through("two-aircraft-mixed"), [(1, 'w', 0), (2, 'w', 0), (2, 'p', 465), (1, 'p', 522), (2, 'p', 465)]);
    // a sender that is no transponder under a transponder's address is another sender:
    // each is paired with its own, 52.2° and 46.5° north
    assert_eq!(through("a-transponder-and-another-sender-under-one-address"), [(1, 'w', 0), (1, 'w', 0), (1, 'p', 522), (1, 'p', 465)]);
    // the fourth aircraft's odd report is not paired with the first one's even report over
    // the same place, and the first one's own odd report comes four seconds after its even one
    assert_eq!(through("more-aircraft-than-a-small-table-holds"), [(1, 'w', 0), (2, 'w', 0), (3, 'w', 0), (4, 'w', 0), (1, 'w', 0)]);
    // a pair from an aircraft a tenth of a degree north a second later gives a place on
    // the globe that is one zone of latitude off, six degrees: a claim, and wrong
    assert_eq!(through("a-pair-from-an-aircraft-that-moved-too-far"), [(2, 'w', 0), (2, 'p', 526)]);
    // the first aircraft's odd report comes five seconds after its even one, with four
    // frames of the other between: no pair, though the other had three places meanwhile
    assert_eq!(through("a-pair-too-far-apart-with-another-aircraft-between"), [(1, 'w', 0), (2, 'w', 0), (2, 'p', 465), (2, 'p', 465), (2, 'p', 465), (1, 'w', 0), (1, 'p', 522)]);
}

#[test]
fn the_seeds_for_the_lists_of_bursts_hold_the_scenes_they_are_named_for() {
    let seed = |name: &str| support::seeds().into_iter().find(|s| s.target == "burst_list" && s.name == name).unwrap_or_else(|| panic!("no seed {name}")).bytes;
    // (groups as (bursts, interval), recognised as ExpressLRS, as a hopper of unknown protocol)
    let (trains_first, by_timing) = (|name: &str| sorted_list(&seed(name), 0), |name: &str| sorted_list(&seed(name), 1));

    assert_eq!(trains_first("link"), (vec![(100, 4_000)], 1, 0));
    assert_eq!(trains_first("link-at-the-end-of-the-counter"), trains_first("link"));
    assert_eq!(trains_first("two-links"), (vec![(120, 4_000), (72, 6_666)], 2, 0));
    assert_eq!(trains_first("traffic"), (vec![], 0, 0));
    assert_eq!(trains_first("two-bands"), (vec![(80, 5_000), (60, 6_667)], 0, 2));
    assert_eq!(trains_first("slow-hopper"), (vec![(40, 50_000)], 0, 1));

    // the train beside the link is a group of its own and no hopper; by timing alone it
    // is one, when the link's burst comes first where the two start together
    for name in ["link-and-train", "train-and-link"] {
        assert_eq!(trains_first(name), (vec![(156, 2_500), (100, 4_000)], 1, 0), "{name}");
    }
    assert_eq!(by_timing("link-and-train"), (vec![(156, 2_500), (100, 4_000)], 1, 1));
    // 270 bursts, of which the sorter examines 256: fourteen of the link's are not looked at
    let long = seed("more-than-the-sorter-examines");
    assert_eq!((long.len() - 1) / 3, 270);
    let mut list = [burst_sorter::Burst { t_us: 0, freq_hz: 0 }; rf_fuzz::LIST_BURSTS];
    let n = rf_fuzz::bursts_of(&long, &mut list);
    let sorted = burst_sorter::sort(&list[..n], &rf_fuzz::sorter_configs()[0]);
    assert_eq!((n, sorted.examined(), sorted.groups().iter().map(|g| g.bursts).sum::<u16>(), sorted.unassigned()), (270, 256, 256, 0));

    // a stay on one channel stays with its hopper, a train in step with a hopper does
    // not, and one exactly between its packets cannot be told from a channel of it
    assert_eq!(trains_first("hopper-with-a-stay"), (vec![(136, 2_000)], 0, 1));
    assert_eq!(trains_first("train-in-step"), (vec![(50, 8_000), (100, 4_000)], 0, 1));
    assert_eq!(by_timing("train-in-step"), (vec![(100, 4_000), (50, 8_000)], 0, 1));
    assert_eq!(trains_first("train-between"), (vec![(200, 2_000)], 0, 1));

    // the form is what the check reads: times in order, the unit and the start as the set-up says
    let n = rf_fuzz::bursts_of(&seed("slow-hopper"), &mut list);
    assert_eq!((n, list[1].t_us - list[0].t_us, list[0].freq_hz), (40, 50_000, 868_000_000));
    let n = rf_fuzz::bursts_of(&seed("link-at-the-end-of-the-counter"), &mut list);
    assert_eq!((n, list[0].t_us), (100, u64::MAX - 2_000_000));
    assert!(list[..n].windows(2).all(|w| w[1].t_us == w[0].t_us + 4_000));
    assert_eq!(rf_fuzz::bursts_of(&[], &mut list), 0);
    assert_eq!(rf_fuzz::bursts_of(&[0, 1, 2], &mut list), 0, "a burst is three bytes after the set-up");
    assert_eq!(rf_fuzz::bursts_of(&[0xFF; 4_096], &mut list), rf_fuzz::LIST_BURSTS);
    assert_eq!(list[rf_fuzz::LIST_BURSTS - 1].t_us, u64::MAX, "a time past the end of the counter stays at its end");
}

#[test]
fn the_seeds_for_the_spectra_hold_the_scenes_they_are_named_for() {
    // frames, windows, bursts, firings on groups of bursts (as ExpressLRS, as a hopper of
    // unknown protocol), spans with firings on them (steady, periodic), reception events
    // (degraded, restored)
    type Scene = (&'static str, u32, u32, u64, (u32, u32), (u32, u32, u32), (u32, u32));
    let scenes: [Scene; 18] = [
        ("nothing-on-air", 2400, 6, 0, (0, 0), (0, 0, 0), (0, 0)),
        // a firing in each of the six whole windows
        ("link", 2464, 7, 150, (6, 0), (0, 0, 0), (0, 0)),
        ("link-at-868", 2464, 7, 120, (6, 0), (0, 0, 0), (0, 0)),
        // a span from the second window, and its rule from the third window it stays in
        ("carrier", 2464, 7, 0, (0, 0), (6, 3, 0), (0, 0)),
        ("on-and-off", 2464, 7, 60, (0, 0), (6, 0, 3), (0, 0)),
        ("hopper-and-carrier", 2464, 7, 150, (0, 6), (6, 3, 0), (0, 0)),
        ("floor-leaves-its-range", 2900, 8, 0, (0, 0), (0, 0, 0), (1, 0)),
        ("floor-in-its-range", 1664, 5, 100, (4, 0), (0, 0, 0), (0, 0)),
        // times that are not a frame apart: the link is found all the same,
        ("same-time-twice", 2464, 7, 150, (6, 0), (0, 0, 0), (0, 0)),
        ("a-gap", 2464, 7, 150, (6, 0), (0, 0, 0), (0, 0)),
        // twice in the windows a step back fell in, where its packets lie on two lattices,
        ("time-goes-back", 2464, 6, 150, (9, 0), (0, 0, 0), (0, 0)),
        ("link-at-the-end-of-the-counter", 2464, 7, 150, (6, 0), (0, 0, 0), (0, 0)),
        ("gaps-at-the-end-of-the-counter", 2464, 7, 150, (5, 0), (0, 0, 0), (0, 0)),
        // one burst of 400 was not finished when the frames ended
        ("crowd", 864, 4, 399, (0, 4), (0, 0, 0), (0, 0)),
        // the one against the edge of the band is measured and never ruled on
        ("four-carriers", 1664, 5, 0, (0, 0), (16, 3, 0), (0, 0)),
        // and not at all where the clock steps back every 20 ms: every burst is there, no lattice is
        ("time-goes-back-in-a-burst", 2464, 6, 150, (0, 0), (0, 0, 0), (0, 0)),
        // 6 dB is a span for the mean and never on air for the peak: no burst, no rule
        ("too-weak", 1664, 5, 0, (0, 0), (4, 0, 0), (0, 0)),
        // found by a fuzzer: 48 frames in eight windows, most of them two frames long
        // between gaps, and a floor learned outside its range, said to be so once and
        // to be back once
        ("times-and-floor-at-odds", 48, 8, 0, (0, 0), (0, 0, 0), (1, 1)),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "spectra").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), scenes.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, scene) in seeds.iter().zip(scenes) {
        let r = rf_fuzz::spectra_under(&seed.bytes, 0, 0);
        assert_eq!((seed.name.as_str(), r.frames, r.windows, r.bursts, (r.links, r.hoppers), (r.spans, r.steady, r.periodic), (r.degraded, r.restored)), scene);
    }

    // the form is what the check reads
    let frames = |input: &[u8]| {
        let mut got = Vec::new();
        let n = rf_fuzz::frames_of(input, &mut |t_us, bins| got.push((t_us, *bins)));
        assert_eq!(n as usize, got.len());
        got
    };
    assert!(frames(&[]).is_empty() && frames(&[0]).is_empty());
    // a step of 0x00 is one frame, 0x3F sixty-four, 0x40 eight, 0x7F five hundred and twelve
    assert_eq!([&[0u8, 0x00][..], &[0, 0x3F], &[0, 0x40], &[0, 0x7F]].map(|i| frames(i).len()), [1, 64, 8, 512]);
    assert_eq!(frames(&[0; 4_096]).len(), rf_fuzz::SPECTRA_FRAMES as usize, "no more frames than the check reads");
    let quiet = frames(&[0, 0x3F]);
    assert_eq!((quiet[0].0, quiet[63].0), (10_000_000, 10_000_000 + 63 * 250));
    assert!(quiet.iter().flat_map(|(_, bins)| bins).all(|l| (-915..=-885).contains(l)), "noise of 1.5 dB about the quiet level");
    assert_eq!(frames(&[0x04, 0x00])[0].0, u64::MAX - 2_000_000);
    // an emitter: slot 1, bin 40, 30 dB, four bins, twelve frames, sixteen frames go by
    let lit = frames(&[0, 0x80 | 1 << 4 | 3 << 2, 2 << 6 | 40, 11 << 3 | 3]);
    assert_eq!(lit.len(), 16);
    for (f, (_, bins)) in lit.iter().enumerate() {
        for (bin, level) in bins.iter().enumerate() {
            let on = f < 12 && (40..44).contains(&bin);
            assert_eq!((-615..=-585).contains(level), on, "frame {f} bin {bin}: {level}");
        }
    }
    // an emitter set with nothing going by is on from the next frame; one cut off is not read
    assert_eq!(frames(&[0, 0x80, 0x40 | 5, 31 << 3, 0x01]).iter().map(|(_, b)| b[5] > -750).collect::<Vec<_>>(), [true, true]);
    assert!(frames(&[0, 0x8C, 0x45]).is_empty());
    // what is odd about a time applies to the one frame after the step that says so
    let times = |odd: u8| frames(&[0, 0x01, 0x80 | 1 << 2 | odd, 0, 0]).iter().map(|(t, _)| *t as i64 - 10_000_000).collect::<Vec<_>>();
    assert_eq!([times(0), times(1), times(2), times(3)], [vec![0, 250, 500, 750], vec![0, 250, 250, 500], vec![0, 250, 300_250, 300_500], vec![0, 250, -2_250, -2_000]]);
    // every level 5 dB up from the thousand-and-first frame, where the set-up says so
    let raised = frames(&[0x08, 0x7F, 0x7F]);
    assert!(raised[999].1.iter().all(|l| *l <= -885) && raised[1_000].1.iter().all(|l| (-865..=-835).contains(l)));

    // the set-ups: the bins are channels of the plans
    let (wide, narrow) = (rf_fuzz::spectra_config(0), rf_fuzz::spectra_config(1));
    let plan = |name: &str| *elrs_detector::DOMAINS.iter().find(|d| d.name == name).unwrap();
    assert!((0..64).all(|ch| plan("ISM2G4").channel_hz(ch) == wide.spectrum.first_bin_hz + ch as u64 * wide.spectrum.bin_hz as u64));
    assert!((0..13).all(|ch| plan("EU868").channel_hz(ch) == narrow.spectrum.first_bin_hz + (2 + 5 * ch as u64) * narrow.spectrum.bin_hz as u64));
    assert!(wide.floor_range_db10.is_none() && rf_fuzz::spectra_config(2).floor_range_db10 == Some(rf_fuzz::SPECTRA_FLOOR_RANGE_DB10));
}

#[test]
fn the_seeds_for_the_correlator_hold_the_scenes_they_are_named_for() {
    // (name, steps, hypotheses formed: one emitter stayed on air, a broadcast with a
    // link, a link with no broadcast, a link with a steady emitter, with a periodic
    // one, one emitter at two receivers; activities followed at the end; inputs that
    // found no slot; every field of every hypothesis folded together, so that none
    // changes unseen)
    type Scene = (&'static str, u32, [u32; 6], u32, u32, u64);
    let scenes: [Scene; 24] = [
        ("one-link", 12, [1, 0, 0, 0, 0, 0], 1, 0, 0x67c84e89d1003a87),
        ("link-and-broadcast", 24, [1, 1, 0, 0, 0, 0], 2, 0, 0x21703c370dcdfa7d),
        ("link-without-broadcast", 30, [1, 0, 1, 0, 0, 0], 1, 0, 0x2857b2a0e79122c3),
        ("a-second-broadcast-after-the-first", 63, [1, 2, 0, 0, 0, 0], 2, 0, 0xbf32d08873ef8b88),
        ("a-hopper-and-a-broadcast", 24, [1, 0, 0, 0, 0, 0], 2, 0, 0xa9bc8d48b0064747),
        ("no-broadcast-but-other-frames", 16, [1, 0, 1, 0, 0, 0], 1, 0, 0x60cd6b9c207d2451),
        ("two-receivers", 24, [2, 0, 0, 0, 0, 1], 2, 0, 0x14edfd15da53b205),
        ("three-receivers", 36, [3, 0, 0, 0, 0, 3], 3, 0, 0x53a251178afa816d),
        ("two-receivers-with-wide-bounds", 40, [2, 0, 0, 0, 0, 0], 2, 0, 0x0d9bdcdee081e9c0),
        ("a-hopper-at-two-receivers", 24, [2, 0, 0, 0, 0, 1], 2, 0, 0x64977101abbd15bf),
        ("two-in-one-window", 36, [2, 0, 0, 0, 0, 1], 2, 0, 0x5436d7ba9e889dd3),
        ("nearly-the-same-interval", 24, [2, 0, 0, 0, 0, 0], 2, 0, 0x2bc0da993c0e3d39),
        ("a-link-stops-and-returns", 48, [4, 0, 0, 0, 0, 2], 2, 0, 0x3565109dd895f5fb),
        ("link-and-steady-emitter", 19, [1, 0, 0, 1, 0, 0], 2, 0, 0x7587af364e6173ef),
        ("link-and-periodic-emitter", 19, [1, 0, 0, 0, 1, 0], 2, 0, 0x53384a89d86aebe5),
        ("steady-emitter-from-the-start", 19, [1, 0, 0, 0, 0, 0], 1, 0, 0x7124ad42bfcea050),
        ("a-span-another-receiver-measured", 19, [1, 0, 0, 1, 0, 0], 2, 0, 0x25875e829fb38e59),
        ("a-span-of-a-receiver-that-does-not-say", 19, [1, 0, 0, 0, 0, 0], 2, 0, 0xc538cf6dd74e26dc),
        ("two-links-and-a-broadcast", 24, [2, 2, 0, 0, 0, 0], 3, 0, 0x0ea3210bc9a6fc15),
        ("one-of-two-stops-and-returns", 80, [3, 0, 1, 0, 0, 2], 2, 0, 0xe654a260c36d2e2b),
        ("the-clock-goes-back", 37, [2, 0, 0, 0, 0, 1], 2, 0, 0x542fae88c85b371b),
        ("not-surely-stopped", 14, [1, 0, 0, 0, 0, 0], 2, 0, 0xf056691610a7fe12),
        ("more-than-the-table-holds", 36, [8, 0, 0, 0, 0, 0], 8, 12, 0x769f0906307628dd),
        ("at-the-end-of-the-counter", 48, [2, 0, 0, 0, 0, 1], 8, 10, 0x22e416f62570d02f),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "correlate").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), scenes.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, scene) in seeds.iter().zip(scenes) {
        let r = rf_fuzz::correlate_under(&seed.bytes, 0, false);
        assert_eq!((seed.name.as_str(), r.steps, r.formed, r.live, r.dropped, r.digest), scene, "{:#018x}", r.digest);
    }
    // every kind of hypothesis is formed by some seed
    let all = scenes.iter().fold([0u32; 6], |sum, s| std::array::from_fn(|k| sum[k] + s.2[k]));
    assert!(all.iter().all(|n| *n > 0), "{all:?}");

    // The form the check reads: a set-up byte, then three bytes a step and no more
    // than its most; what is left over of a step is not read.
    let step = [0u8, 0, 20];
    let long = [vec![0u8], step.repeat(rf_fuzz::CORRELATE_STEPS + 50), vec![0xFF, 0xFF]].concat();
    assert_eq!(rf_fuzz::correlate_under(&long, 0, false).steps, rf_fuzz::CORRELATE_STEPS as u32);
    assert_eq!((rf_fuzz::correlate_under(&[], 0, false).steps, rf_fuzz::correlate_under(&[0, 0, 0], 0, false).steps), (0, 0));
    // no bound is wider than the time a run begins at, and the two set-ups differ
    assert!(rf_fuzz::CORRELATE_BOUNDS_US.iter().all(|b| *b <= rf_fuzz::CORRELATE_T0_US));
    let [usual, quick] = rf_fuzz::correlate_configs();
    assert!(quick.min_firings < usual.min_firings && quick.min_overlap_us < usual.min_overlap_us && quick.no_broadcast_after_us < usual.no_broadcast_after_us);
}

#[test]
fn the_seeds_for_the_recordings_hold_what_they_are_named_for() {
    // (name, (whole samples, bytes left over, frames), (values that are no number,
    // samples at full scale), (windows, bursts, too short, carriers), (spans, firings),
    // level against a tone at full scale in tenths of a decibel, mean of each branch
    // in thousandths of a count, the power in I against the power in Q in tenths of a
    // decibel, every event as it prints folded together)
    type Recording = (&'static str, (u64, u8, u64), (u64, u64), (u32, u64, u64, u64), (u32, u32), Option<i32>, Option<(i64, i64)>, Option<i32>, u64);
    let recordings: [Recording; 23] = [
        ("no-recording", (0, 0, 0), (0, 0), (0, 0, 0, 0), (0, 0), None, None, None, 0xcbf29ce484222325),
        ("less-than-a-frame", (10, 0, 0), (0, 0), (0, 0, 0, 0), (0, 0), Some(-65), Some((6400, 6100)), Some(1), 0xcbf29ce484222325),
        ("noise", (1024, 0, 64), (0, 0), (1, 0, 0, 0), (0, 0), Some(-330), Some((83, 38)), Some(-2), 0x0f60328ca8d7bedc),
        ("tone-in-unsigned-bytes", (1024, 0, 64), (0, 0), (1, 0, 0, 0), (4, 1), Some(-65), Some((83, 38)), Some(0), 0x2171582f5c024111),
        ("tone-in-signed-bytes", (1024, 0, 64), (0, 0), (1, 0, 0, 0), (4, 1), Some(-65), Some((83, 38)), Some(0), 0x2171582f5c024111),
        ("tone-in-16-bit", (500, 0, 31), (0, 0), (1, 0, 0, 0), (1, 0), Some(-65), Some((-3072, 10752)), Some(0), 0x378047bbd89c078b),
        ("tone-in-floating-point", (500, 0, 31), (0, 0), (1, 0, 0, 0), (1, 0), Some(-65), Some((-3072, 10752)), Some(0), 0x378047bbd89c078b),
        ("tone-in-bursts", (2000, 0, 125), (0, 0), (2, 0, 7, 0), (7, 0), Some(-95), Some((47, -25)), Some(0), 0x381a44d5bbf2b7cf),
        ("frames-overlap-by-half", (2000, 0, 249), (0, 0), (4, 0, 6, 0), (10, 0), Some(-95), Some((47, -25)), Some(0), 0x2f4656df7cd1edd7),
        ("no-window", (2000, 0, 125), (0, 0), (2, 0, 29, 0), (8, 0), Some(-95), Some((47, -25)), Some(0), 0x1bacd6def60a4372),
        ("slowest-rate", (2000, 0, 125), (0, 0), (2, 4, 0, 0), (7, 0), Some(-95), Some((47, -25)), Some(0), 0x5d6f07e4e6716051),
        ("begins-at-the-end-of-the-counter", (2000, 0, 125), (0, 0), (1, 4, 0, 0), (7, 0), Some(-95), Some((47, -25)), Some(0), 0xd19768108d7792c1),
        ("nothing-but-zeros", (512, 0, 32), (0, 0), (1, 0, 0, 0), (0, 0), None, Some((0, 0)), None, 0x428cc8f35524460f),
        ("lowest-value-throughout", (512, 0, 32), (0, 512), (1, 0, 0, 0), (10, 0), Some(30), Some((-32768000, -32768000)), None, 0x9df59964ab074b3d),
        ("end-to-end-of-the-range", (1024, 0, 64), (0, 1024), (1, 0, 0, 0), (28, 1), Some(30), Some((-500, -500)), Some(0), 0xc8184abfaf50a97e),
        ("floating-point-that-is-no-number", (168, 0, 10), (8, 40), (1, 0, 0, 0), (0, 0), Some(-30), Some((-4775619, 6280952)), Some(-5), 0xe025822eb29dd5da),
        ("ends-inside-a-16-bit-sample", (100, 3, 6), (0, 0), (1, 0, 0, 0), (0, 0), Some(-66), Some((-56320, 81920)), Some(1), 0x599095f8b49cde68),
        ("ends-inside-a-floating-point-sample", (100, 7, 6), (0, 0), (1, 0, 0, 0), (0, 0), Some(-66), Some((-56320, 81920)), Some(1), 0x599095f8b49cde68),
        // a tone of 60 counts in I and 30 in Q is 6.0 dB; I's offset of 9 counts is its mean
        ("one-branch-weaker", (1024, 0, 64), (0, 0), (1, 0, 0, 0), (12, 3), Some(-84), Some((9083, 24)), Some(62), 0xb1be0a1dfbe17edc),
        // each of the next three shows the tone a second time: twice the spans and
        // firings of the tone alone
        ("one-branch-leaks-into-the-other", (1024, 0, 64), (0, 0), (1, 0, 0, 0), (8, 2), Some(-64), Some((83, 28)), Some(-2), 0x54b6505c06d7e20d),
        ("branches-too-far-apart-to-correct", (1024, 0, 64), (0, 0), (1, 0, 1, 0), (8, 2), Some(-95), Some((83, 0)), Some(261), 0x3578d810a980ba06),
        ("one-branch-a-copy-of-the-other", (1024, 0, 64), (0, 0), (1, 0, 1, 0), (8, 2), Some(-65), Some((83, 83)), Some(0), 0x987882c2ed75dc9a),
        ("a-correction-that-moves-samples-out-of-range", (500, 0, 31), (0, 0), (1, 0, 0, 0), (5, 0), Some(-41), Some((0, 270000)), Some(135), 0x335254cb7c27922e),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "iq_samples").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), recordings.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, expected) in seeds.iter().zip(recordings) {
        let run = rf_fuzz::iq_replay(&seed.bytes, 0);
        let r = run.report;
        let got: Recording = (
            expected.0,
            (r.samples, r.trailing_bytes, r.frames),
            (r.not_numbers, r.at_full_scale),
            (r.windows, r.bursts, r.too_short, r.carriers),
            (r.spans, r.firings.iter().sum()),
            r.level_dbfs10(),
            r.dc_milli(),
            r.i_over_q_db10(),
            run.digest,
        );
        assert_eq!(got, expected, "{:#018x}", run.digest);
    }
    // the same samples give the same events whether a byte is signed or not, and
    // whether a sample is a 16-bit integer or a floating-point number
    let digest = |name: &str| recordings.iter().find(|s| s.0 == name).unwrap().8;
    assert_eq!(digest("tone-in-unsigned-bytes"), digest("tone-in-signed-bytes"));
    assert_eq!(digest("tone-in-16-bit"), digest("tone-in-floating-point"));
    assert_ne!(digest("slowest-rate"), digest("begins-at-the-end-of-the-counter"));
    // some seed gets bursts through to the pipeline behind
    assert!(recordings.iter().any(|s| s.3 .1 > 0));

    // The form the check reads: a set-up byte, then the recording; each bit of the
    // set-up changes what it says it changes.
    let (plain, by_half, late) = (rf_fuzz::iq_settings(1), rf_fuzz::iq_settings(1 | 4), rf_fuzz::iq_settings(1 | 0x10));
    assert_eq!((plain.hop, by_half.hop, plain.capture.start_us, late.capture.start_us), (rf_fuzz::IQ_BINS, rf_fuzz::IQ_BINS / 2, rf_fuzz::IQ_START_US, u64::MAX - 300));
    assert_eq!((0..4).map(|f| rf_fuzz::iq_settings(f).capture.format.sample_bytes()).collect::<Vec<_>>(), [2, 2, 4, 8]);
    assert_eq!((0..4u8).map(|r| rf_fuzz::iq_settings(r << 5).pipeline.spectrum.frame_us).collect::<Vec<_>>(), [2, 8, 16, 64]);
    assert!(rf_fuzz::iq_settings(8).window != plain.window && plain.pipeline.window_us == 64 * plain.pipeline.spectrum.frame_us);
    assert_eq!(plain.pipeline.steady.map(|s| (s.window_frames, s.min_width_hz)), Some((16, 500_000)));
}

#[test]
fn the_seeds_for_the_recordings_have_the_corrections_they_are_named_for() {
    // (name, the correction the report works out: how much of I is in Q and what Q is
    // multiplied by, in parts of 65,536; then a second run with it: samples it moved out
    // of range, spans, firings)
    type Corrected = (&'static str, Option<(i32, u32)>, Option<(u64, u32, u32)>);
    let corrected: [Corrected; 9] = [
        // nothing to go by: no samples, a branch with nothing in it
        ("no-recording", None, None),
        ("nothing-but-zeros", None, None),
        ("lowest-value-throughout", None, None),
        // branches that are alike: next to nothing, and the same spans and firing
        ("tone-in-signed-bytes", Some((-3, 65_700)), Some((0, 4, 1))),
        // Q at half: times two. The 12 spans and 3 firings are the tone's 4 and 1 again
        ("one-branch-weaker", Some((1, 132_767)), Some((0, 4, 1))),
        // a quarter of I in Q: a quarter taken out, and the tone alone again
        ("one-branch-leaks-into-the-other", Some((15_876, 65_708)), Some((0, 4, 1))),
        // past what a correction is for: none is stated
        ("branches-too-far-apart-to-correct", None, None),
        ("one-branch-a-copy-of-the-other", None, None),
        // Q times 4.7 for the 3,000 moves each of the five samples at 30,000 out
        ("a-correction-that-moves-samples-out-of-range", Some((-884, 310_983)), Some((5, 4, 0))),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "iq_samples").collect();
    for expected in corrected {
        let seed = seeds.iter().find(|s| s.name == expected.0).unwrap();
        let report = rf_fuzz::iq_replay(&seed.bytes, 0).report;
        let correction = report.correction();
        let again = correction.map(|c| rf_fuzz::iq_replay_corrected(&seed.bytes, c).report);
        let got: Corrected = (expected.0, correction.map(|c| (c.leak_q16, c.gain_q16)), again.map(|a| (a.corrected_held, a.spans, a.firings.iter().sum())));
        assert_eq!(got, expected);
        assert_eq!(correction.map(|c| c.dc_milli), correction.and(report.dc_milli()));
    }
    // A short recording gives figures of chance: 1,024 samples of noise alone, whose
    // branches are alike, come out with 3.6 % of I in Q.
    let noise = seeds.iter().find(|s| s.name == "noise").unwrap();
    let c = rf_fuzz::iq_replay(&noise.bytes, 0).report.correction().unwrap();
    assert_eq!((c.leak_q16, c.gain_q16), (-2_365, 64_711));
}

#[test]
fn the_seeds_for_the_areas_hold_the_scenes_they_are_named_for() {
    // (name, (stations, bursts, arrivals), what became of the arrivals (groups, arrivals
    // in them, in knots that left a choice, alone), what each burst's own arrivals gave
    // (an area, too few receivers, reaches the edge, too wide, no place fits), every
    // group and every answer folded together)
    type Area = (&'static str, (u32, u32, u32), (u32, u32, u32, u32), (u32, u32, u32, u32, u32), u64);
    let areas: [Area; 37] = [
        ("three-stations", (3, 1, 3), (1, 3, 0, 0), (1, 0, 0, 0, 0), 0x7b8e44146a53d93d),
        ("four-stations", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x95ef0771688abaec),
        ("eight-stations", (8, 1, 8), (1, 8, 0, 0), (1, 0, 0, 0, 0), 0x4f3b0bb43beab644),
        ("two-stations", (2, 1, 2), (1, 2, 0, 0), (0, 1, 0, 0, 0), 0x6486ad1396ec21d7),
        ("heard-by-two-of-four", (4, 1, 2), (1, 2, 0, 0), (0, 1, 0, 0, 0), 0xa56e1fce44fd0b9b),
        ("clocks-that-are-exact", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x115b82bf2637dd54),
        ("clocks-good-to-a-microsecond", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x5c68aea439ece494),
        ("clocks-good-to-100-microseconds", (4, 1, 4), (1, 4, 0, 0), (0, 0, 1, 0, 0), 0x1142419042ccb12c),
        ("clocks-of-unlike-quality", (4, 1, 4), (1, 4, 0, 0), (0, 0, 1, 0, 0), 0x1142419042ccb12c),
        ("wider-than-the-limit", (4, 1, 4), (1, 4, 0, 0), (0, 0, 0, 1, 0), 0xa07d3ae507a8f7c0),
        ("long-one-way-and-within-the-limit", (3, 1, 3), (1, 3, 0, 0), (1, 0, 0, 0, 0), 0x71d694f230c1de01),
        ("long-one-way-and-over-the-limit", (3, 1, 3), (1, 3, 0, 0), (0, 0, 0, 1, 0), 0x6b73247cfb8a7fe1),
        ("emitter-outside-the-area", (4, 1, 4), (1, 4, 0, 0), (0, 0, 0, 0, 1), 0x1d37f1a0d1c2762c),
        ("emitter-at-the-north-edge", (4, 1, 4), (1, 4, 0, 0), (0, 0, 1, 0, 0), 0x1142419042ccb12c),
        ("emitter-above-the-height-range", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xc811d50fd69308c0),
        ("stations-above-the-height-range", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xefd7e9177bec99e0),
        ("stations-at-unlike-heights", (3, 1, 2), (1, 2, 0, 0), (0, 1, 0, 0, 0), 0x6486ad1396ec21d7),
        ("a-signal-as-slow-as-allowed", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x8efe8a702a52ee08),
        ("slowness-allowed-and-not-used", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xd5bf7fd4f04682ac),
        ("antennas-off-their-stated-places", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x17b24452174b8e98),
        ("antennas-that-may-be-off-and-are-not", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x09756a121b62f418),
        ("antennas-off-on-a-line", (3, 1, 2), (1, 2, 0, 0), (0, 1, 0, 0, 0), 0x6486ad1396ec21d7),
        ("two-bursts-apart-in-time", (4, 2, 8), (2, 8, 0, 0), (2, 0, 0, 0, 0), 0x3da731ce52321397),
        ("two-bursts-at-once-on-one-channel", (4, 2, 8), (0, 0, 8, 0), (2, 0, 0, 0, 0), 0x018f9d192164d819),
        ("two-bursts-at-once-on-two-channels", (4, 2, 8), (2, 8, 0, 0), (2, 0, 0, 0, 0), 0x3da731ce52321397),
        ("centres-stated-apart-and-allowed", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x95ef0771688abaec),
        ("centres-stated-apart-and-not-allowed", (4, 1, 4), (0, 0, 0, 4), (1, 0, 0, 0, 0), 0x3d7a15f87996669a),
        ("no-offset-allowed-and-none-stated", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x95ef0771688abaec),
        ("times-from-no-place", (4, 1, 4), (0, 0, 4, 0), (0, 0, 0, 0, 1), 0x58047bd8d0cf235b),
        ("times-from-no-place-and-not-cut", (4, 1, 4), (0, 0, 4, 0), (0, 0, 0, 0, 1), 0x58047bd8d0cf235b),
        ("not-cut-at-all", (4, 1, 4), (1, 4, 0, 0), (0, 0, 1, 0, 0), 0x1142419042ccb12c),
        ("cut-as-deep-as-may-be", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x95ef0771688abaec),
        ("an-area-that-is-not-square", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0x5302930ab675bcb4),
        ("not-square-with-cells-of-100-m", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xd6d47e7d3a740264),
        ("a-bench-in-millimetres", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xfce2afeb745c50c4),
        ("a-region-in-hundreds-of-metres", (4, 1, 4), (1, 4, 0, 0), (1, 0, 0, 0, 0), 0xc459d33d37748ac4),
        ("eight-bursts-heard-by-some", (8, 8, 35), (8, 35, 0, 0), (6, 1, 1, 0, 0), 0x60293249e6407ede),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "emitter_area").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), areas.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, expected) in seeds.iter().zip(areas) {
        let r = rf_fuzz::area_under(&seed.bytes, false, false);
        let got: Area = (expected.0, (r.stations, r.bursts, r.arrivals), r.paired, (r.within, r.too_few, r.reaches_edge, r.too_wide, r.inconsistent), r.digest);
        assert_eq!(got, expected, "{:#018x}", r.digest);
    }
    // receivers that state a centre apart, where that is allowed, change nothing
    let digest = |name: &str| areas.iter().find(|s| s.0 == name).unwrap().4;
    assert_eq!(digest("centres-stated-apart-and-allowed"), digest("four-stations"));
    assert_ne!(digest("centres-stated-apart-and-not-allowed"), digest("four-stations"));
    // every answer the crate can give is among the seeds
    for at in 0..5 {
        assert!(areas.iter().any(|s| [s.3 .0, s.3 .1, s.3 .2, s.3 .3, s.3 .4][at] > 0), "answer {at}");
    }
    assert!(areas.iter().any(|s| s.2 .2 > 0) && areas.iter().any(|s| s.2 .3 > 0));
}

#[test]
fn the_seeds_for_the_updates_hold_the_lives_they_are_named_for() {
    // (name, starts (of an image not on trial, of one on trial, of the recovery image),
    // images (staged, kept, given up, offers refused), writes to the store (whole, cut
    // short, refused for its being spent), the floor at the end, every decision folded
    // together)
    type Life = (&'static str, (u32, u32, u32), (u32, u32, u32, u32), (u32, u32, u32), Option<u32>, u64);
    let lives: [Life; 49] = [
        ("as-it-left-the-factory", (3, 0, 0), (0, 0, 0, 0), (1, 0, 0), Some(100), 0x5f8759edc2133599),
        ("an-update-kept", (2, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa03dd8a29ad7b25b),
        ("an-update-never-confirmed", (3, 2, 0), (1, 0, 0, 0), (5, 0, 0), Some(100), 0x7f63de93c23d6542),
        ("an-update-that-fails-its-self-test", (4, 1, 0), (1, 0, 1, 0), (4, 0, 0), Some(100), 0x1b62b8ee026290e9),
        ("a-handshake-and-no-self-test", (3, 1, 0), (1, 0, 0, 0), (4, 0, 0), Some(100), 0x58203eb6e83b33e3),
        ("a-report-from-an-image-not-on-trial", (2, 0, 0), (0, 0, 0, 0), (0, 0, 0), Some(100), 0xf32e1408ddd3acfb),
        ("no-starts-given", (2, 0, 0), (0, 0, 0, 0), (1, 0, 0), Some(100), 0xea84d908d8ec1b10),
        ("an-offer-during-a-trial", (1, 1, 0), (2, 1, 0, 2), (6, 0, 0), Some(105), 0x38d263a794ba3c02),
        ("an-older-image-after-one-was-kept", (3, 2, 0), (2, 1, 0, 2), (7, 0, 0), Some(105), 0xbdef089106849d58),
        ("two-updates-one-after-the-other", (4, 2, 0), (2, 2, 0, 1), (8, 0, 0), Some(110), 0xfe727ba2a6c32a11),
        ("an-image-the-verifier-refuses", (3, 0, 0), (1, 0, 0, 0), (3, 0, 0), Some(100), 0x77288312c658ddda),
        ("an-image-older-than-it-says", (4, 1, 0), (2, 1, 0, 0), (7, 0, 0), Some(105), 0x1ea4ec5ec47518a0),
        ("older-than-it-says-and-not-below-the-floor", (4, 2, 0), (2, 1, 0, 0), (8, 0, 0), Some(105), 0x76e6b055ba81c2cb),
        ("the-kept-image-is-damaged", (2, 1, 2), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xee976ba89954477a),
        ("the-kept-image-is-damaged-and-an-image-never-staged-does-not-run", (1, 1, 2), (1, 0, 0, 0), (3, 0, 0), Some(100), 0x17002b89c3347e81),
        ("damaged-during-a-trial", (1, 2, 2), (1, 0, 0, 0), (5, 0, 0), Some(100), 0xfd975e8b9925471c),
        ("an-image-that-gave-its-trial-up-and-the-kept-one-is-damaged", (2, 1, 2), (1, 0, 1, 0), (4, 0, 0), Some(100), 0xaf98903c9a7bd0bf),
        ("the-trial-image-is-damaged", (3, 1, 0), (1, 0, 0, 0), (4, 0, 0), Some(100), 0xe1bdec0546041bd5),
        ("every-kind-of-write-cut-at-every-field", (13, 24, 0), (12, 12, 0, 0), (60, 36, 0), Some(112), 0x642c128c2f129c01),
        ("stagings-cut-at-every-field", (13, 1, 0), (1, 1, 0, 0), (16, 12, 0), Some(105), 0x3fd850b43c1ae2a0),
        ("the-keeping-cut-short", (2, 2, 0), (1, 1, 0, 0), (5, 1, 0), Some(105), 0xe7983cde621675af),
        ("the-keeping-cut-after-its-last-byte", (2, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa03dd8a29ad7b25b),
        ("the-staging-cut-short", (3, 1, 0), (1, 0, 0, 0), (3, 1, 0), Some(100), 0x02cd43bae659f372),
        ("a-start-cut-short", (3, 1, 0), (1, 0, 0, 0), (4, 1, 0), Some(100), 0x58203eb6e83b33e3),
        ("settled-twice", (4, 1, 0), (1, 1, 0, 0), (6, 1, 0), Some(105), 0x7c0e4609f3c4f825),
        ("a-store-nearly-spent", (1, 1, 2), (1, 0, 0, 1), (3, 0, 4), Some(100), 0xd40a1fe17ce071e8),
        ("a-store-of-zeros", (0, 0, 4), (0, 0, 0, 0), (0, 0, 0), None, 0x05c46dafc9fdb8ce),
        ("a-store-erased-to-ones", (0, 0, 4), (0, 0, 0, 0), (0, 0, 0), None, 0x05c46dafc9fdb8ce),
        ("one-whole-copy-and-one-erased", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("one-erased-and-one-whole-copy", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-trial-as-found", (2, 2, 0), (0, 0, 0, 1), (3, 0, 0), Some(100), 0x1c97bef8ec9e86e5),
        ("two-copies-whose-numbers-are-not-neighbours", (0, 0, 4), (0, 0, 0, 0), (0, 0, 0), None, 0x05c46dafc9fdb8ce),
        ("the-newer-copy-has-the-lower-floor", (0, 0, 4), (0, 0, 0, 0), (0, 0, 0), None, 0x05c46dafc9fdb8ce),
        ("a-floor-above-every-image", (0, 0, 4), (0, 0, 0, 1), (0, 0, 0), Some(200), 0xc3714929d8e89b1c),
        ("a-copy-with-one-bit-changed", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-a-slot-that-is-not-there", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-starts-left-and-no-trial", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-the-number-zero", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-a-trial-in-the-kept-slot", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-another-layout", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-the-layout-before-this-one", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-over-a-mark-that-is-not-one", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-right-checksum-and-the-number-not-the-same-at-both-ends", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-copy-written-out-byte-by-byte", (3, 1, 0), (1, 1, 0, 0), (4, 0, 0), Some(105), 0xa3d238758e4b0035),
        ("a-trial-written-out-byte-by-byte", (2, 2, 0), (0, 0, 0, 1), (3, 0, 0), Some(100), 0x1c97bef8ec9e86e5),
        ("a-second-copy-of-the-factory-image-runs", (3, 0, 0), (0, 0, 0, 0), (1, 0, 0), Some(100), 0x56050d1abdb6220b),
        ("a-marked-slot-written-out-byte-by-byte", (1, 0, 2), (0, 0, 0, 0), (0, 0, 0), Some(100), 0x80b843ebac98f9c2),
        ("a-store-written-for-the-first-time", (2, 1, 1), (1, 1, 0, 0), (5, 0, 0), Some(105), 0x52eb6b1de25e2af3),
        ("the-first-write-cut-short", (2, 0, 2), (0, 0, 0, 0), (2, 1, 0), Some(100), 0x452b17c60300880b),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "update_store").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), lives.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, expected) in seeds.iter().zip(lives) {
        let r = rf_fuzz::update_under(&seed.bytes);
        let got: Life = (expected.0, (r.kept_starts, r.trial_starts, r.recovery_starts), (r.staged, r.kept, r.given_up, r.refused), (r.writes, r.cut, r.spent), r.floor, r.digest);
        assert_eq!(got, expected, "{:#018x}", r.digest);
    }
    let digest = |name: &str| lives.iter().find(|s| s.0 == name).unwrap().5;
    // a write cut after its last byte is a whole write
    assert_eq!(digest("the-keeping-cut-after-its-last-byte"), digest("an-update-kept"));
    // a copy that is not whole is as good as an erased one, whatever its checksum
    for name in ["one-erased-and-one-whole-copy", "a-copy-written-out-byte-by-byte", "a-right-checksum-over-a-trial-in-the-kept-slot", "a-right-checksum-over-the-layout-before-this-one", "a-right-checksum-over-a-mark-that-is-not-one", "a-copy-with-one-bit-changed", "a-right-checksum-over-a-slot-that-is-not-there", "a-right-checksum-over-starts-left-and-no-trial", "a-right-checksum-over-the-number-zero", "a-right-checksum-over-another-layout", "a-right-checksum-and-the-number-not-the-same-at-both-ends"] {
        assert_eq!(digest(name), digest("one-whole-copy-and-one-erased"), "{name}");
    }
    assert_eq!(digest("a-trial-written-out-byte-by-byte"), digest("a-trial-as-found"));
    // every count is above nothing in some seed
    for (at, what) in ["recovery", "given up", "refused", "cut", "spent"].iter().enumerate() {
        assert!(lives.iter().any(|s| [s.1 .2, s.2 .2, s.2 .3, s.3 .1, s.3 .2][at] > 0), "{what}");
    }
    // a second copy of the factory's image runs when the first is damaged; marked as
    // holding nothing proven, the same slot does not
    let starts = |name: &str| lives.iter().find(|s| s.0 == name).unwrap().1;
    assert_eq!((starts("a-second-copy-of-the-factory-image-runs"), starts("a-marked-slot-written-out-byte-by-byte")), ((3, 0, 0), (1, 0, 2)));
}

#[test]
fn the_seeds_for_the_tracks_hold_the_pairs_they_are_named_for() {
    use track_check::Verdict as V;
    // (name, metres the two places are at least apart, the verdict with the least speed
    // that joins them in tenths of a knot)
    type Pair = (&'static str, Option<u64>, V);
    let pairs: [Pair; 24] = [
        ("the-same-place", Some(0), V::Possible { at_least_knots10: 0 }),
        ("six-degrees-along-the-equator", Some(659432), V::Possible { at_least_knots10: 148 }),
        ("three-degrees-along-a-meridian", Some(329829), V::Possible { at_least_knots10: 74 }),
        ("pole-to-pole", Some(11652886), V::Possible { at_least_knots10: 2621 }),
        ("half-way-round-the-equator", Some(11652886), V::Possible { at_least_knots10: 2621 }),
        ("the-other-side-of-the-earth", Some(11894560), V::Possible { at_least_knots10: 2676 }),
        ("across-the-date-line", Some(1299), V::Possible { at_least_knots10: 42 }),
        ("across-the-date-line-on-the-equator", Some(1319), V::Possible { at_least_knots10: 42 }),
        ("across-the-prime-meridian-on-the-equator", Some(659432), V::Possible { at_least_knots10: 148 }),
        ("from-the-equator-to-60-north-half-way-round", Some(8577931), V::Possible { at_least_knots10: 1929 }),
        ("the-other-side-of-the-earth-in-a-millisecond", Some(11894560), V::ImplausibleTrack { at_least_knots10: 4294967295 }),
        ("round-a-pole", Some(50863), V::Possible { at_least_knots10: 11 }),
        ("off-the-globe-to-the-north", None, V::Unknown),
        ("off-the-globe-to-the-east", None, V::Unknown),
        ("no-time-can-have-passed", Some(329), V::Unknown),
        ("the-longest-time", Some(98959), V::Possible { at_least_knots10: 0 }),
        ("a-ship-that-jumps", Some(98959), V::ImplausibleTrack { at_least_knots10: 32053 }),
        ("a-ship-that-takes-a-day-over-it", Some(98959), V::Possible { at_least_knots10: 22 }),
        ("a-ship-under-way", Some(329), V::Possible { at_least_knots10: 100 }),
        ("a-step-north-and-a-step-east", Some(134), V::Possible { at_least_knots10: 260 }),
        ("an-airliner", Some(2528), V::Possible { at_least_knots10: 4875 }),
        ("an-airliner-that-jumps", Some(13194), V::ImplausibleTrack { at_least_knots10: 25608 }),
        ("an-error-larger-than-the-distance", Some(109), V::Possible { at_least_knots10: 0 }),
        ("a-millisecond-apart", Some(466), V::ImplausibleTrack { at_least_knots10: 9058315 }),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "track_pair").collect();
    assert_eq!(seeds.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), pairs.iter().map(|s| s.0).collect::<Vec<_>>());
    for (seed, expected) in seeds.iter().zip(pairs) {
        let r = rf_fuzz::track_under(&seed.bytes);
        assert_eq!((expected.0, r.metres, r.verdict), expected);
    }
    // every verdict is among the seeds
    assert!(pairs.iter().any(|s| s.2 == V::Unknown) && pairs.iter().any(|s| matches!(s.2, V::Possible { .. })) && pairs.iter().any(|s| matches!(s.2, V::ImplausibleTrack { .. })));
}

#[test]
fn the_seeds_for_the_clock_hold_the_lives_they_are_named_for() {
    use evidence_time::State as S;
    // (name; readings taken with a bound, taken with none, found apart from the clock;
    // readings refused for no source, no authentication, too large a step, being no
    // better; the clock at the end: its state, whether its bounds hold, its bound in
    // microseconds; every answer to a reading folded together)
    type Life = (&'static str, (u32, u32, u32), [u32; 4], S, bool, u64, u64);
    let lives: [Life; 22] = [
        ("never-set", (0, 0, 0), [1, 0, 0, 0], S::Never, true, 18446744073709551615, 0xf3035a6ef9352110),
        ("set-once-and-left-for-a-year", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 3162942293, 0x3663f7e5365c8980),
        ("a-reading-early-by-all-it-states", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 740073, 0x2f74d17f2be00531),
        ("a-reading-late-by-all-it-states", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 740073, 0x1e71076ed9023dcb),
        ("dated-back-from-when-it-was-set", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 20000, 0xd2d7ef72a7c9e8e2),
        ("set-again-and-narrower", (2, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 20101, 0x58d1fe5a25dfc0fd),
        ("no-better-and-refused", (1, 0, 0), [0, 0, 0, 1], S::Synchronised, true, 20101, 0x0148b229e5adfe18),
        ("an-estimate-with-no-bound-then-a-bound", (1, 2, 0), [0, 2, 0, 0], S::Synchronised, true, 20000, 0xcd5ff20110cdb71d),
        ("a-true-clock-and-an-untrue-reading-found-apart", (2, 0, 1), [0, 0, 0, 0], S::Synchronised, true, 3600380639, 0x7732cffe3399f436),
        ("an-untrue-reading-first-and-a-true-one-found-apart", (2, 0, 1), [0, 0, 0, 0], S::Synchronised, true, 3600361139, 0xa78e69f1f3b4c55f),
        ("an-untrue-reading-taken-unnoticed", (2, 0, 0), [0, 0, 0, 0], S::Synchronised, false, 601, 0x1442628c1b0e2c1f),
        ("an-untrue-reading-taken-unnoticed-and-found-by-the-next", (3, 0, 1), [0, 0, 0, 0], S::Synchronised, true, 2101, 0xdb37a6c528022cd8),
        ("too-large-a-step", (1, 0, 0), [0, 0, 1, 0], S::Synchronised, true, 380037, 0xd37ce2d35cf38024),
        ("no-step-allowed", (2, 0, 0), [0, 0, 1, 0], S::Synchronised, true, 6002, 0x8cdd988be4d08b56),
        ("the-most-drift-a-configuration-may-state", (2, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 500, 0x64214d0dd94ef48e),
        ("the-least-drift", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 63072065, 0xdcf900c3fdb1a25a),
        ("five-microseconds-after-the-epoch", (2, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 8660865, 0xbab2d0a067a73440),
        ("to-the-last-time-there-is", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 6307850784, 0xfa6fc6cfe07f15c5),
        ("a-reading-that-states-almost-no-bound", (1, 0, 0), [0, 0, 1, 0], S::Synchronised, true, 18446744073709551615, 0x65036d2e041c967e),
        ("a-reading-that-states-no-bound-at-all", (1, 1, 0), [0, 1, 0, 0], S::Synchronised, true, 20000, 0xfe5f2378fd68ee84),
        ("the-limit-is-passed", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 740073, 0x513087ea6b2b01d5),
        ("a-bound-that-is-exactly-the-limit", (1, 0, 0), [0, 0, 0, 0], S::Synchronised, true, 60000000, 0x5e3f41accf297b39),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "clock_life").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::clock_under(&seed.bytes);
        let got: Life = (expected.0, (r.taken, r.provisional, r.disagreements), r.refused, r.state, r.sound, r.bound_us, r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    assert_eq!((life("never-set").3, life("never-set").5), (S::Never, u64::MAX));
    // found apart, the clock is right afterwards if either was
    for name in ["a-true-clock-and-an-untrue-reading-found-apart", "an-untrue-reading-first-and-a-true-one-found-apart", "an-untrue-reading-taken-unnoticed-and-found-by-the-next"] {
        assert!(life(name).1 .2 == 1 && life(name).4, "{name}");
    }
    // an untrue reading that states less than the clock's bound and lies inside it is
    // taken, and nothing here can know: this check knows only because it keeps the world
    assert_eq!((life("an-untrue-reading-taken-unnoticed").1, life("an-untrue-reading-taken-unnoticed").4), ((2, 0, 0), false));
    // every kind of refusal is among them, and an estimate with no bound
    for (at, why) in ["no source", "not authenticated", "too large a step", "no better"].iter().enumerate() {
        assert!(lives.iter().any(|l| l.2[at] > 0), "{why}");
    }
    assert!(lives.iter().any(|l| l.1 .1 > 0));
    // two hours at 100 parts in a million on top of the 20 ms the reading stated
    assert_eq!(life("the-limit-is-passed").5, 20_000 + 720_073);
    // a bound of exactly the limit (`rf_fuzz::CLOCK_LIMIT_US`), which is not above it
    assert_eq!(life("a-bound-that-is-exactly-the-limit").5, rf_fuzz::CLOCK_LIMIT_US[1]);
    // a bound too large to hold is no bound, from a clock that counts as synchronised
    assert_eq!((life("a-reading-that-states-almost-no-bound").3, life("a-reading-that-states-almost-no-bound").5), (S::Synchronised, u64::MAX));
}

#[test]
fn the_seeds_for_time_on_air_hold_the_lives_they_are_named_for() {
    // (name; windows counted, and readings of a window already counted; readings that
    // counted for nothing: in no slice, refused, out of order, too old, not measured;
    // restarts; times a sum went above and came back; each slice's sum at the end in
    // microseconds; every change folded together)
    type Air = (&'static str, (u32, u32), [u64; 5], u64, (u64, u64), [u64; 3], u64);
    let lives: [Air; 18] = [
        ("a-thousandth-on-air-is-never-above", (70, 0), [0, 0, 0, 0, 0], 0, (0, 0), [0, 3540000, 0], 0xcbf29ce484222325),
        ("always-on-air-is-above-after-one-window", (1, 0), [0, 0, 0, 0, 0], 0, (1, 0), [0, 10000000, 0], 0xc1f6ba369b272fe6),
        ("above-until-the-hour-has-passed", (1, 0), [0, 0, 0, 0, 0], 0, (1, 1), [0, 0, 0], 0xf2e4a46e079fa8a6),
        ("above-and-the-unit-starts-again", (2, 0), [0, 0, 0, 0, 0], 1, (1, 1), [0, 1000000, 0], 0x11df6b77128ef2c7),
        ("two-spans-of-one-window-count-once", (1, 3), [0, 0, 0, 0, 0], 0, (0, 0), [29970000, 0, 0], 0xcbf29ce484222325),
        ("a-window-that-began-inside-the-last", (2, 0), [0, 0, 1, 0, 0], 0, (0, 0), [11000000, 0, 0], 0xcbf29ce484222325),
        ("a-reading-from-the-boot-before", (1, 0), [0, 0, 1, 0, 0], 0, (0, 0), [1000000, 0, 0], 0xcbf29ce484222325),
        ("readings-that-count-for-nothing", (1, 0), [2, 3, 0, 0, 1], 0, (0, 0), [1000000, 0, 0], 0xcbf29ce484222325),
        ("reported-late-and-counted-where-it-began", (2, 0), [0, 0, 1, 0, 0], 0, (0, 0), [2000000, 0, 0], 0xcbf29ce484222325),
        ("reported-later-than-the-hour-keeps", (2, 0), [0, 0, 0, 1, 0], 0, (0, 0), [1000000, 0, 0], 0xcbf29ce484222325),
        ("nine-times-the-limit-of-the-widest-slice", (58, 0), [0, 0, 0, 0, 0], 0, (1, 0), [0, 0, 3480000000], 0x267ddceea590e591),
        ("half-on-air-in-stretches-cut-to-whole-per-cents", (24, 0), [0, 0, 0, 0, 0], 0, (1, 0), [120000000, 0, 0], 0xa79f94bdf00aaf1a),
        ("the-time-of-another-boot-changes-nothing", (1, 0), [0, 0, 0, 0, 0], 0, (1, 0), [0, 10000000, 0], 0xc1f6ba369b272fe6),
        ("three-slices-a-tenth-of-the-time-on-air", (60, 0), [0, 0, 0, 0, 0], 0, (2, 0), [120000000, 118800000, 120000000], 0xbbc6690b13e56fa2),
        ("windows-twenty-minutes-apart", (6, 0), [0, 0, 0, 0, 0], 0, (1, 0), [90000000, 0, 0], 0x29079f2a4de3660f),
        ("windows-that-are-not-whole-milliseconds", (3, 0), [0, 0, 0, 0, 0], 0, (0, 0), [5991, 0, 0], 0xcbf29ce484222325),
        ("back-to-exactly-the-limit", (37, 0), [0, 0, 0, 0, 0], 0, (1, 1), [0, 3600000, 0], 0xb90241e2f877a5e1),
        ("between-the-limit-and-twice-the-limit", (8, 0), [0, 0, 0, 0, 0], 0, (1, 0), [0, 4000000, 0], 0x6f872d58f548da20),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "airtime").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::airtime_under(&seed.bytes);
        let got: Air = (expected.0, (r.counted, r.again), r.dropped, r.restarts, (r.above, r.no_longer), r.on_air_us, r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    // 70 minutes at a thousandth: the sum is the last 59 parts' 60 ms each, and never above
    assert_eq!((life("a-thousandth-on-air-is-never-above").4, life("a-thousandth-on-air-is-never-above").5), ((0, 0), [0, 59 * 60_000, 0]));
    assert_eq!(life("always-on-air-is-above-after-one-window").4, (1, 0));
    for name in ["above-until-the-hour-has-passed", "above-and-the-unit-starts-again"] {
        assert_eq!(life(name).4, (1, 1), "{name}");
    }
    // 10 s cut to a whole per cent, then the same window again in full, over 30 s a
    // thousandth less, and over 1 s: once, by the largest
    assert_eq!((life("two-spans-of-one-window-count-once").1, life("two-spans-of-one-window-count-once").5[0]), ((1, 3), 29_970_000));
    assert_eq!(life("readings-that-count-for-nothing").2, [2, 3, 0, 0, 1]);
    // every way of counting for nothing is among them, and a restart
    for (at, why) in ["in no slice", "refused", "out of order", "too old", "not measured"].iter().enumerate() {
        assert!(lives.iter().any(|l| l.2[at] > 0), "{why}");
    }
    assert!(lives.iter().any(|l| l.3 > 0));
    // the 55th minute passes nine times the limit, and the sum goes on to 58 minutes
    assert_eq!((life("nine-times-the-limit-of-the-widest-slice").4, life("nine-times-the-limit-of-the-widest-slice").5[2]), ((1, 0), 58 * 60_000_000));
    assert_eq!(life("the-time-of-another-boot-changes-nothing").4, (1, 0));
    assert_eq!(life("windows-that-are-not-whole-milliseconds").5[0], 3 * 1_997);
    // back at the limit itself is no longer above; between the limit and twice the limit
    // nothing more is said
    assert_eq!((life("back-to-exactly-the-limit").4, life("back-to-exactly-the-limit").5[1]), ((1, 1), 3_600_000));
    assert_eq!((life("between-the-limit-and-twice-the-limit").4, life("between-the-limit-and-twice-the-limit").5[1]), ((1, 0), 4_000_000));
}

#[test]
fn the_seeds_for_the_meter_hold_the_lives_they_are_named_for() {
    // (name; windows, and slices that hold a whole bin; windows that gave a share, and
    // those that gave none for want of a floor, for a floor that moved, for frames that
    // were not the ones counted; in measured windows, the frames in which a whole bin
    // of each slice was on air, and those in which anything in the slice was; what a
    // tally holds for each slice at the end, in microseconds; every share folded together)
    type Metered = (&'static str, (u32, u32), (u32, [u32; 3]), [u32; 3], [u32; 3], [u64; 3], u64);
    let lives: [Metered; 21] = [
        ("no-share-before-a-floor", (1, 3), (0, [1, 0, 0]), [0, 0, 0], [0, 0, 0], [0, 0, 0], 0xd582fcb94ad7e744),
        ("on-air-in-the-lowest-bin-of-each-slice", (2, 3), (1, [1, 0, 0]), [3, 3, 3], [3, 3, 3], [30000, 30000, 30000], 0x36998037cdcc934e),
        ("on-air-in-the-highest-bin-of-each-slice", (2, 3), (1, [1, 0, 0]), [3, 3, 3], [3, 3, 3], [30000, 30000, 30000], 0x36998037cdcc934e),
        ("at-the-limit-is-on-air-and-a-tenth-under-is-not", (2, 3), (1, [1, 0, 0]), [4, 4, 4], [4, 4, 4], [40000, 40000, 40000], 0x6472515edad41b04),
        ("the-bin-below-reaches-over-the-edge", (2, 3), (1, [1, 0, 0]), [0, 0, 0], [3, 3, 3], [0, 0, 0], 0x07e74546cb507a97),
        ("the-bin-below-ends-on-the-edge", (2, 3), (1, [1, 0, 0]), [0, 0, 0], [0, 0, 0], [0, 0, 0], 0x07e74546cb507a97),
        ("a-floor-that-moved", (3, 3), (1, [1, 1, 0]), [3, 3, 3], [3, 3, 3], [30000, 30000, 30000], 0x0818d23006a2004f),
        ("frames-that-are-not-the-ones-counted", (5, 3), (1, [1, 0, 3]), [3, 3, 3], [3, 3, 3], [30000, 30000, 30000], 0x89b35f7ac53d250f),
        ("spectra-of-another-length-in-between", (2, 3), (1, [1, 0, 0]), [1, 0, 0], [1, 0, 0], [9990, 0, 0], 0x26541d779b8c725d),
        ("a-floor-that-drops", (3, 3), (2, [1, 0, 0]), [2, 2, 2], [2, 2, 2], [19980, 19980, 19980], 0xbf2ff6372d568750),
        ("a-floor-that-rises", (3, 3), (2, [1, 0, 0]), [2, 2, 2], [2, 2, 2], [19980, 19980, 19980], 0xbf2ff6372d568750),
        ("a-floor-as-high-as-a-level-goes", (3, 3), (2, [1, 0, 0]), [3, 3, 3], [3, 3, 3], [30000, 30000, 30000], 0x6e973f91d3927c11),
        ("a-threshold-nothing-reaches", (2, 3), (1, [1, 0, 0]), [0, 0, 0], [0, 0, 0], [0, 0, 0], 0x07e74546cb507a97),
        ("a-threshold-only-the-loudest-reaches", (2, 3), (1, [1, 0, 0]), [1, 0, 0], [1, 0, 0], [9990, 0, 0], 0x26541d779b8c725d),
        ("on-air-at-the-floor-itself", (2, 3), (1, [1, 0, 0]), [1, 0, 1], [1, 0, 1], [9990, 0, 9990], 0x9786eff073e2fc0f),
        ("one-bin-in-the-widest-slice-and-none-in-the-others", (3, 1), (2, [1, 0, 0]), [3, 0, 0], [6, 0, 0], [30000, 0, 0], 0x2a40c3f2b4b034de),
        ("edges-on-half-hertz", (2, 1), (1, [1, 0, 0]), [2, 0, 0], [3, 0, 0], [19980, 0, 0], 0xb0bbb2037a75adfb),
        ("one-frame-in-three", (2, 3), (1, [1, 0, 0]), [1, 1, 1], [1, 1, 1], [9990, 9990, 9990], 0xc91cdc4caba1c38d),
        ("one-frame-in-forty", (2, 3), (1, [1, 0, 0]), [0, 1, 0], [0, 1, 0], [0, 10000, 0], 0xd4305e8ff2c3678e),
        ("a-window-of-one-frame", (3, 3), (2, [1, 0, 0]), [1, 1, 1], [1, 1, 1], [10000, 10000, 10000], 0xa5c4a574a889dc1d),
        ("a-minute-between-windows-and-the-unit-starts-again", (5, 3), (4, [1, 0, 0]), [32, 32, 32], [32, 32, 32], [160000, 160000, 160000], 0xea757a0be2c8e38c),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "airtime_meter").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::meter_under(&seed.bytes);
        let got: Metered = (expected.0, (r.windows, r.watched), (r.measured, r.unmeasured), r.on_frames, r.true_frames, r.on_air_us, r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    assert_eq!(life("no-share-before-a-floor").2, (0, [1, 0, 0]));
    // three frames of 10 ms, all on air in every slice
    for name in ["on-air-in-the-lowest-bin-of-each-slice", "on-air-in-the-highest-bin-of-each-slice"] {
        assert_eq!((life(name).3, life(name).5), ([3, 3, 3], [30_000, 30_000, 30_000]), "{name}");
    }
    assert_eq!((life("at-the-limit-is-on-air-and-a-tenth-under-is-not").3, life("at-the-limit-is-on-air-and-a-tenth-under-is-not").5), ([4, 4, 4], [40_000, 40_000, 40_000]));
    // on air in the slice, in a bin that reaches over its edge: not counted
    assert_eq!((life("the-bin-below-reaches-over-the-edge").3, life("the-bin-below-reaches-over-the-edge").4), ([0, 0, 0], [3, 3, 3]));
    assert_eq!((life("the-bin-below-ends-on-the-edge").3, life("the-bin-below-ends-on-the-edge").4), ([0, 0, 0], [0, 0, 0]));
    assert_eq!(life("a-floor-that-moved").2, (1, [1, 1, 0]));
    assert_eq!(life("frames-that-are-not-the-ones-counted").2, (1, [1, 0, 3]));
    // every reason for no share is among them
    for (at, why) in ["no floor yet", "the floor moved", "not the frames counted"].iter().enumerate() {
        assert!(lives.iter().any(|l| l.2 .1[at] > 0), "{why}");
    }
    assert_eq!(life("spectra-of-another-length-in-between").3, [1, 0, 0]);
    for name in ["a-floor-that-drops", "a-floor-that-rises"] {
        assert_eq!((life(name).2 .0, life(name).3), (2, [2, 2, 2]), "{name}");
    }
    // nothing is as loud as the highest floor and six decibels, or as the highest threshold
    assert_eq!(life("a-floor-as-high-as-a-level-goes").3, [3, 3, 3]);
    assert_eq!((life("a-threshold-nothing-reaches").2 .0, life("a-threshold-nothing-reaches").3), (1, [0, 0, 0]));
    assert_eq!(life("a-threshold-only-the-loudest-reaches").3, [1, 0, 0]);
    assert_eq!(life("on-air-at-the-floor-itself").3, [1, 0, 1]);
    assert_eq!(life("one-bin-in-the-widest-slice-and-none-in-the-others").1, (3, 1));
    // one frame in three is 333 thousandths of 30 ms, cut to 9 990 µs; one in forty is 25 of 400 ms
    assert_eq!(life("one-frame-in-three").5, [9_990, 9_990, 9_990]);
    assert_eq!(life("one-frame-in-forty").5, [0, 10_000, 0]);
    assert_eq!(life("a-window-of-one-frame").3, [1, 1, 1]);
    // what was counted before the unit started again is not in the sum
    assert_eq!(life("a-minute-between-windows-and-the-unit-starts-again").5, [160_000, 160_000, 160_000]);
}

#[test]
fn the_seeds_for_the_ledger_hold_the_lives_they_are_named_for() {
    // (name; writes that stored an edge, that found it there, and that were refused for
    // the node quota, for want of a place, for the edge quota; edges replaced by their own
    // writer, pushed out, pushed out inside the window, and expired; nodes and edges held
    // at the end; what they are, folded together)
    type Kept = (&'static str, (u32, u32, [u32; 3]), (u32, u32, u32, u32), (u32, u32), u64);
    let lives: [Kept; 22] = [
        ("every-window-a-node", (12, 0, [0, 0, 0]), (0, 0, 0, 0), (13, 12), 0xf5191eaf94d2c624),
        ("on-use-one-standing-edge", (1, 11, [0, 0, 0]), (0, 0, 0, 0), (2, 1), 0xc9d4f0a9fd2ff9de),
        ("every-kind-of-record", (15, 3, [0, 0, 0]), (0, 0, 0, 0), (12, 15), 0x63a9bfe09be03f1c),
        ("again-a-second-before-the-window-ends", (1, 1, [0, 0, 0]), (0, 0, 0, 0), (2, 1), 0xddcf6a435de8389f),
        ("again-when-the-window-has-passed", (2, 0, [0, 0, 0]), (0, 0, 0, 1), (2, 1), 0xb2834c7a5343a298),
        ("a-sweep-a-second-early-takes-nothing", (1, 0, [0, 0, 0]), (0, 0, 0, 0), (2, 1), 0x7e584e862a337a4f),
        ("a-sweep-at-the-window-takes-it", (2, 0, [0, 0, 0]), (0, 0, 0, 1), (2, 1), 0x266f49c6e11b3ff8),
        ("a-writer-at-its-node-quota", (3, 0, [5, 0, 0]), (0, 0, 0, 0), (4, 3), 0xe0aa25d60eeab6f1),
        ("a-writer-at-its-edge-quota-replaces-its-own", (6, 0, [0, 0, 0]), (1, 0, 0, 0), (5, 5), 0xa21a7d71d237a2d4),
        ("a-writer-at-its-edge-quota-with-none-in-reach", (11, 0, [0, 0, 5]), (8, 0, 0, 0), (5, 3), 0xa8a76384edc58c36),
        ("two-full-sets-lose-the-oldest", (17, 0, [0, 0, 0]), (0, 1, 1, 0), (10, 16), 0x0a2993169bfecafb),
        ("two-full-sets-lose-one-past-the-window", (17, 0, [0, 0, 0]), (0, 1, 0, 0), (10, 16), 0xba1dd6fe8ff21a5f),
        ("the-edge-that-makes-room-is-the-last-at-a-node-that-is-needed", (17, 0, [0, 0, 0]), (0, 1, 1, 0), (9, 16), 0x1edf4cb30039d80e),
        ("no-place-for-two-nodes-and-nobody-pays", (16, 0, [0, 1, 0]), (0, 0, 0, 0), (15, 16), 0x1e95508380874d98),
        ("a-node-table-that-is-full", (15, 0, [0, 5, 0]), (0, 0, 0, 0), (16, 15), 0xdd3ebb319f45083e),
        ("an-edge-from-a-node-to-itself", (1, 1, [0, 0, 0]), (0, 0, 0, 1), (0, 0), 0xcbf29ce484222325),
        ("a-node-outlives-the-edge-that-brought-it", (2, 0, [0, 0, 0]), (0, 0, 0, 1), (2, 1), 0x38732bfdc2364c1a),
        ("two-kinds-of-edge-between-the-same-nodes", (2, 1, [0, 0, 0]), (0, 0, 0, 1), (2, 1), 0xdf4f4a65cb4c2f29),
        ("no-place-for-a-node-is-said-before-the-edge-quota", (14, 0, [0, 10, 0]), (0, 0, 0, 0), (16, 14), 0x0add2c3c106dda62),
        ("a-window-of-a-second", (3, 1, [0, 0, 0]), (0, 0, 0, 3), (0, 0), 0xcbf29ce484222325),
        ("four-writers-over-one-storage", (11, 20, [25, 42, 0]), (0, 0, 0, 0), (16, 11), 0xf5394eed19cd021d),
        ("four-writers-with-room", (34, 34, [26, 0, 4]), (7, 0, 0, 0), (27, 27), 0xd1bbcc36578c4db7),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "graph_ledger").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::ledger_under(&seed.bytes);
        let got: Kept = (expected.0, (r.stored, r.seen, r.refused), (r.replaced, r.evicted, r.premature, r.expired), (r.nodes, r.edges), r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    // twelve windows: a node each and their sensor, or one edge from the band to the sensor
    assert_eq!((life("every-window-a-node").3, life("on-use-one-standing-edge").3), ((13, 12), (2, 1)));
    assert_eq!(life("on-use-one-standing-edge").1, (1, 11, [0, 0, 0]));
    assert_eq!((life("again-a-second-before-the-window-ends").1, life("again-a-second-before-the-window-ends").2), ((1, 1, [0, 0, 0]), (0, 0, 0, 0)));
    assert_eq!((life("again-when-the-window-has-passed").1, life("again-when-the-window-has-passed").2), ((2, 0, [0, 0, 0]), (0, 0, 0, 1)));
    assert_eq!((life("a-sweep-a-second-early-takes-nothing").3, life("a-sweep-at-the-window-takes-it").3), ((2, 1), (2, 1)));
    // four nodes: the sensor and three windows
    assert_eq!((life("a-writer-at-its-node-quota").1, life("a-writer-at-its-node-quota").3), ((3, 0, [5, 0, 0]), (4, 3)));
    assert_eq!(life("a-writer-at-its-edge-quota-replaces-its-own").2, (1, 0, 0, 0));
    assert!(life("a-writer-at-its-edge-quota-with-none-in-reach").1 .2[2] > 0);
    assert_eq!((life("two-full-sets-lose-the-oldest").2, life("two-full-sets-lose-one-past-the-window").2), ((0, 1, 1, 0), (0, 1, 0, 0)));
    assert_eq!(life("the-edge-that-makes-room-is-the-last-at-a-node-that-is-needed").2, (0, 1, 1, 0));
    // refused for want of a place, and all sixteen edges are still there
    assert_eq!((life("no-place-for-two-nodes-and-nobody-pays").1, life("no-place-for-two-nodes-and-nobody-pays").3), ((16, 0, [0, 1, 0]), (15, 16)));
    assert_eq!((life("a-node-table-that-is-full").1, life("a-node-table-that-is-full").3), ((15, 0, [0, 5, 0]), (16, 15)));
    assert_eq!((life("an-edge-from-a-node-to-itself").1, life("an-edge-from-a-node-to-itself").3), ((1, 1, [0, 0, 0]), (0, 0)));
    assert_eq!(life("a-node-outlives-the-edge-that-brought-it").3, (2, 1));
    // stored twice, once for each kind, and the first is swept alone
    assert_eq!((life("two-kinds-of-edge-between-the-same-nodes").1, life("two-kinds-of-edge-between-the-same-nodes").3), ((2, 1, [0, 0, 0]), (2, 1)));
    assert_eq!(life("no-place-for-a-node-is-said-before-the-edge-quota").1, (14, 0, [0, 10, 0]));
}

#[test]
fn the_seeds_for_the_band_plan_hold_the_spans_they_are_named_for() {
    // (name; spans, and those cut at zero; bands that hold a span, bands a span reaches
    // into, stated frequencies a span covers; every answer folded together)
    type Looked = (&'static str, (u32, u32), (u32, u32, u32), u64);
    let lives: [Looked; 14] = [
        ("a-band-edge-to-edge", (1, 0), (2, 2, 0), 0x9464e1698e38a3ca),
        ("a-hertz-over-either-edge", (2, 0), (2, 6, 0), 0x55644fae30fb6210),
        ("a-hertz-inside-both-edges", (1, 0), (2, 2, 0), 0x9464e1698e38a3ca),
        ("the-widest-band-of-the-slices", (1, 0), (1, 13, 3), 0x8add4c0e8054e0df),
        ("one-frequency-on-each-edge", (4, 0), (10, 10, 0), 0x09400e1336ac44d2),
        ("a-stated-frequency-by-itself", (3, 0), (0, 0, 1), 0x8b2de55a4af806c4),
        ("a-stated-frequency-as-the-lower-edge", (2, 0), (0, 0, 5), 0x7a2de06653469e43),
        ("a-stated-frequency-as-the-upper-edge", (2, 0), (0, 0, 1), 0x581cd0fa58d99645),
        ("far-under-and-far-over", (1, 0), (0, 15, 5), 0x6d922981fe93d39f),
        ("every-band-by-itself", (35, 0), (49, 67, 7), 0x973901cb552fbd07),
        ("cut-at-zero", (3, 1), (0, 23, 10), 0x19ddbf32e565b0e3),
        ("half-of-everything-around-one-band", (2, 2), (0, 70, 28), 0x7dd8a8e4232c4282),
        ("the-highest-centre-there-is", (3, 0), (0, 0, 0), 0x81d23fd7003c2305),
        ("the-lowest-centres", (4, 2), (0, 37, 18), 0x8b71694164f229d8),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "band_lookup").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::spans_under(&seed.bytes);
        let got: Looked = (expected.0, (r.spans, r.clipped), (r.contained, r.met, r.covered), r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    let table = band_plan::BANDS.len() as u32;
    // the alarm slice and the wide short-range band hold it, and still do a hertz inside
    assert_eq!((life("a-band-edge-to-edge").2 .0, life("a-hertz-inside-both-edges").2 .0), (2, 2));
    // a hertz over an edge only the wide band does, each time
    assert_eq!(life("a-hertz-over-either-edge").2 .0, 2);
    assert_eq!((life("every-band-by-itself").1 .0, life("every-band-by-itself").2 .0 >= table), (table, true));
    // half of everything reaches into every band and covers every stated frequency
    assert_eq!(life("half-of-everything-around-one-band").2, (0, 2 * table, 2 * band_plan::CENTRES.len() as u32));
    assert_eq!(life("cut-at-zero").1, (3, 1));
    // on the frequency it is covered, a hertz off it is not; above it lie the two of the ships
    assert_eq!(life("a-stated-frequency-by-itself").2, (0, 0, 1));
    assert_eq!(life("a-stated-frequency-as-the-lower-edge").2, (0, 0, 3 + 2));
    assert_eq!(life("a-stated-frequency-as-the-upper-edge").2, (0, 0, 1));
}

#[test]
fn the_seeds_for_two_nodes_hold_the_lives_they_are_named_for() {
    // (name; records measured, frames, waits that ran out, records overwritten; taken, set
    // aside, missing; repeated, early, over the rate, starts seen; taken from the peer that
    // lies; all of what was taken and missing folded together)
    type Told = (&'static str, (u32, u32, u32, u32), (u32, u32, u32), (u32, u32, u32, u32), u32, u64);
    let lives: [Told; 30] = [
        ("one-of-each-kind-arrives", (8, 8, 0, 0), (8, 0, 0), (0, 0, 0, 0), 0, 0x09036dece10fe6dd),
        ("more-than-may-be-on-their-way-at-once", (12, 12, 0, 0), (12, 0, 0), (0, 0, 0, 0), 0, 0x3796443c21d7fc01),
        ("a-frame-is-lost-and-the-rest-is-early", (4, 8, 1, 0), (4, 0, 0), (1, 3, 0, 0), 0, 0x95e46befc5277499),
        ("the-answers-are-lost", (3, 4, 1, 0), (3, 0, 0), (1, 0, 0, 0), 0, 0x592ee668c6335a26),
        ("a-frame-comes-twice", (2, 2, 0, 0), (2, 0, 0), (1, 0, 0, 0), 0, 0x015d896c0030865f),
        ("an-answer-comes-twice-and-out-of-order", (3, 3, 0, 0), (3, 0, 0), (0, 0, 0, 0), 0, 0x592ee668c6335a26),
        ("a-break-longer-than-the-buffer", (25, 28, 11, 8), (17, 0, 8), (0, 0, 0, 0), 0, 0x18123ef5644e73e4),
        ("a-break-shorter-than-the-buffer", (11, 19, 8, 0), (11, 0, 0), (0, 0, 0, 0), 0, 0x7bfccb8856e9426e),
        ("the-waits-double-up-to-the-longest", (1, 9, 8, 0), (1, 0, 0), (0, 0, 0, 0), 0, 0x92dc9c1906312bb4),
        ("the-waits-stay-as-they-are", (1, 10, 9, 0), (1, 0, 0), (0, 0, 0, 0), 0, 0x92dc9c1906312bb4),
        ("room-for-one-overwritten-on-its-way", (3, 3, 0, 1), (3, 0, 0), (0, 0, 0, 0), 0, 0x592ee668c6335a26),
        ("the-answer-to-one-overwritten-ends-the-wait", (6, 13, 2, 2), (5, 0, 1), (0, 0, 0, 0), 0, 0x538e324435456d36),
        ("the-first-node-starts-again", (6, 6, 0, 0), (4, 0, 0), (0, 0, 0, 1), 0, 0x95991c208167a7e0),
        ("it-starts-again-and-overwrites-before-it-is-heard", (7, 5, 0, 2), (5, 0, 2), (0, 0, 0, 1), 0, 0x893dd7951bd8a87d),
        ("an-answer-to-an-earlier-life", (2, 2, 0, 0), (2, 0, 0), (0, 0, 0, 1), 0, 0x18fd6c47992b93c7),
        ("the-second-node-starts-again-and-knows-where-it-stood", (3, 3, 0, 0), (3, 0, 0), (1, 0, 0, 0), 0, 0x592ee668c6335a26),
        ("the-second-node-forgot", (4, 7, 1, 0), (5, 0, 0), (0, 0, 0, 0), 0, 0x08ede3d256d3f440),
        ("it-forgot-and-the-first-to-come-is-not-its-turn", (6, 7, 1, 2), (5, 0, 0), (0, 1, 0, 0), 0, 0x2c05a48145bb2138),
        ("times-as-far-off-as-they-may-be-and-further", (4, 4, 0, 0), (3, 1, 0), (0, 0, 0, 0), 0, 0x68ff6d8a6f4861fa),
        ("a-clock-ahead-and-one-that-is-right", (8, 8, 0, 0), (6, 2, 0), (0, 0, 0, 0), 0, 0x465fc0a536f7e5f5),
        ("over-the-rate-and-sent-again", (6, 15, 3, 0), (6, 0, 0), (1, 0, 8, 0), 0, 0xef11f5c58e70fca3),
        ("a-lie-is-taken-as-a-lie", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 1, 0xcbf29ce484222325),
        ("a-lie-with-the-highest-numbers", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 2, 0xcbf29ce484222325),
        ("a-window-past-the-end-of-either-clock", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 1, 0xcbf29ce484222325),
        ("a-source-of-time-turned-to-none", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 2, 0xcbf29ce484222325),
        ("a-lie-from-the-future", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 2, 0xcbf29ce484222325),
        ("a-bit-turned-in-the-head", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 2, 0xcbf29ce484222325),
        ("a-bit-turned-in-each-field-of-the-body", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 2, 0xcbf29ce484222325),
        ("the-first-nodes-record-through-the-other-channel", (1, 1, 0, 0), (1, 0, 0), (0, 0, 0, 0), 0, 0x92dc9c1906312bb4),
        ("a-peer-that-claims-what-it-was-not-sent", (0, 0, 0, 0), (0, 0, 0), (0, 0, 0, 0), 0, 0xcbf29ce484222325),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "node_exchange").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::exchange_under(&seed.bytes);
        let got: Told = (expected.0, (r.measured, r.frames, r.waits_out, r.overwritten), (r.taken, r.set_aside, r.missing), (r.repeated, r.early, r.over_rate, r.restarts), r.lies, r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    assert_eq!((life("one-of-each-kind-arrives").1, life("one-of-each-kind-arrives").2), ((8, 8, 0, 0), (8, 0, 0)));
    // twenty-four in a break, room for sixteen: eight are missing, and none when they fit
    assert_eq!((life("a-break-longer-than-the-buffer").1 .3, life("a-break-longer-than-the-buffer").2), (8, (17, 0, 8)));
    assert_eq!((life("a-break-shorter-than-the-buffer").1 .3, life("a-break-shorter-than-the-buffer").2), (0, (11, 0, 0)));
    // overwritten, and it had arrived all the same
    assert_eq!((life("room-for-one-overwritten-on-its-way").1 .3, life("room-for-one-overwritten-on-its-way").2 .2), (1, 0));
    assert!(life("the-waits-stay-as-they-are").1 .2 > life("the-waits-double-up-to-the-longest").1 .2);
    assert_eq!(life("it-starts-again-and-overwrites-before-it-is-heard").2, (5, 0, 2));
    // further off than the limit is the one set aside
    assert_eq!(life("times-as-far-off-as-they-may-be-and-further").2, (3, 1, 0));
    assert!(life("over-the-rate-and-sent-again").3 .2 > 0 && life("over-the-rate-and-sent-again").2 == (6, 0, 0));
    assert!(life("it-forgot-and-the-first-to-come-is-not-its-turn").3 .1 > 0);
    // fifteen turned bits, and only the one that makes a floor a span leaves a record that can be
    assert_eq!(life("a-bit-turned-in-each-field-of-the-body").4, 2);
    assert_eq!(life("the-first-nodes-record-through-the-other-channel").4, 0);
    assert!(life("a-lie-is-taken-as-a-lie").4 > 0 && life("a-bit-turned-in-the-head").4 > 0);
}

#[test]
fn the_seeds_for_what_both_nodes_heard_hold_the_air_they_are_named_for() {
    // (name; spans of the node and of its peer; pairs surely on air at once, proposals; told
    // too late, series crowded out; every proposal folded together)
    type Heard = (&'static str, (u32, u32), (u32, u32), (u32, u32), u64);
    let lives: [Heard; 29] = [
        ("one-emitter-both-nodes-hear", (4, 4), (4, 1), (0, 0), 0xf3ec7ae2000dbec1),
        ("at-the-least-a-proposal-asks", (1, 1), (1, 1), (0, 0), 0xf3ec7ae2000dbec1),
        ("the-peers-records-come-after-a-break", (8, 8), (8, 1), (0, 0), 0x69565bad060ecdb5),
        ("the-nodes-own-come-last", (8, 8), (8, 1), (0, 0), 0xce9ca983143b57b5),
        ("clocks-a-tenth-of-a-second-off-either-way", (5, 5), (5, 1), (0, 0), 0x92ab0d6eecdbbd55),
        ("clocks-too-far-off-to-be-sure", (6, 6), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("windows-of-different-length", (4, 20), (20, 1), (0, 0), 0x8ec380286d1fa06d),
        ("on-nine-tenths-of-the-time", (5, 5), (5, 1), (0, 0), 0x5a46649b51309c25),
        ("on-half-the-time-and-never-at-once", (5, 5), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("on-seven-tenths-each-so-four-at-least", (5, 5), (5, 1), (0, 0), 0x38341adc383b96cd),
        ("a-share-not-measured", (3, 3), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("nothing-on-air", (3, 3), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("frequencies-a-little-apart", (3, 3), (3, 1), (0, 0), 0xf3ec7ae2000dbec1),
        ("frequencies-just-under-half-apart", (3, 3), (3, 1), (0, 0), 0xf3ec7ae2000dbec1),
        ("a-narrow-span-in-a-wide-one", (3, 3), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("two-spans-side-by-side", (6, 6), (6, 2), (0, 0), 0x67d755dd047911a5),
        ("the-upper-and-the-lower", (3, 3), (0, 0), (0, 0), 0xcbf29ce484222325),
        ("two-receivers-at-each-node", (4, 4), (8, 4), (0, 0), 0x1bde40d4c57193bd),
        ("a-silence-begins-another-series", (5, 5), (5, 2), (0, 0), 0xa9f846e17ffb93b1),
        ("a-short-silence-does-not", (5, 5), (5, 1), (0, 0), 0xf3ec7ae2000dbec1),
        ("no-gap-allowed-and-a-tick-between", (4, 4), (4, 4), (0, 0), 0x9521d7f91ec711fd),
        ("little-kept-and-a-late-peer", (8, 8), (3, 1), (5, 0), 0xc74d3b82fae51455),
        ("more-series-than-places", (6, 6), (10, 7), (0, 5), 0xc1596a5c6b82686b),
        ("an-earlier-window-is-met-last", (5, 1), (3, 1), (1, 0), 0x46784ffe966dd879),
        ("an-earlier-window-is-met-last-and-stands-apart", (5, 1), (3, 3), (1, 1), 0xe197cf3213e27a9d),
        ("the-nodes-span-slips-and-the-peers-stays", (2, 2), (2, 2), (0, 0), 0xdf46eeb8a996cec1),
        ("the-peers-span-slips-and-the-nodes-stays", (2, 2), (2, 2), (0, 0), 0xdf46eeb8a996cec1),
        ("told-by-steady-clocks", (4, 4), (4, 1), (0, 0), 0x355855891e35ce35),
        ("noise-floors-are-not-spans", (0, 3), (0, 0), (0, 0), 0xcbf29ce484222325),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "heard_by_both").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::both_under(&seed.bytes);
        let got: Heard = (expected.0, (r.own, r.declared), (r.pairs, r.proposals), (r.late, r.crowded_out), r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    for once in ["one-emitter-both-nodes-hear", "at-the-least-a-proposal-asks", "the-peers-records-come-after-a-break", "the-nodes-own-come-last", "clocks-a-tenth-of-a-second-off-either-way", "windows-of-different-length", "on-nine-tenths-of-the-time", "on-seven-tenths-each-so-four-at-least", "frequencies-a-little-apart", "frequencies-just-under-half-apart", "a-short-silence-does-not", "told-by-steady-clocks"] {
        assert_eq!(life(once).2 .1, 1, "{once}");
    }
    for never in ["clocks-too-far-off-to-be-sure", "on-half-the-time-and-never-at-once", "a-share-not-measured", "nothing-on-air", "a-narrow-span-in-a-wide-one", "the-upper-and-the-lower", "noise-floors-are-not-spans"] {
        assert_eq!(life(never).2, (0, 0), "{never}");
    }
    assert_eq!((life("two-spans-side-by-side").2 .1, life("a-silence-begins-another-series").2 .1, life("two-receivers-at-each-node").2 .1), (2, 2, 4));
    // a window met out of its turn is of the series, or a series of its own
    assert_eq!((life("an-earlier-window-is-met-last").2, life("an-earlier-window-is-met-last-and-stands-apart").2 .0), ((3, 1), 3));
    assert_eq!((life("the-nodes-span-slips-and-the-peers-stays").2, life("the-peers-span-slips-and-the-nodes-stays").2), ((2, 2), (2, 2)));
    assert!(life("little-kept-and-a-late-peer").3 .0 > 0 && life("more-series-than-places").3 .1 > 0);
}

#[test]
fn the_seeds_for_a_peers_clock_hold_the_links_they_are_named_for() {
    // (name; questions, answers used and not; lives after the first, answers that could not
    // be true; times a record had a place and had none; every bound and place folded together)
    type Link = (&'static str, (u32, u32, u32), (u32, u32), (u32, u32), u64);
    let lives: [Link; 23] = [
        ("one-question-and-a-record", (1, 1, 0), (0, 0), (1, 0), 0x9400d1f4429b4d74),
        ("a-record-from-before-the-answer", (1, 1, 0), (0, 0), (1, 8), 0xc8f5a8866251d07a),
        ("no-time-passes-at-all", (1, 1, 0), (0, 0), (1, 0), 0xf6d8c05db8c1665a),
        ("an-hour-with-the-clocks-running-apart", (1, 1, 0), (0, 0), (9, 0), 0x92eab25cbaf6931a),
        ("a-day-at-the-largest-drift", (2, 2, 0), (0, 0), (11, 0), 0x492aa218fb539030),
        ("a-day-the-other-way", (2, 2, 0), (0, 0), (11, 0), 0x5d302b3fa0482773),
        ("the-question-is-held-up", (1, 1, 0), (0, 0), (1, 0), 0x97758f010bafddaa),
        ("the-answer-is-held-up", (1, 1, 0), (0, 0), (1, 0), 0x3f37e98d11343454),
        ("the-peer-keeps-it-for-a-minute", (2, 2, 0), (0, 0), (8, 0), 0xd4ae5f236e5bd67e),
        ("a-poor-answer-and-then-a-good-one", (2, 2, 0), (0, 0), (1, 0), 0xb42aa35f320ac560),
        ("a-good-answer-and-then-a-poor-one", (2, 2, 0), (0, 0), (1, 0), 0x588d6b894ea7eb06),
        ("an-answer-that-comes-twice", (1, 1, 2), (0, 0), (1, 0), 0x2139687ba8ee48af),
        ("an-answer-to-a-question-given-up", (2, 1, 1), (0, 0), (1, 0), 0xd07aec010eeba91f),
        ("the-peer-starts-again", (2, 2, 0), (1, 0), (10, 8), 0xe10ed98ec922a25f),
        ("an-answer-from-the-peers-life-before", (3, 2, 1), (0, 0), (3, 0), 0xcdc93ef54ceabe9a),
        ("an-old-lifes-answer-in-its-turn", (3, 3, 0), (1, 0), (1, 7), 0x0643e8f6ea2d0781),
        ("this-node-starts-again", (2, 1, 1), (0, 0), (1, 0), 0x173afb96ca87f8c5),
        ("a-record-from-before-this-node-began", (1, 1, 0), (0, 0), (1, 10), 0x7c567a0bb1701412),
        ("clocks-late-in-their-count", (1, 1, 0), (0, 0), (4, 0), 0x3bf325763bc01f8b),
        ("oscillators-worse-than-stated", (3, 3, 0), (0, 1), (16, 0), 0x93f5869561695c5c),
        ("a-peer-that-had-it-for-longer-than-we-waited", (1, 0, 1), (0, 0), (0, 1), 0x89cd31291d2aefa4),
        ("a-bit-turned-in-each-byte-one", (18, 5, 13), (4, 0), (0, 0), 0x3eeb4cc5e019756a),
        ("a-bit-turned-in-each-byte-two", (16, 1, 15), (0, 0), (1, 0), 0x794dca42b23efa79),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "peer_clock").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::link_under(&seed.bytes);
        let got: Link = (expected.0, (r.asked, r.measured, r.unusable), (r.restarts, r.disagreements), (r.placed, r.without), r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    for refused in ["an-answer-that-comes-twice", "an-answer-to-a-question-given-up", "an-answer-from-the-peers-life-before", "this-node-starts-again", "a-peer-that-had-it-for-longer-than-we-waited"] {
        assert!(life(refused).1 .2 > 0, "{refused}");
    }
    assert_eq!((life("the-peer-starts-again").2, life("an-old-lifes-answer-in-its-turn").2), ((1, 0), (1, 0)));
    assert!(life("oscillators-worse-than-stated").2 .1 > 0);
}

#[test]
fn the_seeds_for_two_whole_nodes_hold_the_lives_they_are_named_for() {
    // (name; for each node: records measured, spans taken from the other; told with a good
    // place, a poor one, none; proposals; proposals from a peer that lies; everything
    // between the two folded together)
    type Pair = (&'static str, ([u32; 2], [u32; 2]), ([u32; 2], [u32; 2], [u32; 2]), [u32; 2], u32, u64);
    let lives: [Pair; 27] = [
        ("both-hear-one-emitter", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0xd3c8824277c06b72),
        ("one-was-never-told-the-time", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0x11de857090e3de4b),
        ("little-room", ([7, 7], [5, 5]), ([0, 0], [5, 5], [0, 0]), [1, 1], 0, 0xc702ceacc0a7dbe5),
        ("a-break-in-the-link", ([4, 4], [4, 4]), ([4, 4], [0, 0], [0, 0]), [1, 1], 0, 0xad97be60c086f98b),
        ("a-break-longer-than-there-is-room-for", ([8, 8], [6, 6]), ([6, 6], [0, 0], [0, 0]), [1, 1], 0, 0xd6a9c6596f513c43),
        ("records-before-the-clock-is-known", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0xef5fd8f9c2ca86e8),
        ("a-poor-answer-and-spans-that-wait", ([3, 3], [3, 3]), ([3, 2], [0, 0], [0, 1]), [1, 1], 0, 0x7c4f520442f3f6e8),
        ("everything-arrives-twice", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [1, 1], 0, 0x37771cc4e47c296f),
        ("everything-out-of-order", ([4, 4], [4, 4]), ([4, 4], [0, 0], [0, 0]), [1, 1], 0, 0xbed6b770c18d9736),
        ("the-first-starts-again", ([4, 4], [4, 4]), ([3, 4], [0, 0], [1, 0]), [1, 1], 0, 0xdda48e0f7d398a12),
        ("the-second-starts-again-with-records-on-their-way", ([4, 4], [2, 4]), ([2, 1], [0, 0], [0, 3]), [1, 0], 0, 0x1c42883aabbc557a),
        ("one-forgets-everything", ([6, 6], [6, 6]), ([5, 5], [0, 0], [1, 1]), [2, 1], 0, 0x81f3629c10f8d5ce),
        ("one-hears-it-and-one-does-not", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [0, 0], 0, 0xe33be4c6490c7ec4),
        ("on-half-the-time-out-of-step", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [0, 0], 0, 0xe33be4c6490c7ec4),
        ("on-nine-tenths-of-the-time", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [1, 1], 0, 0x430a6f50f77b6a2f),
        ("two-frequencies", ([4, 4], [4, 4]), ([4, 4], [0, 0], [0, 0]), [2, 2], 0, 0x05fc5d39d18d3eb9),
        ("different-frequencies", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [0, 0], 0, 0x9b0388665a9d6c05),
        ("a-silence-and-then-again", ([4, 4], [4, 4]), ([4, 4], [0, 0], [0, 0]), [2, 2], 0, 0xb3579e99fad9e02f),
        ("a-peer-that-says-it-heard-it-too", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [1, 1], 1, 0xb9e5e64cc28a815f),
        ("a-peer-that-floods", ([3, 3], [3, 3]), ([3, 3], [0, 0], [0, 0]), [1, 1], 1, 0xb9e5e64cc28a815f),
        ("a-peer-that-speaks-for-another", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0x521175590c41f68b),
        ("two-poor-answers-and-no-room", ([1, 9], [9, 1]), ([0, 0], [9, 1], [0, 0]), [0, 0], 0, 0x75b3638f5144cb21),
        ("spans-after-the-clock-was-measured", ([3, 3], [3, 3]), ([1, 0], [2, 3], [0, 0]), [1, 1], 0, 0xba081b0e02b79be4),
        ("a-new-life-after-questions-that-were-lost", ([2, 3], [2, 2]), ([2, 1], [0, 0], [0, 1]), [0, 0], 0, 0x8b1049a4bde90b8e),
        ("an-answer-that-comes-again-is-no-answer", ([1, 1], [1, 1]), ([1, 1], [0, 0], [0, 0]), [0, 0], 0, 0x2db327922a866ec5),
        ("a-noise-floor-is-no-span", ([3, 3], [3, 3]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0xb1d6bf794af310fd),
        ("long-silence-of-the-other", ([2, 2], [2, 2]), ([2, 2], [0, 0], [0, 0]), [1, 1], 0, 0x2b7e61abd151aaac),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "two_nodes").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::pair_under(&seed.bytes);
        let got: Pair = (expected.0, (r.measured, r.taken), (r.placed, r.poorly, r.nowhere), r.proposals, r.lies, r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    for found in ["both-hear-one-emitter", "one-was-never-told-the-time", "a-break-in-the-link", "records-before-the-clock-is-known", "everything-arrives-twice", "everything-out-of-order", "on-nine-tenths-of-the-time", "a-peer-that-floods"] {
        assert_eq!(life(found).3, [1, 1], "{found}");
    }
    for apart in ["one-hears-it-and-one-does-not", "on-half-the-time-out-of-step", "different-frequencies"] {
        assert_eq!(life(apart).3, [0, 0], "{apart}");
    }
    assert!(life("a-peer-that-says-it-heard-it-too").4 > 0);
}

#[test]
fn the_seeds_for_a_node_that_loses_its_power_hold_the_lives_they_are_named_for() {
    // (name; lives, those begun knowing nothing and those begun owing; enrolments anew while it
    // ran, and those that took another epoch; writes whole and cut; records taken, held
    // at the end, and lost before they were kept; answers that waited and records the other
    // node took; records handed on, handed on a second time, and times the oldest had to
    // stay; records left out for want of a place, writes of a place cut short, and marks of
    // another enrolment; everything folded together)
    type Life = (&'static str, (u32, u32, u32), (u32, u32), (u32, u32), (u32, u32, u32), (u32, u32), (u32, u32, u32, u32, u32, u32), u64);
    let lives: [Life; 64] = [
        ("it-takes-and-keeps", (1, 1, 0), (0, 0), (4, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0x84ec82a53676622d),
        ("in-the-other-place", (1, 1, 0), (0, 0), (4, 0), (3, 3, 0), (3, 1), (3, 0, 1, 0, 0, 0), 0xd63938f82e75280c),
        ("an-answer-waits-for-the-store", (1, 1, 0), (0, 0), (4, 0), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 0), 0x3ec987d4c95699b2),
        ("the-power-goes-with-a-record-in-no-place", (2, 1, 0), (0, 0), (6, 0), (3, 2, 1), (3, 0), (2, 0, 1, 0, 0, 0), 0xe4bd0c3f8ab7673d),
        ("the-power-goes-after-the-record-and-before-the-place", (2, 1, 0), (0, 0), (4, 1), (2, 2, 0), (2, 0), (2, 0, 0, 0, 0, 0), 0x0c7ba46734a1fbd3),
        ("a-write-cut-in-its-middle", (2, 1, 0), (0, 0), (6, 1), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0xba07a56821eca80e),
        ("a-write-cut-before-its-last-byte", (2, 1, 0), (0, 0), (4, 1), (2, 2, 0), (2, 0), (2, 0, 0, 0, 0, 0), 0x0c7ba46734a1fbd3),
        ("a-start-cut-in-its-first-write", (3, 3, 0), (0, 0), (4, 2), (1, 1, 0), (1, 0), (1, 0, 1, 0, 0, 0), 0x47a657189c831ec6),
        ("a-start-cut-in-its-second-write", (3, 1, 0), (0, 0), (6, 2), (1, 1, 0), (1, 0), (1, 0, 1, 0, 0, 0), 0x480c57608efb0a06),
        ("lives-that-never-get-to-speak", (4, 1, 0), (0, 0), (5, 0), (0, 0, 0), (0, 1), (0, 0, 0, 0, 0, 0), 0xa37c76717e4dda46),
        ("a-word-in-every-life", (3, 1, 0), (0, 0), (6, 0), (0, 0, 0), (0, 3), (0, 0, 0, 0, 0, 0), 0xb21a8a4aaa2f74a0),
        ("records-overwritten-while-the-power-was-off", (2, 1, 0), (0, 0), (7, 0), (6, 6, 0), (7, 0), (6, 0, 1, 0, 0, 0), 0x9f2f71c69b1b2036),
        ("what-is-owed-outlasts-the-power", (2, 1, 1), (0, 0), (10, 0), (5, 5, 0), (9, 0), (5, 0, 1, 0, 0, 0), 0x921f33eafe6eb310),
        ("the-same-without-keeping-the-place", (2, 1, 0), (0, 0), (9, 0), (5, 5, 0), (9, 0), (5, 0, 1, 0, 0, 0), 0xfd97951a652da210),
        ("one-copy-lost-to-zeros", (2, 1, 0), (0, 0), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0xae1b4203e5ec0e2e),
        ("the-other-copy-lost-to-ones", (2, 1, 0), (0, 0), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0xae1b4203e5ec0e2e),
        ("the-newer-copy-lost-with-records-kept", (3, 2, 0), (0, 0), (8, 0), (5, 5, 0), (5, 0), (5, 0, 1, 0, 0, 0), 0x309e78dd77537eb6),
        ("a-bit-turned-and-a-write-cut-over-it", (5, 3, 0), (0, 0), (5, 2), (1, 1, 0), (1, 0), (1, 0, 0, 0, 0, 0), 0x85372ef61e0e5241),
        ("both-copies-lost", (2, 2, 0), (0, 0), (8, 0), (4, 4, 0), (4, 2), (4, 0, 1, 0, 0, 0), 0x9c68d9e1345ddcec),
        ("both-lost-one-after-the-other", (3, 2, 0), (0, 0), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0xc470edcc535bcf34),
        ("everything-twice-and-out-of-its-turn", (1, 1, 0), (0, 0), (6, 0), (4, 4, 0), (6, 0), (4, 0, 1, 0, 0, 0), 0x3bde2b681a72dc3d),
        ("the-link-is-down-through-three-lives", (4, 1, 0), (0, 0), (10, 1), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0x5edb55102437ff82),
        ("it-keeps-after-every-record", (2, 1, 0), (0, 0), (8, 0), (3, 3, 0), (4, 0), (3, 0, 1, 0, 0, 0), 0xee345a137291ea21),
        ("the-other-starts-again", (1, 1, 0), (0, 0), (6, 0), (4, 4, 0), (4, 0), (4, 0, 1, 0, 0, 0), 0x1eed8ce1b9845af8),
        ("the-other-starts-again-and-the-power-goes-before-its-first-record", (2, 1, 1), (0, 0), (10, 0), (5, 5, 0), (8, 0), (5, 0, 1, 0, 0, 0), 0xb2ce6cb0e57daac9),
        ("the-same-with-records-overwritten", (2, 1, 1), (0, 0), (10, 0), (6, 6, 0), (10, 0), (6, 0, 1, 0, 0, 0), 0xb87ec90feb784b0d),
        ("the-other-starts-again-while-the-power-is-off", (3, 1, 0), (0, 0), (7, 1), (4, 4, 0), (4, 0), (4, 0, 1, 0, 0, 0), 0x38ddcaa350ab1616),
        ("both-start-again-with-records-on-their-way", (2, 1, 0), (0, 0), (6, 0), (2, 1, 1), (2, 0), (1, 0, 1, 0, 0, 0), 0xf6f5f7fc8330d466),
        ("the-other-starts-again-and-the-place-of-its-new-life-is-not-kept", (2, 1, 0), (0, 0), (8, 1), (6, 6, 0), (6, 0), (6, 0, 1, 0, 0, 0), 0x8a971d262468a694),
        ("enrolled-anew-before-it-spoke", (1, 1, 0), (1, 0), (4, 0), (1, 1, 0), (1, 0), (1, 0, 1, 0, 0, 0), 0x27c6ecab9639d787),
        ("enrolled-anew-after-it-spoke", (1, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 1), 0x2d8396050c8cb7ea),
        ("enrolled-anew-with-an-answer-held", (1, 1, 0), (1, 1), (4, 0), (1, 1, 0), (1, 0), (1, 0, 0, 0, 0, 1), 0x821ddee8bd9506c5),
        ("enrolled-anew-and-the-power-goes-before-it-is-kept", (2, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 1), 0xba5d962b28f44209),
        ("enrolled-anew-and-the-power-goes-after-one-write", (2, 1, 0), (1, 1), (8, 0), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 1), 0x347c921cf3aeb9cc),
        ("enrolled-anew-twice-with-records-of-the-first-kept", (1, 1, 0), (2, 1), (6, 0), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 1), 0x7eab0475ab17edc3),
        ("enrolled-anew-and-a-write-cut", (2, 1, 0), (1, 1), (7, 1), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 1), 0xebab24a78817de43),
        ("one-record-kept-after-the-place-and-the-power-goes", (2, 1, 0), (0, 0), (5, 1), (2, 2, 0), (2, 0), (2, 0, 0, 0, 0, 0), 0xe606fb4f70740712),
        ("enrolled-anew-after-only-an-answer-left", (2, 1, 0), (1, 1), (7, 0), (1, 1, 0), (1, 0), (1, 0, 0, 0, 0, 1), 0x66ff2fe161254e84),
        ("a-record-cut-in-its-place", (2, 1, 0), (0, 0), (6, 0), (3, 2, 1), (3, 0), (2, 0, 1, 0, 1, 0), 0xe4bd0c3f8ab7673d),
        ("a-record-cut-before-its-last-byte", (2, 1, 0), (0, 0), (6, 0), (3, 2, 1), (3, 0), (2, 0, 1, 0, 1, 0), 0xe4bd0c3f8ab7673d),
        ("a-record-cut-before-its-first-byte", (2, 1, 0), (0, 0), (6, 0), (3, 2, 1), (3, 0), (2, 0, 1, 0, 1, 0), 0xe4bd0c3f8ab7673d),
        ("handed-on-once-both-copies-stand-past-it", (1, 1, 0), (0, 0), (4, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 0), 0x84ec82a53676622d),
        ("handed-on-while-one-copy-stands-at-it", (1, 1, 0), (0, 0), (5, 0), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 0), 0x7d7cf7fcf7fdad73),
        ("handed-on-and-the-power-goes-before-its-place-is-erased", (2, 1, 0), (0, 0), (8, 0), (3, 3, 0), (3, 0), (3, 1, 2, 0, 0, 0), 0x41de320c062263e1),
        ("the-same-with-a-copy-lost-then", (3, 1, 0), (0, 0), (8, 0), (3, 3, 0), (3, 0), (3, 1, 2, 0, 0, 0), 0x1304626e59519d80),
        ("no-place-is-left", (1, 1, 0), (0, 0), (8, 0), (11, 11, 0), (11, 0), (11, 0, 2, 3, 0, 0), 0x7106693e4c9d2919),
        ("enrolled-anew-with-every-place-taken", (2, 1, 0), (1, 1), (11, 0), (10, 10, 0), (10, 0), (10, 0, 2, 1, 0, 1), 0x8cc7a9c0aca57d60),
        ("enrolled-anew-with-records-held-and-the-power-goes", (2, 1, 0), (1, 1), (11, 0), (5, 5, 0), (5, 0), (5, 0, 1, 0, 0, 1), 0x01d82b2ebf495471),
        ("both-copies-lost-with-records-held", (2, 2, 0), (0, 0), (8, 0), (5, 5, 0), (5, 0), (5, 0, 1, 0, 0, 0), 0xa150e5f5b1fb9415),
        ("a-copy-lost-after-records-were-handed-on", (2, 1, 0), (0, 0), (8, 0), (5, 5, 0), (5, 0), (5, 0, 2, 0, 0, 0), 0xb58e1fb9a6e78ca4),
        ("the-other-copy-lost-after-records-were-handed-on", (2, 1, 0), (0, 0), (8, 0), (5, 5, 0), (5, 0), (5, 0, 2, 0, 0, 0), 0xb58e1fb9a6e78ca4),
        ("a-record-in-its-place-and-the-power-goes-before-any-copy", (2, 1, 0), (0, 0), (4, 0), (1, 1, 0), (1, 0), (1, 0, 0, 0, 0, 0), 0x57b2f7c7179561c6),
        ("enrolled-anew-and-the-power-goes-before-the-mark", (2, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 1), 0xba5d962b28f44209),
        ("enrolled-anew-and-the-power-goes-after-the-mark", (2, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 1), 0xba5d962b28f44209),
        ("a-mark-cut-in-its-place", (2, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 1, 1), 0xba5d962b28f44209),
        ("a-mark-that-is-owed-no-longer", (2, 1, 0), (1, 1), (11, 0), (3, 3, 0), (3, 0), (3, 0, 2, 0, 0, 0), 0x97e9d4a0de96ff3f),
        ("let-go-of-before-a-life-knows-both-copies", (2, 1, 0), (1, 1), (9, 0), (2, 2, 0), (2, 0), (2, 0, 1, 0, 0, 1), 0x7e4b3d816192cd8f),
        ("a-record-does-not-read-back", (1, 1, 0), (0, 0), (4, 0), (1, 1, 0), (1, 0), (1, 0, 1, 0, 1, 0), 0xd8c8d6e38324bf46),
        ("a-mark-does-not-read-back", (1, 1, 0), (1, 1), (7, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 1, 1), 0x2d8396050c8cb7ea),
        ("an-erasure-leaves-a-bit", (1, 1, 0), (0, 0), (6, 0), (2, 2, 0), (2, 0), (2, 0, 2, 0, 0, 0), 0xe5cce30caf1c5f85),
        ("newer-records-in-lower-places-and-the-power-goes", (2, 1, 0), (0, 0), (6, 0), (5, 5, 0), (5, 0), (5, 0, 1, 0, 0, 0), 0x7cf722bcb21617c6),
        ("a-mark-in-a-lower-place-than-its-records", (2, 1, 0), (1, 1), (8, 0), (3, 3, 0), (3, 0), (3, 1, 1, 0, 0, 1), 0xf78fff96bd4dcde0),
        ("enrolled-anew-with-a-record-in-no-place", (1, 1, 0), (1, 1), (6, 0), (3, 3, 0), (3, 0), (3, 0, 1, 0, 0, 1), 0x50d46b6e58634c2b),
        ("nothing-at-all", (1, 1, 0), (0, 0), (2, 0), (0, 0, 0), (0, 0), (0, 0, 0, 0, 0, 0), 0x1f911c22b1c90007),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "node_restarts").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, expected) in seeds.iter().zip(lives.iter()) {
        let r = rf_fuzz::restart_under(&seed.bytes);
        let got: Life = (expected.0, (r.lives, r.fresh, r.owing), (r.anew, r.raised), (r.whole, r.cut), (r.taken, r.held, r.dropped), (r.waited, r.taken_of_it), (r.handed, r.again, r.stayed, r.no_room, r.spent, r.marked), r.digest);
        assert_eq!((seed.name.as_str(), got), (expected.0, *expected));
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no seed {name}"));
    assert_eq!((life("nothing-at-all").1, life("nothing-at-all").3), ((1, 1, 0), (2, 0)));
    assert!(life("an-answer-waits-for-the-store").5 .0 > 0);
    // one record at a time: the first is in its place before the second is taken, and only
    // the one in no place goes with the power
    assert_eq!(life("the-power-goes-with-a-record-in-no-place").4, (3, 2, 1));
    assert_eq!((life("both-copies-lost").1 .1, life("both-lost-one-after-the-other").1 .1), (2, 2));
    for cut in ["a-write-cut-in-its-middle", "a-start-cut-in-its-first-write", "a-start-cut-in-its-second-write", "a-bit-turned-and-a-write-cut-over-it", "enrolled-anew-and-a-write-cut"] {
        assert!(life(cut).3 .1 > 0, "{cut}");
    }
    // seven were measured while the power was off, and four of them could be kept
    assert_eq!(life("records-overwritten-while-the-power-was-off").4 .1, 6);
    // what the next record has still to say is in the store when the power goes
    for owing in ["what-is-owed-outlasts-the-power", "the-other-starts-again-and-the-power-goes-before-its-first-record", "the-same-with-records-overwritten"] {
        assert!(life(owing).1 .2 > 0, "{owing}");
    }
    assert_eq!(life("the-same-without-keeping-the-place").1 .2, 0);
    // an enrolment anew takes another epoch once the node has spoken, and not before
    assert_eq!((life("enrolled-anew-before-it-spoke").2, life("enrolled-anew-after-it-spoke").2), ((1, 0), (1, 1)));
    assert_eq!((life("enrolled-anew-twice-with-records-of-the-first-kept").2 .0, life("enrolled-anew-with-an-answer-held").2 .0), (2, 1));
    let after = life("one-record-kept-after-the-place-and-the-power-goes");
    assert_eq!((after.3 .1, after.4), (1, (2, 2, 0)));
    assert_eq!(life("enrolled-anew-after-only-an-answer-left").2, (1, 1));
    // a record cut in its place is no record, and the place is spent
    for cut in ["a-record-cut-in-its-place", "a-record-cut-before-its-last-byte", "a-record-cut-before-its-first-byte"] {
        assert_eq!((life(cut).6 .4, life(cut).4 .2), (1, 1), "{cut}");
    }
    // a record stays while one copy stands past it, and goes once both do
    let goes = life("handed-on-once-both-copies-stand-past-it");
    assert_eq!((goes.6 .2, goes.6 .1, goes.3), (1, 0, (4, 0)));
    let at_it = life("handed-on-while-one-copy-stands-at-it");
    assert_eq!((at_it.6 .2, at_it.6 .0, at_it.3), (1, 2, (5, 0)));
    assert_eq!((life("handed-on-and-the-power-goes-before-its-place-is-erased").6 .1, life("the-same-with-a-copy-lost-then").6 .1), (1, 1));
    assert!(life("no-place-is-left").6 .3 > 0 && life("no-place-is-left").4 .1 > 8);
    // a mark is written when records of the enrolment before are held, and only then
    assert_eq!((life("enrolled-anew-with-every-place-taken").6 .5, life("enrolled-anew-with-records-held-and-the-power-goes").6 .5), (1, 1));
    assert_eq!((life("enrolled-anew-before-it-spoke").6 .5, life("enrolled-anew-twice-with-records-of-the-first-kept").6 .5), (0, 1));
    // a node that knows nothing hands on what it holds before it enrols anyone
    assert_eq!((life("both-copies-lost-with-records-held").1 .1, life("both-copies-lost-with-records-held").6 .0), (2, 5));
    for lost in ["a-copy-lost-after-records-were-handed-on", "the-other-copy-lost-after-records-were-handed-on"] {
        // none had to stay, none was taken again and none came back
        assert_eq!((life(lost).4 .0, life(lost).4 .1, life(lost).6 .1), (5, 5, 0), "{lost}");
    }
    // one thing at a time, and the power gone between any two: nothing is lost that was in a place
    assert_eq!(life("a-record-in-its-place-and-the-power-goes-before-any-copy").4, (1, 1, 0));
    for marked in ["enrolled-anew-and-the-power-goes-before-the-mark", "enrolled-anew-and-the-power-goes-after-the-mark", "a-mark-cut-in-its-place"] {
        assert_eq!((life(marked).2, life(marked).6 .5, life(marked).4), ((1, 1), 1, (3, 3, 0)), "{marked}");
    }
    assert_eq!(life("a-mark-cut-in-its-place").6 .4, 1);
    // a mark whose record went before it was written is not written, then or later
    let owed = life("a-mark-that-is-owed-no-longer");
    assert_eq!((owed.2, owed.6 .5, owed.4), ((1, 1), 0, (3, 3, 0)));
    assert_eq!(life("let-go-of-before-a-life-knows-both-copies").6, (2, 0, 1, 0, 0, 1));
    // what did not read back counts for nothing: the record and the mark are written again
    assert_eq!((life("a-record-does-not-read-back").6 .4, life("a-record-does-not-read-back").4), (1, (1, 1, 0)));
    assert_eq!((life("a-mark-does-not-read-back").6 .4, life("a-mark-does-not-read-back").6 .5), (1, 1));
    assert_eq!((life("an-erasure-leaves-a-bit").6 .0, life("an-erasure-leaves-a-bit").4), (2, (2, 2, 0)));
    // newer records in lower places: none is taken again when the start is told them first
    assert_eq!(life("newer-records-in-lower-places-and-the-power-goes").4, (5, 5, 0));
    // a mark is erased after the records it sets apart: with the power gone in between, none
    // of them is said to be held, and one is handed on again
    let lower = life("a-mark-in-a-lower-place-than-its-records");
    assert_eq!((lower.6 .5, lower.6 .1, lower.4), (1, 1, (3, 3, 0)));
    let waits = life("enrolled-anew-with-a-record-in-no-place");
    assert_eq!((waits.2, waits.6 .5, waits.4), ((1, 1), 1, (3, 3, 0)));
}

#[test]
fn the_seeds_for_a_node_with_three_peers_hold_the_lives_they_are_named_for() {
    // (name; lives, and those begun knowing nothing; peers enrolled, withdrawn, either done
    // again after a start, and marks written; records taken, kept, and lost before they were
    // kept; records told to wait, and left out for want of a place; records handed on, handed
    // on a second time, and times the oldest had to stay; places cut or not read back, and
    // answers that left; everything folded together)
    type Peers = (&'static str, (u32, u32), (u32, u32, u32, u32), (u32, u32, u32), (u32, u32), (u32, u32, u32), (u32, u32), u64);
    let lives: [Peers; 44] = [
        ("nothing-at-all", (1, 1), (0, 0, 0, 0), (0, 0, 0), (0, 0), (0, 0, 0), (0, 0), 0x89cd31291d2aefa4),
        ("three-peers-take-turns", (1, 1), (3, 0, 0, 0), (5, 5, 0), (5, 0), (5, 0, 1), (0, 5), 0x2ec3f5062462ac3a),
        ("one-peer-of-three", (1, 1), (1, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (0, 2), 0x6565b8a71efa9a80),
        ("enrolled-after-the-start", (1, 1), (1, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (0, 2), 0x5f8cba64d4bda484),
        ("a-record-while-one-copy-names-the-peer", (1, 1), (2, 0, 0, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0x39b188a65264c26e),
        ("enrolled-twice-with-nothing-held", (1, 1), (3, 0, 0, 0), (1, 1, 0), (0, 0), (1, 0, 1), (0, 1), 0x92955090fbcef599),
        ("a-place-changes-hands-with-records-held", (1, 1), (4, 0, 0, 1), (5, 5, 0), (5, 0), (5, 0, 1), (0, 4), 0x2532a0ceff344026),
        ("a-peer-withdrawn-with-records-held", (1, 1), (3, 1, 0, 1), (4, 4, 0), (4, 0), (4, 0, 1), (0, 3), 0xfe42957b3a59417f),
        ("withdrawn-and-enrolled-again", (1, 1), (4, 1, 0, 1), (4, 4, 0), (4, 0), (4, 0, 1), (0, 2), 0x61c4de153296c7ae),
        ("two-places-change-hands-and-records-between", (1, 1), (5, 0, 0, 2), (5, 5, 0), (5, 1), (5, 0, 1), (0, 3), 0x6fb31a0352c694a3),
        ("the-power-goes-before-an-enrolment-is-kept", (2, 1), (2, 0, 1, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0x1ab6c19d4775784d),
        ("the-power-goes-with-an-enrolment-in-one-copy", (2, 1), (2, 0, 0, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0x1ab6c19d4775784d),
        ("an-enrolment-in-one-copy-and-that-copy-lost", (2, 1), (2, 0, 1, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0x1ab6c19d4775784d),
        ("the-same-with-the-other-copy-lost", (2, 1), (2, 0, 0, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0x1ab6c19d4775784d),
        ("a-withdrawal-the-power-took", (2, 1), (3, 1, 1, 1), (1, 1, 0), (1, 0), (1, 0, 0), (0, 0), 0x2872ff11d4d39f93),
        ("a-copy-cut-after-a-place-changed-hands", (2, 1), (3, 0, 1, 0), (1, 1, 0), (1, 0), (1, 0, 1), (0, 1), 0xee25eaad8de717c0),
        ("a-mark-cut-in-its-place", (2, 1), (4, 0, 1, 1), (3, 3, 0), (3, 0), (3, 0, 1), (1, 2), 0xb82485bb48a1b6e2),
        ("a-mark-cut-before-its-last-byte", (2, 1), (4, 0, 1, 1), (3, 3, 0), (3, 0), (3, 0, 1), (1, 2), 0xb82485bb48a1b6e2),
        ("the-power-goes-after-the-mark-and-before-the-copy", (2, 1), (4, 0, 1, 1), (4, 4, 0), (4, 0), (4, 0, 1), (0, 4), 0xfbe7227ff2d2aa04),
        ("a-mark-does-not-read-back", (1, 1), (4, 0, 0, 1), (2, 2, 0), (2, 0), (2, 0, 1), (1, 1), 0x222e6d40b9a7faef),
        ("a-record-does-not-read-back", (1, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (1, 2), 0x9531a8ae09d8daa4),
        ("a-record-cut-in-its-place", (2, 1), (3, 0, 0, 0), (4, 3, 1), (4, 0), (3, 0, 1), (1, 3), 0x54e771c9f4d6a552),
        ("the-power-goes-with-a-record-in-no-place", (2, 1), (3, 0, 0, 0), (3, 2, 1), (3, 0), (2, 0, 1), (0, 3), 0x14d26d1881ea0baf),
        ("more-records-than-places", (1, 1), (3, 0, 0, 0), (7, 7, 0), (7, 2), (7, 0, 2), (0, 7), 0x9ed4b12d029c8e51),
        ("a-place-changes-hands-with-every-place-taken", (1, 1), (4, 0, 0, 1), (7, 7, 0), (8, 1), (7, 0, 2), (0, 5), 0x1a6ff6d710ef7247),
        ("handed-on-across-three-peers", (1, 1), (3, 0, 0, 0), (4, 4, 0), (5, 0), (4, 0, 2), (0, 4), 0x369063a41c6f53d8),
        ("handed-on-and-the-power-goes", (2, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 1, 1), (0, 2), 0x464b02520d776bf1),
        ("an-erasure-cut-by-the-power", (2, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (0, 2), 0x464b02520d776bf1),
        ("an-erasure-leaves-a-bit", (1, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (0, 2), 0xca4c8dbc749bbb04),
        ("the-oldest-has-to-stay", (1, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 2), (0, 2), 0x7e71f9ab2f43cf00),
        ("a-mark-is-the-oldest-entry", (1, 1), (4, 0, 0, 1), (2, 2, 0), (2, 0), (2, 0, 1), (0, 1), 0x49cac0ab3fb3b604),
        ("handed-on-while-a-place-changes-hands", (1, 1), (4, 0, 0, 1), (3, 3, 0), (3, 0), (3, 0, 1), (0, 1), 0xabc8f51212fad0e4),
        ("both-copies-lost-with-records-of-three", (2, 2), (6, 0, 0, 0), (5, 5, 0), (5, 0), (5, 0, 1), (0, 2), 0x25512d4b605830e1),
        ("both-copies-lost-and-one-peer-withdrawn", (2, 2), (5, 1, 0, 1), (3, 3, 0), (3, 0), (3, 0, 1), (0, 1), 0x35bbf4cc2bf345bf),
        ("a-copy-lost-and-nothing-else", (2, 1), (3, 0, 0, 0), (4, 4, 0), (4, 0), (4, 0, 1), (0, 6), 0x271bcf3e923722f0),
        ("a-peer-starts-again", (1, 1), (3, 0, 0, 0), (5, 5, 0), (4, 0), (5, 0, 1), (0, 3), 0x3483e87ed41c3256),
        ("a-peer-starts-again-while-the-power-is-off", (2, 1), (3, 0, 0, 0), (4, 4, 0), (4, 0), (4, 0, 1), (0, 2), 0xea92ea2c4a3481ff),
        ("records-out-of-their-turn-of-two-peers", (1, 1), (3, 0, 0, 0), (4, 4, 0), (4, 0), (4, 0, 1), (0, 6), 0xc5efef541a39b3df),
        ("a-peer-lets-go-of-records-before-they-come", (1, 1), (3, 0, 0, 0), (2, 2, 0), (2, 0), (2, 0, 1), (0, 2), 0xb9381001ef9219e9),
        ("the-node-answers-three-peers", (1, 1), (3, 0, 0, 0), (3, 3, 0), (3, 0), (3, 0, 1), (0, 6), 0x0b70af7afc9797fb),
        ("an-answer-waits-though-another-peer-is-further-on", (1, 1), (3, 0, 0, 0), (4, 4, 0), (3, 0), (4, 0, 1), (0, 6), 0x341a2576dc50f5b4),
        ("withdrawn-with-its-answer-waiting", (1, 1), (3, 1, 0, 1), (1, 1, 0), (1, 0), (1, 0, 0), (0, 0), 0xcb82a9f6b405c130),
        ("three-lives-and-a-change-of-hands-in-each", (4, 1), (5, 1, 1, 2), (4, 4, 0), (4, 0), (4, 0, 1), (0, 2), 0x405070caa306a668),
        ("every-place-spent-and-erased-again", (3, 1), (3, 0, 0, 0), (8, 6, 2), (7, 0), (6, 0, 1), (3, 7), 0x8be5b5154d915191),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "station_peers").collect();
    assert_eq!(seeds.len(), lives.len());
    for (seed, want) in seeds.iter().zip(lives) {
        let r = rf_fuzz::peers_under(&seed.bytes);
        let got = ((r.lives, r.fresh), (r.enrolled, r.withdrawn, r.redone, r.marked), (r.taken, r.kept, r.dropped), (r.waited, r.no_room), (r.handed, r.again, r.stayed), (r.spent, r.answers), r.digest);
        assert_eq!(got, (want.1, want.2, want.3, want.4, want.5, want.6, want.7), "{}", seed.name);
        assert_eq!(seed.name, want.0);
        // every record kept was handed on, and none taken was lost but with the power
        assert_eq!((r.kept, r.taken), (r.handed, r.kept + r.dropped), "{}", seed.name);
    }
    let life = |name: &str| *lives.iter().find(|l| l.0 == name).unwrap_or_else(|| panic!("no life named {name}"));
    // records of three peers go into the same places, and all are taken
    assert_eq!((life("three-peers-take-turns").2 .0, life("three-peers-take-turns").3), (3, (5, 5, 0)));
    // of a peer that is not enrolled nothing is taken
    assert_eq!((life("one-peer-of-three").2 .0, life("one-peer-of-three").3 .0), (1, 2));
    // a record handed in with the peer in one copy only is told to wait
    assert_eq!((life("a-record-while-one-copy-names-the-peer").3 .0, life("a-record-while-one-copy-names-the-peer").4 .0), (1, 1));
    // an enrolment that changes nothing the store holds lets a record straight in
    assert_eq!((life("enrolled-twice-with-nothing-held").2 .0, life("enrolled-twice-with-nothing-held").4 .0), (3, 0));
    // a place that changes hands with records held is marked: once for each change
    for (name, marks) in [("a-place-changes-hands-with-records-held", 1), ("a-peer-withdrawn-with-records-held", 1), ("withdrawn-and-enrolled-again", 1), ("two-places-change-hands-and-records-between", 2), ("a-mark-is-the-oldest-entry", 1)] {
        assert_eq!((life(name).2 .3, life(name).3 .2), (marks, 0), "{name}");
    }
    // a change of hands the power took is done again; one that reached the newer copy is not
    for (name, again) in [("the-power-goes-before-an-enrolment-is-kept", 1), ("the-power-goes-with-an-enrolment-in-one-copy", 0), ("an-enrolment-in-one-copy-and-that-copy-lost", 1), ("the-same-with-the-other-copy-lost", 0), ("a-withdrawal-the-power-took", 1), ("a-copy-cut-after-a-place-changed-hands", 1)] {
        assert_eq!((life(name).1, life(name).2 .2), ((2, 1), again), "{name}");
    }
    // a mark that was cut, or did not read back, costs a place and is written again
    for name in ["a-mark-cut-in-its-place", "a-mark-cut-before-its-last-byte", "a-mark-does-not-read-back"] {
        assert_eq!((life(name).2 .3, life(name).6 .0), (1, 1), "{name}");
    }
    // a record lost with the power before its place comes again
    assert_eq!(life("a-record-cut-in-its-place").3, (4, 3, 1));
    assert_eq!(life("the-power-goes-with-a-record-in-no-place").3, (3, 2, 1));
    // seven records for six places: two find none, and all are taken in the end
    assert_eq!((life("more-records-than-places").3, life("more-records-than-places").4 .1), ((7, 7, 0), 2));
    // a change of hands waits for a place, and gets its mark
    assert_eq!((life("a-place-changes-hands-with-every-place-taken").2 .3, life("a-place-changes-hands-with-every-place-taken").3 .1), (1, 7));
    // handed on twice only where the power went before the place was erased
    assert_eq!(life("handed-on-and-the-power-goes").5, (2, 1, 1));
    assert_eq!(lives.iter().filter(|l| l.5 .1 > 0).count(), 1);
    assert_eq!((life("an-erasure-cut-by-the-power").5 .1, life("an-erasure-leaves-a-bit").5 .1), (0, 0));
    // the oldest stays until both copies stand past it
    assert_eq!(life("the-oldest-has-to-stay").5, (2, 0, 2));
    // with both copies lost it begins knowing nothing, and every peer is enrolled anew
    assert_eq!((life("both-copies-lost-with-records-of-three").1, life("both-copies-lost-with-records-of-three").2 .0), ((2, 2), 6));
    assert_eq!((life("both-copies-lost-and-one-peer-withdrawn").1, life("both-copies-lost-and-one-peer-withdrawn").2 .0), ((2, 2), 5));
    // a lost copy costs nothing
    assert_eq!((life("a-copy-lost-and-nothing-else").2 .2, life("a-copy-lost-and-nothing-else").3), (0, (4, 4, 0)));
    // an answer that waits for a peer that is withdrawn never leaves; one that waits for the
    // store leaves once the store holds that peer's place, wherever it stands with another
    assert_eq!((life("withdrawn-with-its-answer-waiting").3 .0, life("withdrawn-with-its-answer-waiting").6 .1), (1, 0));
    assert_eq!((life("an-answer-waits-though-another-peer-is-further-on").3 .0, life("an-answer-waits-though-another-peer-is-further-on").6 .1), (4, 6));
    assert_eq!(life("three-lives-and-a-change-of-hands-in-each").1 .0, 4);
    assert_eq!((life("every-place-spent-and-erased-again").6 .0, life("every-place-spent-and-erased-again").3 .2), (3, 2));
}

#[test]
fn the_seeds_for_the_readings_of_the_channels_are_what_they_are_named_for() {
    // (name; readings counted; refused: no such channel, empty, too long, figures that do
    // not fit, begun before the last ended; windows closed by a reading and when asked;
    // channels with figures, with a floor, and heard too little; everything folded together)
    type Row = (&'static str, u32, [u32; 5], (u32, u32), (u32, u32, u32), u64);
    let rows: [Row; 34] = [
        ("nothing-at-all", 0, [0, 0, 0, 0, 0], (0, 0), (0, 0, 0), 0xa8c7f832281a39c5),
        ("one-reading", 1, [0, 0, 0, 0, 0], (0, 1), (1, 1, 0), 0x62b0e29625e5bd00),
        ("rounds-of-the-sixteen-channels", 64, [0, 0, 0, 0, 0], (0, 1), (16, 15, 0), 0xe968a7df8c9dd390),
        ("a-channel-heard-too-little", 13, [0, 0, 0, 0, 0], (0, 1), (1, 1, 1), 0x0128c0c6cc864b2f),
        ("too-few-samples", 6, [0, 0, 0, 0, 0], (0, 1), (2, 2, 1), 0x1f4dbc104e302bd7),
        ("busy-all-the-while", 10, [0, 0, 0, 0, 0], (0, 1), (2, 1, 0), 0xc7c7ba0ede2037b9),
        ("never-busy", 32, [0, 0, 0, 0, 0], (0, 1), (16, 16, 0), 0xf5b5d02f31e98f8a),
        ("a-window-closed-by-the-next-reading", 33, [0, 0, 0, 0, 0], (1, 1), (32, 32, 0), 0xdf75696700d63322),
        ("a-window-closed-when-asked", 32, [0, 0, 0, 0, 0], (0, 2), (32, 16, 0), 0x4c809501922d4941),
        ("asked-with-no-window-open", 16, [0, 0, 0, 0, 0], (0, 1), (16, 16, 0), 0xeab7965653e8e051),
        ("a-dwell-that-runs-past-the-end", 3, [0, 0, 0, 0, 0], (1, 1), (3, 3, 0), 0xaf067ca78b07f7fe),
        ("one-channel-the-whole-window", 3, [0, 0, 0, 0, 0], (2, 1), (3, 2, 0), 0x2248d9f6e6a292f3),
        ("three-channels-share-the-window", 6, [0, 0, 0, 0, 0], (0, 1), (4, 3, 0), 0x20dbc20e401e16b7),
        ("three-windows-in-a-row", 50, [0, 0, 0, 0, 0], (2, 1), (48, 33, 0), 0xa6b489646797fcba),
        ("a-long-silence-and-then-a-window", 33, [0, 0, 0, 0, 0], (1, 1), (32, 32, 0), 0xc8ede4b77ddcfb16),
        ("no-such-channel", 2, [4, 0, 0, 0, 0], (0, 1), (2, 2, 0), 0x089d795bbd09e4d3),
        ("readings-of-nothing", 2, [0, 3, 0, 0, 0], (0, 1), (2, 2, 0), 0x2052c9e591698e1b),
        ("a-dwell-too-long", 2, [0, 0, 2, 0, 0], (0, 1), (2, 2, 0), 0x24cd666045a590ed),
        ("more-above-the-level-than-were-taken", 2, [0, 0, 0, 2, 0], (0, 1), (2, 1, 0), 0x3af8188c204403ce),
        ("a-mean-outside-its-levels", 2, [0, 0, 0, 4, 0], (0, 1), (2, 2, 0), 0x678b171bb83e3563),
        ("counts-the-levels-deny", 2, [0, 0, 0, 6, 0], (0, 1), (2, 2, 0), 0x678b171bb83e3563),
        ("said-not-to-fit-and-fits", 5, [0, 0, 0, 0, 0], (0, 1), (1, 1, 0), 0x767ffcaaf1955fe6),
        ("a-reading-before-the-last-ended", 3, [0, 0, 0, 0, 3], (0, 1), (3, 3, 0), 0x1cfa795f9debcdc9),
        ("a-reading-that-ends-after-the-clock", 2, [0, 0, 0, 0, 2], (0, 1), (2, 2, 0), 0x2052c9e591698e1b),
        ("a-window-at-the-end-of-the-clock", 3, [0, 0, 0, 0, 1], (1, 0), (1, 1, 0), 0xf9d6643d50aa2106),
        ("every-refusal-in-its-order", 1, [1, 1, 1, 1, 1], (0, 1), (1, 1, 0), 0x62b0e29625e5bd00),
        ("refused-readings-between-good-ones", 5, [1, 1, 0, 1, 1], (0, 1), (1, 1, 0), 0x9956bd621ea9f29f),
        ("levels-near-the-level-and-far-from-it", 16, [0, 0, 0, 0, 0], (0, 1), (16, 12, 0), 0x14248c523532d17d),
        ("a-level-of-nothing", 16, [0, 0, 0, 2, 0], (0, 1), (16, 16, 0), 0xd2d52a581d8918ef),
        ("dwells-of-one-sample", 32, [0, 0, 0, 0, 0], (0, 1), (4, 4, 0), 0xe9b9cde8685fb5ae),
        ("the-most-samples-there-are", 16, [0, 0, 0, 0, 0], (0, 1), (2, 1, 0), 0x9e6daa8d3b452f8a),
        ("shares-that-do-not-divide", 9, [0, 0, 0, 0, 0], (0, 1), (3, 3, 0), 0x91c93651f5e7f92f),
        ("the-shortest-dwells-are-too-little", 48, [0, 0, 0, 0, 0], (0, 1), (0, 0, 16), 0x19d54275234c5470),
        ("the-longest-window-and-the-least-share", 32, [0, 0, 0, 0, 0], (0, 1), (16, 13, 0), 0xdbe233103736ec5e),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "channel_occupancy").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let r = rf_fuzz::channels_under(&seed.bytes);
        assert_eq!((r.counted, r.refused, (r.by_reading, r.when_asked), (r.figures, r.floors, r.thin), r.digest), (want.1, want.2, want.3, want.4, want.5), "{}", seed.name);
        assert_eq!(seed.name, want.0);
        // every step is a reading counted, a reading refused, or the meter asked
        let steps = (seed.bytes.len() - 1) / 6;
        let asked = seed.bytes[1..].chunks(6).filter(|step| step[1] & 0x40 != 0).count();
        assert_eq!(r.counted as usize + r.refused.iter().sum::<u32>() as usize + asked, steps, "{}", seed.name);
    }
    let row = |name: &str| *rows.iter().find(|r| r.0 == name).unwrap_or_else(|| panic!("no seed named {name}"));
    // four rounds: every channel has figures, and the one that is busy all the while no floor
    assert_eq!((row("rounds-of-the-sixteen-channels").1, row("rounds-of-the-sixteen-channels").4), (64, (16, 15, 0)));
    assert_eq!((row("busy-all-the-while").4, row("never-busy").4), ((2, 1, 0), (16, 16, 0)));
    // heard too little, by time or by samples: no figure, and the others have theirs
    assert_eq!((row("a-channel-heard-too-little").4, row("too-few-samples").4, row("the-shortest-dwells-are-too-little").4), ((1, 1, 1), (2, 2, 1), (0, 0, 16)));
    // how a window closes
    assert_eq!((row("a-window-closed-by-the-next-reading").3, row("a-window-closed-when-asked").3, row("asked-with-no-window-open").3), ((1, 1), (0, 2), (0, 1)));
    assert_eq!((row("three-windows-in-a-row").3, row("a-long-silence-and-then-a-window").3, row("a-dwell-that-runs-past-the-end").3), ((2, 1), (1, 1), (1, 1)));
    assert_eq!((row("one-channel-the-whole-window").3, row("one-channel-the-whole-window").4), ((2, 1), (3, 2, 0)));
    assert_eq!(row("three-channels-share-the-window").4, (4, 3, 0));
    // one that began less than its length before the end of the clock stays open
    assert_eq!((row("a-window-at-the-end-of-the-clock").1, row("a-window-at-the-end-of-the-clock").2, row("a-window-at-the-end-of-the-clock").3), (3, [0, 0, 0, 0, 1], (1, 0)));
    // each refusal, alone
    for (name, refused) in [
        ("no-such-channel", [4, 0, 0, 0, 0]),
        ("readings-of-nothing", [0, 3, 0, 0, 0]),
        ("a-dwell-too-long", [0, 0, 2, 0, 0]),
        ("more-above-the-level-than-were-taken", [0, 0, 0, 2, 0]),
        ("a-mean-outside-its-levels", [0, 0, 0, 4, 0]),
        ("counts-the-levels-deny", [0, 0, 0, 6, 0]),
        ("a-reading-before-the-last-ended", [0, 0, 0, 0, 3]),
        ("a-reading-that-ends-after-the-clock", [0, 0, 0, 0, 2]),
        ("said-not-to-fit-and-fits", [0, 0, 0, 0, 0]),
    ] {
        assert_eq!(row(name).2, refused, "{name}");
    }
    // and with two things wrong, the first that applies
    assert_eq!((row("every-refusal-in-its-order").1, row("every-refusal-in-its-order").2), (1, [1, 1, 1, 1, 1]));
    // what was refused leaves the figures as they would have been
    assert_eq!((row("refused-readings-between-good-ones").1, row("refused-readings-between-good-ones").4), (5, (1, 1, 0)));
    // twelve of the thirty-four have a refusal in them
    assert_eq!(rows.iter().filter(|r| r.2.iter().sum::<u32>() == 0).count(), 22);
}

#[test]
fn the_seeds_for_what_the_channels_show_are_what_they_are_named_for() {
    // (name; shares used; refused: no such channel, unfit, out of order; shares that were
    // neither; channels first shown quiet and occupied; changes to occupied and to quiet;
    // everything folded together)
    type Row = (&'static str, u32, [u32; 3], u32, [u32; 2], (u32, u32), u64);
    let rows: [Row; 34] = [
        ("nothing-at-all", 0, [0, 0, 0], 0, [0, 0], (0, 0), 0xa8c7f832281a39c5),
        ("one-share", 1, [0, 0, 0], 0, [0, 0], (0, 0), 0x09aef66dfb73318e),
        ("quiet-and-then-occupied", 12, [0, 0, 0], 0, [1, 0], (1, 0), 0x83c99b80ad3871c7),
        ("first-seen-occupied-and-then-quiet", 14, [0, 0, 0], 0, [0, 1], (0, 1), 0xf75022665ba85b88),
        ("occupied-quiet-and-occupied-again", 20, [0, 0, 0], 0, [1, 0], (2, 1), 0x8a0180e4ce6496e2),
        ("three-seconds-are-not-longer-than-three", 13, [0, 0, 0], 0, [1, 0], (0, 0), 0x112af15039b84e1a),
        ("a-share-between-the-two-ends-a-stretch", 18, [0, 0, 0], 2, [1, 0], (1, 0), 0xd1ad75d4163c96ae),
        ("a-quiet-share-ends-a-stretch", 14, [0, 0, 0], 0, [1, 0], (1, 0), 0xf4be4a6c8f8e24cd),
        ("an-occupied-share-ends-a-quiet-stretch", 16, [0, 0, 0], 0, [0, 1], (0, 1), 0xd490d01d262cb33e),
        ("a-gap-that-is-passed-over", 10, [0, 0, 0], 0, [1, 0], (1, 0), 0xeda0f4a6f6961f67),
        ("a-gap-too-long", 12, [0, 0, 0], 0, [1, 0], (1, 0), 0x9513e707f39aeee0),
        ("a-long-silence-and-what-was-shown-stands", 17, [0, 0, 0], 0, [1, 0], (1, 1), 0x5c0fc8efc944de00),
        ("a-restart-in-a-stretch", 13, [0, 0, 0], 0, [1, 0], (1, 0), 0xfb275cd8b4ab8c47),
        ("a-change-across-a-restart", 16, [0, 0, 0], 0, [1, 0], (1, 1), 0x26f3f11758955e17),
        ("a-share-of-the-boot-before", 10, [0, 0, 2], 0, [1, 0], (1, 0), 0x285482bf26cca044),
        ("the-boot-before-on-a-channel-not-seen-since", 9, [0, 0, 1], 0, [1, 0], (0, 0), 0x098bb263cf9b227d),
        ("a-share-before-the-last-ended", 10, [0, 0, 2], 0, [1, 0], (1, 0), 0x2b0444c9b3f0d32a),
        ("no-such-channel", 1, [5, 0, 0], 0, [0, 0], (0, 0), 0x09aef66dfb73318e),
        ("shares-that-do-not-fit", 10, [0, 3, 0], 0, [1, 0], (1, 0), 0xf1ee2838a960854b),
        ("every-refusal-in-its-order", 2, [1, 2, 1], 0, [0, 0], (0, 0), 0xfc21d038fe614646),
        ("refused-shares-in-a-stretch", 10, [1, 1, 1], 0, [1, 0], (1, 0), 0xb728aed2870e57f1),
        ("all-sixteen-channels-at-once", 256, [0, 0, 0], 0, [16, 0], (16, 16), 0xa1a96d71db408b3a),
        ("two-channels-take-turns", 36, [0, 0, 0], 0, [1, 1], (2, 2), 0x94e296fb332d2b9c),
        ("windows-of-a-quarter-second", 34, [0, 0, 0], 0, [1, 0], (1, 0), 0xc4853191b8378be5),
        ("one-window-longer-than-the-time", 5, [0, 0, 0], 0, [1, 0], (1, 1), 0x17a00758dce4f459),
        ("the-longest-window-there-is", 3, [0, 0, 0], 0, [1, 0], (1, 1), 0x677725fe93b95863),
        ("no-time-to-wait", 7, [0, 0, 0], 1, [1, 0], (2, 2), 0x2980e3887f30103f),
        ("no-gap-allowed", 12, [0, 0, 0], 0, [1, 0], (1, 0), 0xd8c63e4ffdb2a445),
        ("the-two-shares-one-apart", 8, [0, 0, 0], 0, [1, 0], (2, 1), 0x572bef9bbceaf108),
        ("the-whole-or-nothing", 9, [0, 0, 0], 3, [1, 0], (1, 1), 0x4947baedb4f7af7c),
        ("any-sample-at-the-level-is-occupied", 6, [0, 0, 0], 0, [1, 0], (1, 1), 0xb2402084e95d336f),
        ("long-times-and-long-windows", 10, [0, 0, 0], 0, [1, 0], (1, 1), 0x8efee1bf3ffe06b6),
        ("the-end-of-the-clock", 13, [0, 0, 1], 0, [1, 0], (0, 0), 0xc408c1e97dcadfb8),
        ("shares-by-the-byte", 11, [0, 1, 0], 5, [0, 1], (0, 0), 0xe32b1e33814f130a),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "channel_change").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let r = rf_fuzz::changes_under(&seed.bytes);
        assert_eq!((r.used, r.refused, r.between, r.first, (r.occupied, r.quiet), r.digest), (want.1, want.2, want.3, want.4, want.5, want.6), "{}", seed.name);
        assert_eq!(seed.name, want.0);
        // every step is a share used or a share refused
        assert_eq!(r.used as usize + r.refused.iter().sum::<u32>() as usize, (seed.bytes.len() - 1) / 3, "{}", seed.name);
    }
    let row = |name: &str| *rows.iter().find(|r| r.0 == name).unwrap_or_else(|| panic!("no seed named {name}"));
    // a channel shown quiet and then occupied is one change, and one first seen occupied
    // is none until it goes quiet
    assert_eq!((row("quiet-and-then-occupied").4, row("quiet-and-then-occupied").5), ([1, 0], (1, 0)));
    assert_eq!((row("first-seen-occupied-and-then-quiet").4, row("first-seen-occupied-and-then-quiet").5), ([0, 1], (0, 1)));
    assert_eq!(row("occupied-quiet-and-occupied-again").5, (2, 1));
    // a stretch as long as the time, and no longer, says nothing
    assert_eq!((row("three-seconds-are-not-longer-than-three").4, row("three-seconds-are-not-longer-than-three").5), ([1, 0], (0, 0)));
    // what ends a stretch, and what does not
    assert_eq!((row("a-share-between-the-two-ends-a-stretch").3, row("a-share-between-the-two-ends-a-stretch").5), (2, (1, 0)));
    assert_eq!((row("a-quiet-share-ends-a-stretch").5, row("an-occupied-share-ends-a-quiet-stretch").5), ((1, 0), (0, 1)));
    assert_eq!((row("a-gap-that-is-passed-over").1, row("a-gap-that-is-passed-over").5), (10, (1, 0)));
    assert_eq!((row("a-gap-too-long").1, row("a-gap-too-long").5), (12, (1, 0)));
    assert_eq!((row("a-restart-in-a-stretch").1, row("a-restart-in-a-stretch").5), (13, (1, 0)));
    // what was shown stands through a silence and through a restart
    assert_eq!((row("a-long-silence-and-what-was-shown-stands").5, row("a-change-across-a-restart").5), ((1, 1), (1, 1)));
    // each refusal, alone; and a share of the boot before is in order on a channel that
    // has not been seen since
    assert_eq!((row("no-such-channel").1, row("no-such-channel").2), (1, [5, 0, 0]));
    assert_eq!((row("shares-that-do-not-fit").2, row("shares-that-do-not-fit").5), ([0, 3, 0], (1, 0)));
    assert_eq!((row("a-share-before-the-last-ended").2, row("a-share-before-the-last-ended").5), ([0, 0, 2], (1, 0)));
    assert_eq!((row("a-share-of-the-boot-before").2, row("a-share-of-the-boot-before").5), ([0, 0, 2], (1, 0)));
    assert_eq!((row("the-boot-before-on-a-channel-not-seen-since").1, row("the-boot-before-on-a-channel-not-seen-since").2), (9, [0, 0, 1]));
    // with two things wrong, the first that applies
    assert_eq!((row("every-refusal-in-its-order").1, row("every-refusal-in-its-order").2), (2, [1, 2, 1]));
    // what was refused leaves the stretch as it would have been
    assert_eq!((row("refused-shares-in-a-stretch").2, row("refused-shares-in-a-stretch").5), ([1, 1, 1], (1, 0)));
    // every channel on its own
    assert_eq!((row("all-sixteen-channels-at-once").1, row("all-sixteen-channels-at-once").4, row("all-sixteen-channels-at-once").5), (256, [16, 0], (16, 16)));
    assert_eq!((row("two-channels-take-turns").4, row("two-channels-take-turns").5), ([1, 1], (2, 2)));
    // windows of other lengths
    assert_eq!((row("windows-of-a-quarter-second").5, row("one-window-longer-than-the-time").5, row("the-longest-window-there-is").5), ((1, 0), (1, 1), (1, 1)));
    assert_eq!((row("long-times-and-long-windows").4, row("long-times-and-long-windows").5), ([1, 0], (1, 1)));
    // the other set-ups
    assert_eq!((row("no-time-to-wait").3, row("no-time-to-wait").5, row("no-gap-allowed").5), (1, (2, 2), (1, 0)));
    assert_eq!((row("the-two-shares-one-apart").3, row("the-two-shares-one-apart").5), (0, (2, 1)));
    assert_eq!((row("the-whole-or-nothing").3, row("the-whole-or-nothing").5, row("any-sample-at-the-level-is-occupied").5), (3, (1, 1), (1, 1)));
    // nothing is said of shares that stand alone at the end of the clock
    assert_eq!((row("the-end-of-the-clock").2, row("the-end-of-the-clock").5), ([0, 0, 1], (0, 0)));
    assert_eq!((row("shares-by-the-byte").2, row("shares-by-the-byte").3, row("shares-by-the-byte").4), ([0, 1, 0], 5, [0, 1]));
    // twenty-six of the thirty-four say a change
    assert_eq!(rows.iter().filter(|r| r.5 != (0, 0)).count(), 26);
}

#[test]
fn the_seeds_for_several_senders_are_what_they_are_named_for() {
    // (name; reports ruled on; refused: off the globe, out of order; first reports,
    // possible steps, implausible ones, no verdict; senders forgotten and given up; the
    // most counted together; everything folded together)
    type Row = (&'static str, u32, [u32; 2], (u32, u32, u32, u32), (u32, u32), u16, u64);
    let rows: [Row; 30] = [
        ("nothing-at-all", 0, [0, 0], (0, 0, 0, 0), (0, 0), 0, 0xa8c7f832281a39c5),
        ("one-report", 1, [0, 0], (1, 0, 0, 0), (0, 0), 0, 0x62eaa80b1c147b9e),
        ("a-ship-under-way", 9, [0, 0], (1, 8, 0, 0), (0, 0), 0, 0x7f7662093256544e),
        ("two-steps-in-ten-seconds-are-under-sixty-knots-and-three-are-not", 5, [0, 0], (1, 3, 1, 0), (0, 0), 1, 0x131e5c69dfe7955a),
        ("one-jump-and-on-from-there", 5, [0, 0], (1, 3, 1, 0), (0, 0), 1, 0xab43c8abea78b1cc),
        ("a-jump-and-back-is-one-sender", 4, [0, 0], (1, 0, 3, 0), (0, 0), 1, 0xb208c6734a7715e7),
        ("three-of-five-jump-within-a-minute", 10, [0, 0], (5, 2, 3, 0), (0, 0), 3, 0x781d993a6b4f1bb9),
        ("jumps-more-than-a-minute-apart-are-not-together", 6, [0, 0], (3, 0, 3, 0), (0, 0), 1, 0x55b19291b95436c1),
        ("a-jump-exactly-a-minute-after-is-together", 6, [0, 0], (3, 0, 3, 0), (0, 0), 2, 0xe5416a50984694b1),
        ("all-six-places-jump-at-one-moment", 12, [0, 0], (6, 0, 6, 0), (0, 0), 6, 0x07f370dcdda92191),
        ("a-seventh-sender-and-the-one-heard-longest-ago-goes", 10, [0, 0], (8, 1, 1, 0), (0, 2), 1, 0x9860511e6081ff92),
        ("a-sender-that-jumped-is-given-up-and-the-count-is-lower", 15, [0, 0], (8, 4, 3, 0), (0, 2), 2, 0xbd353a0e92eddea9),
        ("sixteen-senders-in-six-places", 48, [0, 0], (48, 0, 0, 0), (0, 42), 0, 0x21e0f9c22fe27082),
        ("ten-minutes-exactly-is-not-forgotten", 4, [0, 0], (2, 1, 1, 0), (0, 0), 1, 0xd429215ba5f80e95),
        ("forgotten-after-ten-minutes", 5, [0, 0], (4, 1, 0, 0), (2, 0), 0, 0x535e8296b98654f9),
        ("a-jump-that-is-forgotten-is-not-together", 5, [0, 0], (3, 0, 2, 0), (2, 0), 1, 0x65138e7148164479),
        ("two-reports-at-one-moment-have-no-verdict", 4, [0, 0], (1, 1, 0, 2), (0, 0), 0, 0xf93275b74e887b06),
        ("north-of-the-pole", 2, [2, 0], (1, 1, 0, 0), (0, 0), 0, 0x60ae10f9a387296f),
        ("received-before-the-last", 2, [0, 2], (1, 1, 0, 0), (0, 0), 0, 0x071dd41ba2eb40e9),
        ("off-the-globe-and-out-of-order", 1, [1, 1], (1, 0, 0, 0), (0, 0), 0, 0xec99a252800df2ff),
        ("refused-reports-between-two-of-a-jump", 2, [1, 1], (1, 0, 1, 0), (0, 0), 1, 0x79efa731a437b802),
        ("the-short-way-round-the-date-line", 3, [0, 0], (1, 0, 2, 0), (0, 0), 1, 0xfd5921942c4f6088),
        ("near-both-poles", 4, [0, 0], (1, 0, 3, 0), (0, 0), 1, 0x6f6c3fb5dcea44ca),
        ("any-movement-is-too-fast", 6, [0, 0], (1, 1, 4, 0), (0, 0), 1, 0xb961a723010c2732),
        ("an-airliner-is-not-too-fast-for-an-airliner", 9, [0, 0], (1, 6, 2, 0), (0, 0), 1, 0x8799ae7cfa7407af),
        ("fifty-metres-and-two-seconds-make-a-step-possible", 4, [0, 0], (1, 2, 1, 0), (0, 0), 1, 0x1c1d57a5c115b46c),
        ("the-same-steps-without-the-allowances", 4, [0, 0], (1, 0, 3, 0), (0, 0), 1, 0x487550881078e59d),
        ("forgotten-at-once", 5, [0, 0], (4, 0, 0, 1), (2, 0), 0, 0x6b95c8e645ae457b),
        ("never-forgotten-and-always-together", 7, [0, 0], (3, 0, 4, 0), (0, 0), 3, 0x154ad002275c3b9d),
        ("together-only-at-the-same-moment", 6, [0, 0], (3, 0, 3, 0), (0, 0), 2, 0xfff31c03079eb9e9),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "tracks_several").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let r = rf_fuzz::several_under(&seed.bytes);
        assert_eq!((r.reports, r.refused, (r.first, r.possible, r.implausible, r.unknown), (r.forgotten, r.evicted), r.most_together, r.digest), (want.1, want.2, want.3, want.4, want.5, want.6), "{}", seed.name);
        assert_eq!(seed.name, want.0);
        // every step is a report ruled on or a report refused
        assert_eq!(r.reports as usize + r.refused.iter().sum::<u32>() as usize, (seed.bytes.len() - 1) / 4, "{}", seed.name);
    }
    let row = |name: &str| *rows.iter().find(|r| r.0 == name).unwrap_or_else(|| panic!("no seed named {name}"));
    // a ship under way has no implausible step, and a jump is one
    assert_eq!((row("a-ship-under-way").3, row("one-jump-and-on-from-there").3), ((1, 8, 0, 0), (1, 3, 1, 0)));
    assert_eq!(row("two-steps-in-ten-seconds-are-under-sixty-knots-and-three-are-not").3, (1, 3, 1, 0));
    // a sender is counted once however often it jumps
    assert_eq!((row("a-jump-and-back-is-one-sender").3, row("a-jump-and-back-is-one-sender").5), ((1, 0, 3, 0), 1));
    // who is together: within the set time, and exactly at its end
    assert_eq!((row("three-of-five-jump-within-a-minute").5, row("all-six-places-jump-at-one-moment").5), (3, 6));
    assert_eq!((row("jumps-more-than-a-minute-apart-are-not-together").5, row("a-jump-exactly-a-minute-after-is-together").5), (1, 2));
    assert_eq!((row("together-only-at-the-same-moment").5, row("never-forgotten-and-always-together").5), (2, 3));
    // a full table gives up the sender heard longest ago, and a sender that was given up
    // is not counted: three jumped, and no more than two are ever together
    assert_eq!((row("a-seventh-sender-and-the-one-heard-longest-ago-goes").3, row("a-seventh-sender-and-the-one-heard-longest-ago-goes").4), ((8, 1, 1, 0), (0, 2)));
    assert_eq!((row("a-sender-that-jumped-is-given-up-and-the-count-is-lower").3 .2, row("a-sender-that-jumped-is-given-up-and-the-count-is-lower").5), (3, 2));
    assert_eq!((row("sixteen-senders-in-six-places").3, row("sixteen-senders-in-six-places").4), ((48, 0, 0, 0), (0, 42)));
    // forgetting: ten minutes exactly is not longer than ten minutes
    assert_eq!((row("ten-minutes-exactly-is-not-forgotten").4, row("forgotten-after-ten-minutes").4, row("forgotten-at-once").4), ((0, 0), (2, 0), (2, 0)));
    assert_eq!((row("forgotten-after-ten-minutes").3, row("a-jump-that-is-forgotten-is-not-together").5), ((4, 1, 0, 0), 1));
    // no verdict without time; and each refusal, alone and with the other
    assert_eq!(row("two-reports-at-one-moment-have-no-verdict").3, (1, 1, 0, 2));
    assert_eq!((row("north-of-the-pole").2, row("received-before-the-last").2, row("off-the-globe-and-out-of-order").2), ([2, 0], [0, 2], [1, 1]));
    assert_eq!((row("refused-reports-between-two-of-a-jump").2, row("refused-reports-between-two-of-a-jump").3), ([1, 1], (1, 0, 1, 0)));
    // far places
    assert_eq!((row("the-short-way-round-the-date-line").3, row("near-both-poles").3), ((1, 0, 2, 0), (1, 0, 3, 0)));
    // the other set-ups: the same steps with and without the allowances
    assert_eq!((row("fifty-metres-and-two-seconds-make-a-step-possible").3, row("the-same-steps-without-the-allowances").3), ((1, 2, 1, 0), (1, 0, 3, 0)));
    assert_eq!((row("any-movement-is-too-fast").3, row("an-airliner-is-not-too-fast-for-an-airliner").3), ((1, 1, 4, 0), (1, 6, 2, 0)));
}

#[test]
fn the_seeds_for_samples_of_aircraft_are_what_they_are_named_for() {
    // samples, frames sent, places tried, frames read
    let rows: [(&str, usize, u32, u64, u64); 19] = [
        ("one-frame-one-sample-a-half", 265, 1, 1, 1),
        ("one-frame-four-samples-a-half", 985, 1, 1, 1),
        ("frames-one-after-another", 1931, 4, 4, 4),
        ("samples-that-begin-inside-a-pulse", 1474, 3, 3, 3),
        ("one-sample-a-half-in-the-middle-of-a-pulse", 254, 1, 0, 0),
        ("one-sample-a-half-near-the-edge-of-a-pulse", 504, 2, 2, 2),
        ("two-frames-on-top-of-each-other", 594, 2, 1, 0),
        ("a-weak-frame-under-a-strong-one", 594, 2, 1, 1),
        ("a-frame-whose-parity-does-not-hold", 1464, 2, 4, 1),
        ("a-frame-in-little-noise", 2326, 2, 2, 2),
        ("a-frame-in-noise", 2326, 2, 2, 2),
        ("a-frame-lost-in-noise", 2326, 2, 3, 0),
        ("samples-of-noise-alone", 2000, 0, 0, 0),
        ("samples-at-the-end-of-the-range", 2000, 0, 0, 0),
        ("samples-of-nothing", 300, 0, 0, 0),
        ("samples-with-a-preamble-and-no-frame", 240, 0, 1, 0),
        ("samples-one-short-of-a-frame", 239, 0, 0, 0),
        ("a-bit-with-two-equal-halves-is-a-0", 240, 0, 1, 1),
        ("a-weaker-frame-that-begins-in-the-last-half-of-another", 479, 0, 1, 1),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "aircraft_samples").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let run = rf_fuzz::aircraft_samples_run(&seed.bytes);
        assert_eq!((seed.name.as_str(), run.samples, run.sent, run.tries, run.frames), want);
    }
}

#[test]
fn the_seeds_for_samples_of_a_ship_channel_are_what_they_are_named_for() {
    // samples, messages sent, stretches tried, messages read
    let rows: [(&str, usize, u32, u64, u64); 18] = [
        ("one-message-at-four-samples-a-bit", 921, 1, 15, 1),
        ("one-message-at-ten-samples-a-bit", 2279, 1, 32, 1),
        ("three-messages-strong-and-weak", 2751, 3, 38, 3),
        ("carriers-as-far-off-as-they-go", 2288, 2, 18, 2),
        ("one-flag-between-two-messages", 1697, 2, 30, 2),
        ("a-message-with-no-flag-before-it", 793, 1, 0, 0),
        ("a-check-sequence-with-a-wrong-bit", 2283, 2, 34, 1),
        ("a-message-a-byte-too-long", 2323, 2, 16, 1),
        ("a-message-full-of-ones", 1299, 1, 17, 1),
        ("a-message-full-of-ones-and-not-stuffed", 1139, 1, 0, 0),
        ("five-ones-before-the-flag-and-nothing-stuffed", 1154, 1, 0, 0),
        ("a-message-of-another-type", 1825, 1, 27, 1),
        ("a-message-in-little-noise", 2480, 1, 33, 1),
        ("a-message-in-noise", 2480, 1, 29, 1),
        ("a-message-lost-in-noise", 2480, 1, 0, 0),
        ("samples-of-noise-alone", 2000, 0, 0, 0),
        ("samples-at-the-end-of-the-range", 1000, 0, 0, 0),
        ("samples-of-nothing", 300, 0, 0, 0),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "ship_samples").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let run = rf_fuzz::ship_samples_run(&seed.bytes);
        assert_eq!((seed.name.as_str(), run.samples, run.sent, run.tries, run.messages), want);
    }
}

#[test]
fn the_seeds_for_a_channel_cut_out_are_what_they_are_named_for() {
    // taken, samples in, samples out, held at the edge, the largest value that came out
    let rows: [(&str, bool, u64, u64, u64, u16); 14] = [
        ("a-steady-value-in-the-middle", true, 400, 16, 0, 12800),
        ("a-carrier-a-quarter-up-in-its-channel", true, 400, 16, 0, 25600),
        ("the-same-carrier-looked-for-a-quarter-down", true, 400, 16, 0, 354),
        ("the-same-carrier-and-a-channel-at-nought", true, 400, 8, 0, 121),
        ("the-same-carrier-near-the-channels-middle", true, 400, 6, 0, 22923),
        ("noise-every-sample-out", true, 500, 500, 2, 32768),
        ("noise-averages-of-five", true, 750, 375, 275, 32768),
        ("noise-averages-of-64-raised-by-all-there-is", true, 1500, 23, 23, 32768),
        ("noise-in-a-channel-at-no-round-place", true, 1500, 150, 0, 28571),
        ("raised-past-the-edge", true, 300, 12, 11, 32767),
        ("the-end-of-the-range", true, 648, 10, 10, 32768),
        ("the-end-of-the-range-turned", true, 648, 129, 0, 10163),
        ("a-gain-that-is-refused", false, 0, 0, 0, 0),
        ("fewer-samples-than-one-that-goes-out", true, 60, 0, 0, 0),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "channel_cut").collect();
    assert_eq!(seeds.len(), rows.len());
    for (seed, want) in seeds.iter().zip(rows) {
        let run = rf_fuzz::channel_cut_run(&seed.bytes);
        assert_eq!((seed.name.as_str(), run.taken, run.samples, run.out, run.held, run.most), want);
    }
}

#[test]
fn the_seeds_for_droneid_are_what_they_are_named_for() {
    let seeds = support::seeds();
    // whether a burst was sent, places where the spacing was right, bursts, frames
    let air: [(&str, bool, u32, u32, u32); 13] = [
        ("a-burst-of-nine", true, 1, 1, 1),
        ("a-burst-of-eight-from-the-first-sample", true, 1, 1, 1),
        ("as-far-above-as-it-goes", true, 1, 1, 1),
        ("as-far-below-as-it-goes", true, 1, 1, 1),
        ("half-a-carrier-off", true, 1, 1, 1),
        ("little-noise", true, 2, 1, 1),
        ("more-noise", true, 1, 1, 1),
        ("too-much-noise", true, 0, 0, 0),
        ("a-burst-of-noughts", true, 1, 1, 0),
        ("noise-alone", false, 0, 0, 0),
        ("any-samples", false, 0, 0, 0),
        ("the-end-of-the-range", false, 10, 0, 0),
        ("nothing", false, 0, 0, 0),
    ];
    let bursts: Vec<_> = seeds.iter().filter(|s| s.target == "droneid_samples").collect();
    assert_eq!(bursts.len(), air.len());
    for (seed, want) in bursts.iter().zip(air) {
        let run = rf_fuzz::droneid_samples_run(&seed.bytes);
        assert_eq!((seed.name.as_str(), run.sent, run.places, run.bursts, run.frames), want);
    }
    // whether the check coded a frame, levels hurt, rounds it took
    let coded: [(&str, bool, u32, u8); 12] = [
        ("a-frame-as-coded", true, 0, 1),
        ("a-single-level-a-bit", true, 0, 1),
        ("the-highest-levels", true, 0, 1),
        ("two-thousand-taken-away", true, 2_040, 1),
        ("a-thousand-turned-over", true, 1_002, 1),
        ("both-at-once", true, 3_042, 2),
        ("too-many-turned-over", true, 3_570, 0),
        ("a-frame-of-noughts", true, 0, 0),
        ("a-frame-of-ones", true, 0, 1),
        ("any-levels", false, 0, 0),
        ("the-ends-of-the-range", false, 0, 0),
        ("no-levels", false, 0, 0),
    ];
    let levels: Vec<_> = seeds.iter().filter(|s| s.target == "droneid_levels").collect();
    assert_eq!(levels.len(), coded.len());
    for (seed, want) in levels.iter().zip(coded) {
        let run = rf_fuzz::droneid_levels_run(&seed.bytes);
        assert_eq!((seed.name.as_str(), run.coded, run.hurt, run.rounds), want);
    }
}

/// What each serial line of a navigation module comes to: frames, reports and reports
/// refused, and how often something was said of reception, the fix and the antenna.
#[test]
fn the_navigation_seeds_hold_the_lines_they_are_named_for() {
    let expected = [
        ("as-usual", (24, 24, 0), [1, 1, 1]),
        ("both-fall-and-come-back", (63, 63, 0), [3, 1, 1]),
        ("the-gain-falls-and-the-carrier-rises", (42, 42, 0), [2, 1, 1]),
        ("a-roof", (42, 42, 0), [2, 1, 1]),
        ("the-fix-goes", (42, 42, 0), [1, 2, 0]),
        ("never-a-fix", (24, 24, 0), [1, 0, 0]),
        ("the-antenna-comes-off", (42, 42, 0), [1, 1, 2]),
        ("at-once", (48, 48, 0), [2, 1, 1]),
        ("two-stretches-that-join", (21, 21, 0), [1, 1, 1]),
        ("a-gap-too-long", (24, 24, 0), [0, 0, 0]),
        ("time-goes-back", (36, 36, 0), [1, 1, 1]),
        ("the-end-of-the-clock", (24, 24, 0), [0, 0, 0]),
        ("text-between", (2, 2, 0), [0, 0, 0]),
        ("a-beginning-that-swallows", (3, 3, 0), [0, 0, 0]),
        ("a-beginning-too-long", (2, 2, 0), [0, 0, 0]),
        ("a-byte-spoiled-in-each-place", (0, 0, 0), [0, 0, 0]),
        ("a-list-without-a-gain", (4, 4, 0), [0, 0, 0]),
        ("every-gain", (32, 30, 2), [4, 0, 1]),
        ("every-antenna-and-every-fix", (32, 32, 0), [0, 2, 2]),
        // five kinds of a gain, two gains and two lists each; three of the kinds are refused.
        // The first is below the range with a fine antenna; the second in it, by its other block, with a short
        ("an-f10", (20, 14, 6), [2, 0, 2]),
        ("few-satellites-and-many", (7, 7, 0), [2, 0, 0]),
        ("others-between", (4, 4, 0), [1, 0, 0]),
    ];
    let seeds: Vec<_> = support::seeds().into_iter().filter(|s| s.target == "navigation_health").collect();
    assert_eq!(seeds.len(), expected.len());
    for (s, (name, counts, said)) in seeds.iter().zip(expected) {
        let run = rf_fuzz::navigation_under(&s.bytes);
        assert_eq!((s.name.as_str(), (run.frames, run.reports, run.refused), run.said), (name, counts, said));
    }
}
