// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Spectra in, hypothesis out: the correlator behind the real Layer-3 pipeline.
//!
//! ```text
//! spectra → spectrum-ingest → detections → rf-correlate → hypothesis
//! ```
//!
//! The spectra are synthetic (a flat floor with rectangular bursts), so this shows the
//! stages connect, not how they behave on a receiver.

use rf_correlate::{Alternative, Candidate, Config, Correlator, Hypothesis};
use rf_evidence::Source;
use spectrum_ingest::{Event, Ingest};

const BINS: usize = 64;
const FRAME_US: u64 = 50;
const FLOOR: i16 = 300;

/// A hopper on no known plan: a 1 ms packet every 4 ms on one of twelve channels.
fn hopper(f: u64, i: usize) -> i16 {
    let (packet, phase) = (f / 80, f % 80);
    let channel = (packet.wrapping_mul(2_654_435_761).wrapping_add(packet * packet * 7) >> 3) % 12;
    let first = 2 + channel as usize * 5;
    if phase < 20 && (first..first + 2).contains(&i) { FLOOR + 200 } else { FLOOR }
}

#[test]
fn a_hopper_that_stays_on_air_becomes_one_continuing_emitter_and_then_stops() {
    let spectrum = burst_extract::Config::new(868_000_000, 100_000, FRAME_US as u32);
    let mut ingest = Ingest::<BINS, 256>::new(spectrum_ingest::Config::new(spectrum, 7, 20)).unwrap();
    let mut correlator = Correlator::<8>::new(Config::default()).unwrap();
    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let mut detections = 0;

    // 2.5 s with the hopper on air, then 2.5 s of silence
    for f in 0..100_000u64 {
        let mut bins = [FLOOR; BINS];
        if f < 50_000 {
            for (i, b) in bins.iter_mut().enumerate() {
                *b = hopper(f, i);
            }
        }
        let t = f * FRAME_US;
        ingest
            .push_frame(t, &bins, |event| {
                if let Event::Detection(d) = event {
                    detections += 1;
                    correlator.detection(&d, |h| hypotheses.push(h));
                }
            })
            .unwrap();
        if f % 2_000 == 0 {
            correlator.tick(t, |h| hypotheses.push(h));
        }
        if f == 49_999 {
            assert_eq!(correlator.live(), 1, "one activity while it is on air");
        }
    }

    assert!(detections >= 6, "one firing per 400 ms window: {detections}");
    assert_eq!(hypotheses.len(), 1, "said once, however long it stays");
    let h = hypotheses[0];
    assert_eq!((h.candidate, h.emitter.source), (Candidate::ContinuingEmitter, Source::UnknownHopper));
    assert_eq!((h.emitter.first_window, h.emitter.last_window, h.emitter.sightings), (0, 2, 3));
    assert_eq!((h.emitter.first_seen_us, h.at_us), (0, 1_200_000));
    assert!(h.alternatives.contains(&Alternative::AnotherSignalThatMatchesTheRule));
    assert!(!h.may_open_alert() && h.confidence_pct <= 60);
    assert_eq!(correlator.live(), 0, "dropped once it has been silent for longer than the gap");
}

/// 512 bins of 200 kHz from 2400 MHz: the 2.4 GHz band and 22 MHz above it.
const WIDE: usize = 512;
const WIDE_FIRST_HZ: u64 = 2_399_950_000;
const WIDE_BIN_HZ: u64 = 200_000;

/// Spectra with an ExpressLRS-like link from `link_from_us` (a 1.5 ms packet every 4 ms
/// on the 2.4 GHz channel plan, 406 kHz either side of its channel) and a 4 MHz emitter
/// that never pauses around 2490 MHz from `steady_from_us`, clear of the link's channels.
/// Returns the hypotheses formed in `seconds` seconds, watching from 0.
fn link_and_steady(link_from_us: u64, steady_from_us: u64, seconds: u64) -> Vec<Hypothesis> {
    link_and_emitter(link_from_us, steady_from_us, |_| true, seconds)
}

/// The same, with the 4 MHz emitter on only in the frames `on` says, counted from the
/// frame it comes on air in.
fn link_and_emitter(link_from_us: u64, steady_from_us: u64, on: impl Fn(u64) -> bool, seconds: u64) -> Vec<Hypothesis> {
    link_and_emitter_sorted(link_from_us, steady_from_us, on, seconds, burst_sorter_default_same_freq_hz())
}

/// What the sorter takes for one frequency unless a test says otherwise.
fn burst_sorter_default_same_freq_hz() -> u32 {
    spectrum_ingest::Config::new(burst_extract::Config::new(WIDE_FIRST_HZ, WIDE_BIN_HZ as u32, FRAME_US as u32), 7, 20).sorter.same_freq_hz
}

/// The same, with the sorter told how far apart two bursts on one frequency may be
/// (0: it sorts by timing alone).
fn link_and_emitter_sorted(link_from_us: u64, steady_from_us: u64, on: impl Fn(u64) -> bool, seconds: u64, same_freq_hz: u32) -> Vec<Hypothesis> {
    use elrs_detector::{sim, DOMAINS};
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let spectrum = burst_extract::Config::new(WIDE_FIRST_HZ, WIDE_BIN_HZ as u32, FRAME_US as u32);
    let mut pipeline = spectrum_ingest::Config::new(spectrum, 7, 20);
    pipeline.sorter.same_freq_hz = same_freq_hz;
    let mut ingest = Ingest::<WIDE, 256>::new(pipeline).unwrap();
    let mut correlator = Correlator::<8>::new(Config::default()).unwrap();
    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let bin_of = |hz: u64| ((hz - WIDE_FIRST_HZ + WIDE_BIN_HZ / 2) / WIDE_BIN_HZ) as usize;

    for f in 0..seconds * 1_000_000 / FRAME_US {
        let t = f * FRAME_US;
        let mut bins = [FLOOR; WIDE];
        if t >= link_from_us {
            let (n, into) = ((t - link_from_us) / 4_000, (t - link_from_us) % 4_000);
            if into < 1_500 {
                let fc = dom.channel_hz(sim::hop_channel(0x00C0_FFEE, n / 4, dom.channels));
                bins[bin_of(fc - 406_000)..=bin_of(fc + 406_000)].fill(FLOOR + 200);
            }
        }
        if t >= steady_from_us && on((t - steady_from_us) / FRAME_US) {
            bins[bin_of(2_488_000_000)..bin_of(2_492_000_000)].fill(FLOOR + 200);
        }
        if f % 2_000 == 0 {
            correlator.tick(t, |h| hypotheses.push(h));
        }
        ingest
            .push_frame(t, &bins, |event| match event {
                Event::Detection(d) => correlator.detection(&d, |h| hypotheses.push(h)),
                Event::Steady(s) => correlator.steady(&s, |h| hypotheses.push(h)),
                Event::Periodic(p) => correlator.periodic(&p, |h| hypotheses.push(h)),
                _ => {}
            })
            .unwrap();
    }
    hypotheses
}

#[test]
fn a_link_and_a_steady_emitter_that_come_on_air_together_become_one_hypothesis() {
    // the link from 2.0 s, the steady emitter from 2.3 s, seven seconds in all
    let got = link_and_steady(2_000_000, 2_300_000, 7);
    for h in &got {
        println!("{h:?}");
    }
    let kinds: Vec<Candidate> = got.iter().map(|h| h.candidate).collect();
    assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::ControlLinkWithSteadyEmitter]);
    let h = got[1];
    assert_eq!((h.emitter.source, h.emitter.first_seen_us), (Source::ElrsSignature, 2_000_000));
    let s = h.steady.unwrap();
    // first measured in the window it came on air in, which began at 2.0 s
    assert_eq!((s.source, s.first_seen_us), (Source::SteadyEmitter, 2_000_000));
    assert_eq!(h.confidence_pct, 20);
    assert!((4_000_000..=4_800_000).contains(&h.at_us), "once they had been on air together for two seconds: {}", h.at_us);
    assert!(h.alternatives.contains(&Alternative::UnrelatedTransmitters));
    assert!(!h.may_open_alert() && !h.establishes_identity());
}

#[test]
fn a_steady_emitter_on_air_from_the_start_is_not_paired_with_a_link_that_appears_later() {
    let got = link_and_steady(2_000_000, 0, 7);
    assert_eq!(got.iter().map(|h| h.candidate).collect::<Vec<_>>(), [Candidate::ContinuingEmitter]);
}

#[test]
fn a_link_and_an_emitter_that_keeps_a_period_become_one_hypothesis_from_the_spectra_up() {
    // the link from 2.0 s; from 2.3 s an emitter that is on for 20 ms of every 40 ms
    let got = link_and_emitter(2_000_000, 2_300_000, |frame| frame % 800 < 400, 7);
    for h in &got {
        println!("{h:?}");
    }
    let kinds: Vec<Candidate> = got.iter().map(|h| h.candidate).collect();
    assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::ControlLinkWithPeriodicEmitter]);
    let h = got[1];
    assert_eq!((h.emitter.source, h.emitter.first_seen_us, h.steady), (Source::ElrsSignature, 2_000_000, None));
    let p = h.periodic.unwrap();
    // first measured in the window after the one it came on air in, where it was on
    // for an eighth of the time
    assert_eq!((p.source, p.rule.map(|r| r.name), p.first_seen_us), (Source::PeriodicEmitter, Some("periodic-emitter"), 2_400_000));
    assert_eq!(h.confidence_pct, 16);
    assert!((4_400_000..=5_200_000).contains(&h.at_us), "once they had been on air together for two seconds: {}", h.at_us);
    assert!(h.alternatives.contains(&Alternative::UnrelatedTransmitters));
    assert!(!h.may_open_alert() && !h.establishes_identity());

    // the same emitter on air from the first frame is the band's background: never paired
    let got = link_and_emitter(2_000_000, 0, |frame| frame % 800 < 400, 7);
    assert_eq!(got.iter().map(|h| h.candidate).collect::<Vec<_>>(), [Candidate::ContinuingEmitter]);
}

#[test]
fn a_fast_periodic_emitter_in_the_same_spectra_does_not_hide_the_link_from_its_rule() {
    // An emitter that is on for 1.5 ms of every 2.5 ms is, for the path that looks for
    // hoppers, 160 bursts a window beside the link's 100, and every 20 ms one of each
    // begins in the same frame. Sorted by timing alone the two trade those bursts, and
    // the link is reported as a hopper of unknown protocol, which is never a control
    // link here. The sorter takes the train on one frequency out first.
    let fast = |frame: u64| frame % 50 < 30;
    let got = link_and_emitter(2_000_000, 2_300_000, fast, 7);
    assert_eq!(got.iter().map(|h| (h.candidate, h.emitter.source)).collect::<Vec<_>>(), [(Candidate::ContinuingEmitter, Source::ElrsSignature), (Candidate::ControlLinkWithPeriodicEmitter, Source::ElrsSignature)]);
    let h = got[1];
    assert_eq!((h.confidence_pct, h.at_us, h.periodic.map(|p| (p.source, p.first_seen_us))), (16, 4_400_000, Some((Source::PeriodicEmitter, 2_400_000))));
    assert_eq!(burst_sorter_default_same_freq_hz(), 200_000);

    // by timing alone, as it was: two hoppers of unknown protocol, and nothing to pair
    let got = link_and_emitter_sorted(2_000_000, 2_300_000, fast, 7, 0);
    assert_eq!(got.iter().map(|h| (h.candidate, h.emitter.source)).collect::<Vec<_>>(), [(Candidate::ContinuingEmitter, Source::UnknownHopper); 2]);
}
