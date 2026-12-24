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
