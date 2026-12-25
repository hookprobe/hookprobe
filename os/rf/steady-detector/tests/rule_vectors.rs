// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Replay vectors for the rule `steady-emitter`, version 1.
//!
//! The frames are built with integer arithmetic only, so the vectors are the same on
//! every machine, and the expected output is written out in full. A change to the rule
//! that changes any of it must change the rule's version.
//!
//! The "noise" here is uniform over ±2 dB around a level, which no receiver produces.
//! These vectors pin the arithmetic; they say nothing about a real signal.

use steady_detector::{Confidence, Config, Detector, Event, Plan, PlanMatch, WindowReport, PERIODIC_RULE_NAME, PERIODIC_RULE_VERSION, RULE_NAME, RULE_VERSION};

const BINS: usize = 64;
const WINDOW: u32 = 100;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
}

static PLAN: [Plan; 1] = [Plan { name: "vector-plan", channels_hz: &[2_410_000_000, 2_420_500_000], min_width_hz: 2_000_000, max_width_hz: 10_000_000 }];

/// Bins of 250 kHz from 2400 MHz: 16 MHz in all. Bin 0 is centred 125 kHz above the
/// start of the band.
fn config() -> Config {
    Config { window_frames: WINDOW, plans: &PLAN, ..Config::new(2_400_125_000, 250_000, 50) }
}

/// Level 400 ± 20 everywhere; `add(frame, bin)` is added on top.
fn run(seed: u64, windows: u64, add: impl Fn(u64, usize) -> i16) -> Vec<Event> {
    let mut det = Detector::<BINS, 2>::new(config()).unwrap();
    let mut rng = Lcg(seed);
    let mut out = Vec::new();
    for n in 0..windows * WINDOW as u64 {
        let mut f = [0i16; BINS];
        for (bin, level) in f.iter_mut().enumerate() {
            *level = 380 + rng.next(41) as i16 + add(n, bin);
        }
        det.push_frame(n * 50, &f, |e| out.push(e)).unwrap();
    }
    out
}

#[test]
fn the_rule_has_the_name_and_version_these_vectors_were_made_for() {
    assert_eq!((RULE_NAME, RULE_VERSION), ("steady-emitter", 1));
    assert_eq!((PERIODIC_RULE_NAME, PERIODIC_RULE_VERSION), ("periodic-emitter", 1));
}

/// One line per event, short enough to write out in full.
fn lines(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|e| match e {
            Event::Span(s) => format!("span t={} c={} w={} level={} duty={:?} clipped={} windows={}", s.window_start_us, s.centre_hz, s.width_hz, s.level_db10, s.duty_pct, s.clipped, s.windows),
            Event::Detection(d) => format!(
                "FIRED t={} first={} c={} w={} level={} duty={} steady={} {:?} plan={:?}",
                d.window_start_us,
                d.first_seen_us,
                d.centre_hz,
                d.width_hz,
                d.level_db10,
                d.duty_pct,
                d.steady_windows,
                d.confidence,
                d.plan.map(|p| (p.plan, p.channel))
            ),
            Event::Periodic(p) => format!(
                "PERIODIC t={} first={} c={} w={} level={} duty={} period={} starts={} windows={} {:?} plan={:?}",
                p.window_start_us,
                p.first_seen_us,
                p.centre_hz,
                p.width_hz,
                p.level_db10,
                p.duty_pct,
                p.period_us,
                p.starts,
                p.periodic_windows,
                p.confidence,
                p.plan.map(|q| (q.plan, q.channel))
            ),
            Event::Window(w) => format!("window t={} frames={} floor={} moved={} spans={} fired={} lost={}", w.start_us, w.frames, w.floor_db10, w.floor_moved, w.spans, w.detections, w.lost),
        })
        .collect()
}

#[test]
fn vector_1_a_steady_emitter_on_a_plan_channel() {
    // bins 24..=47: 2406 to 2412 MHz, 20 dB up
    let out = run(1, 5, |_, bin| if (24..=47).contains(&bin) { 200 } else { 0 });
    assert_eq!(lines(&out), EXPECT_1);
    assert_eq!(out.iter().filter(|e| matches!(e, Event::Detection(d) if d.confidence == Confidence::Low && d.plan == Some(PlanMatch { plan: "vector-plan", channel: 0 }))).count(), 2);
}

const EXPECT_1: [&str; 12] = [
    "span t=0 c=2409000000 w=6000000 level=200 duty=None clipped=false windows=1",
    "window t=0 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=5000 c=2409000000 w=6000000 level=199 duty=Some(100) clipped=false windows=2",
    "window t=5000 frames=100 floor=400 moved=false spans=1 fired=0 lost=0",
    "span t=10000 c=2409000000 w=6000000 level=200 duty=Some(100) clipped=false windows=3",
    "window t=10000 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=15000 c=2409000000 w=6000000 level=200 duty=Some(100) clipped=false windows=4",
    "FIRED t=15000 first=0 c=2409000000 w=6000000 level=200 duty=100 steady=3 Low plan=Some((\"vector-plan\", 0))",
    "window t=15000 frames=100 floor=399 moved=false spans=1 fired=1 lost=0",
    "span t=20000 c=2409000000 w=6000000 level=200 duty=Some(100) clipped=false windows=5",
    "FIRED t=20000 first=0 c=2409000000 w=6000000 level=200 duty=100 steady=4 Low plan=Some((\"vector-plan\", 0))",
    "window t=20000 frames=100 floor=399 moved=false spans=1 fired=1 lost=0",
];

#[test]
fn vector_2_the_same_emitter_on_for_three_frames_in_four() {
    let out = run(2, 5, |n, bin| if (24..=47).contains(&bin) && n % 4 != 3 { 200 } else { 0 });
    let duties: Vec<_> = out.iter().filter_map(|e| if let Event::Span(s) = e { Some((s.centre_hz, s.width_hz, s.level_db10, s.duty_pct)) } else { None }).collect();
    assert_eq!(
        duties,
        [
            (2_409_000_000, 6_000_000, 150, None),
            (2_409_000_000, 6_000_000, 150, Some(75)),
            (2_409_000_000, 6_000_000, 150, Some(75)),
            (2_409_000_000, 6_000_000, 150, Some(75)),
            (2_409_000_000, 6_000_000, 150, Some(75)),
        ]
    );
    assert!(!out.iter().any(|e| matches!(e, Event::Detection(_))));
}

#[test]
fn vector_3_nothing_on_air() {
    let out = run(3, 4, |_, _| 0);
    let window = |k: u64| Event::Window(WindowReport { start_us: k * 5_000, frames: WINDOW, floor_db10: 399, floor_moved: false, spans: 0, detections: 0, lost: 0 });
    assert_eq!(out, [window(0), window(1), window(2), window(3)]);
}

#[test]
fn vector_4_the_same_emitter_on_for_six_frames_in_ten() {
    // a period of ten frames, 500 µs; ten starts in each window of 100 frames
    let out = run(4, 5, |n, bin| if (24..=47).contains(&bin) && n % 10 < 6 { 200 } else { 0 });
    assert_eq!(lines(&out), EXPECT_4);
    assert!(!out.iter().any(|e| matches!(e, Event::Detection(_))));
}

const EXPECT_4: [&str; 12] = [
    "span t=0 c=2409000000 w=6000000 level=120 duty=None clipped=false windows=1",
    "window t=0 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=5000 c=2409000000 w=6000000 level=120 duty=Some(60) clipped=false windows=2",
    "window t=5000 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=10000 c=2409000000 w=6000000 level=120 duty=Some(60) clipped=false windows=3",
    "window t=10000 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=15000 c=2409000000 w=6000000 level=120 duty=Some(60) clipped=false windows=4",
    "PERIODIC t=15000 first=0 c=2409000000 w=6000000 level=120 duty=60 period=500 starts=10 windows=3 Low plan=Some((\"vector-plan\", 0))",
    "window t=15000 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
    "span t=20000 c=2409000000 w=6000000 level=120 duty=Some(60) clipped=false windows=5",
    "PERIODIC t=20000 first=0 c=2409000000 w=6000000 level=120 duty=60 period=500 starts=10 windows=4 Low plan=Some((\"vector-plan\", 0))",
    "window t=20000 frames=100 floor=399 moved=false spans=1 fired=0 lost=0",
];
