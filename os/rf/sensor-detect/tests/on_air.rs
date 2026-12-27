// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What stays on air, measured on a unit and ruled on at the node.
//!
//! A simulated unit reads made-up spectra with a `steady_detector::Detector`, sends each
//! span it measures as a record through `sensor_unit::Unit`, and the node's table and
//! path read them back. The unit's own detector rules on the same spans, so the test
//! can ask the one question that matters: does the node come to what the unit came to?
//!
//! The spectra are written here: a noise floor with a little made-up ripple, a carrier
//! and something that keeps a period. There is no receiver and no link. This shows that
//! the record carries what the rules need and that the two ends count alike, and
//! nothing about a signal on air.

use sensor_detect::{on_air, Config, Event, Path};
use sensor_ingest::{Ingest, Limits, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Firmware, Kind, Observed, Poll, Unit};
use steady_detector::{Detector, Event as Measured, Periodic, Steady};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const SECOND: u64 = 1_000_000;
const UNIT: sensor_unit::Config =
    sensor_unit::Config { key_ref: KEY, max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 8 };
const NODE: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };

/// 64 bins of 250 kHz from 5.790 GHz, a spectrum every 400 µs: windows of 400 ms.
const BINS: usize = 64;
const FIRST_HZ: u64 = 5_790_000_000;
const BIN_HZ: u32 = 250_000;
const FRAME_US: u32 = 400;
const WINDOW_US: u64 = 400_000;
const MEASURING: steady_detector::Config = steady_detector::Config::new(FIRST_HZ, BIN_HZ, FRAME_US);

fn at(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000 + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

/// What is on air in a frame of the scene: the bins it fills, and whether it is on.
type Emitter = (usize, usize, fn(u64) -> bool);

/// A carrier 6 MHz wide, always on.
const CARRIER: Emitter = (8, 31, |_| true);
/// Something 2 MHz wide that is on for two frames of every eight: a period of 3.2 ms.
const KEEPS_A_PERIOD: Emitter = (44, 51, |n| n % 8 < 2);

/// The `n`th spectrum, in tenths of a decibel: a floor at -90 dB with a ripple of
/// ±1.5 dB from a counter, and 20 dB more where an emitter is on.
fn spectrum(n: u64, emitters: &[Emitter]) -> [i16; BINS] {
    let mut out = [0i16; BINS];
    for (bin, o) in out.iter_mut().enumerate() {
        let x = (n * BINS as u64 + bin as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 33;
        let on = emitters.iter().any(|(first, last, lit)| bin >= *first && bin <= *last && lit(n));
        *o = -900 + (x % 31) as i16 - 15 + if on { 200 } else { 0 };
    }
    out
}

/// One firing, as either end states it: (rule, window start, windows in a row, share of
/// the window on air, period, first seen, centre, width, level over the floor).
type Fired = (&'static str, u64, u16, u8, u32, u64, u64, u32, i16);

fn steady(s: &Steady) -> Fired {
    ("steady", s.window_start_us, s.steady_windows, s.duty_pct, 0, s.first_seen_us, s.centre_hz, s.width_hz, s.level_db10)
}

fn periodic(p: &Periodic) -> Fired {
    ("periodic", p.window_start_us, p.periodic_windows, p.duty_pct, p.period_us, p.first_seen_us, p.centre_hz, p.width_hz, p.level_db10)
}

/// What the layout does to a frequency: cut to a whole kilohertz.
fn as_the_record_holds_it(f: Fired) -> Fired {
    (f.0, f.1, f.2, f.3, f.4, f.5, f.6 / 1_000 * 1_000, f.7 / 1_000 * 1_000, f.8)
}

struct Scene<'a> {
    windows: u64,
    emitters: &'a dyn Fn(u64) -> Vec<Emitter>,
    /// A record of this window for a span whose centre is in this megahertz never arrives.
    lost: &'a dyn Fn(u64, u64) -> bool,
    /// The unit restarts before this window: a new boot, its clock at zero again.
    restart_before: Option<u64>,
    /// The records of this window arrive after those of the next.
    held_back: Option<u64>,
    /// The unit writes a heartbeat that is due before it takes up a window's spans, so
    /// that the heartbeat says it holds nothing back. Otherwise after, holding one.
    beats_when_idle: bool,
    node: Config,
}

impl Scene<'_> {
    fn usual() -> Scene<'static> {
        Scene {
            windows: 12,
            emitters: &|_| vec![CARRIER, KEEPS_A_PERIOD],
            lost: &|_, _| false,
            restart_before: None,
            held_back: None,
            beats_when_idle: false,
            node: Config { steady: steady_detector::Config::new(0, 1, FRAME_US), ..Config::new(KEY, 64, 100) },
        }
    }
}

#[derive(Default)]
struct Outcome {
    /// What the unit's own detector fired, and what the node fired.
    unit: Vec<Fired>,
    node: Vec<Fired>,
    events: Vec<Event>,
    stats: sensor_detect::Stats,
}

fn play(scene: &Scene<'_>) -> Outcome {
    play_with(scene, &mut |_, _| {})
}

/// [`play`], with every record the table took handed to `taken` beside the events the
/// path made of it.
fn play_with(scene: &Scene<'_>, taken: &mut dyn FnMut(&sensor_ingest::Accepted<'_>, &[Event])) -> Outcome {
    let mut out = Outcome::default();
    let mut table = Ingest::<1>::new(NODE).unwrap();
    assert!(table.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path: Path<64> = Path::new(scene.node).expect("a set-up the path takes");

    let boot = |n: u32, table: &mut Ingest<1>, path: &mut Path<64>, wall_us: u64, events: &mut Vec<Event>, taken: &mut dyn FnMut(&sensor_ingest::Accepted<'_>, &[Event])| {
        let mut unit: Unit<16> = Unit::new(UNIT, FIRMWARE, n, Reason::PowerOn, 0).unwrap();
        unit.link_up();
        let mut buf = [0u8; MAX_RECORD];
        for kind in [Kind::Boot, Kind::Heartbeat] {
            let Poll::Record { len, kind: sent, .. } = unit.poll(at(1_000), &mut buf) else { panic!("a unit that says nothing") };
            assert_eq!(sent, kind);
            let Verdict::Accepted(a) = table.on_record(0, &buf[..len], wall_us) else { panic!("the node refused the unit's {kind:?}") };
            let mut made = Vec::new();
            path.on_accepted(&a, |e| made.push(e));
            taken(&a, &made);
            events.append(&mut made);
        }
        (unit, Detector::<BINS, 8>::new(MEASURING).unwrap())
    };
    let (mut unit, mut detector) = boot(1, &mut table, &mut path, 0, &mut out.events, taken);

    // the scene's time when this boot's clock read zero, and the first window of this boot
    let (mut started_us, mut first_window) = (0u64, 0u64);
    let mut waiting: Vec<Vec<u8>> = Vec::new();
    let frames = WINDOW_US / FRAME_US as u64;
    for window in 0..scene.windows {
        if scene.restart_before == Some(window) {
            started_us = window * WINDOW_US;
            first_window = window;
            (unit, detector) = boot(2, &mut table, &mut path, started_us, &mut out.events, taken);
        }
        let emitters = (scene.emitters)(window);
        let mut spans = Vec::new();
        for f in 0..frames {
            let n = (window - first_window) * frames + f;
            detector
                .push_frame(n * FRAME_US as u64, &spectrum(window * frames + f, &emitters), |e| match e {
                    Measured::Span(s) => spans.push(s),
                    Measured::Detection(d) => out.unit.push(steady(&d)),
                    Measured::Periodic(p) => out.unit.push(periodic(&p)),
                    Measured::Window(_) => {}
                })
                .unwrap();
        }
        // the window has ended: the unit hands over what it measured and sends it
        let now = (window + 1 - first_window) * WINDOW_US;
        let mut sent = Vec::new();
        if scene.beats_when_idle {
            let mut buf = [0u8; MAX_RECORD];
            while let Poll::Record { len, .. } = unit.poll(at(now), &mut buf) {
                sent.push(buf[..len].to_vec());
            }
        }
        for span in &spans {
            let o = on_air::observation_of(span, WINDOW_US as u32, -6_000, sensor_ingest::Unit::CentiDbfs, 1, 200).expect("a span the layout holds");
            assert_eq!(unit.observe(at(span.window_start_us), &o), Observed::Held);
            let mut buf = [0u8; MAX_RECORD];
            loop {
                match unit.poll(at(now), &mut buf) {
                    Poll::Record { len, kind: Kind::Observation, .. } => {
                        if !(scene.lost)(window, span.centre_hz / 1_000_000) {
                            sent.push(buf[..len].to_vec());
                        }
                        break;
                    }
                    Poll::Record { len, .. } => sent.push(buf[..len].to_vec()),
                    _ => panic!("the unit kept a span back"),
                }
            }
        }
        // records reach the node in the order they were sent, unless the scene holds a window's back
        let arriving = if scene.held_back == Some(window) {
            waiting = sent;
            Vec::new()
        } else {
            let mut arriving = sent;
            arriving.append(&mut waiting);
            arriving
        };
        for bytes in arriving {
            let Verdict::Accepted(a) = table.on_record(0, &bytes, started_us + now) else { panic!("the node refused a record of the unit's") };
            let mut made = Vec::new();
            path.on_accepted(&a, |e| made.push(e));
            taken(&a, &made);
            for e in made {
                match &e {
                    Event::Steady(s) => out.node.push(steady(&s.detection.found)),
                    Event::Periodic(p) => out.node.push(periodic(&p.detection.found)),
                    _ => {}
                }
                out.events.push(e);
            }
        }
    }
    out.stats = path.stats();
    out
}

#[test]
fn the_node_fires_what_the_unit_would_have_fired() {
    let o = play(&Scene::usual());
    // the scene is one that fires both rules, several times
    let of = |rule: &str, fired: &[Fired]| fired.iter().filter(|f| f.0 == rule).count();
    assert!(of("steady", &o.unit) >= 8 && of("periodic", &o.unit) >= 8, "{:?}", o.unit);
    // every firing, in the same window, after as many windows, with the same time on air
    // and the same period: only the frequencies differ, by what a kilohertz cuts off
    let expected: Vec<Fired> = o.unit.iter().copied().map(as_the_record_holds_it).collect();
    assert_eq!(o.node, expected);
    assert_eq!(o.stats.steady as usize + o.stats.periodic as usize, o.node.len());
    assert_eq!((o.stats.late_spans, o.stats.unfollowed_spans), (0, 0));
    // one span of each emitter in each window, each passed on
    assert_eq!(o.stats.spans, 24);
}

#[test]
fn every_span_and_every_firing_can_be_given_the_band_it_lies_in() {
    let o = play(&Scene::usual());
    let (mut spans, mut steady, mut periodic) = (0, 0, 0);
    for event in &o.events {
        let place = sensor_detect::place::place(event);
        let (centre_hz, width_hz) = match event {
            Event::Span(s) => (s.span.centre_hz, s.span.width_hz),
            Event::Steady(s) => (s.detection.found.centre_hz, s.detection.found.width_hz),
            Event::Periodic(p) => (p.detection.found.centre_hz, p.detection.found.width_hz),
            _ => continue,
        };
        match event {
            Event::Span(_) => spans += 1,
            Event::Steady(_) => steady += 1,
            _ => periodic += 1,
        }
        let place = place.expect("an event with a frequency");
        assert_eq!((place.extent.centre_hz, place.extent.width_hz), (centre_hz, width_hz as u64));
        // the made-up spectra start at 5.790 GHz: the one row of the table round them
        let within = place.within.expect("a row holds it");
        assert!(within.low_hz <= FIRST_HZ && FIRST_HZ + BINS as u64 * BIN_HZ as u64 <= within.high_hz, "{within}");
        assert_eq!((place.holding, place.over_an_edge()), (1, false));
    }
    assert!(spans == 24 && steady >= 8 && periodic >= 8, "{spans} {steady} {periodic}");
    // asking for places changed nothing: the same scene again gives the same events
    assert_eq!(play(&Scene::usual()).events, o.events);
}

#[test]
fn what_the_node_fires_is_a_detection_that_names_no_one_and_alerts_nothing() {
    let o = play(&Scene::usual());
    let mut seen = 0;
    for (at, e) in o.events.iter().enumerate() {
        let (evidence, stamp, most) = match e {
            Event::Steady(s) => (s.detection.evidence, s.stamp, steady_detector::MAX_CONFIDENCE),
            Event::Periodic(p) => (p.detection.evidence, p.stamp, steady_detector::PERIODIC_MAX_CONFIDENCE),
            _ => continue,
        };
        seen += 1;
        assert!(!evidence.raises_threat_alert_alone() && !evidence.establishes_identity() && !evidence.contains_personal_data());
        assert!(evidence.emitter.expect("a firing names its rule").confidence_pct <= most);
        // the sensor and the time are the record's: the unit's key, its clock, its bound
        assert_eq!((evidence.provenance.sensor_id, evidence.provenance.rx_time_us), (KEY, stamp.mono_us));
        assert_eq!(stamp.wall_us, Some(1_800_000_000_000_000 + stamp.mono_us));
        // and it follows the span it fired on
        let Event::Span(span) = o.events[at - 1] else { panic!("a rule with no span before it") };
        assert_eq!((span.stamp, span.window_us, span.level_cdb, span.followed), (stamp, WINDOW_US as u32, -6_000, true));
    }
    assert!(seen >= 16);
}

#[test]
fn a_record_that_never_arrives_starts_the_node_count_again_and_only_for_that_span() {
    // the carrier's record of the sixth window is lost; the other emitter's is not
    let lost = |window: u64, mhz: u64| window == 5 && mhz < 5_797;
    let o = play(&Scene { lost: &lost, ..Scene::usual() });
    let whole = play(&Scene::usual());
    assert_eq!(o.unit, whole.unit, "the unit measured the same scene");

    let carrier = |fired: &[Fired]| fired.iter().filter(|f| f.0 == "steady").map(|f| (f.1 / WINDOW_US, f.2)).collect::<Vec<_>>();
    let before = carrier(&whole.node);
    let after = carrier(&o.node);
    // up to the lost window the node fires as before; then nothing until it has counted
    // as many windows in a row as the rule asks, from one again
    let rule = MEASURING.min_windows;
    let resumed = 6 + rule as u64 - 1;
    assert_eq!(after.iter().filter(|(w, _)| *w < 5).collect::<Vec<_>>(), before.iter().filter(|(w, _)| *w < 5).collect::<Vec<_>>());
    assert!(after.iter().all(|(w, _)| *w < 5 || *w >= resumed), "{after:?}");
    assert_eq!(after.iter().find(|(w, _)| *w >= 5), Some(&(resumed, rule)));
    // the unit, which missed nothing, counted on
    assert!(before.iter().any(|(w, n)| *w == resumed && *n > rule));
    // what keeps a period was not touched
    let other = |fired: &[Fired]| fired.iter().filter(|f| f.0 == "periodic").copied().collect::<Vec<_>>();
    assert_eq!(other(&o.node), other(&whole.node));
    assert_eq!((o.stats.spans, o.stats.late_spans), (23, 0));
}

#[test]
fn a_unit_that_restarts_is_followed_from_one_again() {
    let o = play(&Scene { restart_before: Some(6), ..Scene::usual() });
    // The second boot's clock starts at zero: its windows are not "late", though their
    // times are far below the first boot's.
    assert_eq!((o.stats.late_spans, o.stats.spans), (0, 24));
    // both ends began again, and agree on both boots
    let expected: Vec<Fired> = o.unit.iter().copied().map(as_the_record_holds_it).collect();
    assert_eq!(o.node, expected);
    let boots: Vec<(u32, u16)> = o.events.iter().filter_map(|e| if let Event::Span(s) = e { Some((s.boot, s.span.windows)) } else { None }).collect();
    assert_eq!(boots.iter().filter(|(boot, _)| *boot == 2).map(|(_, n)| *n).min(), Some(1));
    assert_eq!(boots.iter().map(|(boot, _)| *boot).max(), Some(2));
    // nothing was first seen before its own boot began
    for e in &o.events {
        if let Event::Steady(s) = e {
            assert!(s.detection.found.first_seen_us <= s.stamp.mono_us && s.stamp.mono_us < 6 * WINDOW_US);
        }
    }
}

#[test]
fn records_of_a_window_that_arrive_after_the_next_are_counted_and_not_ruled_on() {
    let o = play(&Scene { held_back: Some(4), ..Scene::usual() });
    // the fifth window's two spans came after the sixth's
    assert_eq!((o.stats.late_spans, o.stats.spans), (2, 22));
    // To the node the fifth window is one nothing is known of: both counts began again
    // at the sixth.
    let rule = MEASURING.min_windows as u64;
    for name in ["steady", "periodic"] {
        let windows: Vec<u64> = o.node.iter().filter(|f| f.0 == name).map(|f| f.1 / WINDOW_US).collect();
        assert!(windows.iter().all(|w| *w < 4 || *w >= 5 + rule - 1), "{name}: {windows:?}");
        assert!(windows.contains(&(5 + rule - 1)), "{name}: {windows:?}");
    }
}

#[test]
fn the_node_rules_with_its_own_thresholds_not_the_units() {
    // a node that asks for six windows in a row where the unit's detector asks for three
    let mut scene = Scene::usual();
    scene.node.steady.min_windows = 6;
    let o = play(&scene);
    let first = |fired: &[Fired]| fired.iter().find(|f| f.0 == "steady").map(|f| f.2);
    assert_eq!((first(&o.unit), first(&o.node)), (Some(3), Some(6)));
}

#[test]
fn a_span_the_layout_cannot_state_is_not_sent() {
    let span = |centre_hz: u64, width_hz: u32| steady_detector::Span {
        window_start_us: 0,
        centre_hz,
        width_hz,
        level_db10: 150,
        duty_pct: Some(100),
        clipped: false,
        windows: 1,
        starts: 0,
        period_us: None,
    };
    let of = |s: &steady_detector::Span| on_air::observation_of(s, 400_000, -6_000, sensor_ingest::Unit::CentiDbfs, 1, 200);
    assert!(of(&span(5_801_000_000, 6_000_000)).is_some());
    // under a kilohertz, or past what the layout's kilohertz hold
    assert!(of(&span(999, 6_000_000)).is_none() && of(&span(5_801_000_000, 999)).is_none());
    assert!(of(&span((u32::MAX as u64 + 1) * 1_000, 6_000_000)).is_none());
    // a span whose time on air was not measured states no starts and no period
    let unmeasured = steady_detector::Span { duty_pct: None, starts: 7, period_us: Some(3_200), ..span(5_801_000_000, 6_000_000) };
    let o = of(&unmeasured).unwrap();
    let back = on_air::span_of(0, &o).unwrap();
    assert_eq!((back.duty_pct, back.starts, back.period_us), (None, 0, None));
    // and what is sent is what the reader takes
    let mut buf = [0u8; MAX_RECORD];
    let header = sensor_ingest::Header { minor: 0, key_ref: KEY, boot: 1, seq: 0, time: at(0) };
    assert!(sensor_ingest::encode(&sensor_ingest::Record { header, body: sensor_ingest::Body::Observation(o) }, &mut buf).is_some());
    // a level below the floor reads as none over it
    let below = steady_detector::Span { level_db10: -40, ..span(5_801_000_000, 6_000_000) };
    assert_eq!(on_air::span_of(0, &of(&below).unwrap()).unwrap().level_db10, 0);
    // everything else comes back as it went, at the time the record states, with no count of windows
    let full = steady_detector::Span { duty_pct: Some(37), clipped: true, starts: 125, period_us: Some(3_200), windows: 9, ..span(5_801_234_567, 6_000_999) };
    let back = on_air::span_of(77, &of(&full).unwrap()).unwrap();
    assert_eq!(back, steady_detector::Span { window_start_us: 77, centre_hz: 5_801_234_000, width_hz: 6_000_000, windows: 0, ..full });
}

/// A unit, a table and a path, with the unit's boot report and first heartbeat taken.
fn ends() -> (Unit<16>, Ingest<1>, Path<64>) {
    let mut table = Ingest::<1>::new(NODE).unwrap();
    assert!(table.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut path: Path<64> = Path::new(Scene::usual().node).unwrap();
    let mut unit: Unit<16> = Unit::new(UNIT, FIRMWARE, 1, Reason::PowerOn, 0).unwrap();
    unit.link_up();
    let mut buf = [0u8; MAX_RECORD];
    for _ in 0..2 {
        let Poll::Record { len, .. } = unit.poll(at(1_000), &mut buf) else { panic!("a unit that says nothing") };
        let Verdict::Accepted(a) = table.on_record(0, &buf[..len], 0) else { panic!("refused") };
        path.on_accepted(&a, |_| {});
    }
    (unit, table, path)
}

/// Everything the unit has to send at `now`, up to and with the span it holds, through
/// the table and the path.
fn hand_over(unit: &mut Unit<16>, table: &mut Ingest<1>, path: &mut Path<64>, now: u64, events: &mut Vec<Event>) {
    let mut buf = [0u8; MAX_RECORD];
    loop {
        let Poll::Record { len, kind, .. } = unit.poll(at(now), &mut buf) else { panic!("the unit kept a span back") };
        let Verdict::Accepted(a) = table.on_record(0, &buf[..len], now) else { panic!("the node refused a record of the unit's") };
        path.on_accepted(&a, |e| events.push(e));
        if kind == Kind::Observation {
            return;
        }
    }
}

#[test]
fn a_span_the_node_has_no_place_for_is_passed_on_unfollowed_and_never_ruled_on() {
    let (mut unit, mut table, mut path) = ends();
    let mut events = Vec::new();
    // nine carriers 10 MHz apart, each on air all of three windows; the node follows eight
    for window in 0..3u64 {
        for k in 0..9u64 {
            let span = steady_detector::Span {
                window_start_us: window * WINDOW_US,
                centre_hz: 5_700_000_000 + k * 10_000_000,
                width_hz: 6_000_000,
                level_db10: 150,
                duty_pct: Some(100),
                clipped: false,
                windows: 0,
                starts: 0,
                period_us: None,
            };
            let o = on_air::observation_of(&span, WINDOW_US as u32, -6_000, sensor_ingest::Unit::CentiDbfs, 1, 200).unwrap();
            assert_eq!(unit.observe(at(span.window_start_us), &o), Observed::Held);
            hand_over(&mut unit, &mut table, &mut path, (window + 1) * WINDOW_US, &mut events);
        }
    }
    let spans: Vec<(u64, u16, bool)> = events.iter().filter_map(|e| if let Event::Span(s) = e { Some((s.span.centre_hz / 1_000_000, s.span.windows, s.followed)) } else { None }).collect();
    assert_eq!(spans.len(), 27);
    // the ninth is passed on each time, as a span seen once, and is not followed
    assert_eq!(spans.iter().filter(|s| s.0 == 5_780).collect::<Vec<_>>(), [&(5_780, 1, false); 3]);
    assert!(spans.iter().filter(|s| s.0 != 5_780).all(|s| s.2));
    // the eight fire in their third window; the ninth never does
    let fired: Vec<u64> = events.iter().filter_map(|e| if let Event::Steady(s) = e { Some(s.detection.found.centre_hz / 1_000_000) } else { None }).collect();
    assert_eq!(fired, (0..8).map(|k| 5_700 + k * 10).collect::<Vec<u64>>());
    let stats = path.stats();
    assert_eq!((stats.spans, stats.unfollowed_spans, stats.steady, stats.periodic, stats.late_spans), (27, 3, 8, 0, 0));
}

#[test]
fn a_span_at_full_scale_is_passed_on_and_fires_nothing() {
    let (mut unit, mut table, mut path) = ends();
    let mut events = Vec::new();
    for window in 0..5u64 {
        let span = steady_detector::Span {
            window_start_us: window * WINDOW_US,
            centre_hz: 5_801_000_000,
            width_hz: 6_000_000,
            level_db10: 400,
            duty_pct: Some(100),
            clipped: true,
            windows: 0,
            starts: 0,
            period_us: None,
        };
        let o = on_air::observation_of(&span, WINDOW_US as u32, -100, sensor_ingest::Unit::CentiDbfs, 1, 200).unwrap();
        assert_eq!(unit.observe(at(span.window_start_us), &o), Observed::Held);
        hand_over(&mut unit, &mut table, &mut path, (window + 1) * WINDOW_US, &mut events);
    }
    // followed for five windows, said to be at full scale each time, and no rule on it
    let spans: Vec<(u16, bool)> = events.iter().filter_map(|e| if let Event::Span(s) = e { Some((s.span.windows, s.span.clipped)) } else { None }).collect();
    assert_eq!(spans, [(1, true), (2, true), (3, true), (4, true), (5, true)]);
    assert_eq!(events.len(), 5);
}

// ---- to the stage after this one

const EPOCH: u64 = 1_800_000_000_000_000;

/// An ExpressLRS link's firing on the window that began `seq` windows after [`EPOCH`],
/// as the node's own pipeline reports one: a stand-in transmitter on the published
/// channel plan, through the real detector.
fn link(seq: u32) -> sensor_detect::Detection {
    use elrs_detector::{sim, Burst, DOMAINS};
    let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
    let t0 = seq as u64 * WINDOW_US;
    let bursts: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: t0 + n * 4_000, freq_hz: dom.channel_hz(sim::hop_channel(0xABCD, n / 4, dom.channels)) }).collect();
    let found = hop_detector::classify(&bursts, &elrs_detector::Config::default(), &hop_detector::Config::default()).expect("a detection");
    let evidence = rf_evidence::from_classification(&found, rf_evidence::Provenance { sensor_id: 7, rx_time_us: t0, time_uncertainty_us: 0 });
    assert_eq!(evidence.source, rf_evidence::Source::ElrsSignature);
    let group = spectrum_ingest::Group { bursts: 100, interval_us: 0, fill_pct: 100, low_hz: 0, high_hz: 0 };
    sensor_detect::Detection { window: sensor_detect::WindowRef { seq, start_us: t0, length_us: WINDOW_US as u32 }, group, evidence }
}

/// Where a firing of the path lies in common time, for the stage after it. `None` if
/// the unit's clock was not set: such a firing cannot be placed.
fn placed(receiver: u8, s: &sensor_detect::StaysOnAir) -> Option<rf_correlate::SteadyPlaced> {
    placed_at(receiver, s.boot, &s.stamp, &s.first_seen, &s.whole_since)
}

/// The same for a firing of either rule, from its three times.
fn placed_at(receiver: u8, boot: u32, at: &sensor_detect::Stamp, first_seen: &sensor_detect::Stamp, whole_since: &sensor_detect::Stamp) -> Option<rf_correlate::SteadyPlaced> {
    let bounded = |stamp: &sensor_detect::Stamp| stamp.wall_us.filter(|_| stamp.uncertainty_us != sensor_detect::UNBOUNDED).map(|wall| (wall, stamp.uncertainty_us));
    let ((first_seen_us, first_bound_us), (at_us, bound_us)) = (bounded(first_seen)?, bounded(at)?);
    // whole since the latest moment that statement can mean
    let whole_since_us = whole_since.interval().map(|i| i.latest_us);
    Some(rf_correlate::SteadyPlaced { receiver, clock_run: boot, first_seen_us, first_bound_us, at_us, bound_us, whole_since_us })
}

/// The node hears a link from 2.0 s on with its own receiver. A sensor unit, receiver 1,
/// measures the scene; what its path fires goes to the correlator with the link's
/// firings, window by window. `stated` may put another statement in place of the path's.
fn beside_a_link(o: &Outcome, stated: impl Fn(rf_correlate::SteadyPlaced) -> rf_correlate::SteadyPlaced) -> Vec<rf_correlate::Hypothesis> {
    use rf_correlate::{Correlator, Placed};
    let mut c = Correlator::<8>::new(rf_correlate::Config::default()).unwrap();
    let mut got = Vec::new();
    c.tick(EPOCH, |_| {});
    for seq in 0..20u32 {
        let start = seq as u64 * WINDOW_US;
        if seq >= 5 {
            c.detection_placed(&link(seq), Placed { receiver: 0, at_us: EPOCH + start, bound_us: 0 }, |h| got.push(h));
        }
        for e in &o.events {
            match e {
                Event::Steady(s) if s.boot == 1 && s.stamp.mono_us == start => {
                    c.steady_placed(&s.detection, stated(placed(1, s).expect("a unit whose clock is set")), |h| got.push(h));
                }
                Event::Periodic(p) if p.boot == 1 && p.stamp.mono_us == start => {
                    let at = placed_at(1, p.boot, &p.stamp, &p.first_seen, &p.whole_since).expect("a unit whose clock is set");
                    c.periodic_placed(&p.detection, stated(at), |h| got.push(h));
                }
                _ => {}
            }
        }
    }
    got
}

fn pairings(got: &[rf_correlate::Hypothesis]) -> Vec<(u8, u64)> {
    got.iter().filter(|h| h.candidate == rf_correlate::Candidate::ControlLinkWithSteadyEmitter).map(|h| (h.confidence_pct, h.at_us - EPOCH)).collect()
}

/// The windows the node fired the steady rule on, each with the window the span was
/// first seen in and the moment what is known is whole since, on the unit's clock.
fn stays(o: &Outcome) -> Vec<(u64, u64, u64)> {
    o.events.iter().filter_map(|e| if let Event::Steady(s) = e { Some((s.stamp.mono_us / WINDOW_US, s.first_seen.mono_us / WINDOW_US, s.whole_since.mono_us)) } else { None }).collect()
}

#[test]
fn a_span_a_unit_saw_come_on_air_reaches_the_stage_after_this_one_and_one_it_did_not_see_is_not_paired() {
    let from_2s = |window: u64| if window >= 5 { vec![CARRIER] } else { Vec::new() };
    let scene = Scene { windows: 20, emitters: &from_2s, ..Scene::usual() };

    // A carrier that comes on air at 2.0 s, with the link. The unit's first record was
    // made at 1 ms and none was lost since.
    let o = play(&scene);
    // (the window it comes on air in is not yet a steady one: the rule fires on the fourth)
    assert_eq!(stays(&o), (8..20).map(|w| (w, 5, 1_000)).collect::<Vec<_>>());
    let got = beside_a_link(&o, |p| p);
    assert_eq!(pairings(&got), [(20, 4_400_000)]);
    let h = got.iter().find(|h| h.steady.is_some()).unwrap();
    let s = h.steady.unwrap();
    // It rests on the unit's times in common time, each with its bound: the first
    // sighting 1.2 s back from the record it was told with, the last on that record.
    assert_eq!((s.receiver, s.first_seen_us - EPOCH, s.first_bound_us, s.last_seen_us - EPOCH, s.last_bound_us, s.sightings), (1, 2_000_000, 4_000 + 121 + 64, 4_400_000, 4_000 + 64, 4));
    assert_eq!((h.emitter.receiver, h.receivers), (0, 1));
    assert!(!h.may_open_alert() && !h.establishes_identity());

    // The same carrier, on air before the unit started: followed, fired on, never paired.
    let always = |_: u64| vec![CARRIER];
    let o = play(&Scene { emitters: &always, ..scene });
    assert_eq!(stays(&o)[0], (3, 0, 1_000));
    assert_eq!(pairings(&beside_a_link(&o, |p| p)), []);

    // On air all along, and its record of the window at 2.4 s is lost. The node counts
    // from one again at 2.8 s, which looks like something that came on air then, beside
    // a link that began at 2.0 s. The path says what is known is whole only since 2.8 s.
    let lost = |window: u64, _: u64| window == 6;
    let o = play(&Scene { emitters: &always, lost: &lost, ..scene });
    assert_eq!(stays(&o).iter().find(|s| s.0 > 6), Some(&(9, 7, 7 * WINDOW_US)));
    assert_eq!(pairings(&beside_a_link(&o, |p| p)), []);
    // (and that statement is all that stands between this and a pairing)
    let whole_all_along = |p: rf_correlate::SteadyPlaced| rf_correlate::SteadyPlaced { whole_since_us: Some(EPOCH), ..p };
    assert_eq!(pairings(&beside_a_link(&o, whole_all_along)), [(20, 5_200_000)]);

    // The carrier comes on air at 2.0 s, and a record of something else is lost.
    let both = |window: u64| if window >= 5 { vec![CARRIER, KEEPS_A_PERIOD] } else { vec![KEEPS_A_PERIOD] };
    let other_lost_at = |at: u64| {
        let lost = move |window: u64, mhz: u64| window == at && mhz >= 5_797;
        let o = play(&Scene { emitters: &both, lost: &lost, ..scene });
        (stays(&o)[0], pairings(&beside_a_link(&o, |p| p)))
    };
    // Lost at 0 s, long before: whole since the next record, and the carrier is paired.
    assert_eq!(other_lost_at(0), ((8, 5, WINDOW_US), vec![(20, 4_400_000)]));
    // Lost at 1.6 s: the record lost may have been the carrier's own first, for all the
    // node can tell. (The first record after it was a heartbeat the unit made at 2.4 s.)
    assert_eq!(other_lost_at(4), ((8, 5, 6 * WINDOW_US), vec![]));
}

#[test]
fn a_unit_that_restarts_has_not_seen_what_is_on_air_come_on_air() {
    let o = play(&Scene { restart_before: Some(6), ..Scene::usual() });
    let second: Vec<_> = o.events.iter().filter_map(|e| if let Event::Steady(s) = e { Some(s) } else { None }).filter(|s| s.boot == 2).collect();
    assert!(!second.is_empty());
    for s in second {
        // first seen in the new boot's first window, which began before its first record was made
        assert_eq!((s.first_seen.mono_us, s.whole_since.mono_us), (0, 1_000));
        let p = placed(1, s).unwrap();
        assert!(p.first_seen_us < p.whole_since_us.unwrap());
        assert_eq!(p.clock_run, 2);
    }
}

/// The windows the node fired the periodic rule on, each with the window the span was
/// first seen in and the moment what is known is whole since, on the unit's clock.
fn keeps(o: &Outcome) -> Vec<(u64, u64, u64)> {
    o.events.iter().filter_map(|e| if let Event::Periodic(p) = e { Some((p.stamp.mono_us / WINDOW_US, p.first_seen.mono_us / WINDOW_US, p.whole_since.mono_us)) } else { None }).collect()
}

fn periodic_pairings(got: &[rf_correlate::Hypothesis]) -> Vec<(u8, u64)> {
    got.iter().filter(|h| h.candidate == rf_correlate::Candidate::ControlLinkWithPeriodicEmitter).map(|h| (h.confidence_pct, h.at_us - EPOCH)).collect()
}

#[test]
fn a_span_that_keeps_a_period_reaches_the_stage_after_this_one_on_the_same_conditions() {
    // Something that keeps a period comes on air at 2.0 s, with the link.
    let from_2s = |window: u64| if window >= 5 { vec![KEEPS_A_PERIOD] } else { Vec::new() };
    let scene = Scene { windows: 20, emitters: &from_2s, ..Scene::usual() };
    let o = play(&scene);
    // as for a carrier, the rule fires on the fourth window, and the firing says the
    // window the span was first seen in and since when what is known is whole
    assert_eq!(keeps(&o), (8..20).map(|w| (w, 5, 1_000)).collect::<Vec<_>>());
    let got = beside_a_link(&o, |p| p);
    assert_eq!((periodic_pairings(&got), pairings(&got)), (vec![(16, 4_400_000)], vec![]));
    let h = got.iter().find(|h| h.periodic.is_some()).unwrap();
    let p = h.periodic.unwrap();
    assert_eq!((p.receiver, p.first_seen_us - EPOCH, p.first_bound_us, p.last_seen_us - EPOCH, p.last_bound_us, p.sightings), (1, 2_000_000, 4_000 + 121 + 64, 4_400_000, 4_000 + 64, 4));
    assert_eq!((p.source, h.emitter.receiver, h.receivers, h.steady), (rf_evidence::Source::PeriodicEmitter, 0, 1, None));
    assert!(!h.may_open_alert() && !h.establishes_identity());

    // On air before the unit started: followed, fired on, never paired.
    let always = |_: u64| vec![KEEPS_A_PERIOD];
    let o = play(&Scene { emitters: &always, ..scene });
    assert_eq!(keeps(&o)[0], (3, 0, 1_000));
    assert_eq!(periodic_pairings(&beside_a_link(&o, |p| p)), []);

    // On air all along, and its record of the window at 2.4 s is lost: the node counts
    // from one again at 2.8 s, and says what is known is whole only since then.
    let lost = |window: u64, _: u64| window == 6;
    let o = play(&Scene { emitters: &always, lost: &lost, ..scene });
    assert_eq!(keeps(&o).iter().find(|s| s.0 > 6), Some(&(9, 7, 7 * WINDOW_US)));
    assert_eq!(periodic_pairings(&beside_a_link(&o, |p| p)), []);
    // (and that statement is all that stands between this and a pairing)
    let whole_all_along = |p: rf_correlate::SteadyPlaced| rf_correlate::SteadyPlaced { whole_since_us: Some(EPOCH), ..p };
    assert_eq!(periodic_pairings(&beside_a_link(&o, whole_all_along)), [(16, 5_200_000)]);

    // A carrier and something that keeps a period both come on air at 2.0 s: two
    // candidates for one place, and each pairing is made with half its confidence.
    let both = |window: u64| if window >= 5 { vec![CARRIER, KEEPS_A_PERIOD] } else { Vec::new() };
    let got = beside_a_link(&play(&Scene { emitters: &both, ..scene }), |p| p);
    assert_eq!((pairings(&got), periodic_pairings(&got)), (vec![(10, 4_400_000)], vec![(8, 4_400_000)]));
}

// ---- several sensors

#[test]
fn what_stays_on_air_is_laid_side_by_side_across_three_units() {
    use sensor_detect::compare::{Compare, Config as CompareConfig, OnAirCompared, OtherOnAir};
    // Three units on the same band, each behind its own table and path, their clocks
    // set alike. Unit 0 measures a carrier and loses nothing. Unit 1 measures the same
    // carrier and its record of the window at 2.4 s is lost. Unit 2 is out of the
    // carrier's reach and measures only something that keeps a period.
    let carrier = |_: u64| vec![CARRIER];
    let other = |_: u64| vec![KEEPS_A_PERIOD];
    let lost = |window: u64, _: u64| window == 6;
    let whole = Scene { windows: 20, emitters: &carrier, beats_when_idle: true, ..Scene::usual() };
    let scenes = [Scene { ..whole }, Scene { lost: &lost, ..whole }, Scene { emitters: &other, ..whole }];
    let band = (FIRST_HZ, FIRST_HZ + BINS as u64 * BIN_HZ as u64);
    let mut compare = Compare::<3, 8>::new(CompareConfig { interval_tolerance_us: 100, settle_us: SECOND, drift_ppm: 100 }, [band; 3]).unwrap();
    for (sensor, scene) in scenes.iter().enumerate() {
        play_with(scene, &mut |record, events| {
            compare.on_record(sensor, record);
            for e in events {
                compare.on_event(sensor, e, |_| panic!("no unit sends a burst"));
            }
        });
    }
    let mut out: Vec<OnAirCompared<3>> = Vec::new();
    compare.finish_on_air(|c| out.push(c));

    // what unit 1 and unit 2 have for each window unit 0's steady rule fired on
    let short = |o: &OtherOnAir| match o {
        OtherOnAir::Itself => "itself",
        OtherOnAir::Fired(s) if s.surely => "fired",
        OtherOnAir::Fired(_) => "fired, in a window that may have shared time",
        OtherOnAir::Measured(s) if s.surely => "measured",
        OtherOnAir::Measured(_) => "measured, in a window that may have shared time",
        OtherOnAir::NothingThere => "nothing there",
        OtherOnAir::NoSpans => "no spans",
        OtherOnAir::RecordsMissing => "records missing",
        OtherOnAir::NotReceiving => "not receiving",
        OtherOnAir::ReceptionDegraded | OtherOnAir::NotCovered | OtherOnAir::NoCommonTime | OtherOnAir::NotKept => "other",
    };
    let of = |sensor: usize, rule: &str| out.iter().filter(|c| c.sensor == sensor && c.rule.name == rule).map(|c| (c.stamp.mono_us / WINDOW_US, short(&c.others[(sensor + 1) % 3]), short(&c.others[(sensor + 2) % 3]))).collect::<Vec<_>>();
    let unit0 = of(0, "steady-emitter");
    assert_eq!(unit0.iter().map(|x| x.0).collect::<Vec<_>>(), (3..20).collect::<Vec<_>>());
    // Unit 1: the same rule on the same span, until its record of window 6 is lost.
    // For that window it has only the spans either side, in windows that may have
    // shared time as far as two bounds of 4 ms allow; the one before had fired. Then
    // its node counts from one again: measured, and no rule, for two windows.
    let unit1: Vec<_> = unit0.iter().map(|x| (x.0, x.1)).collect();
    let expected: Vec<_> = (3..20u64)
        .map(|w| {
            (w, match w {
                6 => "fired, in a window that may have shared time",
                7 | 8 => "measured",
                _ => "fired",
            })
        })
        .collect();
    assert_eq!(unit1, expected);
    // Unit 2 measures spans and reported none on the carrier. That is worth something
    // only for the windows after which it said it held nothing back, which it does in
    // a heartbeat about every 1.2 s; for the last three of the run it had not said so yet.
    let unit2: Vec<_> = unit0.iter().map(|x| (x.0, x.2)).collect();
    let found_nothing = unit2.iter().filter(|x| x.1 == "nothing there").count();
    assert!(unit2.iter().all(|x| x.1 == "nothing there" || x.1 == "records missing"), "{unit2:?}");
    assert!(found_nothing == 14 && unit2[..found_nothing].iter().all(|x| x.1 == "nothing there"), "{unit2:?}");
    // the other way round: every firing of unit 1 has unit 0's beside it
    assert!(of(1, "steady-emitter").iter().all(|x| x.2 == "fired"));
    assert_eq!(of(1, "steady-emitter").len(), 3 + 11);
    // and what unit 2 fired on, neither of the others measured
    let unit2_own = of(2, "periodic-emitter");
    assert!(unit2_own.len() >= 12 && unit2_own.iter().all(|x| ["nothing there", "records missing"].contains(&x.1) && ["nothing there", "records missing"].contains(&x.2)), "{unit2_own:?}");
    let stats = compare.stats();
    assert_eq!((stats.spans, stats.on_air_unmatched, stats.on_air_not_compared), (20 + 19 + 20, 0, 0));
    assert_eq!(stats.on_air_compared, out.len() as u64);
}
