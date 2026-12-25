// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Backlog G-2: nodes and edges for stated scenarios, with refusals counted.
//!
//! Each test drives the ledger at Amendment A2's table sizes (16,384 nodes, 40,960 edges,
//! a seven-day window, an hourly sweep) with the records one site would produce, and pins
//! the figures. They are printed with `cargo test -p rf-graph-cost -- --nocapture`.
//!
//! **The scenes are stated, not observed.** Nobody has surveyed a site. A scene says how
//! many bands are watched, how long a window is and how many flights pass; the figures
//! say what the table's rules do with that, not how often it happens.
//!
//! What a flight is here: for as long as it lasts, every sensor has one detection firing
//! on the aggregate of one band in every window, hears one Remote ID sender, and a
//! correlator keeps one hypothesis resting on the detection and the sender.

use rf_graph_cost::*;

const DAY: u32 = 86_400;
const HOUR: u32 = 3_600;
/// The writer a sensor's records are charged to is its number plus one.
const SENSOR_0: u8 = 1;
/// The correlator's hypotheses are charged to a writer of their own.
const CORRELATOR: u8 = 200;
/// Where Remote ID senders are charged in the runs that keep them apart.
const CLAIMS: u8 = 201;
/// One device's share of the graph table (A2.2 rule 3, A2.3 rule 1).
const DEVICE_SHARE: Quota = Quota { nodes: A2_DEVICE_NODES, edges: A2_DEVICE_EDGES };
const NO_LIMIT: Quota = Quota { nodes: u16::MAX, edges: u16::MAX };

#[derive(Clone, Copy, Debug)]
struct Scene {
    sensors: u32,
    bands: u32,
    window_s: u32,
    flights_per_day: u32,
    flight_s: u32,
    /// Different aircraft among the flights: the same one comes back.
    fleet: u32,
    changes_per_day: u32,
    conditions_per_day: u32,
}

/// One onboard radio, four bands, four 20-minute flights a day by two aircraft.
const QUIET: Scene =
    Scene { sensors: 1, bands: 4, window_s: 60, flights_per_day: 4, flight_s: 1_200, fleet: 2, changes_per_day: 6, conditions_per_day: 1 };
/// One sensor, eight bands, a 20-minute flight every half hour around the clock by twelve aircraft.
const BUSY: Scene =
    Scene { sensors: 1, bands: 8, window_s: 60, flights_per_day: 48, flight_s: 1_200, fleet: 12, changes_per_day: 24, conditions_per_day: 4 };

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Refusals {
    aggregate: u32,
    change: u32,
    sender: u32,
    detection: u32,
    hypothesis: u32,
    operational: u32,
}

impl Refusals {
    fn total(&self) -> u32 {
        self.aggregate + self.change + self.sender + self.detection + self.hypothesis + self.operational
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Report {
    /// Held when the run ended.
    nodes: u32,
    edges: u32,
    /// Created during the last day of the run.
    nodes_per_day: u64,
    edges_per_day: u64,
    /// Writes refused over the whole run, by the record that caused them.
    refused: Refusals,
    /// Refused during the last day of the run.
    refused_last_day: u32,
    /// Entries lost before their window was over: pushed out of a full pair of sets, or
    /// replaced by their own writer at its edge quota.
    lost_early: u64,
}

/// Events at `0, period, 2 * period, ...` that fall in `[t, t + len)`.
fn due(t: u32, len: u32, period: u32) -> core::ops::Range<u32> {
    t.div_ceil(period)..(t + len).div_ceil(period)
}

struct Run<'a> {
    l: Ledger<'a>,
    scene: Scene,
    form: Form,
    /// Where Remote ID senders are charged: the sensor's writer, or one of their own.
    claims: Option<u8>,
    refused: Refusals,
    t: u32,
    refused_at_last_midnight: u32,
    created_at_last_midnight: (u64, u64),
}

impl<'a> Run<'a> {
    fn new(nodes: &'a mut [NodeSlot], edges: &'a mut [EdgeSlot], scene: Scene, form: Form, sensor_quota: Quota) -> Self {
        let mut l = Ledger::new(nodes, edges, A2_WINDOW_S).unwrap();
        for s in 0..scene.sensors {
            l.set_quota(SENSOR_0 + s as u8, sensor_quota);
        }
        l.set_quota(CORRELATOR, DEVICE_SHARE);
        Run { l, scene, form, claims: None, refused: Refusals::default(), t: 0, refused_at_last_midnight: 0, created_at_last_midnight: (0, 0) }
    }

    /// Apply one record. Returns how many of its writes were refused.
    fn put(&mut self, owner: u8, item: &Item<'_>) -> u32 {
        let (l, t) = (&mut self.l, self.t);
        let mut refused = 0;
        plan(item, self.form, |w| {
            if matches!(l.write(owner, w, t), Outcome::Refused(_)) {
                refused += 1;
            }
        });
        let slot = match item {
            Item::Aggregate(_) => &mut self.refused.aggregate,
            Item::Change(_) => &mut self.refused.change,
            Item::RemoteId { .. } => &mut self.refused.sender,
            Item::Detection { .. } => &mut self.refused.detection,
            Item::Hypothesis { .. } => &mut self.refused.hypothesis,
            Item::Operational { .. } => &mut self.refused.operational,
        };
        *slot += refused;
        refused
    }

    fn sender_owner(&self, sensor: u32) -> u8 {
        self.claims.unwrap_or(SENSOR_0 + sensor as u8)
    }

    /// Everything the scene produces in the window that starts now, then move on by one window.
    fn step(&mut self) {
        let sc = self.scene;
        let (t, len) = (self.t, sc.window_s);
        if t.is_multiple_of(HOUR) {
            self.l.sweep(t);
        }
        if t.is_multiple_of(DAY) {
            self.refused_at_last_midnight = self.refused.total();
            self.created_at_last_midnight = (self.l.counters().nodes_created, self.l.counters().edges_created);
        }
        let window = (t / len) as u64;
        for sensor in 0..sc.sensors {
            for band in 0..sc.bands {
                self.put(SENSOR_0 + sensor as u8, &Item::Aggregate(Window { sensor, band, window }));
            }
        }
        for _ in due(t, len, DAY / sc.changes_per_day) {
            self.put(SENSOR_0, &Item::Change(Window { sensor: 0, band: 0, window }));
        }
        for k in due(t, len, DAY / sc.conditions_per_day) {
            // The schema's fourteen conditions in turn; OP-12 is the one an aggregate shows.
            let condition = 1 + (k % 14) as u8;
            let on = (condition == 12).then_some(Window { sensor: 0, band: 0, window });
            self.put(SENSOR_0, &Item::Operational { sensor: 0, condition, since_s: t, on });
        }
        let gap = DAY / sc.flights_per_day;
        for k in t.saturating_sub(sc.flight_s) / gap..=(t + len) / gap {
            let start = k * gap;
            if start >= t + len || start + sc.flight_s <= t {
                continue;
            }
            let key = 0xA11C_0000 + (k % sc.fleet) as u64;
            for sensor in 0..sc.sensors {
                let on = [Window { sensor, band: k % sc.bands, window }];
                self.put(SENSOR_0 + sensor as u8, &Item::Detection { id: detection_id(sensor, k), on: &on });
                self.put(self.sender_owner(sensor), &Item::RemoteId { sensor, key });
            }
            let rests = [Support::Detection(detection_id(0, k)), Support::RemoteId(key)];
            self.put(CORRELATOR, &Item::Hypothesis { id: k as u64, rests_on: &rests });
        }
        self.t += len;
    }

    fn until(&mut self, t: u32) {
        while self.t < t {
            self.step();
        }
    }

    fn report(&self) -> Report {
        let c = self.l.counters();
        Report {
            nodes: self.l.nodes_held(),
            edges: self.l.edges_held(),
            nodes_per_day: c.nodes_created - self.created_at_last_midnight.0,
            edges_per_day: c.edges_created - self.created_at_last_midnight.1,
            refused: self.refused,
            refused_last_day: self.refused.total() - self.refused_at_last_midnight,
            lost_early: c.premature + c.quota_replacements,
        }
    }
}

fn detection_id(sensor: u32, flight: u32) -> u64 {
    ((sensor as u64) << 32) | flight as u64
}

fn a2_storage() -> (Vec<NodeSlot>, Vec<EdgeSlot>) {
    (vec![NodeSlot::EMPTY; A2_NODES], vec![EdgeSlot::EMPTY; A2_EDGES])
}

/// Ten days of a scene: three more than the window, so the last day is a steady one.
fn ten_days(scene: Scene, form: Form, quota: Quota) -> Report {
    let (mut n, mut e) = a2_storage();
    let mut run = Run::new(&mut n, &mut e, scene, form, quota);
    run.until(10 * DAY);
    run.report()
}

#[test]
fn what_each_scene_holds_after_a_week_with_one_minute_windows() {
    println!("held after ten days, one-minute windows, the whole A2 table and no quota:");
    let mut got = Vec::new();
    for (name, scene) in [("quiet", QUIET), ("busy", BUSY)] {
        for form in [Form::OnUse, Form::EveryWindow] {
            let r = ten_days(scene, form, NO_LIMIT);
            println!(
                "  {name:5} {form:?}: nodes {} edges {} ({} KiB); created on a day: {} nodes {} edges; refused {} ({} on the last day); lost early {}",
                r.nodes,
                r.edges,
                (r.nodes + r.edges) as usize * ENTRY_BYTES / 1024,
                r.nodes_per_day,
                r.edges_per_day,
                r.refused.total(),
                r.refused_last_day,
                r.lost_early
            );
            got.push(r);
        }
    }
    let [quiet_use, quiet_every, busy_use, busy_every] = got[..] else { panic!() };

    // A routine aggregate costs nothing on use: what is held is what flights, changes and
    // conditions left, and nothing was refused.
    assert_eq!((quiet_use.nodes, quiet_use.edges), (PIN.quiet_use.0, PIN.quiet_use.1));
    assert_eq!((busy_use.nodes, busy_use.edges), (PIN.busy_use.0, PIN.busy_use.1));
    assert_eq!((quiet_use.refused.total(), busy_use.refused.total()), (0, 0));
    assert_eq!((quiet_use.lost_early, busy_use.lost_early), (0, 0));
    assert_eq!((quiet_use.nodes_per_day, quiet_use.edges_per_day), (PIN.quiet_use_day.0, PIN.quiet_use_day.1));
    assert_eq!((busy_use.nodes_per_day, busy_use.edges_per_day), (PIN.busy_use_day.0, PIN.busy_use_day.1));

    // Every window as a node: a week of one-minute windows is 10,080 nodes a band. Four
    // bands are 40,320 and eight are 80,640; the whole node table is 16,384.
    assert_eq!(A2_WINDOW_S / 60 * QUIET.bands, 40_320);
    assert_eq!(A2_WINDOW_S / 60 * BUSY.bands, 80_640);
    for r in [quiet_every, busy_every] {
        assert!(r.nodes <= A2_NODES as u32 && r.nodes > A2_NODES as u32 * 8 / 10, "{r:?}");
        assert!(r.refused.aggregate > 0 && r.refused_last_day > 0, "{r:?}");
    }
    assert_eq!((quiet_every.nodes, quiet_every.refused.total()), (PIN.quiet_every.0, PIN.quiet_every.1));
    assert_eq!((busy_every.nodes, busy_every.refused.total()), (PIN.busy_every.0, PIN.busy_every.1));
}

/// The shortest of these windows with which a scene stays inside one device's share for
/// ten days: nothing refused and nothing lost early.
fn shortest_window_that_fits(scene: Scene, form: Form) -> Option<u32> {
    [60, 300, 600, 900, 1_800, 3_600].into_iter().find(|&window_s| {
        let r = ten_days(Scene { window_s, ..scene }, form, DEVICE_SHARE);
        r.refused.total() == 0 && r.lost_early == 0
    })
}

#[test]
fn the_window_length_that_fits_one_devices_share() {
    let fits = [
        shortest_window_that_fits(QUIET, Form::OnUse),
        shortest_window_that_fits(QUIET, Form::EveryWindow),
        shortest_window_that_fits(BUSY, Form::OnUse),
        shortest_window_that_fits(BUSY, Form::EveryWindow),
    ];
    println!("shortest window inside one device's share (4,096 nodes, 4,096 edges): quiet on use {:?}, quiet every window {:?}, busy on use {:?}, busy every window {:?}", fits[0], fits[1], fits[2], fits[3]);
    assert_eq!(fits, PIN.fits);
}

/// How many of one day's aggregates (every band, every window) are observation nodes now.
fn held_of_day(run: &Run<'_>, day: u32) -> u32 {
    let per_day = (DAY / run.scene.window_s) as u64;
    let mut held = 0;
    for window in day as u64 * per_day..(day as u64 + 1) * per_day {
        for band in 0..run.scene.bands {
            held += u32::from(run.l.has(NodeRef::observation(Window { sensor: 0, band, window })));
        }
    }
    held
}

#[test]
fn past_its_share_a_writer_keeps_mostly_its_newest_entries() {
    // Every window as a node, inside one device's share. The share is full within the
    // first day. From then on a new edge replaces one of the writer's own in its two sets
    // when it has one there, and is refused when it has none. Replacing takes the least
    // recent of the few it has in reach, so older days thin out quickly, and what is held
    // is mostly the last day. Nothing here is a week.
    let (mut n, mut e) = a2_storage();
    let mut run = Run::new(&mut n, &mut e, QUIET, Form::EveryWindow, DEVICE_SHARE);
    run.until(6 * DAY);
    let r = run.report();
    let days: Vec<u32> = (0..6).map(|d| held_of_day(&run, d)).collect();
    println!("quiet, every window, one device's share, six days: {r:?}");
    println!("  aggregates held of each day's 5,760: {days:?}");
    assert_eq!(run.l.held(SENSOR_0).edges, A2_DEVICE_EDGES);
    assert!(days.windows(2).all(|d| d[0] <= d[1]), "{days:?}");
    assert!(days[5] > 5_760 / 2 && days[..4].iter().sum::<u32>() < 100, "{days:?}");
    assert!(r.lost_early > 0 && r.refused.aggregate > 0 && r.refused.detection > 0, "{r:?}");
    assert_eq!(run.l.counters().evictions, 0, "replaced by its own writer, never pushed out of a full pair of sets");
    assert_eq!((days, r.lost_early, r.refused.total()), (PIN.newest_days.to_vec(), PIN.newest.0, PIN.newest.1));
}

/// A transmitter of made-up Remote ID senders: ten new ones a second for an hour.
fn flood(run: &mut Run<'_>, from_s: u32) -> (u32, u32) {
    let (mut stored, mut refused) = (0, 0);
    let owner = run.sender_owner(0);
    for second in 0..HOUR {
        run.until(from_s + second);
        let now = from_s + second;
        for i in 0..10u64 {
            let w = Write { kind: EdgeKind::ObservedBy, from: NodeRef::remote_id(0xFA4E_0000_0000 + second as u64 * 10 + i), to: NodeRef::sensor(0) };
            match run.l.write(owner, w, now) {
                Outcome::Refused(_) => refused += 1,
                _ => stored += 1,
            }
        }
    }
    (stored, refused)
}

#[test]
fn made_up_senders_push_out_real_records_when_they_share_a_quota() {
    let (mut n, mut e) = a2_storage();
    let mut run = Run::new(&mut n, &mut e, QUIET, Form::OnUse, DEVICE_SHARE);
    run.until(DAY);
    assert_eq!(run.report().refused.total(), 0);
    let real = |run: &Run<'_>| (run.l.count_nodes(NodeKind::Observation), run.l.count_edges(EdgeKind::FiredOn));
    let before = real(&run);
    let (stored, refused) = flood(&mut run, DAY);
    let after = real(&run);
    let replaced = run.l.counters().quota_replacements;
    println!("flood on the sensor's own share: {stored} stored, {refused} refused, {replaced} of the writer's own entries replaced");
    println!("  aggregates that something referred to, and the edges of detections to them: {before:?} before, {after:?} after");
    assert_eq!(stored + refused, 36_000);
    assert_eq!(run.l.held(SENSOR_0).edges, A2_DEVICE_EDGES);
    // The first day's record of what its detections fired on is mostly gone, within the hour.
    assert!(after.0 < before.0 / 2 && after.1 < before.1 / 2, "{before:?} {after:?}");
    // For seven days part of what the flights' detections write is refused.
    run.until(8 * DAY);
    let during = run.report();
    println!("  refused by the end of the seventh day after it: {:?}", during.refused);
    assert!(during.refused.detection > 0, "{during:?}");
    assert_eq!(during.refused.aggregate, 0, "the standing edges are written every window and stay");
    assert_eq!(during.refused.sender, 0, "the scene's two aircraft were heard before the flood");
    // The made-up senders are seven days old during the ninth day; after that nothing is refused.
    run.until(10 * DAY);
    let end = run.report();
    assert_eq!(end.refused_last_day, 0, "{end:?}");
    assert_eq!((stored, replaced, before, after, end.refused.detection), PIN.flood_shared);
}

#[test]
fn senders_charged_apart_cannot_take_the_place_of_measurements() {
    // The same flood, with Remote ID senders charged to a writer of their own: a quarter
    // of a device's share for them, the rest for the sensor's measurements.
    let (mut n, mut e) = a2_storage();
    let mut run = Run::new(&mut n, &mut e, QUIET, Form::OnUse, Quota { nodes: 3_072, edges: 3_072 });
    run.claims = Some(CLAIMS);
    run.l.set_quota(CLAIMS, Quota { nodes: 1_024, edges: 1_024 });
    run.until(DAY);
    let (stored, refused) = flood(&mut run, DAY);
    println!("flood on a share of its own: {stored} stored, {refused} refused");
    // The table cannot tell a real sender from a made-up one: an aircraft not heard before
    // the flood is refused for as long as the made-up ones are held, and stored after.
    let newcomer = Write { kind: EdgeKind::ObservedBy, from: NodeRef::remote_id(0x4E11), to: NodeRef::sensor(0) };
    run.until(7 * DAY);
    assert_eq!(run.l.write(CLAIMS, newcomer, run.t), Outcome::Refused(Reason::NodeQuota));
    run.until(10 * DAY);
    assert_eq!(run.l.write(CLAIMS, newcomer, run.t), Outcome::Stored);
    let r = run.report();
    println!("  refused over ten days: {:?}", r.refused);
    // Every detection, change and condition was stored throughout.
    assert_eq!((r.refused.detection, r.refused.change, r.refused.operational, r.refused.aggregate), (0, 0, 0, 0));
    assert_eq!(r.refused.sender, 0, "the two aircraft of the scene were known before the flood");
    let c = run.l.counters();
    assert_eq!((c.quota_replacements, c.evictions), (0, 0), "and nothing anyone held was lost early");
    assert_eq!((stored, refused), PIN.flood_apart);
}

#[test]
fn rf_at_its_quota_takes_nothing_from_other_writers() {
    // Thirty other writers holding 6,900 edges between them, the load ADR 0089 A2.5 item 4
    // measured the graph table's own attacks against. They stand for the network's
    // devices; what they hold here is made up.
    let (mut n, mut e) = a2_storage();
    let mut run = Run::new(&mut n, &mut e, BUSY, Form::EveryWindow, DEVICE_SHARE);
    for dev in 0..30u8 {
        let owner = 10 + dev;
        run.l.set_quota(owner, DEVICE_SHARE);
        for i in 0..230u64 {
            let w = Write { kind: EdgeKind::Other, from: NodeRef::other((dev as u64) << 32), to: NodeRef::other(((dev as u64) << 32) + 1 + i) };
            assert_eq!(run.l.write(owner, w, 0), Outcome::Stored);
        }
    }
    assert_eq!((run.l.count_edges(EdgeKind::Other), run.l.count_nodes(NodeKind::Other)), (6_900, 6_930));
    // Two days of the busy scene with every window stored, and the flood on top.
    run.until(DAY);
    flood(&mut run, DAY);
    run.until(2 * DAY);
    let r = run.report();
    println!("with 30 other writers: {r:?}");
    assert!(r.refused.total() > 0 && r.lost_early > 0);
    assert_eq!(run.l.held(SENSOR_0).edges, A2_DEVICE_EDGES);
    assert_eq!((run.l.count_edges(EdgeKind::Other), run.l.count_nodes(NodeKind::Other)), (6_900, 6_930));
    for dev in 0..30u8 {
        assert_eq!((run.l.held(10 + dev), run.l.refused(10 + dev)), (Quota { nodes: 231, edges: 230 }, 0));
    }
    // No pair of sets filled, so nothing of anyone's was pushed out.
    assert_eq!(run.l.counters().evictions, 0);
}

struct Pin {
    quiet_use: (u32, u32),
    quiet_use_day: (u64, u64),
    busy_use: (u32, u32),
    busy_use_day: (u64, u64),
    quiet_every: (u32, u32),
    busy_every: (u32, u32),
    fits: [Option<u32>; 4],
    newest_days: [u32; 6],
    newest: (u64, u32),
    flood_shared: (u32, u64, (u32, u32), (u32, u32), u32),
    flood_apart: (u32, u32),
}

/// The figures of 2026-12-25. A change to the rules or to the mapping that moves one fails here.
const PIN: Pin = Pin {
    quiet_use: (665, 1_224),
    quiet_use_day: (94, 174),
    busy_use: (7_610, 14_370),
    busy_use_day: (1_078, 2_039),
    quiet_every: (14_601, 28_713),
    busy_every: (16_384, 111_072),
    fits: [Some(60), Some(900), Some(300), Some(1_800)],
    newest_days: [0, 2, 8, 69, 590, 3_402],
    newest: (28_883, 2_125),
    flood_shared: (8_490, 4_599, (85, 80), (31, 20), 92),
    flood_apart: (1_022, 34_978),
};
