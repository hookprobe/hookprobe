// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The scenes of `tests/scenario.rs` again, under ADR 0089 Amendment A9.3: detections stay
//! in the kernel, and Remote ID senders are charged apart from measurements.
//!
//! The scenes are stated, not observed, and are the same ones: the first test drives them
//! with the mapping of 2026-12-25 and gets that file's figures. The figures are printed
//! with `cargo test -p rf-graph-cost a9_scenes -- --nocapture`.

use super::*;
use std::{println, vec};

const DAY: u32 = 86_400;
const HOUR: u32 = 3_600;
const SENSOR: u8 = 1;
const CORRELATOR: u8 = 200;
const SENDERS: u8 = 201;
const SHARE: Quota = Quota { nodes: A2_DEVICE_NODES, edges: A2_DEVICE_EDGES };
/// The split the model's flood was run with: a quarter of a device's share for senders.
const SENSOR_PART: Quota = Quota { nodes: 3_072, edges: 3_072 };
const SENDER_PART: Quota = Quota { nodes: 1_024, edges: 1_024 };
const NO_LIMIT: Quota = Quota { nodes: u16::MAX, edges: u16::MAX };

/// One sensor. A flight lasts 20 minutes; see `tests/scenario.rs`.
#[derive(Clone, Copy)]
struct Scene {
    bands: u32,
    flights: u32,
    fleet: u32,
    changes: u32,
    conditions: u32,
}

const QUIET: Scene = Scene { bands: 4, flights: 4, fleet: 2, changes: 6, conditions: 1 };
const BUSY: Scene = Scene { bands: 8, flights: 48, fleet: 12, changes: 24, conditions: 4 };
const FLIGHT: u32 = 1_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mapping {
    /// Detections are nodes: the model of 2026-12-25.
    Before,
    /// A9.3. A hypothesis is held by the sender it rests on.
    A9,
    /// A9.3, and a hypothesis also rests on every aggregate its detection fired on.
    A9Observations,
}

struct Run<'a> {
    l: Ledger<'a>,
    scene: Scene,
    window_s: u32,
    mapping: Mapping,
    senders: u8,
    /// Sensors, each of which sees everything the scene has, and the writer each is charged to.
    sensors: u32,
    writer: fn(u32) -> u8,
    /// This one reports a change in every band and window, whatever happens.
    faulty: Option<u32>,
    t: u32,
    midnight: (u64, u64),
    /// The scene's own writes refused: a flood's are not in it.
    own_refused: u32,
}

impl Run<'_> {
    fn put(&mut self, owner: u8, item: Item<'_>) {
        let (l, t, refused) = (&mut self.l, self.t, &mut self.own_refused);
        let write = |w| {
            *refused += u32::from(matches!(l.write(owner, w, t), Outcome::Refused(_)));
        };
        match self.mapping {
            Mapping::Before => plan(&item, Form::OnUse, write),
            _ => plan_a9(&item, write),
        };
    }

    fn until(&mut self, end: u32) {
        let due = |t: u32, len: u32, a_day: u32| t.div_ceil(DAY / a_day)..(t + len).div_ceil(DAY / a_day);
        while self.t < end {
            let (sc, t, len) = (self.scene, self.t, self.window_s);
            if t.is_multiple_of(HOUR) {
                self.l.sweep(t);
            }
            if t.is_multiple_of(DAY) {
                self.midnight = (self.l.counters().nodes_created, self.l.counters().edges_created);
            }
            let at = |sensor, band| Window { sensor, band, window: (t / len) as u64 };
            for sensor in 0..self.sensors {
                let by = (self.writer)(sensor);
                for band in 0..sc.bands {
                    self.put(by, Item::Aggregate(at(sensor, band)));
                    if self.faulty == Some(sensor) {
                        self.put(by, Item::Change(at(sensor, band)));
                    }
                }
                for _ in due(t, len, sc.changes) {
                    self.put(by, Item::Change(at(sensor, 0)));
                }
                for k in due(t, len, sc.conditions) {
                    let condition = 1 + (k % 14) as u8;
                    self.put(by, Item::Operational { sensor, condition, since_s: t, on: (condition == 12).then_some(at(sensor, 0)) });
                }
            }
            let gap = DAY / sc.flights;
            for k in t.saturating_sub(FLIGHT) / gap..=(t + len) / gap {
                if k * gap >= t + len || k * gap + FLIGHT <= t {
                    continue;
                }
                let (id, key) = (k as u64, 0xA11C_0000 + (k % sc.fleet) as u64);
                for sensor in 0..self.sensors {
                    let detection = (sensor as u64) << 32 | id;
                    self.put((self.writer)(sensor), Item::Detection { id: detection, on: &[at(sensor, k % sc.bands)] });
                    self.put(self.senders, Item::RemoteId { sensor, key });
                }
                self.put(CORRELATOR, Item::Hypothesis { id, rests_on: &[Support::Detection(id), Support::RemoteId(key)] });
                if self.mapping == Mapping::A9Observations {
                    for sensor in 0..self.sensors {
                        let w = rests_on_observation(id, at(sensor, k % sc.bands));
                        // A guess must not bring a measurement into the graph that was refused there.
                        if !self.l.has(w.to) {
                            continue;
                        }
                        self.own_refused += u32::from(matches!(self.l.write(CORRELATOR, w, t), Outcome::Refused(_)));
                    }
                }
            }
            self.t += len;
        }
    }

    fn refused(&self) -> u64 {
        let c = self.l.counters();
        c.node_quota_drop + c.edge_quota_drop + c.bucket_drop
    }

    fn lost_early(&self) -> u64 {
        self.l.counters().premature + self.l.counters().quota_replacements
    }
}

/// A scene on tables of Amendment A2's sizes, handed to `then`.
fn with<R>(scene: Scene, window_s: u32, mapping: Mapping, quota: Quota, apart: bool, then: impl FnOnce(&mut Run<'_>) -> R) -> R {
    let (mut n, mut e) = (vec![NodeSlot::EMPTY; A2_NODES], vec![EdgeSlot::EMPTY; A2_EDGES]);
    let mut l = Ledger::new(&mut n, &mut e, A2_WINDOW_S).unwrap();
    l.set_quota(SENSOR, quota);
    l.set_quota(CORRELATOR, if quota == NO_LIMIT { NO_LIMIT } else { SHARE });
    l.set_quota(SENDERS, SENDER_PART);
    then(&mut Run { l, scene, window_s, mapping, senders: if apart { SENDERS } else { SENSOR }, sensors: 1, writer: |_| SENSOR, faulty: None, t: 0, midnight: (0, 0), own_refused: 0 })
}

/// Nodes and edges held after ten days of one-minute windows, and created on the last day.
fn held(scene: Scene, mapping: Mapping) -> (u32, u32, u64, u64) {
    with(scene, 60, mapping, NO_LIMIT, false, |r| {
        r.until(10 * DAY);
        assert_eq!((r.refused(), r.lost_early()), (0, 0));
        assert_eq!(r.l.count_nodes(NodeKind::Detection) == 0, mapping != Mapping::Before);
        let c = r.l.counters();
        (r.l.nodes_held(), r.l.edges_held(), c.nodes_created - r.midnight.0, c.edges_created - r.midnight.1)
    })
}

/// The shortest of these windows with which ten days lose and refuse nothing.
fn shortest(scene: Scene, mapping: Mapping, quota: Quota, apart: bool) -> Option<u32> {
    [60, 120, 180, 240, 300, 600].into_iter().find(|&window_s| {
        with(scene, window_s, mapping, quota, apart, |r| {
            r.until(10 * DAY);
            r.refused() == 0 && r.lost_early() == 0
        })
    })
}

#[test]
fn these_are_the_scenes_of_the_first_measurement() {
    assert_eq!(held(QUIET, Mapping::Before), (665, 1_224, 94, 174));
    assert_eq!(held(BUSY, Mapping::Before), (7_610, 14_370, 1_078, 2_039));
}

#[test]
fn what_a_week_holds_with_detections_in_the_kernel() {
    let mut got = vec![];
    for (name, scene) in [("quiet", QUIET), ("busy", BUSY)] {
        for mapping in [Mapping::A9, Mapping::A9Observations] {
            let h = held(scene, mapping);
            println!("{name} {mapping:?}: nodes {} edges {} ({} KiB); on a day {} and {}", h.0, h.1, (h.0 + h.1) * 16 / 1024, h.2, h.3);
            got.push(h);
        }
    }
    assert_eq!(got, PIN_HELD);
}

#[test]
fn the_shortest_window_inside_each_share() {
    let mut got = vec![];
    for (name, scene) in [("quiet", QUIET), ("busy", BUSY)] {
        for mapping in [Mapping::Before, Mapping::A9, Mapping::A9Observations] {
            let f = [shortest(scene, mapping, SHARE, false), shortest(scene, mapping, SENSOR_PART, true)];
            println!("{name} {mapping:?}: undivided {:?}, senders apart {:?}", f[0], f[1]);
            got.push(f);
        }
    }
    assert_eq!(got, PIN_FITS);
}

#[test]
fn made_up_senders_keep_measurements_out_unless_charged_apart() {
    let mut got = vec![];
    for apart in [false, true] {
        let quota = if apart { SENSOR_PART } else { SHARE };
        got.push(with(QUIET, 60, Mapping::A9, quota, apart, |r| {
            r.until(DAY);
            // Ten new ones a second for an hour.
            let mut stored = 0;
            for i in 0..36_000u64 {
                let t = DAY + (i / 10) as u32;
                r.until(t);
                let w = Write { kind: EdgeKind::ObservedBy, from: NodeRef::remote_id(0xFA4E_0000_0000 + i), to: NodeRef::sensor(0) };
                stored += u32::from(r.l.write(r.senders, w, t) == Outcome::Stored);
            }
            r.until(8 * DAY);
            let week = (r.own_refused, r.l.count_nodes(NodeKind::Observation));
            r.until(10 * DAY);
            let f = Flood { stored, replaced: r.lost_early(), refused_in_the_week: week.0, held_after_the_week: week.1, refused_later: r.own_refused - week.0 };
            println!("apart {apart}: {f:?}");
            f
        }));
    }
    assert_eq!(got, PIN_FLOOD);
}

/// One device's share for everything radio, hypotheses among it: 2,560 nodes for the
/// sensors, 1,024 for Remote ID senders and 512 for hypotheses are its 4,096.
const ALL_SENSORS: Quota = Quota { nodes: 2_560, edges: 2_560 };
const HYPOTHESES: u16 = 512;

#[test]
fn several_sensors_inside_one_share() {
    let windows = [60, 120, 180, 240, 300, 360, 450, 600, 900, 1_200, 1_800, 3_600];
    let mut got = vec![];
    for (name, scene) in [("quiet", QUIET), ("busy", BUSY)] {
        for sensors in 1..=4 {
            let fits = windows.into_iter().find_map(|window_s| {
                with(scene, window_s, Mapping::A9Observations, ALL_SENSORS, true, |r| {
                    r.sensors = sensors;
                    r.l.set_quota(CORRELATOR, Quota { nodes: HYPOTHESES, edges: A2_DEVICE_EDGES });
                    r.until(10 * DAY);
                    let h = |w| r.l.held(w);
                    let edges = h(SENSOR).edges + h(SENDERS).edges + h(CORRELATOR).edges;
                    println!("{name}, {sensors} sensors, {window_s} s: nodes {} edges {edges} (hypotheses {:?}); refused {} early {}", r.l.nodes_held(), h(CORRELATOR), r.refused(), r.lost_early());
                    (r.refused() == 0 && r.lost_early() == 0).then(|| (window_s, r.l.nodes_held(), r.l.edges_held()))
                })
            });
            println!("{name}, {sensors} sensors: {fits:?}");
            got.push(fits);
        }
    }
    assert_eq!(got, PIN_SEVERAL);
}

#[test]
fn a_faulty_sensor_takes_the_place_of_the_others_unless_each_has_a_part() {
    let mut got = vec![];
    for parts in [false, true] {
        got.push(with(QUIET, 60, Mapping::A9Observations, ALL_SENSORS, true, |r| {
            (r.sensors, r.faulty) = (2, Some(1));
            if parts {
                r.writer = |sensor| SENSOR + sensor as u8;
                for w in [SENSOR, SENSOR + 1] {
                    r.l.set_quota(w, Quota { nodes: 1_280, edges: 1_280 });
                }
            }
            r.until(10 * DAY);
            // What is held of the healthy sensor, and the aggregates hypotheses rest on.
            let healthy = r.l.edges().filter(|e| e.kind == EdgeKind::ObservedBy && e.from.kind == NodeKind::Observation && e.to == NodeRef::sensor(0)).count();
            println!("a part for each {parts}: of the healthy sensor {healthy} aggregates held");
            healthy
        }));
    }
    assert_eq!(got, PIN_FAULTY);
}

/// The shortest window in seconds, and the nodes and edges held with it: one to four
/// sensors in the quiet scene, then in the busy one.
const PIN_SEVERAL: [Option<(u32, u32, u32)>; 8] = [
    Some((60, 637, 1_196)),
    Some((60, 1_240, 2_364)),
    Some((60, 1_843, 3_532)),
    Some((60, 2_446, 4_700)),
    Some((180, 2_878, 5_244)),
    Some((450, 2_694, 4_742)),
    Some((600, 2_848, 4_916)),
    Some((1_800, 2_325, 3_737)),
];
const PIN_FAULTY: [usize; 2] = [21, 595];

#[derive(Debug, PartialEq, Eq)]
struct Flood {
    stored: u32,
    /// Entries replaced by their own writer, or pushed out before their week was over.
    replaced: u64,
    /// The scene's own writes refused until the end of the seventh day after the flood began.
    refused_in_the_week: u32,
    /// Aggregates held then.
    held_after_the_week: u32,
    refused_later: u32,
}

/// The figures of 2027-01-02: nodes and edges held, then created on a day.
const PIN_HELD: [(u32, u32, u64, u64); 4] = [(637, 636, 90, 90), (637, 1_196, 90, 170), (7_272, 7_273, 1_030, 1_031), (7_272, 14_032, 1_030, 1_991)];
const PIN_FITS: [[Option<u32>; 2]; 6] =
    [[Some(60), Some(60)], [Some(60), Some(60)], [Some(60), Some(60)], [Some(240), Some(300)], [Some(120), Some(180)], [Some(120), Some(180)]];
const PIN_FLOOD: [Flood; 2] = [
    Flood { stored: 3_995, replaced: 0, refused_in_the_week: 532, held_after_the_week: 73, refused_later: 0 },
    Flood { stored: 1_022, replaced: 0, refused_in_the_week: 0, held_after_the_week: 595, refused_later: 0 },
];
