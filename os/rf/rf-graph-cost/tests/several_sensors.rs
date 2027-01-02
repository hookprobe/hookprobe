// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several sensors beside a home, and what may hold a hypothesis (ADR 0089 A9.3, by the graph's side, K-NIR, 2027-01-02).
//!
//! The model's table has the sizes of Amendment A2. In it: a home's normal week (5,400 nodes), **one misbehaving device with its whole
//! share** (A2.4 says that the table holds one), and sensors. Each sensor has a busy scene of its own, the one of `tests/scenario.rs`.
//! A host model of stated scenes: nothing here was observed, or ran on a device.
//!
//! Figures: `cargo test --release -p rf-graph-cost --test several_sensors -- --nocapture`.
use rf_graph_cost::*;

const DAY: u32 = 86_400;
const FLIGHT: u32 = 1_200;
const SENSORS: u8 = 1;
const SENDERS: u8 = 2;
const CORRELATOR: u8 = 3;
const HOME: u8 = 10;
const BAD: u8 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rests {
    /// On every aggregate that its detection fired on.
    All,
    /// On each of them that the graph holds.
    Held,
}

#[derive(Debug, PartialEq, Eq)]
struct Got {
    nodes: u32,
    edges: u32,
    /// Writes refused: of the sensors and senders, of the correlator, of the home.
    refused: [u32; 3],
    /// Aggregates in the graph that no edge says a sensor observed.
    unseen: u32,
    /// Hypotheses in the graph.
    hypotheses: u32,
}

/// Ten days. `shares`: how many shares all sensors have together.
fn run(sensors: u32, shares: u16, window_s: u32, rests: Rests) -> Got {
    let (mut n, mut e) = (vec![NodeSlot::EMPTY; A2_NODES], vec![EdgeSlot::EMPTY; A2_EDGES]);
    let mut l = Ledger::new(&mut n, &mut e, A2_WINDOW_S).unwrap();
    let q = |n: u16| Quota { nodes: n, edges: n };
    for (who, quota) in [(SENSORS, 3_072 * shares), (SENDERS, 1_024 * shares), (CORRELATOR, 4_096), (HOME, u16::MAX), (BAD, 4_096)] {
        l.set_quota(who, q(quota));
    }
    let other = |to: u64| Write { kind: EdgeKind::Other, from: NodeRef::other(0), to: NodeRef::other(to) };
    for t in (0..10 * DAY).step_by(window_s as usize) {
        if t % 3_600 == 0 {
            l.sweep(t);
        }
        if t % DAY == 0 {
            // a seventh of the home's week on each day, and the bad device holds on to its own
            let day = u64::from(t / DAY % 7);
            (0..771).for_each(|i| _ = l.write(HOME, other(1_000 * (day + 1) + i), t));
            (0..4_096).for_each(|i| _ = l.write(BAD, other(1_000_000 + i), t));
        }
        for sensor in 0..sensors {
            let at = |band| Window { sensor, band, window: u64::from(t / window_s) };
            let due = |a_day: u32| (t.div_ceil(DAY / a_day)..(t + window_s).div_ceil(DAY / a_day)).len();
            (0..8).for_each(|band| _ = plan_a9(&Item::Aggregate(at(band)), |w| _ = l.write(SENSORS, w, t)));
            (0..due(24)).for_each(|_| _ = plan_a9(&Item::Change(at(0)), |w| _ = l.write(SENSORS, w, t)));
            for k in t.saturating_sub(FLIGHT) / 1_800..=(t + window_s) / 1_800 {
                if k * 1_800 >= t + window_s || k * 1_800 + FLIGHT <= t {
                    continue;
                }
                let (id, key, w) = (u64::from(sensor) << 32 | u64::from(k), 0xA11C_0000 + u64::from(k % 12), at(k % 8));
                plan_a9(&Item::Detection { id, on: &[w] }, |w| _ = l.write(SENSORS, w, t));
                plan_a9(&Item::RemoteId { sensor, key }, |w| _ = l.write(SENDERS, w, t));
                if rests == Rests::All || l.has(NodeRef::observation(w)) {
                    l.write(CORRELATOR, rests_on_observation(id, w), t);
                }
            }
        }
    }
    let seen: std::collections::HashSet<u64> = l.edges().filter(|e| e.kind == EdgeKind::ObservedBy && e.from.kind == NodeKind::Observation).map(|e| e.from.id).collect();
    Got {
        nodes: l.nodes_held(),
        edges: l.edges_held(),
        refused: [l.refused(SENSORS) + l.refused(SENDERS), l.refused(CORRELATOR), l.refused(HOME)],
        unseen: l.count_nodes(NodeKind::Observation) - seen.len() as u32,
        hypotheses: l.count_nodes(NodeKind::Explanation),
    }
}

/// Runs them beside each other and prints them.
fn all<const N: usize>(what: [(u32, u16, u32, Rests); N]) -> [Got; N] {
    std::thread::scope(|s| {
        what.map(|(sensors, shares, minutes, rests)| (s.spawn(move || run(sensors, shares, minutes * 60, rests)), (sensors, shares, minutes, rests))).map(|(h, w)| {
            let got = h.join().unwrap();
            println!("sensors {} shares {} windows {} min {:?}: {got:?}", w.0, w.1, w.2, w.3);
            got
        })
    })
}

/// A write by the correlator must not make the aggregate that it points at: the sensor's share had refused it.
#[test]
fn a_hypothesis_rests_only_on_what_the_graph_holds() {
    let [any, held] = all([(1, 1, 1, Rests::All), (1, 1, 1, Rests::Held)]);
    assert!(any.unseen > 2_000, "aggregates in the graph that no sensor observed, past the sensor's share");
    assert!(any.refused[2] > 100, "and the home pays for it");
    assert_eq!((held.unseen, held.refused[1], held.refused[2]), (0, 0, 0));
    // where there is room the two are the same
    let [any, held] = all([(1, 1, 3, Rests::All), (1, 1, 3, Rests::Held)]);
    assert_eq!((&any, any.refused, any.unseen), (&held, [0; 3], 0));
}

/// What A9.3 point 6 costs the home with more than one sensor.
#[test]
fn one_share_for_all_sensors_protects_the_home() {
    let [two, two_each, three, three_each] = all([(2, 1, 3, Rests::Held), (2, 2, 3, Rests::Held), (3, 1, 3, Rests::Held), (3, 3, 3, Rests::Held)]);
    assert!(two.refused[2] <= 1 && three.refused[2] <= 1);
    assert!(two_each.refused[2] > 20 && three_each.refused[2] > 400);
    // the price: longer windows, or the sensors lose records of their own
    assert!(two.refused[0] > 1_000);
    let [two, five] = all([(2, 1, 10, Rests::Held), (2, 1, 5, Rests::Held)]);
    assert_eq!(two.refused, [0; 3]);
    assert!(five.refused[0] > 0 && five.refused[2] == 0);
}
