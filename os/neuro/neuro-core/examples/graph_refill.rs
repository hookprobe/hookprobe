// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the evidence graph gets back when it is refilled from stored events after a restart (ADR 0089 Amendment A6),
//! and what such a store has to hold.
//!
//! `graph_refill <dir>`: `<dir>` holds the events `tools/neuro-research/graph_budget3.py` extracted from a recording
//! (`ev*.bin`: records of four i64, `[seconds][kind | port or device << 8][a][b]`). Prints one JSON object.
//!
//! One table runs through the whole recording, swept every hour, as on a device. From day 7 on, every 6 hours, a second
//! table starts empty and gets only the events of the last 7 days, and the two are compared. Two forms of the store's answer:
//! - `every_event`: all of them, in the order they happened;
//! - `last_of_each`: one per different event, with the time of the last (what a store can group by itself).
//!
//! `late_s`: the last `late_s` seconds arrive first (the device already runs) and the older events after them.
//! `scanners`: so many added devices reach 200,000 addresses each on day 16.
use neuro_core::graphtab::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

const DAY: u32 = 86_400;
const HOUR: u32 = 3_600;
const WINDOW: u32 = 7 * DAY;
const SCANNER: u8 = 200;
use neuro_core::graphsrv::{EV_ASKED as ASKED, EV_NAME_JOINED as JOINED, EV_TCP as TCP, EV_UDP as UDP};

static LIVE: Mutex<A2Tab> = Mutex::new(GraphTab::zeroed());
static BACK: Mutex<A2Tab> = Mutex::new(GraphTab::zeroed());

/// An event as the graph's feed sends it (`graphsrv::encode_event`).
#[derive(Clone, Copy)]
struct Ev {
    kind: u8,
    dev: u8,
    port: u16,
    ts: u32,
    a: u64,
    b: u64,
}

fn put(t: &mut A2Tab, e: &Ev) {
    t.set_write_class(if e.kind == JOINED { CLASS_INFERRED } else { CLASS_OBSERVED });
    match e.kind {
        ASKED => t.asked(e.dev, e.a, e.ts),
        JOINED => t.answered(e.a, e.b, e.dev, e.ts),
        _ => {
            t.connected(e.dev, e.a, if e.kind == TCP { Proto::Tcp } else { Proto::Udp }, e.port, e.ts);
        }
    }
}

/// Kind, from, to, port, class.
type Key = (u8, u64, u64, u16, u8);
fn edges(t: &A2Tab) -> HashMap<Key, (u32, u16)> {
    t.edges().map(|e| ((e.kind as u8, e.from, e.to, e.port, e.class), (e.last, e.count))).collect()
}
/// An edge without its port: is it still said that this device reached this address, that this name stood for it?
fn relation(k: &Key) -> (u8, u64, u64, u8) {
    let many = k.0 == Kind::ManyTcp as u8 || k.0 == Kind::ManyUdp as u8;
    (if many { k.0 - 2 } else { k.0 }, k.1, k.2, k.4)
}
fn of_scanner(k: &Key) -> bool {
    k.0 != Kind::Answered as u8 && k.1 >= SCANNER as u64
}

/// The recording as the graph's events: an answer is remembered for 24 h per device and address and joined on use.
fn load(dir: &str) -> Vec<Ev> {
    let mut files: Vec<_> = std::fs::read_dir(dir).expect("the events' directory").map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "bin")).collect();
    files.sort();
    let mut raw: Vec<[i64; 4]> = Vec::new();
    for f in files {
        for r in std::fs::read(f).unwrap().chunks_exact(32) {
            raw.push(std::array::from_fn(|i| i64::from_le_bytes(r[8 * i..8 * i + 8].try_into().unwrap())));
        }
    }
    raw.sort_by_key(|r| r[0]);
    let (mut names, mut out) = (HashMap::new(), Vec::new());
    for [ts, kind, a, b] in raw {
        let (ts, hi) = (ts as u32, kind >> 8);
        match kind & 0xFF {
            0 => out.push(Ev { kind: ASKED, dev: a as u8, port: 0, ts, a: b as u64, b: 0 }),
            1 => {
                names.insert((hi as u8, b as u64), (a as u64, ts));
            }
            k => {
                let (dev, addr) = (a as u8, b as u64);
                out.push(Ev { kind: if k == 2 { TCP } else { UDP }, dev, port: hi as u16, ts, a: addr, b: 0 });
                if let Some(&(name, _)) = names.get(&(dev, addr)).filter(|n| ts - n.1 < DAY) {
                    out.push(Ev { kind: JOINED, dev, port: 0, ts, a: name, b: addr });
                }
            }
        }
    }
    out
}

fn with_scanners(ev: &[Ev], n: u8) -> Vec<Ev> {
    let start = ev[0].ts / DAY * DAY + 16 * DAY + 12 * HOUR;
    let mut v = ev.to_vec();
    for s in 0..n {
        v.extend((0..200_000u32).map(|i| Ev { kind: TCP, dev: SCANNER + s, port: 23, ts: start + i / 20, a: 0x5CA0 << 48 | (s as u64) << 32 | i as u64, b: 0 }));
    }
    v.sort_by_key(|e| e.ts);
    v
}

/// Sums over all comparisons of one form.
#[derive(Default)]
struct Sum {
    missing: usize,
    extra: usize,
    wrong_last: usize,
    wrong_count: usize,
    relations_missing: usize,
    events: Vec<usize>,
    ms: Vec<f64>,
}
fn mid_max<T: Copy + PartialOrd>(v: &[T]) -> (T, T) {
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[v.len() / 2], v[v.len() - 1])
}

fn case(ev: &[Ev], late: u32) -> String {
    let (mut live, mut back) = (LIVE.lock().unwrap(), BACK.lock().unwrap());
    live.init(A2);
    let day0 = ev[0].ts / DAY * DAY;
    let (mut hour, mut i, mut sums, mut held) = (day0 + HOUR, 0, [Sum::default(), Sum::default()], Vec::new());
    while i < ev.len() {
        while i < ev.len() && ev[i].ts < hour {
            put(&mut live, &ev[i]);
            i += 1;
        }
        live.sweep(hour);
        if hour - day0 >= WINDOW && (hour - day0).is_multiple_of(6 * HOUR) {
            let every = &ev[ev.partition_point(|e| e.ts <= hour - WINDOW)..i];
            let mut last = BTreeMap::new();
            for e in every {
                last.insert((e.kind == JOINED, e.kind, e.dev, e.port, e.a, e.b), e.ts);
            }
            // a name is stored only for an address the graph holds: connections first
            let mut one: Vec<Ev> = last.iter().map(|(&(_, kind, dev, port, a, b), &ts)| Ev { kind, dev, port, ts, a, b }).collect();
            one.sort_by_key(|e| (e.kind == JOINED, e.ts));
            let want = edges(&live);
            held.push(want.len());
            for (s, form) in sums.iter_mut().zip([every, &one[..]]) {
                let t0 = Instant::now();
                back.init(A2);
                let cut = hour - late;
                form.iter().filter(|e| e.ts >= cut).for_each(|e| put(&mut back, e));
                form.iter().filter(|e| e.ts < cut).for_each(|e| put(&mut back, e));
                back.sweep(hour);
                s.ms.push(t0.elapsed().as_secs_f64() * 1e3);
                s.events.push(form.len());
                let got = edges(&back);
                let kept: HashSet<_> = got.keys().map(relation).collect();
                s.extra += got.keys().filter(|k| !want.contains_key(k) && !of_scanner(k)).count();
                for (k, v) in want.iter().filter(|(k, _)| !of_scanner(k)) {
                    match got.get(k) {
                        None => s.missing += 1,
                        Some(g) => {
                            s.wrong_last += (g.0 != v.0) as usize;
                            s.wrong_count += (g.1 != v.1) as usize;
                        }
                    }
                    s.relations_missing += !kept.contains(&relation(k)) as usize;
                }
            }
        }
        hour += HOUR;
    }
    let form = |s: &Sum| {
        let ((em, ex), (tm, tx)) = (mid_max(&s.events), mid_max(&s.ms));
        format!(
            "{{\"events_median\":{em},\"events_max\":{ex},\"host_ms_median\":{tm:.2},\"host_ms_max\":{tx:.2},\"missing\":{},\"extra\":{},\"wrong_last\":{},\"wrong_count\":{},\"relations_missing\":{}}}",
            s.missing, s.extra, s.wrong_last, s.wrong_count, s.relations_missing
        )
    };
    format!(
        "{{\"comparisons\":{},\"edges_compared\":{},\"edges_max\":{},\"every_event\":{},\"last_of_each\":{}}}",
        held.len(), held.iter().sum::<usize>(), mid_max(&held).1, form(&sums[0]), form(&sums[1])
    )
}

fn main() {
    let ev = load(&std::env::args().nth(1).expect("usage: graph_refill <directory of ev*.bin>"));
    let days = (ev[ev.len() - 1].ts - ev[0].ts) as f64 / DAY as f64;
    let of = |k: u8| ev.iter().filter(|e| e.kind == k).count();
    let per = |w: u32| {
        let mut h = HashMap::new();
        ev.iter().for_each(|e| *h.entry(e.ts / w).or_insert(0u32) += 1);
        let mut v: Vec<u32> = h.into_values().collect();
        v.sort();
        format!("{{\"with_events\":{},\"median\":{},\"p99\":{},\"max\":{}}}", v.len(), v[v.len() / 2], v[v.len() * 99 / 100], v[v.len() - 1])
    };
    println!("{{\"events\":{},\"days\":{days:.2},\"asked\":{},\"tcp\":{},\"udp\":{},\"joined\":{},", ev.len(), of(ASKED), of(TCP), of(UDP), of(JOINED));
    println!("\"per_second\":{},\n\"per_minute\":{},\n\"per_day\":{},", per(1), per(60), per(DAY));
    println!("\"as_recorded\":{},", case(&ev, 0));
    println!("\"late_1h\":{},", case(&ev, HOUR));
    println!("\"late_24h\":{},", case(&ev, DAY));
    println!("\"scanner_1\":{},", case(&with_scanners(&ev, 1), 0));
    println!("\"scanners_3\":{}}}", case(&with_scanners(&ev, 3), 0));
}
