// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `placenum` with the recorded events of `graph_budget3.py`, a number at the first connection (ADR 0089 A6.3). Counts only.
//! Usage: place_numbers <events dir>. Compare with `tools/neuro-research/place_numbers.py`, which shares no code with it.
use neuro_core::placenum::*;
use std::collections::{HashMap, HashSet};

fn main() {
    let mut files: Vec<_> = std::fs::read_dir(std::env::args().nth(1).expect("events dir")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "bin")).collect();
    files.sort();
    let mut ev: Vec<[i64; 4]> = vec![];
    for f in files {
        ev.extend(std::fs::read(f).unwrap().as_chunks::<32>().0.iter().map(|r| core::array::from_fn(|i| i64::from_le_bytes(r[i * 8..i * 8 + 8].try_into().unwrap()))));
    }
    ev.sort_by_key(|e| e[0]);
    const ROWS: usize = 1 << 17; // a year of a home, reckoned from 20 days
    let (mut rows, mut a, mut b, mut devices) = (vec![Row::FREE; ROWS], vec![0; 2 * ROWS], vec![0; 2 * ROWS], vec![Device::default(); 512]);
    let mut t = Places::new(&mut rows, &mut a, &mut b, &mut devices, Limits { day: [1024, 512], share: ROWS as u32 / 4 }, 1, 1).unwrap();
    let (mut met, mut given, mut uses, mut saves, mut left_out) = (HashSet::new(), HashMap::new(), 0u32, 0u32, 0u32);
    let at = std::time::Instant::now();
    for [ts, k, x, y] in &ev {
        let mut one = |kind: Kind, id: i64, device: i64| {
            let mut key = [0; 16];
            key[8..].copy_from_slice(&id.to_be_bytes());
            uses += 1;
            if let Some(mark) = t.reserve(64, 4096) {
                t.reserved(mark); // here the caller would save it first
            }
            match t.number(kind, &key, device as u32 + 1, ((ts - ev[0][0]) / 86_400) as u32) {
                Given::Number { number, save, .. } => {
                    saves += u32::from(save);
                    assert_eq!(*given.entry((kind as u8, id)).or_insert(number), number, "a place keeps its number");
                }
                Given::Unknown(_) => left_out += 1,
            }
        };
        match k & 255 {
            0 => one(Kind::Name, *y, *x),
            1 => {
                one(Kind::Name, *x, k >> 8);
                if met.contains(&(k >> 8, *y)) {
                    one(Kind::Address, *y, k >> 8);
                }
            }
            _ => {
                met.insert((*x, *y));
                one(Kind::Address, *y, *x);
            }
        }
    }
    let ns = at.elapsed().as_nanos() / u128::from(uses);
    println!("uses {uses}, places with a number {}, uses without one {left_out}, rows to save {saves}, {ns} ns a use on this host", t.len());
    println!("memory for {ROWS} places: {} KiB", (ROWS * (size_of::<Row>() + 16) + 512 * size_of::<Device>()) / 1024);
}
