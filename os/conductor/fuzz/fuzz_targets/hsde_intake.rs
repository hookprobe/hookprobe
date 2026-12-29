// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! Any records from any writer, with saves that fail: never a panic, and each number of a source is kept or lost, once,
//! and what a device brought above its share is named once.
use hsde_store::intake::{Intake, Kind, Taken, Why, Writer, RECORD, SOURCES};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut i = Intake::<4>::new();
    let (mut kept, mut lost, mut top) = ([0u128; SOURCES], [0u128; SOURCES], [(0u32, 0u64, 0u128); SOURCES]);
    let (mut above, mut named) = (0u64, 0u64);
    let mut now = 0u64;
    for step in data.chunks_exact(4 + RECORD) {
        let (h, r) = step.split_at(4);
        let r: &[u8; RECORD] = r.try_into().unwrap();
        now = now.wrapping_add(u64::from(h[1]) * 97);
        let kinds: Vec<Kind> = Kind::ALL.into_iter().filter(|k| h[2] >> *k as u8 & 1 == 0).collect();
        let w = Writer::new(h[0] % 9, 1, h[3] & 1 == 0, &kinds);
        let s = usize::from(w.source);
        let (start, seq) = (u32::from_le_bytes(r[4..8].try_into().unwrap()), u64::from_le_bytes(r[8..16].try_into().unwrap()));
        // numbers this large make the counters stop at their limit, which is meant
        if seq > 1 << 40 {
            continue;
        }
        let got = i.take(&w, r, now);
        above += u64::from(got == Taken::Lost(Why::TooMany));
        if matches!(got, Taken::Kept | Taken::Lost(_)) {
            if top[s].0 != start {
                top[s] = (start, 0, top[s].2 + u128::from(top[s].1));
            }
            assert!(seq > top[s].1);
            top[s].1 = seq;
        }
        if i.due(now) || h[3] & 2 != 0 {
            let c = i.cut(now);
            assert_eq!(i.events().count(), c.events);
            if h[3] & 4 == 0 {
                i.events().for_each(|k| kept[usize::from(k.writer.source)] += 1);
                i.losses().for_each(|l| lost[usize::from(l.source)] += u128::from(l.count));
                named += i.many().map(|m| m.count).sum::<u64>();
                assert!(i.saved(c, now));
            }
        }
    }
    for _ in 0..2 {
        let c = i.cut(now);
        i.events().for_each(|k| kept[usize::from(k.writer.source)] += 1);
        i.losses().for_each(|l| lost[usize::from(l.source)] += u128::from(l.count));
        named += i.many().map(|m| m.count).sum::<u64>();
        assert!(i.saved(c, now));
    }
    assert_eq!((i.waiting(), named), (0, above));
    for s in 0..SOURCES {
        assert_eq!(kept[s] + lost[s], top[s].2 + u128::from(top[s].1), "source {s}");
    }
});
