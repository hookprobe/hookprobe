// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! A segment made of any events, then damaged anywhere: the same events, or an error, or others that are events. Never a panic.
use hsde_store::intake::{Event, RECORD};
use hsde_store::log::Saved;
use hsde_store::pack::BLOCK;
use hsde_store::partly::Partly;
use hsde_store::seal::DATA;
use hsde_store::segment::{room, write, Among, Column, Columns, Numbered, Segment, SegmentError, Want, COLUMNS};

fn all(bytes: &[u8]) -> Option<Vec<Numbered>> {
    let s = Segment::open(bytes).ok()?;
    let mut m: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let mut out = vec![];
    for b in 0..s.blocks() {
        let read: Vec<Numbered> = s.read(b, &mut m).ok()?.collect();
        // a test on a column is the same as leaving events out afterwards
        let (low, high) = read.first().zip(read.last()).map(|(a, b)| (a.saved.event.device, b.saved.event.device))?;
        let test = Among { column: Column::Device, low, high, not: read.len() % 2 == 1 };
        let mut fits = read.iter().filter(|n| (low..=high).contains(&n.saved.event.device) != test.not);
        assert!(s.pick(b, Want::ALL, &mut [test].into_iter(), &mut m).unwrap().eq(fits.by_ref().copied()));
        let (some, all) = (s.pick(b, Want::TIME, &mut std::iter::empty(), &mut m).unwrap().map(|n| n.saved.event.occurred).collect::<Vec<_>>(), &read);
        assert!(some.iter().eq(all.iter().map(|n| &n.saved.event.occurred)));
        out.extend(read);
        for c in (0..9).map(Column::Body).chain([Column::Device]) {
            let _ = (s.column(b, c, &mut m[0]), s.has(c, m[0][0], m[0][1]));
        }
    }
    Some(out)
}

/// The same, when each page comes only once it is asked for.
fn later(bytes: &[u8]) -> Option<Vec<Numbered>> {
    let (mut there, mut p) = (vec![0xa5; bytes.len()], Partly::new(bytes.len().div_ceil(DATA) as u64));
    let mut m: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    loop {
        let read = Segment::open_partly(&there, &p, 0).and_then(|s| {
            let mut out = vec![];
            for b in 0..s.blocks() {
                let _ = s.has(Column::Device, 1, 9);
                out.extend(s.read(b, &mut m)?);
            }
            Ok(out)
        });
        match read {
            Ok(out) => return Some(out),
            Err(SegmentError::Wanted(part)) => {
                let of = p.pages(part);
                // a page that is there is never asked for again, so this ends
                assert!(!of.is_empty());
                let of = of.start as usize * DATA..bytes.len().min(of.end as usize * DATA);
                assert!(there[of.clone()].iter().all(|b| *b == 0xa5));
                there[of.clone()].copy_from_slice(&bytes[of]);
                p.came(part, true);
            }
            Err(_) => return None,
        }
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<16>() else { return };
    if let Some(a) = all(data) {
        assert!(later(data).unwrap() == a);
    }
    let mut events = vec![];
    for r in rest.chunks_exact(RECORD) {
        let mut r: [u8; RECORD] = r.try_into().unwrap();
        (r[0], r[1], r[2], r[3]) = (1 + head[0] % 5, 1, r[2] % 3, 0);
        r[28..32].fill(0);
        if r[2] == 0 {
            r[16..24].fill(0);
        }
        let Some(event) = Event::read(&r) else { continue };
        for i in 0..1 + u64::from(head[1]) * 8 {
            events.push(Numbered { number: event.occurred ^ i, saved: Saved { event, source: r[9], tenant: 3, observed: r[10] & 1 == 1, received: event.seq.wrapping_mul(i) } });
        }
    }
    events.truncate(5_000);
    let mut out = vec![0; room(events.len())];
    let Ok(used) = write(&events, &mut vec![0; events.len()], &mut out) else { return assert!(events.is_empty()) };
    out.truncate(used);
    assert!(all(&out).unwrap() == events && later(&out).unwrap() == events);
    for c in head[4..].chunks_exact(4) {
        let at = u32::from_le_bytes([c[0], c[1], c[2], 0]) as usize % if c[3] & 1 == 0 { used } else { used.min(700) };
        out[at] ^= c[3] | 1;
    }
    let (now, parts) = (all(&out), later(&out));
    assert!(now.is_none() || now == parts);
});
