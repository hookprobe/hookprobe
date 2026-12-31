// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! Any question to a log on a disk that may be damaged: an answer whose rows add up, or a reason. Never a panic.
use hsde_query::{Answer, Count, Field, Group, Order, Pair, Right, Run, Side, Source, Split, Stop, Table, Test, Value, Which};
use hsde_store::intake::{Clock, Event, Intake, Kind, Many, Writer, BODY};
use hsde_store::catalogue::{Catalogue, Shelf};
use hsde_store::chapter::{write_body, Chapter, Note, Sealer};
use hsde_store::log::{Got, Log, Page, Store, PAGE};
use hsde_store::pack::BLOCK;
use hsde_store::segment::{self, COLUMNS};
use std::collections::BTreeMap;

#[derive(Default)]
struct Things(BTreeMap<(u64, u64), Page>);
impl Shelf for Things {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.0.get(&(thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
        self.0.insert((thing, page), *from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.0.retain(|k, _| k.0 != thing);
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.0.range((thing + 1, 0)..).next().map(|(k, _)| k.0))
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

struct Disk([Page; 4]);
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        self.0.get(key as usize).map(|p| *out = *p).ok_or(())?;
        Ok((key != 0 || out[0] != 0).into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.0.get_mut(key as usize).map(|p| *p = *page).ok_or(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

fn field(a: u8, v: u64) -> Field {
    match a % 6 {
        0 => Field::Kind,
        1 => Field::Device,
        2 => Field::Body(a / 6 % 9),
        3 => Field::Observed,
        // the third is not there
        4 => Field::Joined(a / 6 % 3),
        _ => Field::Step(v),
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<48>() else { return };
    let n = |at: usize| u64::from_le_bytes(core::array::from_fn(|i| head[at + i]));
    let mut d = Disk([[0; PAGE]; 4]);
    let (mut log, mut i) = (Log::open(&mut d, 3).unwrap(), Intake::<64>::new());
    for s in 1..=70u64 {
        let e = Event { kind: Kind::ALL[s as usize % 5], schema: 1, clock: Clock::Own, start: 1, seq: s * 3, occurred: s * 9, device: s as u32 % 7, body: [s as u32; BODY] };
        i.take(&Writer::new(0, 1, true, &Kind::ALL), &e.write(), s);
        if s % 35 == 0 {
            log.save(&mut d, &mut i, s).unwrap();
        }
    }
    for c in rest.chunks_exact(4) {
        let at = usize::from(u16::from_le_bytes([c[1], c[2]])) % PAGE;
        let b = &mut d.0[usize::from(c[0] & 3)][at];
        *b = b.wrapping_add(c[3]);
    }
    let Ok(log) = Log::open(&mut d, 3) else { return };
    let labels = [(u32::from(head[40] % 8), 1 + u32::from(head[41] & 1)), (7, u32::from(head[42] % 20 != 0)), (9 + u32::from(head[43]), 2)];
    let tables = [Table { field: Field::Device, rows: &labels }, Table { field: field(head[44] % 24, 0), rows: &labels[..usize::from(head[45] % 4)] }];
    let whole = || Source::from(&log).with(&tables);
    let kinds: Vec<Kind> = Kind::ALL.into_iter().filter(|k| head[0] >> *k as u8 & 1 == 1).collect();
    let tests = [Test { field: field(head[1], 1), low: n(8), high: n(16), not: head[2] & 1 == 1 }];
    let which = Which { from: n(24), to: n(32), kinds: &kinds, tests: &tests[..usize::from(head[2] >> 1 & 1)] };
    let order = [Order::Count, Order::Sum, Order::Last, Order::Key, Order::Distinct][usize::from(head[3] % 5)];
    let by = [4, 5, 7].map(|a| (head[a] < 200).then(|| field(head[a], n(40))));
    let how = Count { by, sum: (head[6] < 128).then_some(head[6] % 9), distinct: (head[3] < 128).then(|| field(head[2] >> 2, n(40))), order };
    let mut values = vec![Value::default(); if how.distinct.is_some() { usize::from(head[7] >> 1) } else { 0 }];
    let mut table = vec![Group::default(); usize::from(head[7]) % 90];
    let mut b = [0; PAGE];
    let right = Right::new(1, &Kind::ALL, &[0]).without(if head[2] & 8 != 0 { &[3, 1] } else { &[] });
    if head[3] % 3 == 0 {
        let mut list = vec![Pair::default(); usize::from(head[7])];
        let first = Side { kinds: &Kind::ALL[usize::from(head[4] % 5)..], tests: &[] };
        let Ok(mut run) = Run::pairs::<()>(whole(), right, &first, &which, n(40), &mut list, 3) else { return };
        let end = loop {
            match run.step(&log, &mut d, &mut b) {
                Ok(None) => {}
                Ok(Some(a)) => break Some(a),
                Err(_) => break None,
            }
        };
        let rows = end.map_or(0, |a| a.rows);
        assert!(rows as u64 <= end.map_or(0, |a| a.events));
        for p in &list[..rows] {
            let (a, b) = (p.first.unwrap().at, p.then.unwrap().at);
            assert!(p.device != 0 && a < b && b - a <= n(40) && which.from <= b && b < which.to);
        }
        assert!(list[rows..].iter().all(|p| *p == Pair::default()));
        return;
    }
    // the same question to a chapter of the pages before the last, and the rest of the log: the same answer
    let pages = log.pages();
    let (mut events, mut notes, mut bytes) = (vec![], vec![], [vec![], vec![]]);
    let mut sealer = Sealer::new(1, &[0], pages.start, None);
    for _ in pages.start..pages.end.saturating_sub(1) {
        sealer.page(&log, &mut d, &mut b, |e| events.push(e), |n| notes.push(n), |_| {}).unwrap();
    }
    // one device lies apart, in a companion, and a note tells of it
    let apart = |device: u32| head[2] & 4 != 0 && device == 3;
    if events.iter().any(|e| apart(e.saved.event.device)) {
        notes.push(Note::Apart(Many { tenant: 1, device: 3, kind: Kind::Flow, count: 1, from: 0, to: 0 }, None));
    }
    for (k, loud) in Kind::ALL.into_iter().flat_map(|k| [(k, false), (k, true)]) {
        let mut of = events.clone();
        of.retain(|e| e.saved.event.kind == k && apart(e.saved.event.device) == loud);
        let mut out = vec![0; segment::room(of.len())];
        let schemas = of.iter().any(|e| e.saved.event.schema != of[0].saved.event.schema);
        if schemas {
            return;
        }
        if !of.is_empty() {
            let used = segment::write(&of, &mut vec![0; of.len()], &mut out).unwrap();
            out.truncate(used);
            bytes[usize::from(loud)].push(out);
        }
    }
    let mut things = Things::default();
    let mut catalogue = Catalogue::<4>::open(&mut things, 99, None).unwrap();
    // a chapter begins where the last one ended, so only a log that still has its first page can be sealed
    if pages.start == 0 && pages.end > 1 {
        let body = |bytes: &[Vec<u8>], notes: &[Note]| {
            let parts: Vec<&[u8]> = bytes.iter().map(|b| &b[..]).collect();
            let mut out = vec![0; 99 + 200 * notes.len() + bytes.iter().map(|b| b.len() + 8).sum::<usize>()];
            let used = write_body(&parts, notes, &mut out).unwrap();
            out.truncate(used);
            out
        };
        let (one, main, other) = (sealer.end(), body(&bytes[0], &notes), body(&bytes[1], &[]));
        let both = [(one, &main[..]), (Chapter { loud: true, ..one }, &other[..])];
        catalogue.add(&mut things, None, &both[..1 + usize::from(!bytes[1].is_empty())]).unwrap();
    }
    let mut chapter = vec![0; 99_999];
    let mut columns: Box<[[u32; BLOCK]; COLUMNS]> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let (mut other, mut more) = (table.clone(), values.clone());
    let sealed: Option<Answer> = Run::count::<()>(Source::new(&log, &catalogue, &mut chapter, &mut columns).with(&tables), right, &which, how, &mut other, &mut more, [1, 2], 99).ok().and_then(|mut run| {
        while !run.older(&catalogue, &mut things).ok()? {}
        loop {
            match run.step(&log, &mut d, &mut b) {
                Ok(None) => {}
                Ok(Some(a)) => break Some(a),
                Err(_) => break None,
            }
        }
    });
    let Ok(mut run) = Run::count::<()>(whole(), right, &which, how, &mut table, &mut values, [1, 2], 3) else { return };
    let end = loop {
        match run.step(&log, &mut d, &mut b) {
            Ok(None) => {}
            Ok(Some(a)) => break Some(a),
            Err(_) => break None,
        }
    };
    // in several passes: the same, or a reason
    let n = 1 + u32::from(head[7] % 4);
    for groups in [false, true] {
        let (mut again, mut more) = (table.clone(), values.clone());
        let mut list = vec![Group::default(); table.len()];
        let split = if groups { Split::Groups(&mut list) } else { Split::Values };
        let Ok(mut run) = Run::count::<()>(whole(), right, &which, how, &mut again, &mut more, [1, 2], 3).and_then(|r| r.passes(n, split, 12)) else { continue };
        let got = loop {
            match run.step(&log, &mut d, &mut b) {
                Ok(None) => {}
                got => break got.map(|a| a.unwrap()),
            }
        };
        let rows = if groups { &list } else { &again };
        match (got, end) {
            (Ok(a), Some(e)) => assert_eq!((a, rows), (e, &table)),
            // it fits in parts only
            (Ok(a), None) => assert_eq!(a.rows, rows.iter().filter(|g| g.count > 0).count()),
            (Err(Stop::Groups), None) => assert!(rows.iter().all(|g| *g == Group::default())),
            other => panic!("{other:?}"),
        }
    }
    // a log that let go of pages which no chapter has: with chapters, the answer counts the gap as damage
    let gap = |a: Answer| if pages.start > 0 { Answer { damaged: a.damaged + 1, older_gone: false, ..a } } else { a };
    assert_eq!((sealed, other), (end.map(gap), table.clone()));
    let rows = end.map_or(0, |a| a.rows);
    assert_eq!(table[..rows].iter().map(|g| g.count).sum::<u64>(), end.map_or(0, |a| a.events));
    assert!(table[..rows].iter().all(|g| g.count > 0 && g.distinct <= g.count && (g.distinct > 0) == how.distinct.is_some() && which.from <= g.first && g.first <= g.last && g.last < which.to));
    assert!(table[rows..].iter().all(|g| *g == Group::default()));
});
