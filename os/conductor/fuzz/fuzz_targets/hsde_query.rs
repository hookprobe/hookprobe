// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! Any question to a log on a disk that may be damaged: an answer whose rows add up, or a reason. Never a panic.
use hsde_query::{Count, Field, Group, Order, Right, Run, Test, Which};
use hsde_store::intake::{Clock, Event, Intake, Kind, Writer, BODY};
use hsde_store::log::{Log, Page, Store, PAGE};

struct Disk([Page; 4]);
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<bool, ()> {
        self.0.get(key as usize).map(|p| *out = *p).ok_or(())?;
        Ok(key != 0 || out[0] != 0)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.0.get_mut(key as usize).map(|p| *p = *page).ok_or(())
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

fn field(a: u8, v: u64) -> Field {
    match a % 4 {
        0 => Field::Kind,
        1 => Field::Device,
        2 => Field::Body(a / 4 % 9),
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
    let kinds: Vec<Kind> = Kind::ALL.into_iter().filter(|k| head[0] >> *k as u8 & 1 == 1).collect();
    let tests = [Test { field: field(head[1], 1), low: n(8), high: n(16), not: head[2] & 1 == 1 }];
    let which = Which { from: n(24), to: n(32), kinds: &kinds, tests: &tests[..usize::from(head[2] >> 1 & 1)] };
    let order = [Order::Count, Order::Sum, Order::Last, Order::Key][usize::from(head[3] % 4)];
    let by = [4, 5, 7].map(|a| (head[a] < 200).then(|| field(head[a], n(40))));
    let how = Count { by, sum: (head[6] < 128).then_some(head[6] % 9), order };
    let mut table = vec![Group::default(); usize::from(head[7]) % 90];
    let mut b = [0; PAGE];
    let Ok(mut run) = Run::count::<()>(&log, Right::new(1, &Kind::ALL, &[0]), &which, how, &mut table, [1, 2], 3) else { return };
    let end = loop {
        match run.step(&log, &mut d, &mut b) {
            Ok(None) => {}
            Ok(Some(a)) => break Some(a),
            Err(_) => break None,
        }
    };
    let rows = end.map_or(0, |a| a.rows);
    assert_eq!(table[..rows].iter().map(|g| g.count).sum::<u64>(), end.map_or(0, |a| a.events));
    assert!(table[..rows].iter().all(|g| g.count > 0 && which.from <= g.first && g.first <= g.last && g.last < which.to));
    assert!(table[rows..].iter().all(|g| *g == Group::default()));
});
