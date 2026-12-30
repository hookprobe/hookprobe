// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! A log on a damaged disk: it is refused, or what it gives out was written like that; and it can go on.
use hsde_store::intake::{Clock, Event, Intake, Kind, Writer, BODY};
use hsde_store::log::{Got, Log, Page, Store, PAGE};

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

fn event(seq: u64) -> [u8; 64] {
    Event { kind: Kind::Flow, schema: 1, clock: Clock::Own, start: 1, seq, occurred: 1, device: 1, body: [1; BODY] }.write()
}

// changes, 4 bytes each: page and place, and what is added to the byte
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut d = Disk([[0; PAGE]; 4]);
    let w = Writer::new(0, 1, true, &[Kind::Flow]);
    let (mut log, mut i) = (Log::open(&mut d, 3).unwrap(), Intake::<64>::new());
    for n in 1..=60 {
        i.take(&w, &event(n * 2), n);
        if n % 20 == 0 {
            log.save(&mut d, &mut i, n).unwrap();
        }
    }
    for c in data.chunks_exact(4) {
        let at = usize::from(u16::from_le_bytes([c[1], c[2]])) % if c[0] & 4 == 0 { 256 } else { PAGE };
        let b = &mut d.0[usize::from(c[0] & 3)][at];
        *b = b.wrapping_add(c[3]);
    }
    let Ok(mut log) = Log::open(&mut d, 3) else { return };
    let mut b = [0; PAGE];
    assert!(log.pages().count() <= 3);
    let _ = log.oldest(&mut d, &mut b);
    for p in log.pages() {
        if let Ok(e) = log.read(&mut d, p, &mut b) {
            assert!(e.map(|(n, _)| assert!(n < log.next())).count() > 0);
        }
    }
    let mut i = Intake::<64>::new();
    i.take(&w, &event(1), 1);
    if log.save(&mut d, &mut i, 1).is_ok() {
        let p = log.pages().end - 1;
        assert_eq!(log.read(&mut d, p, &mut b).unwrap().count(), 2);
    }
});
