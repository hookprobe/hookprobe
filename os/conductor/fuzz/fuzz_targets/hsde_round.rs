// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A chapter written anew without some devices: from bytes that were changed anywhere it is refused or gives a chapter that opens, has nobody
//! of them, and none of the others' events less; and to do it again changes nothing.
#![no_main]
use hsde_store::chapter::{write_named, Body, Note};
use hsde_store::intake::{Clock, Event, Kind, Many, BODY};
use hsde_store::log::Saved;
use hsde_store::named::{self, Named, What};
use hsde_store::pack::BLOCK;
use hsde_store::round::{without, Gone, Memory};
use hsde_store::segment::{self, Numbered, SegmentError, Want, COLUMNS};

/// The devices whose bit is set.
struct Bits(u8);
impl Gone for Bits {
    fn device(&self, _: u16, device: u32) -> bool {
        device < 8 && self.0 >> device & 1 == 1
    }
    fn place(&self, _: u16, number: u32) -> bool {
        self.device(0, number / 10)
    }
}
const ROOM: usize = 60_000;

fn go(old: &mut [u8], len: usize, gone: &Bits) -> Result<(Vec<u8>, Option<u64>), SegmentError> {
    let none = Numbered { number: 0, saved: Saved { event: Event { kind: Kind::Flow, schema: 0, clock: Clock::Own, start: 0, seq: 0, occurred: 0, device: 0, body: [0; BODY] }, source: 0, tenant: 0, observed: true, received: 0 } };
    let (mut new, mut parts, mut columns) = (vec![0; ROOM], vec![0; ROOM], Box::new([[0; BLOCK]; COLUMNS]));
    let mut m = Memory { old, new: &mut new, parts: &mut parts, events: &mut vec![none; 2_000], sort: &mut vec![0; 2_000], used: &mut vec![0; 8_000], notes: &mut vec![Note::Damaged; 50], columns: &mut columns };
    let (len, first) = without(1, len, gone, &mut m)?;
    new.truncate(len);
    Ok((new, first))
}
fn events(b: &Body) -> Option<Vec<Numbered>> {
    let mut m = Box::new([[0; BLOCK]; COLUMNS]);
    let mut all = vec![];
    for s in b.segments() {
        let s = s.ok()?;
        for i in 0..s.blocks() {
            all.extend(s.pick(i, Want::ALL, &mut std::iter::empty(), &mut m).ok()?);
        }
    }
    Some(all)
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<4>() else { return };
    let n = u64::from(head[1]) + 1;
    let of = |kind| -> Vec<Numbered> {
        let one = |s: u64| Saved { event: Event { kind, schema: 1, clock: Clock::Own, start: 1, seq: s, occurred: s * 7, device: (s * s) as u32 % 9, body: [10 * (s as u32 % 9) + 1, 0, 5, 0, 0, 0, 0, 0] }, source: 0, tenant: 1, observed: true, received: s };
        (1..=n).filter(|s| (s % 3 == 0) == (kind == Kind::Name)).map(|s| Numbered { number: s, saved: one(s) }).collect()
    };
    let mut parts = vec![];
    for of in [of(Kind::Flow), of(Kind::Name)].iter().filter(|o| !o.is_empty()) {
        let mut out = vec![0; segment::room(of.len())];
        let used = segment::write(of, &mut vec![0; of.len()], &mut out).unwrap();
        out.truncate(used);
        parts.push(out);
    }
    let mut places = vec![0; 999];
    let used = named::write((0..9).map(|i| Named { number: 10 * i + 1, what: What::V4, by: i, shared: i == 4, bytes: &[9; 4] }), &mut places).unwrap();
    let notes = [Note::Many(Many { tenant: 1, device: u32::from(head[2] % 9), kind: Kind::Flow, count: 2, from: 1, to: 2 }, None)];
    let whole: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
    let mut old = vec![0; ROOM];
    let len = write_named(&whole, &notes, &places[..used], &mut old).unwrap();
    for c in rest.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([c[0], c[1]])) % len;
        old[at] = old[at].wrapping_add(c[2]);
    }
    let gone = Bits(head[0]);
    let before = Body::open(&old[..len]).ok().and_then(|b| events(&b));
    let made = go(&mut old, len, &gone);
    if rest.len() < 3 {
        assert!(made.is_ok());
    }
    let Ok((mut new, first)) = made else { return };
    let b = Body::open(&new).unwrap();
    let left = events(&b).unwrap();
    let mut want = before.unwrap();
    want.retain(|e| !gone.device(1, e.saved.event.device));
    assert_eq!(left, want);
    assert!(b.places().all(|p| !gone.device(1, p.unwrap().by)));
    assert!(b.notes().all(|n| !matches!(n, Ok(Note::Many(m, _) | Note::Apart(m, _)) if gone.device(1, m.device))));
    let len = new.len();
    assert_eq!(go(&mut new.clone(), len, &gone), Ok((std::mem::take(&mut new), first)));
});
