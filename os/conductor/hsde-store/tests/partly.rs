// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Of a chapter only what somebody looks at is read, also of one so long that several pages go together.
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::Saved;
use hsde_store::pack::BLOCK;
use hsde_store::partly::*;
use hsde_store::seal::DATA;
use hsde_store::segment::*;

fn memory() -> Box<Columns> {
    vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap()
}
/// `n` events of a kind whose fields nothing makes shorter.
fn events(kind: Kind, n: u64) -> Vec<Numbered> {
    let mut x = 9u64;
    let mut any = || {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (x >> 32) as u32
    };
    (1..=n)
        .map(|i| {
            let event = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: i, occurred: 1_000_000 + i, device: 1 + any() % 50, body: std::array::from_fn(|_| any()) };
            Numbered { number: i, saved: Saved { event, source: 0, tenant: 7, observed: true, received: i } }
        })
        .collect()
}
fn chapter(of: &[Vec<Numbered>]) -> Vec<u8> {
    let parts: Vec<Vec<u8>> = of
        .iter()
        .map(|e| {
            let mut out = vec![0; room(e.len())];
            let used = write(e, &mut vec![0; e.len()], &mut out).unwrap();
            out.truncate(used);
            out
        })
        .collect();
    let parts: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
    let mut out = vec![0; 99 + parts.iter().map(|p| p.len() + 8).sum::<usize>()];
    let used = write_body(&parts, &[], &mut out).unwrap();
    out.truncate(used);
    out
}

/// Ask until nothing is wanted any more. Gives the answer and how many pages were read.
fn until<T>(whole: &[u8], mut ask: impl FnMut(&[u8], &Partly) -> Result<T, SegmentError>) -> (Result<T, SegmentError>, u64) {
    let (mut there, mut p, mut pages) = (vec![0xff; whole.len()], Partly::new(whole.len().div_ceil(DATA) as u64), 0);
    loop {
        match ask(&there, &p) {
            Err(SegmentError::Wanted(part)) => {
                let of = p.pages(part);
                assert!(!of.is_empty());
                pages += of.end - of.start;
                let bytes = of.start as usize * DATA..whole.len().min(of.end as usize * DATA);
                there[bytes.clone()].copy_from_slice(&whole[bytes]);
                p.came(part, true);
            }
            other => return (other, pages),
        }
    }
}

#[test]
fn each_part_of_a_long_chapter_comes_when_it_is_needed() {
    let all = [events(Kind::Flow, 60_000), events(Kind::Name, 60_000)];
    let whole = chapter(&all);
    let pages = whole.len().div_ceil(DATA) as u64;
    assert!(pages > PARTS, "{pages}: two pages or more to a part");
    // every event of the second segment, and only its first block
    for (blocks, most) in [(usize::MAX, pages * 3 / 4), (1, 50)] {
        let (got, read) = until(&whole, |bytes, p| {
            let body = Body::open_partly(bytes, p)?;
            body.noted()?;
            let (_, next) = body.segment((0, 0)).unwrap();
            let s = body.segment(next).unwrap().0?;
            assert_eq!(s.kind, Kind::Name);
            let (mut m, mut out) = (memory(), vec![]);
            for b in 0..s.blocks().min(blocks) {
                out.extend(s.read(b, &mut m)?);
            }
            Ok(out)
        });
        assert_eq!(got.unwrap(), all[1][..all[1].len().min(BLOCK.saturating_mul(blocks))]);
        assert!(read < most, "{read} of {pages}");
    }
    // a number in a list of thousands: the front and the pages on the way to it
    let mut devices: Vec<Vec<Numbered>> = all.to_vec();
    devices[1].iter_mut().for_each(|e| e.saved.event.device = 9_001 * (1 + e.number as u32 / 10));
    let whole = chapter(&devices);
    for (low, high, there) in [(9_001 * 3_000, 9_001 * 3_000, true), (9_001 * 3_000 + 1, 9_001 * 3_001 - 1, false), (1, 9_000, false), (9_001 * 6_002, u32::MAX, false), (0, u32::MAX, true)] {
        let (got, read) = until(&whole, |bytes, p| {
            let body = Body::open_partly(bytes, p)?;
            let (_, next) = body.segment((0, 0)).unwrap();
            body.segment(next).unwrap().0?.has(Column::Device, low, high)
        });
        assert_eq!(got.unwrap(), Some(there), "{low} {high}");
        assert!(read < 30, "{read}");
    }
}

#[test]
fn parts_cover_all_pages_once() {
    for pages in [0, 1, 2, PARTS - 1, PARTS, PARTS + 1, 3 * PARTS - 1, 3 * PARTS, 9_999] {
        let p = Partly::new(pages);
        let of: Vec<u64> = (0..PARTS as u16).flat_map(|i| p.pages(i)).collect();
        assert!(of.into_iter().eq(0..pages), "{pages}");
        assert!(p.pages(u16::MAX).is_empty());
    }
}

/// A part that cannot be read is said to be lost wherever it is needed, and nowhere else.
#[test]
fn what_cannot_be_read_is_lost_only_where_it_is_needed() {
    let all = [events(Kind::Flow, 3_000), events(Kind::Name, 3_000)];
    let whole = chapter(&all);
    let pages = whole.len().div_ceil(DATA) as u16;
    let kinds = |lost: u16| {
        let mut p = Partly::new(pages.into());
        (0..pages).for_each(|i| p.came(i, i != lost));
        let body = Body::open_partly(&whole, &p).map_err(|e| assert_eq!(e, SegmentError::Lost)).ok()?;
        let (mut at, mut got) = ((0, 0), vec![]);
        while let Some((s, next)) = body.segment(at) {
            got.push(s.and_then(|s| (0..s.blocks()).try_for_each(|b| s.read(b, &mut memory()).map(|e| assert!(e.count() > 0)))));
            at = next;
        }
        Some(got)
    };
    assert_eq!(kinds(pages), Some(vec![Ok(()); 2]));
    assert_eq!(kinds(0), None, "the table of parts");
    let split = (0..pages).filter(|i| *i > 0).map(|i| kinds(i).unwrap()).collect::<Vec<_>>();
    for (i, got) in split.iter().enumerate() {
        assert!(got.iter().all(|g| matches!(g, Ok(()) | Err(SegmentError::Lost))) && got.contains(&Err(SegmentError::Lost)), "{i}");
    }
    // one page at most has a piece of both
    assert!(split.iter().filter(|g| !g.contains(&Ok(()))).count() <= 1);
    assert_eq!(split[0][1], Ok(()));
    assert_eq!(split.last().unwrap()[0], Ok(()));
}

/// A table of parts longer than a page, and wrong numbers in what came.
#[test]
fn what_the_front_says_is_not_trusted() {
    let all: Vec<Vec<Numbered>> = (0..700).map(|_| events(Kind::Flow, 1)).collect();
    let whole = chapter(&all);
    let (got, read) = until(&whole, |bytes, p| Body::open_partly(bytes, p).map(|_| ()));
    assert_eq!((got, read), (Ok(()), 2));
    // more bytes than pages: nobody is sent for a page that no chapter has
    let of: Vec<Numbered> = events(Kind::Flow, 3_000).into_iter().map(|mut e| { e.saved.event.device *= 90_001; e }).collect();
    let mut whole = vec![0; room(of.len())];
    let used = write(&of, &mut vec![0; of.len()], &mut whole).unwrap();
    whole.truncate(used);
    let mut p = Partly::new(1);
    p.came(0, true);
    let s = Segment::open_partly(&whole, &p, 0).unwrap();
    assert!(matches!(s.read(s.blocks() - 1, &mut memory()).map(|_| ()), Err(SegmentError::Damaged)));
    // a list that does not rise: refused when somebody needs it
    let list: Vec<u8> = { let mut d: Vec<u32> = of.iter().map(|e| e.saved.event.device).collect(); d.sort(); d.dedup(); d.iter().flat_map(|d| d.to_le_bytes()).collect() };
    let at = whole.windows(list.len()).position(|w| w == list).expect("the devices have a list");
    let (a, b) = whole[at..at + 8].split_at_mut(4);
    a.swap_with_slice(b);
    assert!(Segment::open(&whole).is_err());
    let mut p = Partly::new(whole.len().div_ceil(DATA) as u64);
    (0..PARTS as u16).for_each(|i| p.came(i, true));
    let s = Segment::open_partly(&whole, &p, 0).unwrap();
    assert!(matches!(s.pick(0, Want::ALL, &mut std::iter::empty(), &mut memory()).map(|_| ()), Err(SegmentError::Damaged)));
    assert!(s.pick(0, Want::TIME, &mut std::iter::empty(), &mut memory()).is_ok());
}
