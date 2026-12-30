// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole way of ADR 0089 A6, on a host: events go to the graph server and to HSDE, the device restarts, and a new graph server is
//! filled from what HSDE kept, in sealed chapters and in its log. The table that says which place a number stands for is
//! filled from there too. The two graphs must then say the same.
//!
//! **What is not here:** the kernel's feed, a disk and encryption. The body of an event
//! as written in `event` below is K-NIR's proposal: `body[0]` the number of the place
//! (`placenum`), `body[1]` the port (plus 65,536 for UDP) or the number of the address of a name.
use hsde_query::{Count, Field, Group, Order, Right, Run, Source, Stop, Test, Which, BY};
use hsde_store::catalogue::{Catalogue, Names, Shelf};
use hsde_store::chapter::{write_named, Body, Chapter, Loud, Note, Sealer};
use hsde_store::intake::{Clock, Event, Intake, Kind as Of, Writer, BODY};
use hsde_store::log::{Entry, Got, Log, Page, Store, PAGE};
use hsde_store::named::{self, Join, Named, What as Is};
use hsde_store::pack::BLOCK;
use hsde_store::seal::DATA;
use hsde_store::segment::{room, write, Columns, Numbered, Want, COLUMNS};
use neuro_core::graphfill::*;
use neuro_core::graphsrv::*;
use neuro_core::graphtab::{Kind, A2, CLASS_INFERRED};
use neuro_core::placenum::{self, Given, Key, Places, Why};
use neuro_core::splitmix64;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const TENANT: u16 = 7;
const DAY: u64 = 86_400;
/// The recording begins; the device restarts 12 days later.
const BEGIN: u64 = 1_795_000_000;
const NOW: u64 = BEGIN + 12 * DAY;
/// Devices 1 to 10 are a household. 8 also scans the ports of one place, and 11 reaches thousands of addresses.
const PORTS: u32 = 8;
const SCANNER: u32 = 11;
const TARGET: u32 = 3000;
const SCANNED: u32 = 5000;
const SCAN: u32 = 20_000;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        (splitmix64(self.0) >> 20) % n
    }
}

#[derive(Default, Clone)]
struct Disk(BTreeMap<(u64, u64), Page>);
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Shelf::get(self, 0, key, None, out)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        Shelf::put(self, 0, key, None, page)
    }
    fn commit(&mut self) -> Result<(), ()> {
        Ok(())
    }
}
impl Shelf for Disk {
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

/// What happened: at a second since 1970, by a device's number, at a place's number.
#[derive(Clone, Copy, Debug)]
struct Seen {
    at: u64,
    what: What,
    device: u32,
    place: u32,
    second: u32,
}

/// Places 1 to 400 are addresses, 1,001 to 1,400 their names. `TARGET` is scanned for ports, `SCANNED` and up are scanned.
fn household() -> Vec<Seen> {
    let mut r = Rng(41);
    let mut v = vec![];
    for _ in 0..9_000 {
        let device = 1 + r.below(10) as u32;
        // half of the places are the device's own, the others are everybody's
        let place = if r.below(2) == 0 { device * 30 + r.below(30) as u32 } else { 1 + r.below(29) as u32 };
        let at = BEGIN + 1 + r.below(12 * DAY - 2);
        let second = [443, 80, UDP + 443][r.below(3) as usize];
        let seen = |at, what, place, second| Seen { at, what, device, place, second };
        if r.below(3) == 0 {
            v.push(seen(at, What::Asked, 1000 + place, 0));
        }
        v.push(seen(at, What::Connected, place, second));
        match r.below(4) {
            0 => v.push(seen(at, What::Said, 1000 + place, place)),
            1 | 2 => v.push(seen(at, What::Joined, 1000 + place, place)),
            _ => {}
        }
    }
    v.extend((0..500).map(|p| Seen { at: BEGIN + 9 * DAY + u64::from(p), what: What::Connected, device: PORTS, place: TARGET, second: 1 + p }));
    v.extend((0..SCAN).map(|p| Seen { at: BEGIN + 10 * DAY + u64::from(p / 20), what: What::Connected, device: SCANNER, place: SCANNED + p, second: 23 }));
    v.sort_by_key(|s| s.at);
    v
}
const UDP: u32 = 65_536;

/// A place of `household` as the kernel knows it: an address of 16 bytes, or a name. And back.
fn text(is: Is, place: u32) -> Vec<u8> {
    match is {
        Is::Name => format!("w{place}.example").into_bytes(),
        _ => [&[0x20; 12][..], &place.to_be_bytes()].concat(),
    }
}
fn place(is: Is, text: &[u8]) -> u32 {
    match is {
        Is::Name => std::str::from_utf8(&text[1..text.len() - 8]).unwrap().parse().unwrap(),
        _ => u32::from_be_bytes(text[12..].try_into().unwrap()),
    }
}

/// A place in the table: its number, who brought it, whether others used it, the last day, and the text.
type Known = (u32, u32, bool, u32, (Is, Vec<u8>));

/// The table of lasting numbers as the kernel has it, with the texts beside it: a store has numbers for places, and only this says which is which.
struct Table {
    places: Places<'static>,
    texts: BTreeMap<u32, (Is, Vec<u8>)>,
    /// The key for the hash of a name. Another one after each start.
    hash: u64,
    saves: usize,
}
impl Table {
    /// `mark`: what the kernel saved before it gave a number.
    fn new(hash: u64, mark: u32) -> Table {
        let rows = 8192;
        let index = || vec![0; 2 * rows].leak();
        let limits = placenum::Limits { day: [1024, 512], share: 4096 };
        let places = Places::new(vec![placenum::Row::FREE; rows].leak(), index(), index(), vec![placenum::Device::default(); 32].leak(), limits, hash, mark).unwrap();
        Table { places, texts: BTreeMap::new(), hash, saves: 0 }
    }
    fn key(&self, is: Is, text: &[u8]) -> (placenum::Kind, Key) {
        if is != Is::Name {
            return (placenum::Kind::Address, text.try_into().unwrap());
        }
        let half = |salt: u64| text.iter().fold(splitmix64(self.hash ^ salt), |h, b| splitmix64(h ^ u64::from(*b))).to_be_bytes();
        (placenum::Kind::Name, [half(0), half(1)].concat().try_into().unwrap())
    }
    fn place(&self, number: u32) -> Option<u32> {
        self.places.place(number)?;
        self.texts.get(&number).map(|(is, text)| place(*is, text))
    }
    fn named(&self, number: u32) -> Option<Named<'_>> {
        let (row, (what, bytes)) = (self.places.place(number)?, self.texts.get(&number)?);
        Some(Named { number, what: *what, by: row.by, shared: row.shared, bytes })
    }
    /// The number to write into an event of `s`; 0 where there is none, or where the way into the store is full.
    fn number(&mut self, intake: &mut Intake<256>, w: &Writer, is: Is, place: u32, s: &Seen, now: u64) -> u32 {
        let text = text(is, place);
        let (kind, key) = self.key(is, &text);
        match self.places.number(kind, &key, s.device, (s.at / DAY) as u32) {
            Given::Number { number, save } => {
                self.texts.insert(number, (is, text));
                if save && !intake.name(w, &self.named(number).unwrap(), now) {
                    self.places.refused(number);
                    return 0;
                }
                self.saves += usize::from(save);
                number
            }
            Given::Unknown(why) => {
                assert_eq!((why, s.device), (Why::Day, SCANNER), "only the scanner is held back");
                0
            }
        }
    }
    /// All it knows.
    fn rows(&self) -> Vec<Known> {
        (1..=self.places.highest()).filter_map(|n| self.places.place(n).map(|r| (n, r.by, r.shared, r.last, self.texts[&n].clone()))).collect()
    }
    /// This one came from the store, and `was` is what was known before.
    fn compare(&self, was: &[Known]) {
        let is = self.rows();
        let same = is.len() == was.len() && is.iter().zip(was).all(|(i, w)| (i.0, i.1, i.2, &i.4) == (w.0, w.1, w.2, &w.4));
        assert!(same, "every place, with its number, who brought it, and whether others use it");
        assert!(is.iter().zip(was).all(|(i, w)| i.3 >= w.3), "a place never seems older than it is");
        assert!(self.places.highest() >= was.last().map_or(0, |w| w.0), "no number comes twice");
    }
    /// From the store.
    fn restore(&mut self, n: &Named, day: u32) {
        let (kind, key) = self.key(n.what, n.bytes);
        assert!(self.places.restore(placenum::Row { key, number: n.number, by: n.by, last: day, kind, shared: n.shared, save: false }), "{n:?}");
        self.texts.insert(n.number, (n.what, n.bytes.to_vec()));
    }
}

/// The power goes: only what is on the disk is left, and the mark. The table is filled again.
fn restart(h: &mut Hsde) {
    h.log = Log::open(&mut h.pages, RING).unwrap();
    *h.chapters = Shelved::open(&mut h.shelf, h.room, None).unwrap();
    h.log.hold(h.chapters.sealed());
    let mut t = Table::new(h.table.hash + 1, h.mark);
    let mut memory = vec![0; h.chapters.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    let mut names = Names::new(TENANT);
    while !names.step(&h.chapters, &mut h.shelf, &mut memory, |row, n| t.restore(&n, (row.times.last / 1000 / DAY) as u32)).unwrap() {}
    assert_eq!(names.damaged, 0);
    let (mut join, mut b, mut events) = (Join::default(), [0; PAGE], vec![]);
    for page in h.log.pages() {
        for (_, e) in h.log.read(&mut h.pages, page, &mut b).unwrap() {
            match e {
                Entry::Named(p) => {
                    if let Some((TENANT, n)) = join.add(&p) {
                        t.restore(&n, 0);
                    }
                }
                Entry::Event(s) => events.push(s),
                _ => {}
            }
        }
    }
    // of a device that is being erased nobody has to explain anything
    for s in events.iter().filter(|s| h.erasing.is_none_or(|(gone, _)| s.event.device != gone)) {
        for n in named::places(s).into_iter().filter(|n| *n != 0) {
            assert!(t.places.used(n, s.event.device, (s.event.occurred / 1000 / DAY) as u32), "an event that nobody can explain");
        }
    }
    t.saves = h.table.saves;
    h.table = t;
}

fn event(s: &Seen, seq: u64) -> Event {
    let mut body = [0; BODY];
    (body[0], body[1]) = (s.place, s.second);
    Event { kind: if s.what == What::Connected { Of::Flow } else { Of::Name }, schema: 1, clock: Clock::Network, start: 1, seq, occurred: s.at * 1000, device: s.device, body }
}

type Shelved = Catalogue<200>;
struct Hsde {
    log: Log,
    pages: Disk,
    chapters: Box<Shelved>,
    shelf: Disk,
    now_ms: u64,
    table: Table,
    /// Saved: no number from here on was given.
    mark: u32,
    /// Saved: a device that the owner erases, and the end of the log when they asked. It stays until the log has let go of all before that.
    erasing: Option<(u32, u64)>,
    room: u64,
}
impl Hsde {
    /// What is on the disk, for a device that starts from it.
    fn copy(&self) -> Hsde {
        let (mut pages, mut shelf) = (self.pages.clone(), self.shelf.clone());
        let (log, chapters) = (Log::open(&mut pages, RING).unwrap(), Box::new(Shelved::open(&mut shelf, self.room, None).unwrap()));
        let mut h = Hsde { log, pages, chapters, shelf, now_ms: self.now_ms, table: Table::new(self.table.hash, 1), mark: self.mark, erasing: self.erasing, room: self.room };
        restart(&mut h);
        h
    }
    /// The events, notes and places of a chapter.
    fn chapter(&mut self, row: &hsde_store::catalogue::Row) -> (Vec<Numbered>, Vec<Note>, Vec<(u32, u32)>) {
        let mut bytes = vec![0; row.len as usize];
        let b = Body::open(self.chapters.read(&mut self.shelf, row, &mut bytes).unwrap()).unwrap();
        let mut block: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
        let mut events = vec![];
        for s in b.segments().map(|s| s.unwrap()) {
            (0..s.blocks()).for_each(|i| events.extend(s.pick(i, Want::ALL, &mut std::iter::empty(), &mut block).unwrap()));
        }
        (events, b.notes().map(|n| n.unwrap()).collect(), b.places().map(|p| p.unwrap()).map(|p| (p.number, p.by)).collect())
    }
}

/// Does this note name the device?
fn names(n: &Note, device: u32) -> bool {
    matches!(n, Note::Apart(m, _) | Note::Many(m, _) if m.device == device)
}

/// The next step of an erase that was asked for: at most one change of the disk. `false`: nothing to do now. Each step finds out from the
/// disk what is left, so it does not matter where the power failed.
fn erase(h: &mut Hsde) -> bool {
    let Some((gone, until)) = h.erasing else { return false };
    let rows = h.chapters.rows().to_vec();
    let all: Vec<_> = rows.iter().map(|r| h.chapter(r)).collect();
    // the places that others use
    let mut left: BTreeSet<u32> = all.iter().flat_map(|c| &c.0).filter(|e| e.saved.event.device != gone).flat_map(|e| named::places(&e.saved)).collect();
    let mut b = [0; PAGE];
    for page in h.log.pages() {
        for (_, e) in h.log.read(&mut h.pages, page, &mut b).unwrap() {
            if let Entry::Event(s) = e {
                left.extend(named::places(&s).into_iter().filter(|_| s.event.device != gone));
            }
        }
    }
    let Table { places, texts, .. } = &mut h.table;
    places.erase(gone, |n| left.contains(&n), |n| drop(texts.remove(&n)), |_| ());
    for (row, (events, notes, had)) in rows.iter().zip(all) {
        let clean = events.iter().all(|e| e.saved.event.device != gone) && notes.iter().all(|n| !names(n, gone)) && had.iter().all(|(n, by)| *by != gone && h.table.places.place(*n).is_some());
        if !clean {
            let events: Vec<_> = events.into_iter().filter(|e| e.saved.event.device != gone).collect();
            let notes: Vec<_> = notes.into_iter().filter(|n| !names(n, gone)).collect();
            let came: Vec<u32> = had.iter().map(|p| p.0).collect();
            let bytes = body(&h.table, &events, &notes, &came, &[]);
            h.chapters.replace(&mut h.shelf, row.thing, events.iter().map(|e| e.saved.event.occurred).next(), &bytes).unwrap();
            return true;
        }
    }
    if h.log.clear(&mut h.pages, 5).unwrap() > 0 {
        return true;
    }
    if h.log.pages().start < until {
        return false; // the page that was being filled then: when it is full, it is sealed without the device, and cleared
    }
    h.erasing = None;
    true
}

/// The bytes of one chapter. `came`: places that came with it. `but`: what its companion has.
fn body(t: &Table, events: &[Numbered], notes: &[Note], came: &[u32], but: &[Numbered]) -> Vec<u8> {
    let mut parts = vec![];
    for k in Of::ALL {
        let of: Vec<Numbered> = events.iter().filter(|e| e.saved.event.kind == k).copied().collect();
        for part in of.chunks(700) {
            let mut out = vec![0; room(part.len())];
            let used = write(part, &mut vec![0; part.len()], &mut out).unwrap();
            out.truncate(used);
            parts.push(out);
        }
    }
    let (mut mine, mut theirs) = (vec![0; 2 * events.len() + came.len()], vec![0; 2 * but.len()]);
    let but = named::numbers(but.iter().map(|e| &e.saved), &[], &[], &mut theirs).unwrap();
    let mine = named::numbers(events.iter().map(|e| &e.saved), came, but, &mut mine).unwrap();
    let mut places = vec![0; 40 * mine.len()];
    let used = named::write(mine.iter().filter_map(|n| t.named(*n)), &mut places).unwrap();
    places.truncate(used);
    let whole: Vec<&[u8]> = parts.iter().map(|b| &b[..]).collect();
    let mut out = vec![0; 200 + 200 * notes.len() + places.len() + parts.iter().map(|b| b.len() + 4).sum::<usize>()];
    let used = write_named(&whole, notes, &places, &mut out).unwrap();
    out.truncate(used);
    out
}

/// The pages of the log that are in no chapter yet become one, with a companion for a device that fills much of it.
fn seal(h: &mut Hsde) {
    let (mut b, to) = ([0; PAGE], h.log.pages().end - 1); // not the page that is still being filled
    let before = h.chapters.rows().last().map(|r| (r.to, r.end));
    let mut s = Sealer::new(TENANT, &[0, 1], h.chapters.sealed(), before);
    let (mut events, mut notes, mut came): (Vec<Numbered>, _, _) = (vec![], vec![], vec![]);
    for _ in h.chapters.sealed()..to {
        s.page(&h.log, &mut h.pages, &mut b, |e| events.push(e), |n| notes.push(n), |n| came.push(n)).unwrap();
    }
    if let Some((gone, _)) = h.erasing {
        events.retain(|e| e.saved.event.device != gone);
        notes.retain(|n| !names(n, gone));
    }
    let loud = Loud::find(events.iter());
    notes.extend(loud.notes());
    let (apart, main): (Vec<_>, Vec<_>) = events.iter().partition(|e| loud.has(e));
    let (main, companion) = (body(&h.table, &main, &notes, &came, &apart), body(&h.table, &apart, &[], &[], &[]));
    let end = s.end();
    let new: [(Chapter, &[u8]); 2] = [(end, &main), (Chapter { loud: true, ..end }, &companion)];
    h.chapters.add(&mut h.shelf, Some(h.now_ms), &new[..1 + usize::from(!apart.is_empty())]).unwrap();
    h.log.hold(h.chapters.sealed());
}

/// Pages of the log.
const RING: u64 = 60;
/// Pages for the chapters, more than they need.
const PLENTY: u64 = 100_000;
/// `room`: pages for the chapters.
fn store(all: &[Seen], room: u64) -> Hsde {
    let (mut pages, mut shelf) = (Disk::default(), Disk::default());
    let mut log = Log::open(&mut pages, RING).unwrap();
    let chapters = Box::new(Shelved::open(&mut shelf, room, Some(0)).unwrap());
    log.hold(0);
    let mut h = Hsde { log, pages, chapters, shelf, now_ms: 0, table: Table::new(77, 1), mark: 1, erasing: None, room };
    let mut intake = Box::new(Intake::<256>::new());
    // what a writer concluded cannot be told apart later unless it is another writer
    let (saw, concluded) = (Writer::new(0, TENANT, true, &[Of::Flow, Of::Name]), Writer::new(1, TENANT, false, &[Of::Name]));
    let (mut seq, mut restarts) = ([0u64; 2], 0);
    for (i, s) in all.iter().enumerate() {
        let w = if s.what == What::Joined { &concluded } else { &saw };
        seq[usize::from(w.source)] += 1;
        let now = (s.at - BEGIN) * 1000;
        if let Some(mark) = h.table.places.reserve(8, 1000) {
            h.mark = mark; // on the disk, and only then
            h.table.places.reserved(mark);
        }
        let mut of = |is, place| h.table.number(&mut intake, w, is, place, s, now);
        let numbered = match s.what {
            What::Connected => Seen { place: of(Is::V6, s.place), ..*s },
            What::Asked => Seen { place: of(Is::Name, s.place), ..*s },
            What::Said | What::Joined => Seen { place: of(Is::Name, s.place), second: of(Is::V6, s.second), ..*s },
        };
        intake.take(w, &event(&numbered, seq[usize::from(w.source)]).write(), now);
        if i % 16 == 15 || i + 1 == all.len() {
            h.log.save(&mut h.pages, &mut intake, now).unwrap();
            h.now_ms = now;
            if h.log.pages().end - h.chapters.sealed() > 40 {
                seal(&mut h);
            }
            // the power fails now and then, with places and events in the log alone. Not while the scanner runs: its limit of the day begins again then
            if i % 48 == 47 && s.at / DAY != (BEGIN + 10 * DAY) / DAY {
                let knew = h.table.rows();
                restart(&mut h);
                restarts += 1;
                // where room was short, the places went that only the scanner's events had
                let left = BTreeSet::from_iter(h.table.rows().iter().map(|r| r.0));
                let kept: Vec<_> = knew.iter().filter(|r| room == PLENTY || r.1 != SCANNER || left.contains(&r.0)).cloned().collect();
                h.table.compare(&kept);
            }
        }
    }
    assert!(restarts > 200);
    assert!(h.chapters.rows().len() > 3 && h.log.pages().start > 0, "old events must be in chapters only");
    h
}

/// One of the planner's questions, as HSDE takes it.
/// `above`: adds how many events the store says it let go of.
fn ask(h: &mut Hsde, q: &Question, table: &mut [Group], above: &mut u64) -> Result<Vec<Row>, TooMany> {
    let test = |field, (low, high): (u32, u32)| Test { field, low: low.into(), high: high.into(), not: false };
    let (kind, seen) = match q.what {
        What::Connected => (Of::Flow, 1),
        What::Asked | What::Said => (Of::Name, 1),
        What::Joined => (Of::Name, 0),
    };
    let tests = [test(Field::Device, q.device), test(Field::Body(0), q.place), test(Field::Body(1), q.second), test(Field::Observed, (seen, seen))];
    let which = Which { from: q.from, to: q.to + 1, kinds: &[kind], tests: &tests };
    let how = Count { by: [Some(Field::Device), Some(Field::Body(0)), Some(Field::Body(1))], sum: None, distinct: None, order: Order::Key };
    let mut block: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let mut bytes = vec![0; h.chapters.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    let source = Source::new(&h.log, &h.chapters, &mut bytes, &mut block);
    let mut b = [0; PAGE];
    let go = || -> Result<_, Stop<()>> {
        let mut run = Run::count(source, Right::new(TENANT, &[Of::Flow, Of::Name], &[0, 1]), &which, how, table, &mut [], [3, 4], 100_000)?;
        while !run.older(&h.chapters, &mut h.shelf)? {}
        loop {
            if let Some(a) = run.step(&h.log, &mut h.pages, &mut b)? {
                return Ok(a);
            }
        }
    };
    match go() {
        Err(Stop::Groups) => Err(TooMany),
        Err(e) => panic!("{e:?}"),
        Ok(a) => {
            assert_eq!((a.lost, a.lost_undated, a.damaged, a.undated, a.older_gone), (0, 0, 0, 0, false));
            *above += a.above;
            let n = |g: &Group, i: usize| g.key[i] as u32;
            const { assert!(BY == 3) };
            Ok(table[..a.rows].iter().map(|g| Row { device: n(g, 0), place: n(g, 1), second: n(g, 2), first: g.first, last: g.last }).collect())
        }
    }
}

type Graph = Server<40960, 16384>;
static LIVE: Mutex<Graph> = Mutex::new(Server::zeroed());
static BACK: Mutex<Graph> = Mutex::new(Server::zeroed());

fn give(s: &mut Graph, batch: &mut Vec<u8>) {
    if !batch.is_empty() {
        assert_eq!(s.run(A2, CMD_EVENTS, batch, &mut []), (ST_OK, 0));
        batch.clear();
    }
}

/// Which start of the device: its slots and its ids are its own.
#[derive(Clone, Copy)]
struct Start(u64);
impl Start {
    fn slot(self, device: u32) -> u8 {
        if self.0 == 1 { device as u8 } else { 200 - device as u8 }
    }
    fn id(self, place: u32) -> u64 {
        splitmix64(self.0 << 32 | u64::from(place)) | 1
    }
}

/// The graph's edges in numbers that outlast a start, with their age: (kind, from, to, port, class) to seconds before now.
type Edges = BTreeMap<(u8, u32, u32, u16, u8), u32>;
fn edges(s: &Graph, of: Start, now: u32) -> Edges {
    let places: BTreeMap<u64, u32> = (1..SCANNED + SCAN).map(|p| (of.id(p), p)).collect();
    let device = |slot: u64| (1..=SCANNER).find(|d| u64::from(of.slot(*d)) == slot).unwrap();
    let from = |k: Kind, v: u64| if k == Kind::Answered { places[&v] } else { device(v) };
    s.tab.edges().map(|e| ((e.kind as u8, from(e.kind, e.from), places[&e.to], e.port, e.class), now - e.last)).collect()
}

/// Runs the refill into `s`. `gone`: a device that the owner has erased.
fn refill(h: &mut Hsde, s: &mut Graph, start: Start, gone: Option<u32>, rows: usize) -> (Report, u64) {
    s.run(A2, CMD_RESET, &[], &mut []);
    let limits = Limits { devices: SCANNER, places: h.table.places.highest(), device_rows: 800, questions: 1000 };
    let mut r = Refill::new(limits, NOW * 1000, START_S + 60).unwrap();
    let (mut table, mut batch, mut above) = (vec![Group::default(); rows], vec![], 0);
    while let Some(q) = r.question() {
        let mut got = ask(h, &q, &mut table, &mut above);
        let rows = got.as_mut().map(|v| &mut v[..]).map_err(|_| TooMany);
        r.answer(rows, |d| (Some(d) != gone).then(|| start.slot(d)), |n| h.table.place(n).map(|p| start.id(p)), |e| batch.extend_from_slice(&e));
        // as the kernel sends them: at most 512 at once
        for part in batch.chunks(512 * EV_SIZE) {
            assert_eq!(s.run(A2, CMD_EVENTS, part, &mut []), (ST_OK, 0));
        }
        batch.clear();
    }
    (r.report(), above)
}

#[test]
fn after_a_restart_the_graph_says_the_same() {
    let all = household();
    let mut h = store(&all, PLENTY);
    let pages = |h: &Hsde, loud| h.chapters.rows().iter().filter(|r| r.loud == loud).map(|r| r.len.div_ceil(DATA as u64)).sum::<u64>();
    assert!(pages(&h, true) > 0, "the scanner lies apart");
    // the start before: 13 days of running
    let (one, two) = (Start(1), Start(2));
    let clock = |at: u64| (at - BEGIN + DAY) as u32;
    let mut g = LIVE.lock().unwrap();
    let live = &mut *g;
    let mut batch = vec![];
    for s in &all {
        let (kind, port, b) = match s.what {
            What::Connected if s.second < UDP => (EV_TCP, s.second as u16, 0),
            What::Connected => (EV_UDP, (s.second - UDP) as u16, 0),
            What::Asked => (EV_ASKED, 0, 0),
            What::Said => (EV_NAME_SAID, 0, one.id(s.second)),
            What::Joined => (EV_NAME_JOINED, 0, one.id(s.second)),
        };
        batch.extend_from_slice(&encode_event(kind, one.slot(s.device), port, clock(s.at), one.id(s.place), b).unwrap());
        if batch.len() == 64 * EV_SIZE {
            give(live, &mut batch);
        }
    }
    give(live, &mut batch);
    assert_eq!(live.run(A2, CMD_SWEEP, &clock(NOW).to_le_bytes(), &mut []).0, ST_OK);
    let before = edges(live, one, clock(NOW));

    // the device starts again, and knows of places only what the store has
    let (was, saves) = (h.table.rows(), h.table.saves);
    restart(&mut h);
    h.table.compare(&was);
    assert!(was.len() > 1500 && saves < was.len() * 5 / 4, "{} places, {saves} saved: a new place, and one that a second device uses", was.len());

    // a table of 300 places: many of the planner's questions do not fit and are halved
    let mut g = BACK.lock().unwrap();
    let back = &mut *g;
    let (report, above) = refill(&mut h, back, two, None, 300);
    assert_eq!(above, 0, "nothing has gone yet");
    assert_eq!((report.wrong, report.unknown, report.given_up), (0, 0, 0), "{report:?}");
    assert!(report.questions > 8 && report.devices_cut == 1, "{report:?}");
    let after = edges(back, two, START_S + 60);

    // the two that scan are compared by what they reached, everybody else edge by edge, with the time of the last
    let scan = |k: &(u8, u32, u32, u16, u8)| k.0 != Kind::Answered as u8 && (k.1 == SCANNER || (k.1 == PORTS && k.2 == TARGET));
    let calm = |e: &Edges| e.iter().filter(|(k, _)| !scan(k)).map(|(k, v)| (*k, *v)).collect::<Edges>();
    assert_eq!(calm(&after), calm(&before));
    assert!(calm(&before).len() > 1200 && calm(&before).keys().any(|k| k.4 == CLASS_INFERRED), "{}", calm(&before).len());
    let many = |e: &Edges| e.keys().any(|k| k.0 == Kind::ManyTcp as u8 && k.1 == PORTS && k.2 == TARGET);
    assert!(many(&before) && many(&after), "a port scan is still one");
    let reached = after.keys().filter(|k| k.1 == SCANNER && scan(k)).count();
    assert!((800..=1024).contains(&reached), "a scanner is cut and not left out: {reached}");
    // the same, whatever the memory for an answer is
    let (other, _) = refill(&mut h, back, two, None, 2048);
    assert_eq!((calm(&edges(back, two, START_S + 60)) == calm(&before), other.given_up), (true, 0));

    // the owner erases a device, and the power fails after each step in turn
    let used = |but: Option<u32>| -> BTreeSet<(bool, u32)> {
        let of = |s: &&Seen| Some(s.device) != but;
        let address = |p| (false, p);
        all.iter().filter(of).flat_map(|s| match s.what {
            What::Said | What::Joined => vec![(true, s.place), address(s.second)],
            What::Asked => vec![(true, s.place)],
            What::Connected => vec![address(s.place)],
        }).collect()
    };
    let known = |h: &Hsde| -> BTreeSet<(bool, u32)> { h.table.texts.values().map(|(is, t)| (*is == Is::Name, place(*is, t))).collect() };
    let of_others = |e: &Edges, gone: u32| calm(e).into_iter().filter(|(k, _)| k.0 != Kind::Answered as u8 && k.1 != gone).collect::<Edges>();
    let everything = known(&h);
    for gone in [3, SCANNER] {
        let rest = used(Some(gone));
        let own: BTreeSet<(bool, u32)> = everything.difference(&rest).copied().collect();
        assert!(own.len() > 20);
        let raw: Vec<Vec<u8>> = own.iter().map(|(name, p)| text(if *name { Is::Name } else { Is::V6 }, *p)).collect();
        // how many of them somebody finds who reads the whole disk
        let found = |h: &Hsde| {
            let there: BTreeSet<&[u8]> = [&h.pages, &h.shelf].iter().flat_map(|d| d.0.values()).flat_map(|p| (12..=16).flat_map(|n| p.windows(n))).filter(|w| w[0] == b'w' || w[..12] == [0x20; 12]).collect();
            raw.iter().filter(|t| there.contains(&t[..])).count()
        };
        assert!(found(&h) > own.len() * 9 / 10, "the search finds what is there");
        let open = h.log.pages().end - 1;
        let in_open = h.log.read(&mut h.pages, open, &mut [0; PAGE]).unwrap().filter(|(_, e)| matches!(e, Entry::Event(s) if s.event.device == gone)).count();
        assert!(gone != 3 || in_open > 0, "the page that is being filled has something of it, and cannot be cleared yet");
        let mut steps = 0;
        for cut in 0.. {
            let mut h = h.copy();
            h.erasing = Some((gone, h.log.pages().end));
            let done = (0..cut).take_while(|_| erase(&mut h)).count();
            if done < cut {
                steps = done;
            }
            restart(&mut h); // it knows the device again from what was not written anew yet
            while erase(&mut h) {}
            assert!(h.erasing.is_some(), "the page that is being filled may still have it");
            // from here on it is in no answer, also after another start
            restart(&mut h);
            while erase(&mut h) {}
            assert!(known(&h).is_disjoint(&own));
            // others go on, with what they did last, until that page is full
            let last = *all.iter().rfind(|s| s.device == 1 && s.what == What::Connected).unwrap();
            let (mut intake, w) = (Box::new(Intake::<256>::new()), Writer::new(0, TENANT, true, &[Of::Flow]));
            for i in 1..=120 {
                let numbered = Seen { place: h.table.number(&mut intake, &w, Is::V6, last.place, &last, h.now_ms), ..last };
                intake.take(&w, &event(&numbered, i).write(), h.now_ms);
                h.log.save(&mut h.pages, &mut intake, h.now_ms).unwrap();
            }
            seal(&mut h);
            while erase(&mut h) {}
            assert_eq!((h.erasing, found(&h)), (None, 0), "cut after {cut}: nothing is left on the disk");
            // nothing remembers it now, and it does not come back
            restart(&mut h);
            assert_eq!(known(&h), everything.intersection(&rest).copied().collect(), "and nobody else lost a place");
            assert!(h.table.rows().iter().all(|r| r.1 != gone));
            if cut == 0 || steps > 0 {
                let (report, _) = refill(&mut h, back, two, None, 1024);
                assert_eq!((report.wrong, report.unknown, report.given_up), (0, 0, 0), "{report:?}");
                let without = edges(back, two, START_S + 60);
                assert!(without.keys().all(|k| k.0 == Kind::Answered as u8 || k.1 != gone), "a trace of the erased device");
                assert_eq!(of_others(&without, gone), of_others(&before, gone));
            }
            if steps > 0 {
                break;
            }
        }
        assert!(steps > 5, "{steps}");
        println!("device {gone}: {steps} steps, {} places of its own", own.len());
    }

    // a disk that is too small for the scanner: what lay apart went first, the store says so, and nobody else lost anything
    let mut small = store(&all, pages(&h, false) + pages(&h, true) - 3);
    assert_eq!(pages(&small, false), pages(&h, false));
    assert!(pages(&small, true) < pages(&h, true));
    let of_scanner = |rows: &[Known]| rows.iter().filter(|r| r.1 == SCANNER).count();
    assert!(of_scanner(&small.table.rows()) < of_scanner(&was) - 100, "the places that only the scanner used went with its events");
    let (report, above) = refill(&mut small, back, two, None, 1024);
    assert_eq!((report.wrong, report.unknown, report.given_up), (0, 0, 0));
    assert!(above > 0, "the store says that something has gone");
    let quiet = |e: &Edges| calm(e).into_iter().filter(|(k, _)| k.0 != Kind::Answered as u8 && k.1 != PORTS).collect::<Edges>();
    assert_eq!(quiet(&edges(back, two, START_S + 60)), quiet(&before));
}
