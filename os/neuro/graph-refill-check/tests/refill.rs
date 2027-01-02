// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The whole way of ADR 0089 A6, on a host: events go to the graph server and to HSDE, the device restarts, and a new graph server is
//! filled from what HSDE kept, in sealed chapters and in its log. The table that says which place a number stands for is
//! filled from there too. The two graphs must then say the same.
//!
//! **What is not here:** the kernel's feed, a disk, and a real cipher. The body of an event
//! as written in `event` below is K-NIR's proposal: `body[0]` the number of the place
//! (`placenum`), `body[1]` the port (plus 65,536 for UDP) or the number of the address of a name.
use hsde_query::{Count, Field, Group, Order, Right, Run, Source, Stop, Table as Labels, Test, Which, BY};
use hsde_store::catalogue::{Catalogue, Names, Shelf};
use hsde_store::chapter::{write_named, Body, Chapter, Loud, Note, Sealer};
use hsde_store::intake::{Clock as Trust, Event, Intake, Kind as Of, Writer, BODY};
use hsde_store::log::{Entry, Got, Log, Page, Store, PAGE};
use hsde_store::named::{self, Join, Named, What as Is};
use hsde_store::pack::BLOCK;
use hsde_store::round::{Gone, Keys, Memory, Of as Whose, Round, Step};
use hsde_store::seal::{Name, Seal, Sealed, DATA};
use hsde_store::segment::{room, write, Columns, Numbered, Want, COLUMNS};
use neuro_core::graphfill::*;
use neuro_core::graphsrv::*;
use neuro_core::graphtab::{Kind, A2, CLASS_INFERRED};
use neuro_core::placenum::{self, Given, Key, Numbers, Places, Why};
use neuro_core::splitmix64;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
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

/// The log and the chapters, and from `old` on every page that was ever written: old blocks stay on a disk.
#[derive(Default, Clone)]
struct Disk {
    now: BTreeMap<(bool, u64, u64), (Name, Page)>,
    old: Option<Vec<(Name, Page)>>,
}
impl Disk {
    fn take(&mut self, slot: (bool, u64, u64), out: &mut Page) -> Got {
        self.now.get(&slot).map(|p| *out = p.1).is_some().into()
    }
    fn give(&mut self, slot: (bool, u64, u64), name: Name, page: &Page) {
        if let (Some(was), Some(old)) = (self.now.insert(slot, (name, *page)), &mut self.old) {
            old.push(was);
        }
    }
}
impl Store for Disk {
    type Error = Infallible;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, Infallible> {
        Ok(self.take((false, key, 0), out))
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), Infallible> {
        self.give((false, key, 0), Name::Log(key), page);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
impl Shelf for Disk {
    type Error = Infallible;
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, Infallible> {
        Ok(self.take((true, thing, page), out))
    }
    fn put(&mut self, thing: u64, page: u64, tenant: Option<u16>, from: &Page) -> Result<(), Infallible> {
        self.give((true, thing, page), tenant.map_or(Name::List { thing, page }, |tenant| Name::Chapter { tenant, thing, page }), from);
        Ok(())
    }
    fn remove(&mut self, thing: u64) -> Result<(), Infallible> {
        let went: Vec<_> = self.now.range((true, thing, 0)..=(true, thing, u64::MAX)).map(|(k, _)| *k).collect();
        for k in went {
            let was = self.now.remove(&k).unwrap();
            self.old.iter_mut().for_each(|o| o.push(was));
        }
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, Infallible> {
        Ok(self.now.range((true, thing + 1, 0)..).next().map(|(k, _)| k.1))
    }
    fn commit(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}

/// Whoever holds the keys. **No real cipher:** the Conductor tests the round with one. Here only a page whose key is gone must not be readable.
#[derive(Clone)]
struct Ring {
    machine: Vec<u8>,
    tenant: Vec<u8>,
    next: u8,
    /// Pages opened and sealed.
    pages: [u64; 2],
}
impl Ring {
    fn of(&mut self, of: Whose) -> &mut Vec<u8> {
        if of == Whose::Machine { &mut self.machine } else { &mut self.tenant }
    }
    fn has(&self, name: &Name) -> &[u8] {
        if matches!(name, Name::Chapter { .. }) { &self.tenant } else { &self.machine }
    }
    fn mix(key: u8, page: &mut Page) {
        page[..DATA].as_chunks_mut::<8>().0.iter_mut().zip(1..).for_each(|(b, i)| *b = (u64::from_le_bytes(*b) ^ splitmix64(u64::from(key) << 32 | i)).to_le_bytes());
    }
}
impl Seal for Ring {
    type Error = Infallible;
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), Infallible> {
        let key = *self.has(name).last().unwrap();
        page[DATA] = key;
        self.pages[1] += 1;
        Ring::mix(key, page);
        Ok(())
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, Infallible> {
        let key = page[DATA];
        self.pages[0] += 1;
        Ring::mix(key, page);
        Ok(self.has(name).contains(&key))
    }
}
impl Keys for Ring {
    fn two(&mut self, of: Whose) -> Result<bool, Infallible> {
        Ok(self.of(of).len() == 2)
    }
    fn begin(&mut self, of: Whose) -> Result<(), Infallible> {
        self.next += 1;
        let next = self.next;
        self.of(of).push(next);
        assert!(self.of(of).len() == 2);
        Ok(())
    }
    fn end(&mut self, of: Whose) -> Result<(), Infallible> {
        assert!(self.of(of).len() == 2);
        self.of(of).remove(0);
        Ok(())
    }
    fn old(&self, name: &Name, page: &Page) -> bool {
        self.has(name).len() == 2 && self.has(name)[0] == page[DATA]
    }
}
type On = Sealed<Disk, Ring>;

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
    // places that only these two use
    v.extend((0..40).map(|p| Seen { at: BEGIN + (2 + 4 * u64::from(p % 2)) * DAY + u64::from(p), what: What::Connected, device: 3 + p % 2 * 2, place: 350 + p / 2, second: 443 }));
    // and in the last seconds one that a device brings and another one uses too
    v.extend([(3, 2), (4, 1)].map(|(device, ago)| Seen { at: NOW - ago, what: What::Connected, device, place: 380, second: 443 }));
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
    size: usize,
}
impl Table {
    /// `mark`: what the kernel saved before it gave a number.
    fn new(hash: u64, mark: u32, rows: usize) -> Table {
        let index = || vec![0; (2 * rows).next_power_of_two()].leak();
        let limits = placenum::Limits { day: [1024, 512], share: 4096 };
        let places = Places::new(vec![placenum::Row::FREE; rows].leak(), index(), index(), vec![placenum::Device::default(); 32].leak(), limits, hash, mark).unwrap();
        Table { places, texts: BTreeMap::new(), hash, saves: 0, size: rows }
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
            Given::Number { number, save, instead } => {
                self.texts.remove(&instead);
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
    fn restore(&mut self, n: &Named, day: u32, goes: &BTreeSet<u32>) {
        if self.places.len() == self.size && self.places.place(n.number).is_none() {
            return;
        }
        let (kind, key) = self.key(n.what, n.bytes);
        assert!(self.places.restore(placenum::Row { key, number: n.number, by: n.by, last: day, kind, shared: n.shared, ..placenum::Row::FREE }, |d| goes.contains(&d)), "{n:?}");
        // a place that has got a new number since then keeps that
        if self.places.place(n.number).is_some() {
            self.texts.insert(n.number, (n.what, n.bytes.to_vec()));
        }
    }
}

/// The power goes: only what is on the disk is left, and the mark. The table is filled again.
fn restart(h: &mut Hsde) {
    h.log = Log::open(&mut h.disk, h.ring).unwrap();
    *h.chapters = Shelved::open(&mut h.disk, h.room, None).unwrap();
    h.log.hold(h.chapters.sealed());
    let mut t = Table::new(h.table.hash + 1, h.mark, h.table.size);
    // the newest first: the log, then the chapters, the newest one first. When the table is full, the oldest are left out
    let (mut join, mut b, mut events) = (Join::default(), [0; PAGE], vec![]);
    for page in h.log.pages() {
        for (_, e) in h.log.read(&mut h.disk, page, &mut b).unwrap() {
            match e {
                Entry::Named(p) => {
                    if let Some((TENANT, n)) = join.add(&p) {
                        t.restore(&n, 0, &h.erasing);
                    }
                }
                Entry::Event(s) => events.push(s),
                _ => {}
            }
        }
    }
    let mut memory = vec![0; h.chapters.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    let mut names = Names::new(TENANT);
    while !names.step(&h.chapters, &mut h.disk, &mut memory, |row, n| t.restore(&n, (row.times.last / 1000 / DAY) as u32, &h.erasing)).unwrap() {}
    assert_eq!(names.damaged, 0);
    // of a device that is being erased nobody has to explain anything
    for s in events.iter().filter(|s| !h.erasing.contains(&s.event.device)) {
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
    Event { kind: if s.what == What::Connected { Of::Flow } else { Of::Name }, schema: 1, clock: Trust::Network, start: 1, seq, occurred: s.at * 1000, device: s.device, body }
}

type Shelved = Catalogue<200>;
struct Hsde {
    log: Log,
    disk: On,
    chapters: Box<Shelved>,
    now_ms: u64,
    table: Table,
    /// Saved: no number from here on was given.
    mark: u32,
    /// Saved: the devices that the owner erases, until the round is done.
    erasing: BTreeSet<u32>,
    room: u64,
    ring: u64,
}
impl Hsde {
    /// What is on the disk, for a device that starts from it.
    fn copy(&self) -> Hsde {
        let mut disk = On { under: self.disk.under.clone(), keys: self.disk.keys.clone() };
        disk.under.old = Some(vec![]);
        let (log, chapters) = (Log::open(&mut disk, self.ring).unwrap(), Box::new(Shelved::open(&mut disk, self.room, None).unwrap()));
        let mut h = Hsde { log, disk, chapters, now_ms: self.now_ms, table: Table::new(self.table.hash, 1, self.table.size), mark: self.mark, erasing: self.erasing.clone(), room: self.room, ring: self.ring };
        restart(&mut h);
        h
    }
    /// Every event in a chapter has the names of its places in that chapter or its companion, whatever has happened to their rows in the table since.
    fn all_named(&mut self) {
        assert_eq!(self.unnamed(), 0, "an event without its name");
    }
    /// Numbers in the events of a chapter whose name is neither there nor in its companion.
    fn unnamed(&mut self) -> usize {
        let mut has: BTreeMap<u64, (BTreeSet<u32>, BTreeSet<u32>)> = BTreeMap::new();
        for row in self.chapters.rows().to_vec() {
            let of = has.entry(row.to).or_default();
            of.0.extend(self.chapter(&row).iter().flat_map(|e| named::places(&e.saved)).filter(|n| *n != 0));
            let mut bytes = vec![0; row.len as usize];
            let b = Body::open(self.chapters.read(&mut self.disk, &row, &mut bytes).unwrap()).unwrap();
            of.1.extend(b.places().map(|p| p.unwrap().number));
        }
        has.values().map(|(used, named)| used.difference(named).count()).sum()
    }
    /// The events of a chapter.
    fn chapter(&mut self, row: &hsde_store::catalogue::Row) -> Vec<Numbered> {
        let mut bytes = vec![0; row.len as usize];
        let b = Body::open(self.chapters.read(&mut self.disk, row, &mut bytes).unwrap()).unwrap();
        let mut block: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
        let mut events = vec![];
        for s in b.segments().map(|s| s.unwrap()) {
            (0..s.blocks()).for_each(|i| events.extend(s.pick(i, Want::ALL, &mut std::iter::empty(), &mut block).unwrap()));
        }
        events
    }
}

/// Who goes, as the table of numbers knows it after its own erasing: a number without a row is one of theirs.
struct Goes<'a>(&'a BTreeSet<u32>, &'a Table);
impl Gone for Goes<'_> {
    fn device(&self, _: u16, device: u32) -> bool {
        self.0.contains(&device)
    }
    fn place(&self, _: u16, number: u32) -> bool {
        self.1.places.place(number).is_none()
    }
}

/// The round for the devices in `erasing`, from its beginning or from wherever the power failed: at most `most` steps. Done when `erasing` is empty. When it
/// is not and there are steps left, the page of the log that is being filled still has them.
fn round(h: &mut Hsde, most: usize) -> usize {
    if h.erasing.is_empty() {
        return 0;
    }
    // the table first, in one pass over the events. Never seal before that: after a power cut the new key is there already, so the round
    // would pass by a chapter that names a device which goes as the one that brought a place
    let go = h.erasing.clone();
    for row in h.chapters.rows().to_vec() {
        for e in h.chapter(&row).iter().filter(|e| !go.contains(&e.saved.event.device)) {
            named::places(&e.saved).into_iter().for_each(|n| h.table.places.keep(n));
        }
    }
    let mut b = [0; PAGE];
    for page in h.log.pages() {
        for (_, e) in h.log.read(&mut h.disk, page, &mut b).unwrap() {
            if let Entry::Event(s) = e {
                named::places(&s).into_iter().filter(|_| !go.contains(&s.event.device)).for_each(|n| h.table.places.keep(n));
            }
        }
    }
    let Table { places, texts, .. } = &mut h.table;
    places.erase(|d| go.contains(&d), |n| drop(texts.remove(&n)));
    if h.log.pages().end - 1 > h.chapters.sealed() {
        seal(h);
    }

    let (mut old, mut new, mut parts) = (vec![0; 1 << 20], vec![0; 1 << 20], vec![0; 1 << 21]);
    let (mut events, mut sort, mut used, mut notes) = (vec![e_none(); 30_000], vec![0; 30_000], vec![0; 60_000], vec![Note::Damaged; 200]);
    let mut columns: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let mut m = Memory { old: &mut old, new: &mut new, parts: &mut parts, events: &mut events, sort: &mut sort, used: &mut used, notes: &mut notes, columns: &mut columns };
    let mut r = Round::begin(&mut h.log, &mut h.disk, &[TENANT]).unwrap();
    for n in 0..most {
        match r.step(&mut h.chapters, &h.log, &mut h.disk, &Goes(&go, &h.table), &mut m).unwrap() {
            Step::More => {}
            Step::Log => {
                if h.log.pages().end > h.chapters.sealed() + 1 {
                    seal(h);
                } else if h.log.clear(&mut h.disk, 5).unwrap() == 0 {
                    return n;
                }
            }
            Step::Done => {
                h.erasing.clear();
                return n;
            }
        }
    }
    most
}
fn e_none() -> Numbered {
    let event = event(&Seen { at: 0, what: What::Connected, device: 0, place: 0, second: 0 }, 1);
    Numbered { number: 0, saved: hsde_store::log::Saved { event, source: 0, tenant: 0, observed: true, received: 0 } }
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
    let mut out = vec![0; 200 + 200 * notes.len() + places.len() + parts.iter().map(|b| b.len() + 8).sum::<usize>()];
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
        s.page(&h.log, &mut h.disk, &mut b, |e| events.push(e), |n| notes.push(n), |n| came.push(n)).unwrap();
    }
    events.retain(|e| !h.erasing.contains(&e.saved.event.device));
    notes.retain(|n| !matches!(n, Note::Apart(m, _) | Note::Many(m, _) if h.erasing.contains(&m.device)));
    let loud = Loud::find(events.iter());
    notes.extend(loud.notes());
    let (apart, main): (Vec<_>, Vec<_>) = events.iter().partition(|e| loud.has(e));
    let (main, companion) = (body(&h.table, &main, &notes, &came, &apart), body(&h.table, &apart, &[], &[], &[]));
    let end = s.end();
    let new: [(Chapter, &[u8]); 2] = [(end, &main), (Chapter { loud: true, ..end }, &companion)];
    h.chapters.add(&mut h.disk, Some(h.now_ms), &new[..1 + usize::from(!apart.is_empty())]).unwrap();
    h.log.hold(h.chapters.sealed());
}

/// Pages of the log.
const RING: u64 = 60;
/// Pages for the chapters, more than they need.
const PLENTY: u64 = 100_000;
/// `room`: pages for the chapters.
fn store(all: &[Seen], room: u64) -> Hsde {
    store_with(all, room, RING, 8192, true)
}
fn store_with(all: &[Seen], room: u64, ring: u64, size: usize, fails: bool) -> Hsde {
    let mut disk = Sealed { under: Disk::default(), keys: Ring { machine: vec![1], tenant: vec![2], next: 2, pages: [0; 2] } };
    let mut log = Log::open(&mut disk, ring).unwrap();
    let chapters = Box::new(Shelved::open(&mut disk, room, Some(0)).unwrap());
    log.hold(0);
    let mut h = Hsde { log, disk, chapters, now_ms: 0, table: Table::new(77, 1, size), mark: 1, erasing: BTreeSet::new(), room, ring };
    let mut intake = Box::new(Intake::<256>::new());
    // what a writer concluded cannot be told apart later unless it is another writer
    let (saw, concluded) = (Writer::new(0, TENANT, true, &[Of::Flow, Of::Name]), Writer::new(1, TENANT, false, &[Of::Name]));
    let (mut seq, mut restarts) = ([0u64; 2], 0);
    // a longer history than the household's begins before it
    let begin = all[0].at.min(BEGIN);
    for (i, s) in all.iter().enumerate() {
        let w = if s.what == What::Joined { &concluded } else { &saw };
        seq[usize::from(w.source)] += 1;
        let now = (s.at - begin) * 1000;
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
            h.log.save(&mut h.disk, &mut intake, now).unwrap();
            h.now_ms = now;
            if h.log.pages().end - h.chapters.sealed() > ring * 2 / 3 {
                seal(&mut h);
            }
            // the power fails now and then, with places and events in the log alone. Not while the scanner runs: its limit of the day begins again then
            if fails && i % 48 == 47 && s.at / DAY != (BEGIN + 10 * DAY) / DAY {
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
    assert!(!fails || restarts > 200);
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
    let go = || -> Result<_, Stop<_>> {
        let mut run = Run::count(source, Right::new(TENANT, &[Of::Flow, Of::Name], &[0, 1]), &which, how, table, &mut [], [3, 4], 100_000)?;
        while !run.older(&h.chapters, &mut h.disk)? {}
        loop {
            if let Some(a) = run.step(&h.log, &mut h.disk, &mut b)? {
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
    let places: BTreeMap<u64, u32> = (1..SCANNED + SCAN).chain(100_000..160_000).map(|p| (of.id(p), p)).collect();
    let device = |slot: u64| (1..=30).find(|d| u64::from(of.slot(*d)) == slot).unwrap();
    let from = |k: Kind, v: u64| if k == Kind::Answered { places[&v] } else { device(v) };
    s.tab.edges().map(|e| ((e.kind as u8, from(e.kind, e.from), places[&e.to], e.port, e.class), now - e.last)).collect()
}

/// Runs the refill into `s`, without the devices that the owner erases.
fn refill(h: &mut Hsde, s: &mut Graph, start: Start, rows: usize) -> (Report, u64) {
    refill_by(h, s, start, rows, NOW_IS, NOW_IS.ms).unwrap()
}
const NOW_IS: Clock = Clock { ms: NOW * 1000, s: START_S + 60 };
/// The same by any clock. `None`: it was refused, and the graph is as it was.
fn refill_by(h: &mut Hsde, s: &mut Graph, start: Start, rows: usize, now: Clock, newest: u64) -> Option<(Report, u64)> {
    let gone = h.erasing.clone();
    let limits = Limits { devices: 30, places: h.table.places.highest(), device_rows: 800, questions: 1000 };
    let mut r = Refill::new(limits, now, newest)?;
    s.run(A2, CMD_RESET, &[], &mut []);
    let (mut table, mut batch, mut above) = (vec![Group::default(); rows], vec![], 0);
    while let Some(q) = r.question() {
        let mut got = ask(h, &q, &mut table, &mut above);
        let rows = got.as_mut().map(|v| &mut v[..]).map_err(|_| TooMany);
        r.answer(rows, |d| (!gone.contains(&d)).then(|| start.slot(d)), |n| h.table.place(n).map(|p| start.id(p)), |e| batch.extend_from_slice(&e));
        // as the kernel sends them: at most 512 at once
        for part in batch.chunks(512 * EV_SIZE) {
            assert_eq!(s.run(A2, CMD_EVENTS, part, &mut []), (ST_OK, 0));
        }
        batch.clear();
    }
    Some((r.report(), above))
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
    let mut g = LIVE.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut g = BACK.lock().unwrap_or_else(|e| e.into_inner());
    let back = &mut *g;
    let (report, above) = refill(&mut h, back, two, 300);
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
    let (other, _) = refill(&mut h, back, two, 2048);
    assert_eq!((calm(&edges(back, two, START_S + 60)) == calm(&before), other.given_up), (true, 0));

    // the owner erases devices, and the power fails after more and more steps of the round
    let used = |but: &BTreeSet<u32>| -> BTreeSet<(bool, u32)> {
        let address = |p| (false, p);
        all.iter().filter(|s| !but.contains(&s.device)).flat_map(|s| match s.what {
            What::Said | What::Joined => vec![(true, s.place), address(s.second)],
            What::Asked => vec![(true, s.place)],
            What::Connected => vec![address(s.place)],
        }).collect()
    };
    let known = |h: &Hsde| -> BTreeSet<(bool, u32)> { h.table.texts.values().map(|(is, t)| (*is == Is::Name, place(*is, t))).collect() };
    let of_others = |e: &Edges, go: &BTreeSet<u32>| calm(e).into_iter().filter(|(k, _)| k.0 != Kind::Answered as u8 && !go.contains(&k.1)).collect::<Edges>();
    let everything = known(&h);
    for go in [BTreeSet::from([3, 5]), BTreeSet::from([SCANNER])] {
        let rest = used(&go);
        let own: BTreeSet<(bool, u32)> = everything.difference(&rest).copied().collect();
        let alone: usize = go.iter().map(|d| everything.difference(&used(&BTreeSet::from([*d]))).count()).sum();
        assert!(own.len() > 20 && (own.len() > alone) == (go.len() > 1), "some places only the two of them used");
        let brought: BTreeSet<u32> = h.table.rows().iter().filter(|r| go.contains(&r.1) && rest.contains(&(r.4 .0 == Is::Name, place(r.4 .0, &r.4 .1)))).map(|r| r.0).collect();
        assert!(!go.contains(&3) || brought.len() > 5, "{} places that they brought and others use", brought.len());
        let raw: Vec<Vec<u8>> = own.iter().map(|(name, p)| text(if *name { Is::Name } else { Is::V6 }, *p)).collect();
        // how many of them somebody finds who has the disk with all its old blocks, and the keys that are left
        let found = |h: &mut Hsde| {
            let Sealed { under, keys } = &mut h.disk;
            let mut there: BTreeSet<Vec<u8>> = BTreeSet::new();
            for (name, page) in under.now.values().chain(under.old.iter().flatten()) {
                let mut p = *page;
                if keys.open(name, &mut p).unwrap() {
                    there.extend((12..=16).flat_map(|n| p.windows(n)).filter(|w| w[0] == b'w' || w[..12] == [0x20; 12]).map(<[u8]>::to_vec));
                }
            }
            raw.iter().filter(|t| there.contains(&t[..])).count()
        };
        // and how many pages of the log, old blocks too, still say that one of them brought a place which others use: number, device and text lie side by side
        let told = |h: &mut Hsde| {
            let Sealed { under, keys } = &mut h.disk;
            let mut pages = 0;
            for (name, page) in under.now.values().chain(under.old.iter().flatten()).filter(|(n, _)| matches!(n, Name::Log(_))) {
                let mut p = *page;
                let u = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
                let says = |w: &[u8]| brought.contains(&u(&w[..4])) && go.contains(&u(&w[4..8])) && (w[8] == b'w' || w[8..20] == [0x20; 12]);
                pages += usize::from(keys.open(name, &mut p).unwrap() && p.windows(20).any(says));
            }
            pages
        };
        assert!(found(&mut h) > own.len() * 9 / 10, "the search finds what is there");
        assert!(brought.is_empty() || told(&mut h) > 0, "this search too");
        let open = h.log.pages().end - 1;
        let in_open = h.log.read(&mut h.disk, open, &mut [0; PAGE]).unwrap().filter(|(_, e)| matches!(e, Entry::Event(s) if go.contains(&s.event.device))).count();
        assert!(!go.contains(&3) || in_open > 0, "the page that is being filled has something of them, and cannot be cleared yet");
        let (mut cut, mut cuts) = (0, 0);
        loop {
            let mut h = h.copy();
            h.erasing = go.clone();
            if cut == 0 {
                // no answer shows them from the moment the owner asked
                refill(&mut h, back, two, 1024);
                assert!(edges(back, two, START_S + 60).keys().all(|k| k.0 == Kind::Answered as u8 || !go.contains(&k.1)));
            }
            let whole = round(&mut h, cut) < cut;
            restart(&mut h); // it knows them again from what was not written anew yet
            // every second time somebody who stays needs places at once that they brought, before the table forgets them again: the names lie under the newer key then
            let (mut intake, w) = (Box::new(Intake::<256>::new()), Writer::new(0, TENANT, true, &[Of::Flow, Of::Name]));
            let theirs: Vec<_> = h.table.rows().into_iter().filter(|r| !own.contains(&(r.4 .0 == Is::Name, place(r.4 .0, &r.4 .1)))).filter(|r| cut % 2 == 1 && brought.contains(&r.0)).take(100).collect();
            let late = Seen { at: NOW + 5 * DAY, what: What::Connected, device: 1, place: 0, second: 443 };
            let saves = h.table.saves;
            for (_, _, _, _, (is, text)) in &theirs {
                h.table.number(&mut intake, &w, *is, place(*is, text), &late, h.now_ms);
            }
            assert!(theirs.is_empty() == (cut % 2 == 0 || brought.is_empty()) && h.table.saves == saves + theirs.len());
            h.log.save(&mut h.disk, &mut intake, h.now_ms).unwrap();
            round(&mut h, usize::MAX);
            // the page that is being filled has something of them and waits for more, or it was that save
            assert_eq!(h.erasing, if theirs.is_empty() { go.clone() } else { BTreeSet::new() }, "cut after {cut}");
            assert!(known(&h).is_disjoint(&own));
            restart(&mut h);
            // others go on, with what they did last, until that page is full
            let last = *all.iter().rfind(|s| s.device == 1 && s.what == What::Connected).unwrap();
            let (mut intake, w) = (Box::new(Intake::<256>::new()), Writer::new(0, TENANT, true, &[Of::Flow]));
            for i in 1..=120 {
                let numbered = Seen { place: h.table.number(&mut intake, &w, Is::V6, last.place, &last, h.now_ms), ..last };
                intake.take(&w, &event(&numbered, i).write(), h.now_ms);
                h.log.save(&mut h.disk, &mut intake, h.now_ms).unwrap();
            }
            assert!(h.erasing.is_empty() || found(&mut h) > 0, "until the round is done the old blocks can be read");
            round(&mut h, usize::MAX);
            assert_eq!((h.erasing.len(), h.disk.keys.machine.len(), h.disk.keys.tenant.len()), (0, 1, 1), "cut after {cut}");
            assert_eq!(found(&mut h), 0, "cut after {cut}: nothing of them can be read, in no block that was ever written");
            assert_eq!(told(&mut h), 0, "cut after {cut}: so many pages still say that one of them brought a place");
            each_name(&mut h, |n| assert!(!go.contains(&n.by), "cut after {cut}: {n:?}"));
            // nothing remembers them now, and they do not come back
            restart(&mut h);
            assert_eq!(known(&h), everything.intersection(&rest).copied().collect(), "and nobody else lost a place");
            assert!(h.table.rows().iter().all(|r| !go.contains(&r.1)));
            if cut == 0 || whole {
                let (report, _) = refill(&mut h, back, two, 1024);
                assert_eq!((report.wrong, report.unknown, report.given_up), (0, 0, 0), "{report:?}");
                let without = edges(back, two, START_S + 60);
                assert!(without.keys().all(|k| k.0 == Kind::Answered as u8 || !go.contains(&k.1)), "a trace of an erased device");
                assert_eq!(of_others(&without, &go), of_others(&before, &go));
            }
            cuts += 1;
            if whole {
                break;
            }
            // each of the first steps, then every seventh: the Conductor's own test cuts at every write
            cut += if cut < 12 { 1 } else { 7 };
        }
        assert!(cuts > 12);
        println!("devices {go:?}: {cuts} cuts in {cut} steps, {} places of their own", own.len());
    }

    // a disk that is too small for the scanner: what lay apart went first, the store says so, and nobody else lost anything
    let mut small = store(&all, pages(&h, false) + pages(&h, true) - 3);
    assert_eq!(pages(&small, false), pages(&h, false));
    assert!(pages(&small, true) < pages(&h, true));
    let of_scanner = |rows: &[Known]| rows.iter().filter(|r| r.1 == SCANNER).count();
    assert!(of_scanner(&small.table.rows()) < of_scanner(&was) - 100, "the places that only the scanner used went with its events");
    let (report, above) = refill(&mut small, back, two, 1024);
    assert_eq!((report.wrong, report.unknown, report.given_up), (0, 0, 0));
    assert!(above > 0, "the store says that something has gone");
    let quiet = |e: &Edges| calm(e).into_iter().filter(|(k, _)| k.0 != Kind::Answered as u8 && k.1 != PORTS).collect::<Edges>();
    assert_eq!(quiet(&edges(back, two, START_S + 60)), quiet(&before));
}

/// Devices with places of their own, and new ones each day that nobody needs again. `events` a day.
fn home(days: u64, devices: u64, events: u64) -> Vec<Seen> {
    let mut r = Rng(5);
    let mut all = vec![];
    for day in 0..days {
        let at = NOW - (days - day) * DAY;
        for _ in 0..events / 2 {
            let device = 1 + r.below(devices) as u32;
            // most go where the device always goes; one in fifty to a place of this day
            let place = if r.below(50) == 0 { 100_000 + day as u32 * 1_000 + r.below(400) as u32 } else { device * 300 + (0..5).map(|_| r.below(300)).min().unwrap() as u32 };
            let at = at + r.below(DAY - 1) + 1;
            all.push(Seen { at, what: What::Connected, device, place, second: 443 });
            // a quarter of the places are names, as in the recorded home
            all.push(match (place % 4, r.below(2)) {
                (0, 0) => Seen { at, what: What::Asked, device, place, second: 0 },
                (0, _) => Seen { at, what: What::Joined, device, place, second: place },
                _ => Seen { at, what: What::Connected, device, place, second: 80 },
            });
        }
    }
    all.sort_by_key(|s| s.at);
    all
}

/// A home that brings more places than its table can hold: the newest replace the oldest, and the last 7 days are whole after a start and after an erase.
/// ADR 0101 D6: nothing is lost and nothing is told wrong because of a date that was not right. The store has the events of 12 days.
#[test]
fn a_wrong_clock_neither_empties_the_graph_for_good_nor_brings_old_events_as_new() {
    let all = household();
    let mut h = store(&all, PLENTY);
    restart(&mut h);
    let mut g = BACK.lock().unwrap_or_else(|e| e.into_inner());
    let (back, two, newest) = (&mut *g, Start(2), all.last().unwrap().at * 1000);
    refill(&mut h, back, two, 300);
    let right = edges(back, two, NOW_IS.s);
    let back_by = |days: u64| Clock { ms: NOW_IS.ms - days * DAY * 1000, ..NOW_IS };

    // five days behind: without the time of the newest event, what the home did a week before last comes back as this week's
    assert!(refill_by(&mut h, back, two, 300, back_by(5), 0).is_some());
    let wrong = edges(back, two, NOW_IS.s);
    let invented = wrong.iter().filter(|(k, age)| right.get(k).is_none_or(|a| a.abs_diff(**age) > 3600)).count();
    assert!(invented > 500, "{invented}");
    // with it, such a clock is refused, and the graph stays as it was
    refill(&mut h, back, two, 300);
    assert!([1, 5, 11].iter().all(|&d| refill_by(&mut h, back, two, 300, back_by(d), newest).is_none()));
    assert!(edges(back, two, NOW_IS.s) == right);

    // years ahead, if anybody believed it: nothing is old enough to be shown, and nothing says that a store is at fault
    let ahead = Clock { ms: NOW_IS.ms + 700 * DAY * 1000, ..NOW_IS };
    let (report, _) = refill_by(&mut h, back, two, 300, ahead, newest).unwrap();
    assert_eq!((report.rows, report.wrong, edges(back, two, ahead.s).len()), (0, 0, 0));
    // an hour later the clock is put right. That is seen, and the second refill has everything, an hour older
    let later = Clock { ms: NOW_IS.ms + 3_600_000, s: NOW_IS.s + 3600 };
    assert!(ahead.moved(later) && !NOW_IS.moved(later) && !ahead.moved(Clock { ms: ahead.ms + 3_600_000, s: ahead.s + 3600 }));
    refill_by(&mut h, back, two, 300, later, newest).unwrap();
    let again = edges(back, two, later.s);
    let missing = right.iter().filter(|(k, age)| **age + 3600 < WINDOW_S && again.get(k) != Some(&(**age + 3600))).count();
    assert_eq!(missing, 0, "of {}", right.len());
}

#[test]
fn a_table_that_is_full_loses_nothing_of_the_last_days() {
    const SMALL: usize = 4_500;
    let mut all = home(40, 12, 6_000);
    // in the last seconds old places come back: some still have a row, but only an old chapter has their name
    let back: BTreeMap<u32, u32> = all.iter().filter(|s| s.place >= 100_000 && s.place % 3 == 0 && s.at + 9 * DAY < NOW).map(|s| (s.place, s.device)).collect();
    assert!(back.len() > 300);
    all.extend(back.iter().map(|(place, device)| Seen { at: NOW - 5, what: What::Connected, device: *device, place: *place, second: 443 }));
    let (mut small, mut large) = (store_with(&all, PLENTY, 200, SMALL, false), store_with(&all, PLENTY, 200, 131_072, false));
    assert!(small.table.places.len() == SMALL && large.table.places.len() > SMALL * 5 / 4, "{} places", large.table.places.len());
    let mut g = BACK.lock().unwrap_or_else(|e| e.into_inner());
    let two = Start(2);
    let mut refilled = |h: &mut Hsde| {
        restart(h);
        h.all_named();
        let (report, _) = refill(h, &mut g, two, 4096);
        // while the round waits for the last page, that still has the device which goes
        assert!((report.wrong, report.given_up) == (0, 0) && (report.unknown == 0 || !h.erasing.is_empty()), "{report:?}");
        // with the graph's own limits reached, an erase would make room and the others would gain edges
        assert_eq!(g.tab.c.cap_drop + g.tab.c.node_quota_drop + g.tab.c.edge_quota_drop + g.tab.c.evictions, 0);
        edges(&g, two, START_S + 60)
    };
    let whole = refilled(&mut large);
    assert!(whole.len() > 3_000);
    assert_eq!(refilled(&mut small), whole);
    for h in [&mut small, &mut large] {
        h.erasing = BTreeSet::from([3]);
        round(h, 10);
        restart(h);
        round(h, usize::MAX);
    }
    let (few, many) = (refilled(&mut small), refilled(&mut large));
    let of_others = |e: &Edges| e.iter().filter(|(k, _)| k.0 != Kind::Answered as u8 && k.1 != 3).map(|(k, v)| (*k, *v)).collect::<Edges>();
    assert!(of_others(&few) == of_others(&whole) && few == many);
    assert!(few.keys().all(|k| k.0 == Kind::Answered as u8 || k.1 != 3));
}

/// The rule for whoever seals: before the oldest event of the log is [`placenum::FRESH`] days old. A row that is not used for so long can go, and the
/// chapter that is made later has no name for it. The table here is about as small as it can be without a place that gets no number.
#[test]
fn a_log_that_is_sealed_too_late_has_lost_names() {
    let all = home(80, 12, 6_000);
    let mut of = |ring: u64| {
        let mut h = store_with(&all, PLENTY, ring, 3_600, false);
        assert_eq!(h.table.places.len(), 3_600, "a full table");
        let rows = h.chapters.rows().to_vec();
        // a chapter is made at once after its last event, so this is how old its first one was then
        let days = |e: Vec<Numbered>| {
            let at = || e.iter().map(|e| e.saved.event.occurred);
            (at().max().unwrap() - at().min().unwrap()) as f64 / (DAY * 1000) as f64
        };
        let oldest = rows.iter().map(|r| days(h.chapter(r))).fold(0.0, f64::max);
        println!("a log of {ring} pages, sealed when its oldest event was {oldest:.1} days old at most: {} without a name", h.unnamed());
        (oldest, h.unnamed())
    };
    let [(early, none), (late, some)] = [1_200, 2_400].map(&mut of);
    assert!(early < f64::from(placenum::FRESH) && none == 0);
    assert!(late > f64::from(placenum::FRESH) && some > 500);
}

/// Every name that the store has, from the chapters and from the log.
fn each_name(h: &mut Hsde, mut each: impl FnMut(&Named)) {
    let mut memory = vec![0; h.chapters.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    let mut names = Names::new(TENANT);
    while !names.step(&h.chapters, &mut h.disk, &mut memory, |_, n| each(&n)).unwrap() {}
    let (mut join, mut b) = (Join::default(), [0; PAGE]);
    for page in h.log.pages() {
        for (_, e) in h.log.read(&mut h.disk, page, &mut b).unwrap() {
            if let Entry::Named(p) = e {
                join.add(&p).iter().for_each(|(_, n)| each(n));
            }
        }
    }
}
/// Every number that each place has had (`true`: a name), as the store has them: from the names in the chapters, and those in the log.
fn numbers(h: &mut Hsde) -> BTreeMap<(bool, u32), Vec<u32>> {
    let mut of: BTreeMap<(bool, u32), Vec<u32>> = BTreeMap::new();
    each_name(h, |n| of.entry((n.what == Is::Name, place(n.what, n.bytes))).or_default().push(n.number));
    of
}

/// Per device: how often it tried to reach the address, or asked for the name, and when first and last. Over all that is kept.
type Who = BTreeMap<u32, (u64, u64, u64)>;
fn who(h: &mut Hsde, kind: Of, table: &[(u32, u32)]) -> Who {
    let gone: Vec<u32> = h.erasing.iter().copied().collect();
    let test = |field, is| Test { field, low: is, high: is, not: false };
    let tests = [test(Field::Joined(0), 1), test(Field::Observed, 1)];
    let which = Which { from: 0, to: u64::MAX, kinds: &[kind], tests: &tests };
    let how = Count { by: [Some(Field::Device), None, None], sum: None, distinct: None, order: Order::Key };
    let mut block: Box<Columns> = vec![[0; BLOCK]; COLUMNS].into_boxed_slice().try_into().unwrap();
    let mut bytes = vec![0; h.chapters.rows().iter().map(|r| r.len as usize).max().unwrap_or(0)];
    let labels = [Labels { field: Field::Body(0), rows: table }];
    let source = Source::new(&h.log, &h.chapters, &mut bytes, &mut block).with(&labels);
    let (mut groups, mut b) = (vec![Group::default(); 64], [0; PAGE]);
    let right = Right::new(TENANT, &[Of::Flow, Of::Name], &[0, 1]).without(&gone);
    let mut run = Run::count::<Infallible>(source, right, &which, how, &mut groups, &mut [], [3, 4], 100_000).unwrap();
    while !run.older(&h.chapters, &mut h.disk).unwrap() {}
    let a = loop {
        if let Some(a) = run.step(&h.log, &mut h.disk, &mut b).unwrap() {
            break a;
        }
    };
    assert_eq!((a.lost, a.lost_undated, a.damaged, a.undated), (0, 0, 0, 0));
    groups[..a.rows].iter().map(|g| (g.key[0] as u32, (g.count, g.first / 1000, g.last / 1000))).collect()
}

/// "Who ever tried to reach this address, or asked for this name?" The reason to keep a year of events is to look back like this after an incident.
/// The table of numbers holds the last weeks only, so a place that comes back has several numbers, and the newest one alone gives a part of the answer.
#[test]
fn who_ever_tried_to_reach_this() {
    let mut all = home(40, 12, 6_000);
    // each of these is used by several devices, and comes back after ten days and more of silence
    for i in 0..30u32 {
        for (visit, day) in [39u64, 27, 14, 0].into_iter().enumerate() {
            let at = NOW - day * DAY - 600 - u64::from(i);
            for device in [1 + (i + visit as u32) % 12, 3] {
                all.push(Seen { at, what: What::Connected, device, place: 200_000 + i, second: 443 });
                all.push(Seen { at, what: What::Asked, device, place: 200_000 + i, second: 0 });
            }
        }
    }
    all.sort_by_key(|s| s.at);
    let truth = |what: What, place: u32, but: &[u32]| {
        let mut w = Who::new();
        for s in all.iter().filter(|s| s.what == what && s.place == place && !but.contains(&s.device)) {
            let e = w.entry(s.device).or_insert((0, s.at, s.at));
            *e = (e.0 + 1, e.1.min(s.at), e.2.max(s.at));
        }
        w
    };
    let mut h = store_with(&all, PLENTY, 200, 3_600, false);
    let check = |h: &mut Hsde, but: &[u32]| {
        let (mut several, mut part) = (0, 0);
        for ((name, p), had) in numbers(h).into_iter().filter(|((_, p), _)| *p >= 200_000 || p % 97 == 0) {
            let (kind, what) = if name { (Of::Name, What::Asked) } else { (Of::Flow, What::Connected) };
            let mut room = [(0, 0); Numbers::ROOM];
            let mut n = Numbers::new(&mut room);
            had.iter().for_each(|x| n.add(*x));
            let rows = n.rows().unwrap();
            let want = truth(what, p, but);
            assert_eq!(who(h, kind, rows), want, "place {p}");
            if rows.len() > 1 {
                several += 1;
                part += usize::from(who(h, kind, &rows[rows.len() - 1..]) != want);
            }
        }
        (several, part)
    };
    let (several, part) = check(&mut h, &[]);
    println!("{several} places with several numbers; for {part} of them the newest number alone gives a part of the answer");
    assert!(several >= 60 && part == several);
    // from the moment the owner asks, and when the round is done, the device is in no answer, and the others are whole
    h.erasing = BTreeSet::from([3]);
    check(&mut h, &[3]);
    round(&mut h, 10);
    restart(&mut h);
    check(&mut h, &[3]);
    round(&mut h, usize::MAX);
    check(&mut h, &[3]);
}

/// How many pages a start, the refill, and an erase read and write, in a home as large as the recorded one (30 devices, 33,900 events a day, about 330 new places a day). Run by hand:
/// `cargo test --release -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_a_start_and_an_erase_cost() {
    let all = home(56, 30, 33_900);
    let t = std::time::Instant::now();
    let mut h = store_with(&all, PLENTY, 500, 131_072, false);
    let named: usize = h.chapters.rows().to_vec().iter().map(|r| h.chapter(r).iter().flat_map(|e| named::places(&e.saved)).collect::<BTreeSet<_>>().len()).sum();
    println!("{} places in a chapter", named / h.chapters.rows().len());
    println!("{} events, {} chapters, {} pages, {} places; made in {:?}", all.len(), h.chapters.rows().len(), h.chapters.pages(), h.table.places.len(), t.elapsed());
    let say = |what: &str, h: &mut Hsde, go: &mut dyn FnMut(&mut Hsde)| {
        h.disk.keys.pages = [0; 2];
        let t = std::time::Instant::now();
        go(h);
        let [o, s] = h.disk.keys.pages;
        println!("{what}: {o} pages opened, {s} sealed; the cipher alone on a CM5 {:.2} s; here {:?}", (o as f64 * 19.4 + s as f64 * 44.5) / 1e6, t.elapsed());
    };
    say("the table after a start", &mut h, &mut restart);
    let mut g = BACK.lock().unwrap_or_else(|e| e.into_inner());
    say("the refill", &mut h, &mut |h| {
        let (report, _) = refill(h, &mut g, Start(2), 4096);
        println!("{report:?}");
    });
    h.erasing = BTreeSet::from([3]);
    say("a round for one device", &mut h, &mut |h| {
        round(h, usize::MAX);
    });
}
