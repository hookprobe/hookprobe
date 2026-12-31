// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! For the tests that take people out: a disk that keeps every page ever written, keys with a real cipher, and a power that goes at any write.
#![allow(dead_code)]
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hsde_store::catalogue::*;
use hsde_store::chapter::*;
use hsde_store::intake::*;
use hsde_store::log::*;
use hsde_store::pack::BLOCK;
use hsde_store::round::*;
use hsde_store::seal::*;
use hsde_store::segment::{Numbered, Want, COLUMNS};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

#[derive(Clone)]
pub struct Rng(pub u64);
impl Rng {
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// Counts what can be cut off, and cuts.
#[derive(Clone, Default)]
pub struct Power {
    pub done: Rc<Cell<usize>>,
    /// After so many the power goes; whether the last one still happened.
    pub cut: Rc<Cell<Option<(usize, bool)>>>,
}
impl Power {
    /// Does it happen, and does the caller hear of it?
    pub fn now(&self) -> (bool, bool) {
        self.done.set(self.done.get() + 1);
        match self.cut.get() {
            Some((0, last)) => {
                self.cut.set(Some((0, false)));
                (last, false)
            }
            Some((n, last)) => {
                self.cut.set(Some((n - 1, last)));
                (true, true)
            }
            None => (true, true),
        }
    }
}

pub type Slot = (bool, u64, u64);
/// What was committed, what is put since, and every page ever put: old blocks stay on a disk.
#[derive(Default)]
pub struct Disk {
    pub lasts: BTreeMap<Slot, Page>,
    pub now: BTreeMap<Slot, Page>,
    pub ever: Vec<(Name, Page)>,
    /// Keep no page that was written over: for long lives.
    pub short: bool,
    pub power: Power,
}
impl Disk {
    fn write(&mut self, slot: Slot, name: Name, page: &Page) -> Result<(), ()> {
        let (does, says) = self.power.now();
        if does {
            self.now.insert(slot, *page);
            if !self.short {
                self.ever.push((name, *page));
            }
        }
        says.then_some(()).ok_or(())
    }
    fn last(&mut self) -> Result<(), ()> {
        let (does, says) = self.power.now();
        if does {
            self.lasts = self.now.clone();
        }
        says.then_some(()).ok_or(())
    }
}
pub fn chapter_or_list(thing: u64, page: u64, tenant: Option<u16>) -> Name {
    tenant.map_or(Name::List { thing, page }, |tenant| Name::Chapter { tenant, thing, page })
}
impl Shelf for Disk {
    type Error = ();
    fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
        Ok(self.now.get(&(true, thing, page)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, thing: u64, page: u64, tenant: Option<u16>, from: &Page) -> Result<(), ()> {
        self.write((true, thing, page), chapter_or_list(thing, page, tenant), from)
    }
    fn remove(&mut self, thing: u64) -> Result<(), ()> {
        self.now.retain(|k, _| (k.0, k.1) != (true, thing));
        Ok(())
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, ()> {
        Ok(self.now.range((true, thing + 1, 0)..).next().map(|(k, _)| k.1))
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.last()
    }
}
impl Store for Disk {
    type Error = ();
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
        Ok(self.now.get(&(false, key, 0)).map(|p| *out = *p).is_some().into())
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
        self.write((false, key, 0), Name::Log(key), page)
    }
    fn commit(&mut self) -> Result<(), ()> {
        self.last()
    }
}

/// The generations of each key: the last is the newer one. The number of a key is never given twice.
#[derive(Default)]
pub struct Ring {
    pub has: HashMap<Of, Vec<u8>>,
    pub next: u8,
    pub nonce: u64,
    pub power: Power,
}
pub fn of(name: &Name) -> Of {
    if let Name::Chapter { tenant, .. } = name { Of::Tenant(*tenant) } else { Of::Machine }
}
impl Ring {
    pub fn gens(&mut self, of: Of) -> &mut Vec<u8> {
        let next = &mut self.next;
        self.has.entry(of).or_insert_with(|| {
            *next += 1;
            vec![*next]
        })
    }
}
pub fn covered(name: &Name, number: &[u8]) -> Vec<u8> {
    [&name.bytes()[..], number].concat()
}
impl Seal for Ring {
    type Error = ();
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), ()> {
        let n = *self.gens(of(name)).last().unwrap();
        self.nonce += 1;
        let (data, tail) = page.split_at_mut(DATA);
        tail[..8].copy_from_slice(&self.nonce.to_le_bytes());
        tail[40] = n;
        let nonce = *XNonce::from_slice(&tail[..24]);
        let tag = XChaCha20Poly1305::new(&[n; 32].into()).encrypt_in_place_detached(&nonce, &covered(name, &tail[40..]), data).unwrap();
        tail[24..40].copy_from_slice(&tag);
        Ok(())
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, ()> {
        let (data, tail) = page.split_at_mut(DATA);
        if !self.gens(of(name)).contains(&tail[40]) {
            return Ok(false);
        }
        Ok(XChaCha20Poly1305::new(&[tail[40]; 32].into()).decrypt_in_place_detached(XNonce::from_slice(&tail[..24]), &covered(name, &tail[40..]), data, Tag::from_slice(&tail[24..40])).is_ok())
    }
}
impl Keys for Ring {
    fn two(&mut self, of: Of) -> Result<bool, ()> {
        Ok(self.gens(of).len() == 2)
    }
    fn begin(&mut self, of: Of) -> Result<(), ()> {
        let (does, says) = self.power.now();
        if does {
            assert_eq!(self.gens(of).len(), 1, "{of:?}");
            self.next += 1;
            let n = self.next;
            self.gens(of).push(n);
        }
        says.then_some(()).ok_or(())
    }
    fn end(&mut self, of: Of) -> Result<(), ()> {
        let (does, says) = self.power.now();
        if does {
            assert_eq!(self.gens(of).len(), 2, "{of:?}");
            self.gens(of).remove(0);
        }
        says.then_some(()).ok_or(())
    }
    fn old(&self, name: &Name, page: &Page) -> bool {
        self.has.get(&of(name)).is_some_and(|g| g.len() == 2 && g[0] == page[DATA + 40])
    }
}

pub fn inside(b: &Body) -> Vec<Numbered> {
    let mut m = Box::new([[0; BLOCK]; COLUMNS]);
    let mut all = vec![];
    for s in b.segments() {
        let s = s.unwrap();
        (0..s.blocks()).for_each(|i| all.extend(s.pick(i, Want::ALL, &mut std::iter::empty(), &mut m).unwrap()));
    }
    all
}
/// Memory for a round.
pub struct Room {
    pub bytes: [Vec<u8>; 3],
    pub events: Vec<Numbered>,
    pub sort: Vec<u32>,
    pub used: Vec<u64>,
    pub notes: Vec<Note>,
    pub columns: Box<[[u32; BLOCK]; COLUMNS]>,
}
pub fn nothing() -> Numbered {
    let event = Event { kind: Kind::Flow, schema: 1, clock: Clock::Unknown, start: 0, seq: 0, occurred: 0, device: 0, body: [0; BODY] };
    Numbered { number: 0, saved: Saved { event, source: 0, tenant: 0, observed: true, received: 0 } }
}
impl Room {
    pub fn new() -> Room {
        Room { bytes: [(); 3].map(|()| vec![0xee; 400_000]), events: vec![nothing(); 9_000], sort: vec![7; 9_000], used: vec![7; 18_000], notes: vec![Note::Damaged; 500], columns: Box::new([[0; BLOCK]; COLUMNS]) }
    }
    pub fn memory(&mut self) -> Memory<'_> {
        let [old, new, parts] = &mut self.bytes;
        Memory { old, new, parts, events: &mut self.events, sort: &mut self.sort, used: &mut self.used, notes: &mut self.notes, columns: &mut self.columns }
    }
}


pub type C = Catalogue<40>;
pub type On = Sealed<Disk, Ring>;
/// (tenant, device) that go. Places from 100 on are one device's own: device * 100 and more.
#[derive(Clone, Default)]
pub struct Goes(pub BTreeSet<(u16, u32)>);
impl Gone for Goes {
    fn device(&self, tenant: u16, device: u32) -> bool {
        self.0.contains(&(tenant, device))
    }
    fn place(&self, tenant: u16, number: u32) -> bool {
        self.0.contains(&(tenant, number / 100))
    }
    fn any(&self, tenant: u16) -> bool {
        self.0.iter().any(|g| g.0 == tenant)
    }
}
pub fn text(number: u32) -> String {
    format!("place-{number}.example")
}

/// Every page that was ever written, opened with the keys that are left: how many events and names of those who go are in it, and of others.
pub fn on_the_disk(d: &mut On, gone: &Goes) -> (usize, usize) {
    let (mut theirs, mut others) = (0, 0);
    let mut chapters: BTreeMap<(u16, u64), BTreeMap<u64, Page>> = BTreeMap::new();
    for (name, page) in &d.under.ever {
        let mut page = *page;
        if !d.keys.open(name, &mut page).unwrap() {
            continue;
        }
        // no place of a device that goes, wherever it stands
        for (t, by) in &gone.0 {
            for n in 0..9 {
                let text = text(by * 100 + n);
                let there = page.windows(text.len()).any(|w| w == text.as_bytes());
                theirs += usize::from(there && matches!(name, Name::Chapter { tenant, .. } if tenant == t));
            }
        }
        match name {
            Name::Chapter { tenant, thing, page: at } => drop(chapters.entry((*tenant, *thing)).or_default().insert(*at, page)),
            _ => {}
        }
    }
    for ((tenant, _), pages) in chapters {
        let bytes: Vec<u8> = pages.values().flat_map(|p| p[..DATA].to_vec()).collect();
        // the length is not in the bytes: the parts say it
        let parts = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let len = 16 + parts * 8 + (0..parts).map(|i| u32::from_le_bytes(bytes[20 + 8 * i..24 + 8 * i].try_into().unwrap()) as usize).sum::<usize>();
        let Some(bytes) = bytes.get(..len) else { continue };
        let Ok(b) = Body::open(bytes) else { continue };
        for e in inside(&b) {
            *(if gone.device(tenant, e.saved.event.device) { &mut theirs } else { &mut others }) += 1;
        }
        theirs += b.notes().filter(|n| matches!(n.unwrap(), Note::Many(m, _) | Note::Apart(m, _) if gone.device(tenant, m.device))).count();
        theirs += b.places().filter(|p| gone.device(tenant, p.unwrap().by) || gone.place(tenant, p.unwrap().number)).count();
    }
    (theirs, others)
}
/// The same for the log's pages, read by a log that is put together from each of them.
pub fn in_old_logs(d: &mut On, gone: &Goes, ring: u64) -> usize {
    let mut theirs = 0;
    let pages: Vec<(Name, Page)> = d.under.ever.iter().filter(|(n, _)| matches!(n, Name::Log(1..))).cloned().collect();
    for (name, mut page) in pages {
        if !d.keys.open(&name, &mut page).unwrap() || page[20] == 0 {
            continue;
        }
        page[DATA..].fill(0);
        // a log of this page alone
        let number = u64::from_le_bytes(page[..8].try_into().unwrap());
        let fill = u16::from_le_bytes([page[20], page[21]]);
        let next = u64::from_le_bytes(page[8..16].try_into().unwrap()) + u64::from(fill);
        let mut head = [0; PAGE];
        head[..8].copy_from_slice(b"HSDELOG1");
        for (at, v) in [(8, ring), (16, number), (24, number), (32, next)] {
            head[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        head[40] = 1;
        head[44..46].copy_from_slice(&fill.to_le_bytes());
        let mut one = Disk::default();
        let Name::Log(key) = name else { unreachable!() };
        one.now.extend([((false, 0, 0), head), ((false, key, 0), page)]);
        let log = Log::open(&mut one, ring).unwrap();
        for (_, e) in log.read(&mut one, number, &mut [0; PAGE]).unwrap() {
            theirs += usize::from(match e {
                Entry::Event(s) => gone.device(s.tenant, s.event.device),
                Entry::Named(p) => gone.device(p.tenant, p.by) || gone.place(p.tenant, p.number),
                Entry::Many(m) => gone.device(m.tenant, m.device),
                _ => false,
            });
        }
    }
    theirs
}
