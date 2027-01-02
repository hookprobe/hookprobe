// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Lasting numbers for the addresses and names in stored events (ADR 0089 A6.3). The rules only: no disk, no clock, no heap.
//!
//! An event has room for a 32-bit number, not for an IPv6 address or a name. This table gives the number and finds the place for it
//! again. The caller owns the memory, saves the rows, and keeps the text of a name beside the number.
//!
//! - **0 is "unknown", not a place.** Two events with 0 may be of two places: never join them, never count them as one.
//! - **No number is given twice,** also after its row has gone or the power has failed. [`Places::number`] gives only numbers below the
//!   mark that the caller has on its disk ([`Places::reserve`]). After a restart it goes on at that mark, and some numbers are left out.
//! - **One device cannot fill the table.** It brings so many new places a day, and holds at most its share of the table. A place counts
//!   for the device that brought it, also when others use it: otherwise two devices together would have no limit.
//! - **The newest replaces the oldest.** When the table is full, or a device has its share, a new place takes the row of the one that was not used for the longest time,
//!   if that is more than [`FRESH`] days. Its events stay and still have their name in their chapter. When it is used again it gets a new number.
//! - **A row goes when its last event has gone** ([`Places::expire`]) and when the owner erases the device that alone used it ([`Places::erase`]).
//! - **The table is personal data** as the events are: who went where. Same time limits, same erasing, not in a storage snapshot.
//!
//! **What the caller has to do.** Save a row that is marked `save` together with the event it was given for, or before it; if there is no room for it,
//! say so ([`Places::refused`]) and write 0. Give a number at the first connection, not at the DNS answer. For a name, `key` is a keyed hash of
//! 128 bits of its text; the hash key may be another one after each start, when the text is saved.
//!
//! **Every `day` comes from [`Days`],** never from the clock alone.
//!
//! **After a restart:** [`Places::restore`] for all that was saved, the newest first (the log, then the chapters backwards), and then [`Places::used`] for each event that is not in a
//! chapter yet. The day of the last use is not saved: the latest day of the chapter that has the place is never too early.

/// The day for [`Places`], from a time that somebody has confirmed and the time since the start. **Never give it a day from the clock alone:** a clock
/// that is set from outside can be wrong. With a day years ahead every row looks old, so a full table
/// gives up what was used today; and what is used on that day is never old again.
///
/// Until [`Days::confirm`] it goes on from the last time that the store believed. That is too early when the device was switched off, never too late: a place
/// seems younger than it is, and keeps its row.
#[derive(Clone, Copy, Debug)]
pub struct Days {
    /// Seconds since 1970, and seconds since the start at that moment.
    wall: u64,
    up: u64,
}
impl Days {
    const fn day(wall: u64) -> u32 {
        let d = wall / 86_400;
        if d > u32::MAX as u64 { u32::MAX } else { d as u32 }
    }
    /// After a start. `believed`: the time of the store's last sealing, **not that of its newest event**, which may have been written under a forged
    /// clock. 0 for a new store.
    pub const fn new(believed: u64, up: u64) -> Self {
        Days { wall: believed, up }
    }
    /// A second source, or the owner, says what time it was when the device had run for `up` seconds.
    pub fn confirm(&mut self, wall: u64, up: u64) {
        *self = Days { wall, up };
    }
    pub fn today(&self, up: u64) -> u32 {
        Self::day(self.wall.saturating_add(up.saturating_sub(self.up)))
    }
    /// The day of a stored event or chapter, for [`Places::used`] and [`Places::restore`]. None lies after today.
    pub fn of(&self, wall: u64, up: u64) -> u32 {
        Self::day(wall).min(self.today(up))
    }
}

/// An address or a name in 16 bytes. IPv4 as `::ffff:a.b.c.d`.
pub type Key = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Address = 0,
    Name = 1,
}

/// A place that was used in the last so many days keeps its row: the graph is filled again from 7 days (ADR 0089 A6.2).
pub const FRESH: u32 = 8;

/// A place that comes back after more than so many days is saved again. Otherwise only an old chapter has its name, and a full table that is filled
/// after a restart, the newest first, would leave it out although a new event has its number.
pub const AGAIN: u32 = FRESH / 2;

/// The numbers that one place has had, for a question over the whole year ("who ever tried to reach this address?"): a place that comes back after
/// its row went has a new one. Give it every number that the store keeps with this place's text, from the chapters and the log, in any order.
/// [`Numbers::rows`] is then a small table for the question, all with the label 1.
///
/// A new number needs more than [`FRESH`] days of silence, so a year has about 40 at most. Take room for [`Numbers::ROOM`].
#[derive(Debug)]
pub struct Numbers<'a> {
    rows: &'a mut [(u32, u32)],
    len: usize,
    whole: bool,
}
impl<'a> Numbers<'a> {
    pub const ROOM: usize = 64;
    pub fn new(rows: &'a mut [(u32, u32)]) -> Self {
        Numbers { rows, len: 0, whole: true }
    }
    /// 0 stands for no place and is passed by.
    pub fn add(&mut self, number: u32) {
        let Err(i) = self.rows[..self.len].binary_search_by_key(&number, |r| r.0) else { return };
        if number == 0 {
            return;
        }
        if self.len == self.rows.len() {
            self.whole = false;
            return;
        }
        self.rows.copy_within(i..self.len, i + 1);
        self.rows[i] = (number, 1);
        self.len += 1;
    }
    /// In ascending order, each once. `None` when there was no room for all: a part would look like the whole answer.
    pub fn rows(&self) -> Option<&[(u32, u32)]> {
        self.whole.then_some(&self.rows[..self.len])
    }
}

/// Not a device: the one that brought the place was erased, and others still use it.
const NOBODY: u32 = u32::MAX;

/// One place. This is what the caller saves. `number` 0: a free row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: Key,
    pub number: u32,
    /// The device that brought it. 0: a device that nobody could tell apart.
    pub by: u32,
    /// The day of the last use, in days since 1970. In a free row the next free one.
    pub last: u32,
    pub kind: Kind,
    /// Another device used it too, at some time.
    pub shared: bool,
    /// Not saved yet as it is now.
    pub save: bool,
    /// Somebody who stays uses it: see [`Places::keep`].
    pub kept: bool,
}

impl Row {
    pub const FREE: Row = Row { key: [0; 16], number: 0, by: 0, last: 0, kind: Kind::Address, shared: false, save: false, kept: false };
}

/// What one device has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Device {
    device: u32,
    used: bool,
    held: u32,
    day: u32,
    new: [u32; 2],
    /// None of its places was used last before this day.
    oldest: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// New addresses and new names of one device in a day. Measured: 1,024 and 512 cut nothing of a normal home.
    pub day: [u32; 2],
    /// Rows of one device.
    pub share: u32,
}

/// Why a place has no number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// The device brought its new places of this day.
    Day = 0,
    /// The device has its share of the table, all used in the last days.
    Share = 1,
    /// The table is full with places that were used in the last days, or has no room for one more device.
    Full = 2,
    /// No number is reserved: the caller has to save a higher mark first.
    Reserve = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Given {
    /// `save`: the row is new, another device uses it for the first time, or it comes back after [`AGAIN`] days. It has to be on the disk with the event.
    /// `instead`: the number whose row it took, to delete the text of a name; or 0.
    Number { number: u32, save: bool, instead: u32 },
    /// Write 0 into the event.
    Unknown(Why),
}

/// The memory does not fit together: see [`Places::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadMemory;

pub struct Places<'a> {
    rows: &'a mut [Row],
    /// Row + 1 for a key and for a number; 0 is empty.
    by_key: &'a mut [u32],
    by_number: &'a mut [u32],
    devices: &'a mut [Device],
    limits: Limits,
    seed: u64,
    free: u32,
    len: u32,
    next: u32,
    mark: u32,
    /// No place was used last before this day.
    oldest: u32,
    /// Where the last search for an old row ended.
    hand: u32,
    unknown: [u64; 4],
}

fn mix(mut x: u64) -> u64 {
    x = (x ^ x >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ x >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ x >> 31
}

/// Puts `row` into the index at the first empty place from `at` on. There always is one: an index is at least twice as long as `rows`.
fn put(index: &mut [u32], at: u64, row: u32) {
    let mask = index.len() - 1;
    let mut i = at as usize & mask;
    while index[i] != 0 {
        i = (i + 1) & mask;
    }
    index[i] = row + 1;
}

/// Takes `row` out and closes the gap. `home` says where a row wants to be.
fn unput(index: &mut [u32], at: u64, row: u32, home: impl Fn(u32) -> u64) {
    let mask = index.len() - 1;
    let mut gap = at as usize & mask;
    while index[gap] != row + 1 {
        if index[gap] == 0 {
            return;
        }
        gap = (gap + 1) & mask;
    }
    let mut i = gap;
    loop {
        i = (i + 1) & mask;
        if index[i] == 0 {
            break;
        }
        let want = home(index[i] - 1) as usize & mask;
        // it may move into the gap unless its own place lies behind the gap
        if (i.wrapping_sub(want) & mask) >= (i.wrapping_sub(gap) & mask) {
            index[gap] = index[i];
            gap = i;
        }
    }
    index[gap] = 0;
}

impl<'a> Places<'a> {
    /// An empty table. Each index is a power of two and at least twice as long as `rows`. `seed` is random and secret, or a device can choose addresses
    /// that make the table slow. `mark`: every number below it may have been given before; 1 for a new store.
    pub fn new(rows: &'a mut [Row], by_key: &'a mut [u32], by_number: &'a mut [u32], devices: &'a mut [Device], limits: Limits, seed: u64, mark: u32) -> Result<Self, BadMemory> {
        let fits = |i: &[u32]| i.len().is_power_of_two() && i.len() / 2 >= rows.len();
        if rows.is_empty() || rows.len() >= u32::MAX as usize || !fits(by_key) || !fits(by_number) || devices.is_empty() || mark == 0 {
            return Err(BadMemory);
        }
        for (i, r) in rows.iter_mut().enumerate() {
            *r = Row { last: i as u32 + 1, ..Row::FREE };
        }
        by_key.fill(0);
        by_number.fill(0);
        devices.fill(Device::default());
        Ok(Places { rows, by_key, by_number, devices, limits, seed, free: 0, len: 0, next: mark, mark, oldest: 0, hand: 0, unknown: [0; 4] })
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Events that got 0, by [`Why`]. Known places are never among them.
    pub fn unknown(&self) -> [u64; 4] {
        self.unknown
    }
    /// The highest number that may have been given. The bound for a question over all places.
    pub fn highest(&self) -> u32 {
        self.next - 1
    }

    /// The mark to save when fewer than `left` numbers remain: `many` further on. Then call [`Places::reserved`].
    pub fn reserve(&self, left: u32, many: u32) -> Option<u32> {
        let to = self.next.saturating_add(many);
        (self.mark - self.next < left && to > self.mark).then_some(to)
    }
    /// `mark` is on the disk.
    pub fn reserved(&mut self, mark: u32) {
        self.mark = self.mark.max(mark);
    }

    fn key_home(seed: u64, kind: Kind, key: &Key) -> u64 {
        let (a, b) = key.split_at(8);
        let n = |b: &[u8]| b.iter().fold(0u64, |v, x| v << 8 | u64::from(*x));
        mix(mix(mix(seed ^ kind as u64) ^ n(a)).wrapping_add(seed) ^ n(b))
    }
    fn number_home(number: u32) -> u64 {
        mix(number.into())
    }

    fn find(&self, kind: Kind, key: &Key) -> Option<u32> {
        let mask = self.by_key.len() - 1;
        let mut i = Self::key_home(self.seed, kind, key) as usize & mask;
        while self.by_key[i] != 0 {
            let r = &self.rows[self.by_key[i] as usize - 1];
            if r.kind == kind && r.key == *key {
                return Some(self.by_key[i] - 1);
            }
            i = (i + 1) & mask;
        }
        None
    }

    /// The place of a number. `None`: 0, or its row has gone.
    pub fn place(&self, number: u32) -> Option<&Row> {
        self.at(number).map(|i| &self.rows[i])
    }
    fn at(&self, number: u32) -> Option<usize> {
        let mask = self.by_number.len() - 1;
        let mut i = Self::number_home(number) as usize & mask;
        while self.by_number[i] != 0 {
            let at = self.by_number[i] as usize - 1;
            if self.rows[at].number == number {
                return Some(at);
            }
            i = (i + 1) & mask;
        }
        None
    }

    /// The number for a place that `device` uses on `day`. A clock that jumps gives a device at most the new places of one more day; the share holds.
    pub fn number(&mut self, kind: Kind, key: &Key, device: u32, day: u32) -> Given {
        if let Some(i) = self.find(kind, key) {
            let r = &mut self.rows[i as usize];
            let shared = r.shared || r.by != device; // a row that device 0 brought is shared from the start
            let save = r.save || r.shared != shared || r.last.saturating_add(AGAIN) < day;
            (r.last, r.shared, r.save) = (r.last.max(day), shared, false);
            return Given::Number { number: r.number, save, instead: 0 };
        }
        let given = self.add(kind, key, device, day);
        if let Given::Unknown(why) = given {
            self.unknown[why as usize] += 1;
        }
        given
    }

    fn add(&mut self, kind: Kind, key: &Key, device: u32, day: u32) -> Given {
        if device == NOBODY {
            return Given::Unknown(Why::Full);
        }
        let Some(d) = self.device(device, day) else { return Given::Unknown(Why::Full) };
        let dev = &mut self.devices[d];
        if dev.day != day {
            (dev.day, dev.new) = (day, [0; 2]);
        }
        let (share, full) = (dev.held >= self.limits.share, self.free as usize == self.rows.len());
        let why = if dev.new[kind as usize] >= self.limits.day[kind as usize] {
            Why::Day
        } else if self.next >= self.mark {
            Why::Reserve
        } else {
            let mut instead = 0;
            if share || full {
                let Some(i) = self.stale(share.then_some(d), day) else { return Given::Unknown(if share { Why::Share } else { Why::Full }) };
                instead = self.rows[i as usize].number;
                self.remove(i);
            }
            self.devices[d].new[kind as usize] += 1;
            let number = self.next;
            self.next += 1;
            self.insert(d, Row { key: *key, number, by: device, last: day, kind, shared: device == 0, ..Row::FREE });
            return Given::Number { number, save: true, instead };
        };
        Given::Unknown(why)
    }

    /// There was no room to save this row, and its event got 0: the next use says `save` again.
    pub fn refused(&mut self, number: u32) {
        if let Some(i) = self.at(number) {
            self.rows[i].save = true;
        }
    }

    /// After a restart: an event that is kept says that `device` used the place on `day`. `false`: nobody can say which place that was.
    pub fn used(&mut self, number: u32, device: u32, day: u32) -> bool {
        let Some(i) = self.at(number) else { return false };
        let r = &mut self.rows[i];
        (r.last, r.shared) = (r.last.max(day), r.shared || r.by != device);
        true
    }

    /// The row that was not used for the longest time, of this device or of all, if that is long enough. It goes on where the last search ended, and
    /// stops at the first one from the oldest day that is known, so it goes through the whole table about once for each day that goes.
    fn stale(&mut self, d: Option<usize>, day: u32) -> Option<u32> {
        let old = |last: u32| last.saturating_add(FRESH) < day;
        let by = d.map(|d| self.devices[d].device);
        let floor = d.map_or(self.oldest, |d| self.devices[d].oldest);
        if !old(floor) {
            return None;
        }
        let mut best: Option<(u32, u32)> = None;
        for i in (self.hand..self.rows.len() as u32).chain(0..self.hand) {
            let r = &self.rows[i as usize];
            if r.number != 0 && by.is_none_or(|b| r.by == b) && best.is_none_or(|b| r.last < b.0) {
                best = Some((r.last, i));
                if r.last <= floor {
                    break;
                }
            }
        }
        let (last, i) = best?;
        self.hand = i;
        *d.map_or(&mut self.oldest, |d| &mut self.devices[d].oldest) = last;
        old(last).then_some(i)
    }

    /// The entry of a device; a new one takes a free entry, or one that holds nothing and brought nothing today.
    fn device(&mut self, device: u32, day: u32) -> Option<usize> {
        let i = self.devices.iter().position(|d| d.used && d.device == device);
        i.or_else(|| {
            let i = self.devices.iter().position(|d| !d.used || d.held == 0 && d.day != day)?;
            self.devices[i] = Device { device, used: true, day, ..Device::default() };
            Some(i)
        })
    }

    /// `d`: the entry of the device that holds the row, or past the end for nobody. There is a free row.
    fn insert(&mut self, d: usize, row: Row) {
        let i = self.free;
        self.free = self.rows[i as usize].last;
        self.rows[i as usize] = row;
        put(self.by_key, Self::key_home(self.seed, row.kind, &row.key), i);
        put(self.by_number, Self::number_home(row.number), i);
        self.oldest = self.oldest.min(row.last);
        if let Some(d) = self.devices.get_mut(d) {
            (d.held, d.oldest) = (d.held + 1, d.oldest.min(row.last));
        }
        self.len += 1;
    }

    fn remove(&mut self, i: u32) {
        let r = self.rows[i as usize];
        let (rows, seed) = (&*self.rows, self.seed);
        unput(self.by_key, Self::key_home(seed, r.kind, &r.key), i, |j| Self::key_home(seed, rows[j as usize].kind, &rows[j as usize].key));
        unput(self.by_number, Self::number_home(r.number), i, |j| Self::number_home(rows[j as usize].number));
        if let Some(d) = self.devices.iter_mut().find(|d| d.used && d.device == r.by) {
            d.held -= 1;
        }
        self.rows[i as usize] = Row { last: self.free, ..Row::FREE };
        self.free = i;
        self.len -= 1;
    }

    /// A saved row, after a restart. The same place may come many times and in any order, from each chapter that has it: what one of them knows
    /// stays known (a later day, another user, that its device was erased). Of two numbers of one place the higher one is the newer one and stays.
    /// `false`, and nothing changes: it is damaged, contradicts what is there, is not below the mark, or has no room; so begin with the newest
    /// chapter. The limits do not apply, but the row counts for its device. The new places of the day begin at 0 again.
    ///
    /// `goes`: the devices that are being erased, when the power went before that was done; otherwise `|_| false`. What they brought was brought by
    /// nobody, from the first row on. Else a place that somebody needs again before [`Places::erase`] is saved with the erased device beside it, under
    /// the key that stays.
    pub fn restore(&mut self, row: Row, goes: impl Fn(u32) -> bool) -> bool {
        let row = if row.by != 0 && row.by != NOBODY && goes(row.by) { Row { by: NOBODY, shared: true, ..row } } else { row };
        if row.number == 0 || row.number >= self.next {
            return false;
        }
        let (same, at) = (self.find(row.kind, &row.key).map(|i| i as usize), self.at(row.number));
        if same.is_some() || at.is_some() {
            let Some(i) = same.filter(|_| at.is_none() || same == at) else { return false };
            let had = self.rows[i].number;
            if row.number < had {
                return true;
            }
            if row.number > had {
                let rows = &*self.rows;
                unput(self.by_number, Self::number_home(had), i as u32, |j| Self::number_home(rows[j as usize].number));
                put(self.by_number, Self::number_home(row.number), i as u32);
                self.rows[i].number = row.number;
            }
            let r = &mut self.rows[i];
            (r.last, r.shared) = (r.last.max(row.last), r.shared || row.shared || r.by != row.by);
            if row.by == NOBODY && r.by != NOBODY {
                let by = core::mem::replace(&mut r.by, NOBODY);
                if let Some(d) = self.devices.iter_mut().find(|d| d.used && d.device == by) {
                    d.held -= 1;
                }
            }
            return true;
        }
        if self.free as usize == self.rows.len() {
            return false;
        }
        let d = if row.by == NOBODY { Some(usize::MAX) } else { self.device(row.by, 0) };
        let Some(d) = d else { return false };
        self.insert(d, Row { shared: row.shared || row.by == 0 || row.by == NOBODY, save: false, kept: false, ..row });
        true
    }

    /// All events before `oldest` (a day) have gone: so have the places that nobody used since. `gone` gets each number, to delete the saved row and
    /// the text of a name.
    pub fn expire(&mut self, oldest: u32, mut gone: impl FnMut(u32)) {
        for i in 0..self.rows.len() as u32 {
            let r = self.rows[i as usize];
            if r.number != 0 && r.last < oldest {
                self.remove(i);
                gone(r.number);
            }
        }
    }

    /// Before [`Places::erase`], for the places of every event that is kept and is not of a device that goes. In one pass over the events, so nobody
    /// has to search them for each place.
    pub fn keep(&mut self, number: u32) {
        if let Some(i) = self.at(number) {
            self.rows[i].kept = true;
        }
    }

    /// The owner erases devices, all that go together. The places that nobody else used go, and `gone` gets each number, to delete the text of
    /// a name. A place that another device ever used stays only if it was marked with [`Places::keep`], and forgets the device. From then on a number in
    /// the store that has no row here is one of theirs, or its row was taken because nobody used it for long; then it needs no name beside a new event. After a restart that comes before the store is done, do it again.
    pub fn erase(&mut self, goes: impl Fn(u32) -> bool, mut gone: impl FnMut(u32)) {
        let goes = |d: u32| d != 0 && d != NOBODY && goes(d);
        for i in 0..self.rows.len() as u32 {
            let r = &mut self.rows[i as usize];
            let kept = core::mem::take(&mut r.kept);
            if r.number == 0 || !goes(r.by) && !r.shared {
                continue;
            }
            if !kept {
                let number = r.number;
                self.remove(i);
                gone(number);
            } else if goes(r.by) {
                (r.by, r.shared) = (NOBODY, true);
            }
        }
        self.devices.iter_mut().filter(|d| d.used && goes(d.device)).for_each(|d| *d = Device::default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most rows that want the same place of an index of 8,192 for 4,096 rows. By chance about 7.
    fn heap(homes: impl Iterator<Item = u64>) -> u32 {
        let mut n = [0u32; 8192];
        homes.for_each(|h| n[h as usize & 8191] += 1);
        n.into_iter().max().unwrap_or(0)
    }

    /// Addresses in a row, and addresses that differ in one half or in a few bits only, are spread; and another seed spreads them
    /// otherwise, or a device could pick addresses that all want one place.
    #[test]
    fn neither_habit_nor_intent_fills_one_place() {
        let v4 = |i: u32| { let mut k = [0; 16]; (k[10], k[11]) = (255, 255); k[12..].copy_from_slice(&(0x0A00_0000 + i).to_be_bytes()); k };
        let high = |i: u32| { let mut k = [0; 16]; k[..8].copy_from_slice(&(u64::from(i) << 24).to_be_bytes()); k };
        let low = |i: u32| { let mut k = [0x20; 16]; k[8..].copy_from_slice(&(u64::from(i) << 52).to_be_bytes()); k };
        for (name, key) in [("v4", &v4 as &dyn Fn(u32) -> Key), ("high", &high), ("low", &low)] {
            for (seed, kind) in [(1, Kind::Address), (u64::MAX, Kind::Address), (99, Kind::Name)] {
                let most = heap((0..4096).map(|i| Places::key_home(seed, kind, &key(i))));
                assert!(most < 14, "{name}, seed {seed}: {most}");
            }
        }
        // 200 addresses that want one place under a seed, chosen by somebody who knows it
        let picked = || (0..2_000_000).filter(|i| Places::key_home(1, Kind::Address, &v4(*i)) & 8191 == 5);
        assert!(picked().count() > 150);
        let most = heap(picked().map(|i| Places::key_home(2, Kind::Address, &v4(i))));
        assert!(most < 8, "the seed changes nothing: {most}");
        assert!(heap((1..4097).map(Places::number_home)) < 14);
    }
}
