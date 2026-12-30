// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A number for each device of the home that outlives a restart (KR-15, for the event store HSDE and the graph).
//!
//! The kernel's slot numbers and rate-table keys are new at every start, so a stored event could not say later whose it
//! was. This table gives each hardware address the next number and keeps the two together.
//!
//! - **0 is "unknown".** A device gets it when no place is free or too many new ones came in this hour. Nothing waits on it.
//! - **Numbers go up as devices are first seen, and one is never given twice,** also not after a power cut: numbers are
//!   given only below a limit that is already on the disk ([`DevNum::to_save`]). A restart goes on at that limit, so some
//!   numbers are left out. Only a factory reset, which erases the events too, starts at 1 again. When the newest saved
//!   table is gone, [`DevNum::skip`] goes past all that it allowed; when every one is gone, [`DevNum::lost`] goes on at a
//!   number that the clock gives.
//! - **Erasing a device takes its row away.** Its old events keep a number that leads to nobody. If the device comes back,
//!   it gets a new one.
//! - **A flood of made-up addresses pushes nobody out.** A place becomes free only when its device stayed away: two days if
//!   it was here on a single day, 90 days otherwise, never if the owner named it.
//!
//! Pure: the caller has the clock (hours since 1970, 0 = not known) and the disk.

pub const ROWS: usize = 512;
/// New devices in one hour.
pub const FRESH: u16 = 64;
/// How many numbers one save allows.
const AHEAD: u32 = 256;
/// Ask for the next save when so few are left, so that no device waits for the disk.
const LOW: u32 = 128;
const PASSER_BY_H: u32 = 48;
const AWAY_H: u32 = 90 * 24;

const MAGIC: &[u8; 8] = b"HQDEVN1\0";
const HEAD: usize = 16;
const ROW: usize = 16;
pub const SAVED: usize = HEAD + ROWS * ROW;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    mac: [u8; 6],
    /// Different days on which it was seen, 255 at most.
    days: u8,
    named: bool,
    /// 0 = a free place.
    number: u32,
    /// The hour it was last seen, 0 = the clock was never known.
    seen: u32,
}
const FREE: Row = Row { mac: [0; 6], days: 0, named: false, number: 0, seen: 0 };

pub struct DevNum {
    rows: [Row; ROWS],
    next: u32,
    /// Numbers below this may be given: it is on the disk.
    limit: u32,
    /// New devices of this hour.
    hour: u32,
    fresh: u16,
    changed: bool,
    /// Saves still needed until no copy on the disk holds an erased device: the caller keeps two in turn.
    erased: u8,
    /// Devices that got 0 since the start: no place, too many new ones, or no saved limit yet.
    pub unknown: u32,
}

impl Default for DevNum {
    fn default() -> Self {
        Self::new()
    }
}

/// A hardware address of one device: not a group, not all zero.
fn is_device(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && *mac != [0; 6]
}

impl DevNum {
    /// Empty. No number is given before the first save.
    pub const fn new() -> Self {
        DevNum { rows: [FREE; ROWS], next: 1, limit: 1, hour: 0, fresh: 0, changed: false, erased: 0, unknown: 0 }
    }

    /// The number of a device, if it has one. For events: this never gives a new one.
    pub fn number(&self, mac: &[u8; 6]) -> u32 {
        self.rows.iter().find(|r| r.number != 0 && r.mac == *mac).map_or(0, |r| r.number)
    }

    /// The device behind a number, while it has a row.
    pub fn device(&self, number: u32) -> Option<[u8; 6]> {
        self.rows.iter().find(|r| number != 0 && r.number == number).map(|r| r.mac)
    }

    /// The device is here now: its number, a new one if it has none. Call it when a device joins and at most every few
    /// minutes after that, not for each packet.
    pub fn here(&mut self, mac: &[u8; 6], hour: u32) -> u32 {
        if !is_device(mac) {
            return 0;
        }
        if let Some(r) = self.rows.iter_mut().find(|r| r.number != 0 && r.mac == *mac) {
            // a clock that was put back changes nothing
            if hour > r.seen {
                if r.seen == 0 || hour / 24 > r.seen / 24 {
                    r.days = r.days.saturating_add(1);
                    self.changed = true; // once a day is enough for the disk
                }
                r.seen = hour;
            }
            return r.number;
        }
        if hour != self.hour {
            (self.hour, self.fresh) = (hour, 0);
        }
        let place = if self.next < self.limit && self.fresh < FRESH { self.place(hour) } else { None };
        let Some(at) = place else {
            self.unknown = self.unknown.saturating_add(1);
            return 0;
        };
        self.fresh += 1;
        self.rows[at] = Row { mac: *mac, days: 1, named: false, number: self.next, seen: hour };
        self.next += 1;
        self.changed = true;
        self.rows[at].number
    }

    /// A free place, or that of the device which stayed away longest among those that may go.
    fn place(&self, hour: u32) -> Option<usize> {
        if let Some(at) = self.rows.iter().position(|r| r.number == 0) {
            return Some(at);
        }
        let may_go = |r: &Row| {
            let away = hour.saturating_sub(r.seen);
            // without a clock then or now nobody knows how long it is away
            !r.named && hour != 0 && r.seen != 0 && away >= if r.days <= 1 { PASSER_BY_H } else { AWAY_H }
        };
        (0..ROWS).filter(|i| may_go(&self.rows[*i])).min_by_key(|i| (self.rows[*i].days > 1, self.rows[*i].seen, self.rows[*i].number))
    }

    /// The owner named the device, or took the name away. A named device keeps its number however long it is away.
    pub fn named(&mut self, mac: &[u8; 6], named: bool) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.number != 0 && r.mac == *mac && r.named != named) {
            r.named = named;
            self.changed = true;
        }
    }

    /// Forget a device. Its number, so that the caller can erase the events, or 0. The row is gone from both
    /// copies on the disk after the next two saves.
    pub fn erase(&mut self, mac: &[u8; 6]) -> u32 {
        let Some(r) = self.rows.iter_mut().find(|r| r.number != 0 && r.mac == *mac) else { return 0 };
        let number = r.number;
        *r = FREE;
        (self.changed, self.erased) = (true, 2);
        number
    }

    /// The table read is not the newest one, which was damaged: leave out every number that one may have allowed.
    pub fn skip(&mut self) {
        self.limit = self.limit.saturating_add(AHEAD);
        self.next = self.limit;
        self.changed = true;
    }

    /// Every saved table is gone, but events with numbers may be there. An empty table that goes on at 1,024 for each hour
    /// since 1970. From 1 on, at most [`FRESH`] an hour and [`AHEAD`] a restart are used up, so that is above all of them
    /// unless the device started more than three times in every hour since. Needs the clock: before it is known, no number.
    pub fn lost(&mut self, hour: u32) {
        let at = hour.saturating_mul(1024).max(1);
        *self = DevNum { next: at, limit: at, changed: true, ..DevNum::new() };
    }

    /// Is there anything to save? Then: [`Self::write`], save the bytes, and only when they are safe [`Self::saved`].
    pub fn to_save(&self) -> bool {
        self.changed || self.erased > 0 || self.limit - self.next.min(self.limit) < LOW && self.limit < u32::MAX
    }

    /// The bytes for the disk. They allow [`AHEAD`] more numbers.
    pub fn write(&mut self, out: &mut [u8; SAVED]) -> u32 {
        let limit = self.next.saturating_add(AHEAD).max(self.limit);
        out.fill(0);
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&limit.to_le_bytes());
        for (r, o) in self.rows.iter().zip(out[HEAD..].chunks_exact_mut(ROW)) {
            o[..6].copy_from_slice(&r.mac);
            (o[6], o[7]) = (r.days, r.named as u8);
            o[8..12].copy_from_slice(&r.number.to_le_bytes());
            o[12..].copy_from_slice(&r.seen.to_le_bytes());
        }
        self.changed = false;
        limit
    }

    /// The bytes of [`Self::write`] are on the disk for good: `limit` is what it gave back. After a failed save do not call
    /// this; [`Self::failed`] asks for another one.
    pub fn saved(&mut self, limit: u32) {
        self.limit = self.limit.max(limit);
        self.erased = self.erased.saturating_sub(1);
    }
    pub fn failed(&mut self) {
        self.changed = true;
    }

    /// What the disk holds. The next number is the saved limit, whatever was given before the power went. `false`: not such
    /// a table, or a row makes no sense; then nothing is taken. The caller has checked that the bytes are its own (sealed).
    pub fn read(&mut self, b: &[u8; SAVED]) -> bool {
        let word = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let limit = word(8);
        if &b[..8] != MAGIC || word(12) != 0 || limit == 0 {
            return false;
        }
        let mut rows = [FREE; ROWS];
        for i in 0..ROWS {
            let at = HEAD + i * ROW;
            let r = Row { mac: [b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5]], days: b[at + 6], named: b[at + 7] == 1, number: word(at + 8), seen: word(at + 12) };
            let good = if r.number == 0 { b[at..at + ROW] == [0; ROW] } else { r.number < limit && is_device(&r.mac) && r.days > 0 && b[at + 7] <= 1 };
            if !good || rows[..i].iter().any(|o| r.number != 0 && (o.number == r.number || o.number != 0 && o.mac == r.mac)) {
                return false;
            }
            rows[i] = r;
        }
        *self = DevNum { rows, next: limit, limit, ..DevNum::new() };
        true
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;
    use std::collections::BTreeSet;

    fn mac(n: u32) -> [u8; 6] {
        let b = n.to_be_bytes();
        [2, 0, b[0], b[1], b[2], b[3]]
    }
    fn save(d: &mut DevNum) -> Box<[u8; SAVED]> {
        let mut b = Box::new([0; SAVED]);
        let limit = d.write(&mut b);
        d.saved(limit);
        b
    }
    fn ready() -> Box<DevNum> {
        let mut d = Box::new(DevNum::new());
        assert_eq!(d.here(&mac(1), 100), 0, "a number before the first save");
        assert!(d.to_save());
        save(&mut d);
        d
    }

    #[test]
    fn numbers_go_up_and_stay() {
        let mut d = ready();
        assert_eq!([1, 2, 1, 3, 2].map(|n| d.here(&mac(n), 100)), [1, 2, 1, 3, 2]);
        assert_eq!((d.number(&mac(3)), d.number(&mac(4)), d.device(2), d.device(4), d.device(0)), (3, 0, Some(mac(2)), None, None));
        assert_eq!([d.here(&[0; 6], 100), d.here(&[0xff; 6], 100), d.here(&[1, 0, 0x5e, 0, 0, 1], 100)], [0; 3]);
    }

    #[test]
    fn a_power_cut_anywhere_gives_no_number_twice() {
        // for each device: the power goes before the save, after the save but before anybody knows, or not at all
        let mut given = BTreeSet::new();
        let mut d = ready();
        let mut disk = save(&mut d);
        for i in 0..3000u32 {
            let n = d.here(&mac(i), 1000 + i / 50);
            if n != 0 {
                assert!(given.insert(n), "{n} twice");
            }
            let cut = i % 7;
            if d.to_save() && cut != 0 {
                let mut b = Box::new([0; SAVED]);
                let limit = d.write(&mut b);
                if cut == 1 {
                    d.failed();
                } else {
                    disk = b;
                    if cut != 2 {
                        d.saved(limit);
                    }
                }
            }
            if cut < 3 {
                assert!(d.read(&disk));
            }
        }
        assert!(given.len() > 400, "{}", given.len());
    }

    #[test]
    fn a_lost_table_gives_no_number_twice() {
        let mut d = ready();
        let old = save(&mut d);
        let mut last = 0;
        for n in 0..FRESH as u32 {
            last = d.here(&mac(n), 500_000);
        }
        let newer = save(&mut d);
        for h in 1..4 {
            for n in 0..FRESH as u32 {
                last = last.max(d.here(&mac(h * 100 + n), 500_000 + h));
            }
        }
        // the newer one is gone, the older one is there
        let mut e = Box::new(DevNum::new());
        assert!(e.read(&old));
        e.skip();
        assert!(e.to_save());
        save(&mut e);
        assert!(e.here(&mac(9999), 500_010) > last);
        // both are gone
        assert!(d.read(&newer));
        e.lost(500_010);
        assert_eq!((e.here(&mac(1), 500_010), e.to_save(), e.number(&mac(0))), (0, true, 0));
        save(&mut e);
        assert_eq!(e.here(&mac(1), 500_010), 500_010 * 1024);
    }

    #[test]
    fn a_restart_keeps_who_is_who() {
        let mut d = ready();
        for n in 1..=9 {
            d.here(&mac(n), 100);
        }
        d.named(&mac(4), true);
        let disk = save(&mut d);
        let mut e = Box::new(DevNum::new());
        assert!(e.read(&disk));
        assert!((1..=9).all(|n| e.number(&mac(n)) == n));
        assert_eq!((e.here(&mac(10), 200), e.to_save()), (0, true), "a new number waits for the first save");
        save(&mut e);
        let next = e.here(&mac(10), 200);
        assert!(next > 9, "{next}");
        assert!(e.rows[3].named);
    }

    #[test]
    fn an_erased_device_is_gone_and_comes_back_as_another() {
        let mut d = ready();
        assert_eq!([1, 2].map(|n| d.here(&mac(n), 100)), [1, 2]);
        save(&mut d);
        assert_eq!((d.erase(&mac(1)), d.erase(&mac(1)), d.device(1), d.to_save()), (1, 0, None, true));
        let disk = save(&mut d);
        assert!(!disk.windows(6).any(|w| w == mac(1)), "its address is still on the disk");
        assert!(d.to_save(), "the other copy still has it");
        save(&mut d);
        assert!(!d.to_save());
        assert_eq!(d.here(&mac(1), 100), 3);
    }

    #[test]
    fn made_up_addresses_push_nobody_out() {
        let mut d = ready();
        d.here(&mac(1), 24); // the television: here on many days, then away
        for day in 1..30 {
            d.here(&mac(1), day * 24);
        }
        d.here(&mac(2), 24);
        d.named(&mac(2), true); // a named one, seen once
        let mut most = 0;
        for h in 29 * 24..29 * 24 + 60 * 24 {
            let before = d.next;
            for k in 0..500 {
                d.here(&mac(1_000_000 + h * 1000 + k), h);
            }
            most = most.max(d.next - before);
            if d.to_save() {
                save(&mut d);
            }
        }
        assert_eq!(most, FRESH as u32);
        assert_eq!((d.number(&mac(1)), d.number(&mac(2))), (1, 2));
        assert!(d.unknown > 0);
        // a real new device finds a place two days after the flood
        assert!(d.here(&mac(3), 29 * 24 + 60 * 24 + 48) > 2);
        // visitors of one day go first, so the television stays even after half a year
        for h in 0..200 {
            for k in 0..FRESH as u32 {
                d.here(&mac(9_000_000 + h * 100 + k), 200 * 24 + h * 49);
            }
            save(&mut d);
        }
        assert_eq!((d.number(&mac(1)), d.number(&mac(2))), (1, 2));
    }

    #[test]
    fn who_was_away_for_90_days_makes_room() {
        let mut d = ready();
        for day in 1..=2 {
            for n in 0..ROWS as u32 {
                d.fresh = 0;
                d.here(&mac(n), day * 24 + (n == 5) as u32);
                save(&mut d);
            }
        }
        d.named(&mac(0), true);
        assert_eq!(d.here(&mac(1000), 48 + AWAY_H - 1), 0);
        let n = d.here(&mac(1000), 48 + AWAY_H);
        assert!(n != 0 && d.number(&mac(0)) == 1 && d.number(&mac(1)) == 0, "the first unnamed one of those away longest");
        for k in 2..ROWS as u32 {
            assert!(d.number(&mac(k)) != 0, "{k}");
        }
    }

    #[test]
    fn without_a_clock_nothing_is_thrown_out() {
        let mut d = ready();
        for n in 0..ROWS as u32 + 100 {
            d.fresh = 0;
            d.here(&mac(n), 0);
            save(&mut d);
        }
        assert!((0..ROWS as u32).all(|n| d.number(&mac(n)) != 0) && d.unknown == 101);
        d.fresh = 0;
        assert_eq!(d.here(&mac(7777), 500_000), 0, "they were never seen with a clock");
    }

    #[test]
    fn only_a_sound_table_is_read() {
        let mut d = ready();
        for n in 1..=5 {
            d.here(&mac(n), 100);
        }
        let good = save(&mut d);
        let bad = |f: &dyn Fn(&mut [u8; SAVED])| {
            let mut b = good.clone();
            f(&mut b);
            let mut e = Box::new(DevNum::new());
            !e.read(&b) && e.next == 1
        };
        assert!(bad(&|b| b[0] ^= 1));
        assert!(bad(&|b| b[12] = 1));
        assert!(bad(&|b| b[8..12].fill(0)));
        assert!(bad(&|b| b[8..12].copy_from_slice(&5u32.to_le_bytes())), "a number at the limit");
        assert!(bad(&|b| b.copy_within(HEAD..HEAD + 6, HEAD + ROW)), "one device twice");
        assert!(bad(&|b| b.copy_within(HEAD + 8..HEAD + 12, HEAD + ROW + 8)), "one number twice");
        assert!(bad(&|b| b[HEAD + 7] = 2));
        assert!(bad(&|b| b[HEAD + 6] = 0));
        assert!(bad(&|b| b[HEAD + 9 * ROW] = 2), "something in a free place");
    }

    #[test]
    fn the_last_number_is_the_end() {
        let mut d = ready();
        (d.next, d.limit) = (u32::MAX - 1, u32::MAX);
        assert_eq!((d.here(&mac(1), 9), d.here(&mac(2), 9)), (u32::MAX - 1, 0));
        let disk = save(&mut d);
        assert!(d.read(&disk) && d.here(&mac(2), 9) == 0 && d.number(&mac(1)) == u32::MAX - 1);
    }
}
