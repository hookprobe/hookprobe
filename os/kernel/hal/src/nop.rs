// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! G64 (b): the host-side DFS non-occupancy list (NOP).
//!
//! Infineon case 13 (2026-12-02): the CYW43455 firmware enforces the 30-minute non-occupancy period after a radar hit
//! itself, and it survives `wl down/up` — but NOT a firmware reload or a reboot. Those are exactly the two things the
//! Wi-Fi self-heal ladder does, so after one the firmware would serve on the radar channel again. This list is the
//! host's own record. It lives in kernel RAM (a firmware reload never touches it). The AriLog radar records rebuild it
//! after a reboot (G59 restore), and until the clock syncs the G59 fail-safe holds all DFS.
//!
//! Pure and host-tested. Entries leave ONLY by expiry: there is no clear API, so a bench reset, a reload or an
//! operator request can never drop a NOP. A radar on an 80 MHz chanspec bars all four 20 MHz channels, since which
//! subchannel saw the radar is unknown. A chanspec is barred when any 20 MHz channel it covers is barred.

use crate::{chanspec_is_dfs, occ5};

/// The non-occupancy period (ETSI EN 301 893 §4.2.6.2.4: 30 min).
pub const NOP_S: u64 = 1800;
/// Entries kept. A full list merges a new radar into an existing entry (over-conservative), never drops one.
pub const NOP_N: usize = 8;

/// The 5 GHz DFS 20 MHz channels a chanspec covers, as a bitmask: bit i = channel 52 + 4·i (52..=144, 24 bits).
/// 0 for a non-DFS chanspec.
pub fn dfs_mask(cs: u16) -> u32 {
    if !chanspec_is_dfs(cs) {
        return 0;
    }
    let (o, n) = occ5(cs);
    o[..n].iter().filter(|&&c| (52..=144).contains(&c) && c % 4 == 0).fold(0u32, |m, &c| m | 1 << ((c - 52) / 4))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    mask: u32,
    /// Monotonic seconds (the kernel's clock since boot; a reboot rebuilds from AriLog with the remaining time).
    until_s: u64,
}

/// The NOP list. `now_s` everywhere = the same monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NopList {
    e: [Entry; NOP_N],
}

impl Default for NopList {
    fn default() -> Self {
        Self::new()
    }
}

impl NopList {
    pub const fn new() -> Self {
        NopList { e: [Entry { mask: 0, until_s: 0 }; NOP_N] }
    }

    /// A radar on `cs` at `now_s`: bar its DFS channels for the full NOP. False when `cs` is not DFS.
    pub fn radar(&mut self, cs: u16, now_s: u64) -> bool {
        self.bar_until(cs, now_s, now_s.saturating_add(NOP_S))
    }

    /// Bar `cs` until `until_s` (restore: `until_s` = now + the remaining NOP of a persisted radar record). False when
    /// `cs` is not DFS or the record has already expired.
    pub fn bar_until(&mut self, cs: u16, now_s: u64, until_s: u64) -> bool {
        let mask = dfs_mask(cs);
        if mask == 0 || until_s <= now_s {
            return false;
        }
        // the same channels already barred at least as long: nothing to add
        if self.e.iter().any(|x| x.until_s > now_s && x.mask & mask == mask && x.until_s >= until_s) {
            return true;
        }
        if let Some(x) = self.e.iter_mut().find(|x| x.until_s <= now_s) {
            *x = Entry { mask, until_s };
            return true;
        }
        // full: merge into the entry expiring LAST (the smallest extra hold); nothing is ever dropped
        let x = self.e.iter_mut().max_by_key(|x| x.until_s).expect("NOP_N > 0");
        x.mask |= mask;
        x.until_s = x.until_s.max(until_s);
        true
    }

    /// When the last barred channel of `cs` comes free; None = `cs` is not barred at `now_s`.
    pub fn until(&self, cs: u16, now_s: u64) -> Option<u64> {
        let mask = dfs_mask(cs);
        self.e.iter().filter(|x| x.until_s > now_s && x.mask & mask != 0).map(|x| x.until_s).max()
    }

    /// `cs` may not be used at `now_s` (any 20 MHz channel it covers is in its NOP).
    pub fn blocked(&self, cs: u16, now_s: u64) -> bool {
        self.until(cs, now_s).is_some()
    }

    /// Live entries at `now_s` (diagnostics).
    pub fn active(&self, now_s: u64) -> usize {
        self.e.iter().filter(|x| x.until_s > now_s).count()
    }
}

/// Bitmask of failing rows (bit n = row n); 0 = PASS. Q28 of the G64 design (`[P-nop]` on QEMU and the host tests).
pub fn selftest() -> u32 {
    let mut fail = 0u32;
    let mut row = |n: u32, ok: bool| {
        if !ok {
            fail |= 1 << n;
        }
    };
    const C5: u16 = 0xc000;
    let cs52_80 = 58 | 0x2000 | C5;
    let cs52_20 = 52 | 0x1000 | C5;
    let cs60_40 = 62 | 0x1800 | C5;
    let cs64_20 = 64 | 0x1000 | C5;
    let cs36_80 = 42 | 0x2000 | C5;
    let cs100_20 = 100 | 0x1000 | C5;
    let cs100_80 = 106 | 0x2000 | C5;
    let t = 1_000u64;

    // 1: masks — 52/80 covers 52..64, a non-DFS chanspec covers nothing
    row(1, dfs_mask(cs52_80) == 0b1111 && dfs_mask(cs36_80) == 0 && dfs_mask(cs100_20) == 1 << 12);
    // 2: a radar on 52/80 bars 52/20, 60/40, 64/20 and 52/80; never 36/80 or 100/20; a non-DFS radar adds nothing
    let mut l = NopList::new();
    row(2, l.radar(cs52_80, t) && !l.radar(cs36_80, t)
        && l.blocked(cs52_20, t) && l.blocked(cs60_40, t) && l.blocked(cs64_20, t) && l.blocked(cs52_80, t)
        && !l.blocked(cs36_80, t) && !l.blocked(cs100_20, t) && l.active(t) == 1);
    // 3: expiry at exactly +NOP_S (barred one second before, free at the boundary)
    row(3, l.until(cs52_20, t) == Some(t + NOP_S) && l.blocked(cs52_20, t + NOP_S - 1) && !l.blocked(cs52_20, t + NOP_S)
        && l.active(t + NOP_S) == 0);
    // 4: a 20 MHz radar bars the 80 MHz block that contains it (block compare), not the neighbours outside it
    let mut l = NopList::new();
    l.radar(cs100_20, t);
    row(4, l.blocked(cs100_80, t) && !l.blocked(cs52_80, t) && !l.blocked(cs36_80, t));
    // 5: a full list never drops a radar: the 9th merges, every one of the 9 stays barred for its full NOP
    let mut l = NopList::new();
    let chans = [52u16, 56, 60, 64, 100, 104, 108, 112, 116];
    for (i, &c) in chans.iter().enumerate() {
        l.radar(c | 0x1000 | C5, t + i as u64);
    }
    row(5, chans.iter().enumerate().all(|(i, &c)| l.until(c | 0x1000 | C5, t + 8).is_some_and(|u| u >= t + i as u64 + NOP_S))
        && l.active(t + 8) == NOP_N);
    // 6: restore from a persisted record with an age: the remaining NOP only; an expired record adds nothing
    let mut l = NopList::new();
    let age = 600;
    row(6, l.bar_until(cs52_80, t, t + NOP_S - age) && l.until(cs60_40, t) == Some(t + NOP_S - age)
        && !l.bar_until(cs100_20, t, t) && !l.blocked(cs100_20, t));
    // 7: a re-radar extends; an older restore never shortens a live entry
    let mut l = NopList::new();
    l.radar(cs52_20, t);
    l.radar(cs52_20, t + 100);
    l.bar_until(cs52_20, t + 100, t + 200);
    row(7, l.until(cs52_20, t + 100) == Some(t + 100 + NOP_S));
    // 8: no clear path: the type has no method that removes a live entry (a modelled reload keeps the same list)
    let reloaded = l;
    row(8, reloaded.blocked(cs52_20, t + 1000) && !reloaded.blocked(cs52_20, t + 100 + NOP_S));
    fail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes() {
        assert_eq!(selftest(), 0, "failing rows: {:#b}", selftest());
    }
}
