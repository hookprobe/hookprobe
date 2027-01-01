// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Our own Wi-Fi clients leaving and coming back far more often than they usually do
//! (use-case matrix H-2).
//!
//! An access point knows when one of its clients joins and when it leaves. A client that
//! leaves and is back within seconds did not walk away: its connection was broken. One
//! such *return* is ordinary. Many of them in a few minutes, where there are usually next
//! to none, is what the people in the house notice as "the Wi-Fi keeps dropping", and
//! [`Watch`] says it once ([`Change::Dropping`]), and once more when it is over
//! ([`Change::Settled`]).
//!
//! # What it does not mean
//!
//! - **It names no cause.** Forged disconnections do this. So do a neighbour's new access
//!   point, a microwave oven, a fault in the driver or the firmware, a phone that changes
//!   between two bands of the same network, and a room at the edge of its range. The radio
//!   of this node cannot hear the frames that ended a connection (ADR 0042), so nothing here
//!   could tell them apart.
//! - **What the node did itself is not counted**, if the caller says so: a reload of the
//!   radio, a new channel or a new key makes every client leave and return. After
//!   [`Watch::own_doing`] nothing counts until the set time has passed.
//! - **It is silent while it learns.** "Usually" is the busiest of the last windows that
//!   were not themselves above the limit. Until [`Config::learn`] windows have closed there
//!   is none, and nothing is said. A house whose Wi-Fi has been dropping from the start is
//!   taken for a house where that is usual, up to [`Config::usual_at_most`].
//!
//! # What is kept
//!
//! Of a client: nothing but one of [`PLACES`] places, worked out with the crate's keyed
//! hash from its address, with whether it is connected and when it last left. The address
//! is dropped. Nothing writes the places out, nothing worked out from one client leaves,
//! and the `Debug` form prints counts only. Two clients on one place are taken for one, so
//! a count can be a little off; with 20 clients two share a place about half the time.
//!
//! **Nothing calls it yet.** The driver's loop in the kernel counts leaves and would have to
//! hand over each join and leave, and its own resets. All the numbers in a [`Config`] are
//! the caller's to state: none has been measured in a real house.
//!
//! `no_std`, no heap, no floating point.

use rf_evidence::{PrivacyClass, Stage};

use crate::{siphash24, Key};

/// Places a client can have.
pub const PLACES: usize = 256;
/// The most windows that can be looked back over.
pub const MAX_WINDOWS: usize = 32;

/// What counts as far more than usual. No default: no house was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// A client back within this long after it left is a return, milliseconds.
    pub back_within_ms: u64,
    /// Returns are counted over windows this long, milliseconds.
    pub window_ms: u64,
    /// "Usually" is the busiest of this many ordinary windows: 1 to [`MAX_WINDOWS`].
    pub windows: u8,
    /// Ordinary windows that must have closed before anything is said: 1 to `windows`.
    pub learn: u8,
    /// How many times the usual number is far more than usual: 2 or more.
    pub times: u16,
    /// Fewer returns than this in a window are never reported: 1 or more.
    pub least: u16,
    /// However busy an ordinary window was, the usual number is taken as no more than
    /// this, so that a bad start does not make the watch deaf.
    pub usual_at_most: u16,
    /// After something the node did itself, nothing counts for this long, milliseconds.
    pub own_doing_ms: u64,
}

/// Our own clients keep leaving and coming back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropping {
    /// Returns so far in the window: the number that reached the limit, since it is said
    /// then and not at the window's end.
    pub returns: u16,
    /// Places among them: about the number of clients it happened to.
    pub clients: u16,
    /// The usual number it was held against.
    pub usual: u16,
}

/// A whole window has passed with no more returns than the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    /// Windows from the one in which it was said to the last one over the limit.
    pub windows: u32,
}

/// What [`Watch`] hands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Dropping(Dropping),
    Settled(Settled),
}

impl Change {
    /// A fact about the node's own clients, not a rule's finding about anybody.
    pub const fn stage(&self) -> Stage {
        Stage::Observation
    }

    /// Counts only.
    pub const fn privacy_class(&self) -> PrivacyClass {
        PrivacyClass::PublicBroadcast
    }

    /// Always `false`.
    pub const fn raises_threat_alert_alone(&self) -> bool {
        false
    }

    /// Always `false`.
    pub const fn establishes_identity(&self) -> bool {
        false
    }
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub joins: u64,
    pub leaves: u64,
    /// Leaves of a client that was not connected. A driver can report many of these after
    /// a reset of the radio; they count for nothing.
    pub leaves_unknown: u64,
    pub returns: u64,
    /// Windows closed.
    pub windows: u64,
    /// Windows not compared, because the node's own doing fell in them.
    pub set_aside: u64,
    /// Calls with a time before the last one. They are taken as being at that time.
    pub clock_back: u64,
}

#[derive(Clone, Copy)]
enum Client {
    Unknown,
    Connected,
    LeftAt(u64),
}

/// One access point's watch over its own clients.
#[derive(Clone)]
pub struct Watch {
    cfg: Config,
    key: Key,
    clients: [Client; PLACES],
    /// The last ordinary windows, as a ring.
    past: [u16; MAX_WINDOWS],
    past_len: u8,
    next: u8,
    now_ms: u64,
    window_from: u64,
    returns: u16,
    returned: [u64; PLACES / 64],
    /// Nothing counts before this.
    quiet_until: u64,
    /// The node's own doing fell in the window.
    aside: bool,
    /// [`Change::Dropping`] was said and not taken back: windows since, and how many of
    /// them up to the last one over the limit.
    said: Option<(u32, u32)>,
    stats: Stats,
}

impl Watch {
    /// A watch from `now_ms` on. `None` if a number of the configuration is outside what
    /// its field allows, or a time is zero where one is needed.
    pub fn new(cfg: Config, key: Key, now_ms: u64) -> Option<Self> {
        let sound = cfg.back_within_ms > 0
            && cfg.window_ms > 0
            && cfg.windows as usize <= MAX_WINDOWS
            && (1..=cfg.windows).contains(&cfg.learn)
            && cfg.times >= 2
            && cfg.least >= 1;
        sound.then_some(Watch {
            cfg,
            key,
            clients: [Client::Unknown; PLACES],
            past: [0; MAX_WINDOWS],
            past_len: 0,
            next: 0,
            now_ms,
            window_from: now_ms,
            returns: 0,
            returned: [0; PLACES / 64],
            quiet_until: 0,
            aside: false,
            said: None,
            stats: Stats::default(),
        })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Whether [`Change::Dropping`] stands: said, and not taken back.
    pub fn stands(&self) -> bool {
        self.said.is_some()
    }

    /// The usual number of returns in a window. `None` while it is being learned.
    pub fn usual(&self) -> Option<u16> {
        let known = &self.past[..self.past_len as usize];
        (self.past_len >= self.cfg.learn).then(|| known.iter().copied().max().unwrap_or(0).min(self.cfg.usual_at_most))
    }

    /// The number of returns in a window from which it is far more than usual.
    fn limit(&self) -> Option<u16> {
        self.usual().map(|usual| usual.saturating_mul(self.cfg.times).max(self.cfg.least))
    }

    /// A client has joined.
    pub fn joined(&mut self, address: &[u8; 6], now_ms: u64, mut sink: impl FnMut(Change)) {
        self.tick(now_ms, &mut sink);
        self.stats.joins += 1;
        let place = self.place(address);
        let before = core::mem::replace(&mut self.clients[place], Client::Connected);
        let Client::LeftAt(left) = before else {
            return;
        };
        // what it left for before the node's own doing was over is the node's own doing
        if self.now_ms - left > self.cfg.back_within_ms || left < self.quiet_until {
            return;
        }
        self.stats.returns += 1;
        self.returns = self.returns.saturating_add(1);
        self.returned[place / 64] |= 1 << (place % 64);
        if self.said.is_some() || self.aside {
            return;
        }
        let (Some(usual), Some(limit)) = (self.usual(), self.limit()) else {
            return;
        };
        if self.returns >= limit {
            self.said = Some((0, 0));
            let clients = self.returned.iter().map(|w| w.count_ones() as u16).sum();
            sink(Change::Dropping(Dropping { returns: self.returns, clients, usual }));
        }
    }

    /// A client has left, for whatever reason the driver gives.
    pub fn left(&mut self, address: &[u8; 6], now_ms: u64, mut sink: impl FnMut(Change)) {
        self.tick(now_ms, &mut sink);
        let place = self.place(address);
        if matches!(self.clients[place], Client::Connected) {
            self.stats.leaves += 1;
            self.clients[place] = Client::LeftAt(self.now_ms);
        } else {
            self.stats.leaves_unknown += 1;
        }
    }

    /// The node itself is about to make clients leave: a reload, a channel, a key. Every
    /// client is taken as gone, and nothing counts for the set time.
    pub fn own_doing(&mut self, now_ms: u64, mut sink: impl FnMut(Change)) {
        self.tick(now_ms, &mut sink);
        self.clients = [Client::Unknown; PLACES];
        self.quiet_until = self.now_ms.saturating_add(self.cfg.own_doing_ms);
        self.aside = true;
    }

    /// Time has passed. To be called now and then also when nobody joins or leaves, or
    /// [`Change::Settled`] is said late.
    pub fn tick(&mut self, now_ms: u64, mut sink: impl FnMut(Change)) {
        if now_ms < self.now_ms {
            self.stats.clock_back += 1;
            return;
        }
        self.now_ms = now_ms;
        // no more windows than could change anything are closed one by one
        let most = 2 * MAX_WINDOWS as u64;
        let over = (now_ms - self.window_from) / self.cfg.window_ms;
        for _ in 0..over.min(most) {
            self.close(&mut sink);
        }
        if over > most {
            self.stats.windows += over - most;
            self.window_from += (over - most) * self.cfg.window_ms;
        }
    }

    fn close(&mut self, sink: &mut impl FnMut(Change)) {
        self.stats.windows += 1;
        self.window_from += self.cfg.window_ms;
        let returns = core::mem::take(&mut self.returns);
        self.returned = [0; PLACES / 64];
        // the time set aside can reach into the next window
        if core::mem::replace(&mut self.aside, self.quiet_until > self.window_from) {
            self.stats.set_aside += 1;
            if let Some((since, _)) = &mut self.said {
                *since += 1;
            }
            return;
        }
        if self.limit().is_some_and(|limit| returns >= limit) {
            if let Some((since, last)) = &mut self.said {
                *since += 1;
                *last = *since;
            }
            return;
        }
        if let Some((_, last)) = self.said.take() {
            // the window it was said in counts also when the node's own doing cut it short
            sink(Change::Settled(Settled { windows: last.max(1) }));
        }
        self.past[self.next as usize] = returns;
        self.next = (self.next + 1) % self.cfg.windows;
        self.past_len = (self.past_len + 1).min(self.cfg.windows);
    }

    fn place(&self, address: &[u8; 6]) -> usize {
        // the first byte keeps these places apart from those of the crate's other sets
        let mut input = [0xC1u8; 7];
        input[1..].copy_from_slice(address);
        (siphash24(self.key.k0, self.key.k1, &input) % PLACES as u64) as usize
    }
}

/// Prints counts only.
impl core::fmt::Debug for Watch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Watch").field("stands", &self.stands()).field("stats", &self.stats).finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "own_clients_tests.rs"]
mod tests;
