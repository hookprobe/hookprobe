// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Our own network name on an address outside our own set (backlog U-6, matrix H-1).
//!
//! A node knows the names of the networks it serves and the addresses it serves them
//! from. [`Watch`] compares each network of a Wi-Fi scan with those two lists. A
//! network that carries one of our names from an address that is not ours is an
//! *outside* sighting. When outside sightings of one name have held over several scan
//! passes, that is said once ([`Change::Outside`]); when they have stopped, that is
//! said once too ([`Change::NoLonger`]).
//!
//! # What is kept
//!
//! The node's own names and addresses, as handed in. Of a foreign address: nothing. An
//! outside sighting marks one of [`PLACES`] places, worked out with the crate's keyed
//! hash from the name's number and the address, and the address is dropped. A marked
//! place fits one address in every 64, so the marks cannot be turned back into an
//! address with or without the key. The marks of the last few passes are kept in
//! memory, 8 bytes a pass and name, and nothing writes them out.
//!
//! Names that are not ours are compared and dropped. No name and no address of another
//! network is counted, kept or handed on by this module.
//!
//! # What is said, and what it does not mean
//!
//! "Held" is: at least one place was marked in `needed` of the last `passes` passes.
//! That is probably one address seen again and again. It can also be different
//! addresses that fall on one place, about one pair in 64.
//!
//! - **Outside our set is all it says.** A range extender the owner added and did not
//!   enter, a second access point, a neighbour whose network has the same common name:
//!   each is outside our set. Nothing here says who runs the other network or why.
//! - **A network that copies our address as well as our name is taken for ours.** An
//!   address can be set freely. Nothing here compares a channel, a security setting or
//!   a level.
//! - **Names are compared byte for byte.** A name that only looks like ours is another
//!   name. A network that hides its name is not matched.
//! - **A scan misses senders.** That is why "held" asks for some of the last passes and
//!   not all; how many a pass on the CM5 misses is not measured, and the two numbers
//!   are starting values.
//! - **Not called by the kernel.** After a scan `cyw43.rs` holds each network's name,
//!   address and chanspec, which is all this needs. Handing them over, the node's own
//!   lists and the key are kernel changes that have not been made.
//!
//! `no_std`, no heap, no floating point.

use rf_evidence::{Confidence, PrivacyClass, Stage};

use crate::{siphash24, Class, Key};

/// The longest network name, bytes.
pub const MAX_NAME: usize = 32;
/// Places an outside address can mark.
pub const PLACES: usize = 64;
/// The most passes that can be looked back over.
pub const MAX_PASSES: usize = 8;

/// When outside sightings count as held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How many of the last passes are looked at: 1 to [`MAX_PASSES`].
    pub passes: u8,
    /// In how many of them one place must be marked: 1 to `passes`.
    pub needed: u8,
}

impl Default for Config {
    /// Three of the last four passes. Starting values: no real scan chose them.
    fn default() -> Self {
        Config { passes: 4, needed: 3 }
    }
}

/// Why a watch could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `passes` is 0 or beyond [`MAX_PASSES`], or `needed` is 0 or beyond `passes`.
    Config,
    /// No name, or more names than there is room for.
    Names,
    /// A name of no length or longer than [`MAX_NAME`]: it could match nothing, or a
    /// network that hides its name.
    Name,
    /// The same name twice.
    SameNameTwice,
    /// More addresses than there is room for.
    Addresses,
}

/// What one network of a scan is to this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sighting {
    /// Its name is not one of ours. Nothing of it is kept.
    NotOurName,
    /// One of our names, from one of our addresses.
    Ours { name: u8 },
    /// One of our names, from an address outside our set.
    Outside { name: u8 },
}

/// One of our names has been seen on an address outside our set, pass after pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outside {
    /// Which of our names, by its place in the list handed in.
    pub name: u8,
    /// In how many of the last [`Outside::of_passes`] one place was marked: the number
    /// the rule asks for, since it is said in the first pass that reaches it.
    pub seen_in: u8,
    pub of_passes: u8,
    /// Places marked in enough passes to count as held. One, as a rule.
    pub places_held: u8,
    /// Places marked in the pass that just ended: a floor on the outside addresses that
    /// carried the name in it.
    pub places_now: u8,
    /// The Wi-Fi classes the outside sightings of that pass were in: 2.4 GHz, 5 GHz,
    /// other, as [`Class::of_wifi`] tells them.
    pub on_2g4: bool,
    pub on_5g: bool,
    pub on_other: bool,
}

/// The outside sightings of one of our names have stopped: none in any of the last
/// passes looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoLonger {
    pub name: u8,
    pub of_passes: u8,
}

macro_rules! a_candidate {
    ($($t:ty),*) => {$(
        impl $t {
            /// A deterministic rule matched: a candidate Detection in the terms of the
            /// evidence schema, until the rule is authorised.
            pub const fn stage(&self) -> Stage {
                Stage::Detection
            }

            /// Low: a name and an address are both free for anyone to set.
            pub const fn confidence(&self) -> Confidence {
                Confidence::Low
            }

            /// It holds one of our own names by number, and counts. Nothing worked out
            /// from one foreign address.
            pub const fn privacy_class(&self) -> PrivacyClass {
                PrivacyClass::PublicBroadcast
            }

            /// Never raises a threat alert on its own. Always `false`.
            pub const fn raises_threat_alert_alone(&self) -> bool {
                false
            }

            /// It names no device and no person. Always `false`.
            pub const fn establishes_identity(&self) -> bool {
                false
            }
        }
    )*};
}
a_candidate!(Outside, NoLonger);

/// What [`Watch::close`] hands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Outside(Outside),
    NoLonger(NoLonger),
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Passes closed.
    pub passes: u64,
    /// Passes given up.
    pub discarded: u64,
    /// Networks handed in.
    pub networks: u64,
    /// Of them, with one of our names from one of our addresses.
    pub ours: u64,
    /// Of them, with one of our names from an address outside our set.
    pub outside: u64,
    pub said_outside: u32,
    pub said_no_longer: u32,
}

/// What is kept for one of our names.
#[derive(Clone, Copy)]
struct Kept {
    /// The pass in progress: the places marked, and the classes they were seen in.
    now: u64,
    classes: [bool; 3],
    /// The last passes closed, as a ring. A pass not yet closed reads as no mark.
    past: [u64; MAX_PASSES],
    next: u8,
    /// Whether [`Change::Outside`] was said and not yet taken back.
    said: bool,
}

impl Kept {
    const EMPTY: Kept = Kept { now: 0, classes: [false; 3], past: [0; MAX_PASSES], next: 0, said: false };
}

/// One node's watch for its own names. `NAMES` and `ADDRESSES` are the room for the
/// two lists.
#[derive(Clone)]
pub struct Watch<const NAMES: usize, const ADDRESSES: usize> {
    cfg: Config,
    key: Key,
    names: [([u8; MAX_NAME], u8); NAMES],
    names_len: u8,
    addresses: [[u8; 6]; ADDRESSES],
    addresses_len: usize,
    kept: [Kept; NAMES],
    stats: Stats,
}

impl<const NAMES: usize, const ADDRESSES: usize> Watch<NAMES, ADDRESSES> {
    /// A watch for these names, served from these addresses. An empty list of addresses
    /// is allowed: every sighting of a name is then outside.
    ///
    /// The key should be drawn from the hardware generator at start and never stored,
    /// as for [`Environment`](crate::Environment).
    pub fn new(cfg: Config, key: Key, names: &[&[u8]], addresses: &[[u8; 6]]) -> Result<Self, Error> {
        // no passes at all leaves no number that `needed` could be
        if cfg.passes as usize > MAX_PASSES || cfg.needed == 0 || cfg.needed > cfg.passes {
            return Err(Error::Config);
        }
        if names.is_empty() || names.len() > NAMES || names.len() > u8::MAX as usize {
            return Err(Error::Names);
        }
        if addresses.len() > ADDRESSES {
            return Err(Error::Addresses);
        }
        let mut own = [([0u8; MAX_NAME], 0u8); NAMES];
        for (at, name) in names.iter().enumerate() {
            if name.is_empty() || name.len() > MAX_NAME {
                return Err(Error::Name);
            }
            if names[..at].contains(name) {
                return Err(Error::SameNameTwice);
            }
            own[at].0[..name.len()].copy_from_slice(name);
            own[at].1 = name.len() as u8;
        }
        let mut served = [[0u8; 6]; ADDRESSES];
        served[..addresses.len()].copy_from_slice(addresses);
        Ok(Watch { cfg, key, names: own, names_len: names.len() as u8, addresses: served, addresses_len: addresses.len(), kept: [Kept::EMPTY; NAMES], stats: Stats::default() })
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Whether [`Change::Outside`] stands for this name: said, and not taken back.
    pub fn stands(&self, name: u8) -> bool {
        self.kept.get(name as usize).is_some_and(|k| k.said)
    }

    fn name_of(&self, name: &[u8]) -> Option<u8> {
        (0..self.names_len).find(|at| {
            let (bytes, len) = &self.names[*at as usize];
            bytes[..*len as usize] == *name
        })
    }

    /// One network of the scan pass in progress: its name, its address and its
    /// chanspec, as `cyw43.rs` holds them after a scan.
    pub fn on_network(&mut self, name: &[u8], address: &[u8; 6], chanspec: u16) -> Sighting {
        self.stats.networks += 1;
        let Some(at) = self.name_of(name) else {
            return Sighting::NotOurName;
        };
        if self.addresses[..self.addresses_len].contains(address) {
            self.stats.ours += 1;
            return Sighting::Ours { name: at };
        }
        self.stats.outside += 1;
        let mut input = [0u8; 7];
        input[0] = at;
        input[1..].copy_from_slice(address);
        let place = siphash24(self.key.k0, self.key.k1, &input) % PLACES as u64;
        let kept = &mut self.kept[at as usize];
        kept.now |= 1 << place;
        kept.classes[match Class::of_wifi(chanspec) {
            Class::Wifi2G4 => 0,
            Class::Wifi5G => 1,
            _ => 2,
        }] = true;
        Sighting::Outside { name: at }
    }

    /// Give up the pass in progress: nothing of it is kept and nothing is compared. For
    /// a pass that did not run to its end; closing it would read as the outside
    /// sightings having stopped.
    pub fn discard(&mut self) {
        self.stats.discarded += 1;
        for kept in self.kept.iter_mut() {
            (kept.now, kept.classes) = (0, [false; 3]);
        }
    }

    /// End the scan pass and compare. `sink` is called at most once for each of our
    /// names, in the order of the list.
    pub fn close(&mut self, mut sink: impl FnMut(Change)) {
        self.stats.passes += 1;
        let (passes, needed) = (self.cfg.passes as usize, self.cfg.needed);
        for (name, kept) in self.kept.iter_mut().enumerate().take(self.names_len as usize) {
            kept.past[kept.next as usize] = kept.now;
            kept.next = (kept.next + 1) % passes as u8;
            let looked_at = &kept.past[..passes];
            // for each place, the passes it was marked in
            let (mut best, mut held) = (0u8, 0u8);
            for place in 0..PLACES {
                let seen = looked_at.iter().filter(|marks| *marks >> place & 1 == 1).count() as u8;
                best = best.max(seen);
                held += (seen >= needed) as u8;
            }
            if held > 0 && !kept.said {
                kept.said = true;
                self.stats.said_outside += 1;
                sink(Change::Outside(Outside {
                    name: name as u8,
                    seen_in: needed,
                    of_passes: passes as u8,
                    places_held: held,
                    places_now: kept.now.count_ones() as u8,
                    on_2g4: kept.classes[0],
                    on_5g: kept.classes[1],
                    on_other: kept.classes[2],
                }));
            } else if best == 0 && kept.said {
                kept.said = false;
                self.stats.said_no_longer += 1;
                sink(Change::NoLonger(NoLonger { name: name as u8, of_passes: passes as u8 }));
            }
            (kept.now, kept.classes) = (0, [false; 3]);
        }
    }
}

#[cfg(test)]
#[path = "own_name_tests.rs"]
mod tests;
