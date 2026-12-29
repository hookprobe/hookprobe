// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Reassembly: join the Remote ID messages one transmitter sends in separate frames.
//!
//! A legacy Bluetooth advertisement carries a single 25-byte message, so the aircraft
//! identifier and the position arrive in different advertisements. This table keeps a
//! short-lived record per transmitter address and folds each new payload into it.
//!
//! The pages of a multi-page Authentication message are joined the same way, per
//! transmitter ([`remoteid_decoder::AuthAssembler`]). Nothing is verified: a complete
//! set is still an unauthenticated claim. The joined bytes stay in this table, are not
//! copied into the evidence, and are forgotten with the entry.
//!
//! A page can come before anything that says who the transmitter is or where: each is an
//! advertisement of its own. Such pages wait apart from the table, for at most
//! [`EARLY_SENDERS`] transmitters, and join the entry when it is made. They create no
//! entry and take no entry's place, so a sender of pages alone pushes nobody out.
//!
//! The address is a **reassembly key only**: it is how the standard expects a receiver
//! to group one sender's messages. It is not copied into the evidence, it is forgotten
//! when the entry expires, and it must not be used to create, select or merge a device
//! identity (RF evidence schema, section 7). Bluetooth addresses may be random.

use remoteid_decoder::{AuthAssembler, AuthStatus, Message};
use rf_evidence::{Provenance, RfEvidence};

/// Transmitters whose Authentication pages are kept before anything else of theirs has
/// arrived. Chosen here, not taken from a specification.
pub const EARLY_SENDERS: usize = 4;

/// The radio transport a payload arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Bluetooth,
    WifiBeacon,
    /// A NAN service discovery frame (an action frame, not a beacon).
    WifiNan,
}

/// What one transmitter's frames are grouped by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransmitterKey {
    pub transport: Transport,
    pub addr: [u8; 6],
}

/// The merged state of one transmitter after a frame was folded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Track {
    /// Everything this transmitter has claimed so far; newer values replace older.
    pub evidence: RfEvidence,
    /// Receive time of the first frame of this entry, microseconds.
    pub first_seen_us: u64,
    /// Frames folded in that carried a usable message.
    pub frames: u32,
    /// Values those frames carried beside the ones `evidence` took from them: a second
    /// identifier or position in one payload that was another than the first
    /// (`rf_evidence::Unreported`). A count and no finding.
    pub unreported: u32,
    /// Where this transmitter's Authentication pages stand, if it sent any. A summary
    /// only; the bytes are read with [`Reassembler::auth`]. Never verified.
    pub auth: Option<AuthStatus>,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    key: TransmitterKey,
    last_seen_us: u64,
    track: Track,
    auth: AuthAssembler,
}

impl Slot {
    /// Add the Authentication pages a payload carries. Returns whether a page changed
    /// the set held.
    fn fold_auth(&mut self, payload: &[u8]) -> bool {
        let changed = fold_pages(&mut self.auth, payload);
        self.track.auth = self.auth.status();
        changed
    }
}

/// Add the Authentication pages a payload carries to `set`. Returns whether one changed it.
fn fold_pages(set: &mut AuthAssembler, payload: &[u8]) -> bool {
    let mut changed = false;
    for msg in remoteid_decoder::messages(payload).flatten() {
        if let Message::Auth(page) = msg {
            changed |= matches!(set.push(&page), Ok(push) if push != remoteid_decoder::AuthPush::Duplicate);
        }
    }
    changed
}

/// The pages of a transmitter of which nothing else has arrived.
#[derive(Debug, Clone, Copy)]
struct Early {
    key: TransmitterKey,
    /// When a page last changed the set.
    last_seen_us: u64,
    auth: AuthAssembler,
}

/// A fixed-size reassembly table for one sensor: `N` transmitters, no allocation.
#[derive(Debug, Clone)]
pub struct Reassembler<const N: usize> {
    slots: [Option<Slot>; N],
    early: [Option<Early>; EARLY_SENDERS],
    ttl_us: u64,
}

impl<const N: usize> Reassembler<N> {
    /// `ttl_us`: an entry not heard for longer than this is dropped.
    pub const fn new(ttl_us: u64) -> Self {
        Reassembler { slots: [None; N], early: [None; EARLY_SENDERS], ttl_us }
    }

    /// Entries currently held.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Transmitters whose pages wait for the first identifier or position. They are not
    /// entries and [`len`](Self::len) does not count them.
    pub fn waiting(&self) -> usize {
        self.early.iter().flatten().count()
    }

    /// Drop every entry not heard for longer than the time to live, and every waiting
    /// set of pages to which none was added for as long.
    pub fn expire(&mut self, now_us: u64) {
        let ttl = self.ttl_us;
        for s in self.slots.iter_mut() {
            if matches!(s, Some(slot) if now_us.saturating_sub(slot.last_seen_us) > ttl) {
                *s = None;
            }
        }
        for e in self.early.iter_mut() {
            if e.is_some_and(|early| now_us.saturating_sub(early.last_seen_us) > ttl) {
                *e = None;
            }
        }
    }

    /// Keep the pages of a transmitter that is not in the table. When all places are
    /// taken, the set to which a page was added longest ago goes.
    fn hold_early(&mut self, key: TransmitterKey, payload: &[u8], now_us: u64) {
        if let Some(early) = self.early.iter_mut().flatten().find(|e| e.key == key) {
            if fold_pages(&mut early.auth, payload) {
                early.last_seen_us = now_us;
            }
            return;
        }
        let mut auth = AuthAssembler::new();
        if !fold_pages(&mut auth, payload) {
            return;
        }
        let at = (0..EARLY_SENDERS).min_by_key(|i| self.early[*i].map(|e| e.last_seen_us)).unwrap_or(0);
        self.early[at] = Some(Early { key, last_seen_us: now_us, auth });
    }

    /// The pages waiting for `key`, which wait no longer; an empty set if there are none.
    fn take_early(&mut self, key: &TransmitterKey) -> AuthAssembler {
        let at = self.early.iter_mut().find(|e| matches!(e, Some(early) if early.key == *key));
        at.and_then(Option::take).map_or(AuthAssembler::new(), |early| early.auth)
    }

    /// The Authentication pages collected for `key`, if that transmitter is in the
    /// table. Its `data()` is the joined bytes once every page has arrived. Unverified;
    /// treat the bytes as personal data.
    pub fn auth(&self, key: &TransmitterKey) -> Option<&AuthAssembler> {
        self.slots.iter().flatten().find(|s| s.key == *key).map(|s| &s.auth)
    }

    /// Fold one Remote ID payload (a single message or a Message Pack) from `key` into
    /// the table and return that transmitter's merged track. Returns `None` if the
    /// payload carried nothing usable; such a payload never creates an entry.
    ///
    /// An Authentication page counts as usable only for a transmitter already in the
    /// table. A page that arrives before any identifier or position gives `None` as
    /// well; it waits apart from the table and is in the track that the first of those
    /// creates. [`auth`](Self::auth) does not show it before that.
    ///
    /// When the table is full, the entry heard longest ago is replaced.
    pub fn ingest(&mut self, key: TransmitterKey, payload: &[u8], provenance: Provenance) -> Option<Track> {
        let now = provenance.rx_time_us;
        self.expire(now);

        if let Some(slot) = self.slots.iter_mut().flatten().find(|s| s.key == key) {
            let written = slot.track.evidence.update_from_remote_id_payload(payload, provenance);
            let auth_changed = slot.fold_auth(payload);
            if !written && !auth_changed {
                return None;
            }
            slot.last_seen_us = now;
            slot.track.frames = slot.track.frames.saturating_add(1);
            slot.track.unreported = slot.track.unreported.saturating_add(beside(payload));
            return Some(slot.track);
        }

        let Some(evidence) = rf_evidence::from_remote_id_payload(payload, provenance) else {
            self.hold_early(key, payload, now);
            return None;
        };
        let track = Track { evidence, first_seen_us: now, frames: 1, unreported: beside(payload), auth: None };
        let mut slot = Slot { key, last_seen_us: now, track, auth: self.take_early(&key) };
        slot.fold_auth(payload);
        let track = slot.track;
        let at = match self.slots.iter().position(|s| s.is_none()) {
            Some(free) => free,
            None => self.oldest()?,
        };
        self.slots[at] = Some(slot);
        Some(track)
    }

    fn oldest(&self) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(slot) = s {
                if best.is_none_or(|(_, t)| slot.last_seen_us < t) {
                    best = Some((i, slot.last_seen_us));
                }
            }
        }
        best.map(|(i, _)| i)
    }
}

/// How many values a payload carried beside the ones a record takes from it.
fn beside(payload: &[u8]) -> u32 {
    rf_evidence::unreported_in_remote_id_payload(payload).total()
}
