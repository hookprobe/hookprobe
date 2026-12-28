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
//! The address is a **reassembly key only**: it is how the standard expects a receiver
//! to group one sender's messages. It is not copied into the evidence, it is forgotten
//! when the entry expires, and it must not be used to create, select or merge a device
//! identity (RF evidence schema, section 7). Bluetooth addresses may be random.

use remoteid_decoder::{AuthAssembler, AuthStatus, Message};
use rf_evidence::{Provenance, RfEvidence};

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
        let mut changed = false;
        for msg in remoteid_decoder::messages(payload).flatten() {
            if let Message::Auth(page) = msg {
                changed |= matches!(self.auth.push(&page), Ok(push) if push != remoteid_decoder::AuthPush::Duplicate);
            }
        }
        self.track.auth = self.auth.status();
        changed
    }
}

/// A fixed-size reassembly table for one sensor: `N` transmitters, no allocation.
#[derive(Debug, Clone)]
pub struct Reassembler<const N: usize> {
    slots: [Option<Slot>; N],
    ttl_us: u64,
}

impl<const N: usize> Reassembler<N> {
    /// `ttl_us`: an entry not heard for longer than this is dropped.
    pub const fn new(ttl_us: u64) -> Self {
        Reassembler { slots: [None; N], ttl_us }
    }

    /// Entries currently held.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop every entry not heard for longer than the time to live.
    pub fn expire(&mut self, now_us: u64) {
        let ttl = self.ttl_us;
        for s in self.slots.iter_mut() {
            if matches!(s, Some(slot) if now_us.saturating_sub(slot.last_seen_us) > ttl) {
                *s = None;
            }
        }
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
    /// table: a page that arrives before any identifier or position is dropped, and is
    /// picked up when the transmitter repeats it.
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

        let evidence = rf_evidence::from_remote_id_payload(payload, provenance)?;
        let track = Track { evidence, first_seen_us: now, frames: 1, unreported: beside(payload), auth: None };
        let mut slot = Slot { key, last_seen_us: now, track, auth: AuthAssembler::new() };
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
