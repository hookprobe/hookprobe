// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Reassembly: join the Remote ID messages one transmitter sends in separate frames.
//!
//! A legacy Bluetooth advertisement carries a single 25-byte message, so the aircraft
//! identifier and the position arrive in different advertisements. This table keeps a
//! short-lived record per transmitter address and folds each new payload into it.
//!
//! The address is a **reassembly key only**: it is how the standard expects a receiver
//! to group one sender's messages. It is not copied into the evidence, it is forgotten
//! when the entry expires, and it must not be used to create, select or merge a device
//! identity (RF evidence schema, section 7). Bluetooth addresses may be random.

use rf_evidence::{Provenance, RfEvidence};

/// The radio transport a payload arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Bluetooth,
    WifiBeacon,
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
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    key: TransmitterKey,
    last_seen_us: u64,
    track: Track,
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

    /// Fold one Remote ID payload (a single message or a Message Pack) from `key` into
    /// the table and return that transmitter's merged track. Returns `None` if the
    /// payload carried nothing usable; such a payload never creates an entry.
    ///
    /// When the table is full, the entry heard longest ago is replaced.
    pub fn ingest(&mut self, key: TransmitterKey, payload: &[u8], provenance: Provenance) -> Option<Track> {
        let now = provenance.rx_time_us;
        self.expire(now);

        if let Some(slot) = self.slots.iter_mut().flatten().find(|s| s.key == key) {
            if !slot.track.evidence.update_from_remote_id_payload(payload, provenance) {
                return None;
            }
            slot.last_seen_us = now;
            slot.track.frames = slot.track.frames.saturating_add(1);
            return Some(slot.track);
        }

        let evidence = rf_evidence::from_remote_id_payload(payload, provenance)?;
        let track = Track { evidence, first_seen_us: now, frames: 1 };
        let slot = Slot { key, last_seen_us: now, track };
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
