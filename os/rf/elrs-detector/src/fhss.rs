// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ExpressLRS FHSS hop-sequence generation.
//!
//! A faithful port of `FHSSrandomiseFHSSsequenceBuild()` (ExpressLRS
//! `src/lib/FHSS/FHSS.cpp`) and of its PRNG (`src/lib/FHSS/random.cpp`), master, read
//! 2026-12-24. Given the link's 32-bit FHSS seed and its regulatory domain, this yields
//! the exact order in which the link visits its channels.
//!
//! The seed comes from the link's 6-byte UID: [`seed_from_uid`] is a port of
//! `OtaGetUidSeed()` (`src/lib/OTA/OTA.cpp`). **Not covered:** the value of the
//! firmware's `OTA_VERSION_ID`, whose definition was not in the files read (the caller
//! supplies it), and how a binding phrase becomes the UID.

use crate::domains::Domain;

/// The FHSS seed the firmware derives from a link's 6-byte UID.
///
/// Port of `OtaGetUidSeed()`:
/// `(UID[2] << 24) + (UID[3] << 16) + (UID[4] << 8) + (UID[5] ^ OTA_VERSION_ID)`.
/// `ota_version_id` is the firmware's over-the-air protocol version; the firmware
/// refuses to build with a value above 15. Its actual value was not found in the files
/// read, so it is an input here and is not guessed.
///
/// Meant for confirming a transmitter whose UID is known — a test transmitter of one's
/// own. A match says a radio is using that UID's hop sequence; it does not identify a
/// person.
pub const fn seed_from_uid(uid: &[u8; 6], ota_version_id: u8) -> u32 {
    ((uid[2] as u32) << 24) | ((uid[3] as u32) << 16) | ((uid[4] as u32) << 8) | ((uid[5] ^ ota_version_id) as u32)
}

/// Length of the firmware's sequence buffer (`FHSS_SEQUENCE_LEN`).
pub const SEQUENCE_LEN: usize = 256;

/// The ExpressLRS linear congruential generator.
///
/// `seed = (214013 * seed + 2531011) mod 2^31`, output `seed >> 16` (0..=0x7FFF).
#[derive(Debug, Clone, Copy)]
pub struct Lcg {
    state: u32,
}

impl Lcg {
    pub const fn new(seed: u32) -> Self {
        Lcg { state: seed }
    }

    /// Next value, 0..=0x7FFF (`rng()`).
    #[allow(clippy::should_implement_trait)] // named after the firmware's rng(); it never ends, so it is not an Iterator
    pub fn next(&mut self) -> u16 {
        // The firmware does this in uint32 arithmetic then reduces mod 2^31. Because
        // 2^31 divides 2^32, wrapping multiplication gives the same residue.
        self.state = self
            .state
            .wrapping_mul(214_013)
            .wrapping_add(2_531_011)
            & 0x7FFF_FFFF;
        (self.state >> 16) as u16
    }

    /// Next value in `0..max` (`rngN(max)`, plain modulo as in the firmware).
    pub fn next_n(&mut self, max: u8) -> u8 {
        (self.next() % max as u16) as u8
    }
}

/// A generated hop sequence: channel indices in visiting order.
#[derive(Debug, Clone, Copy)]
pub struct HopSequence {
    seq: [u8; SEQUENCE_LEN],
    len: u16,
}

impl HopSequence {
    /// Build the sequence for `seed` in `domain`.
    ///
    /// The sequence is `(256 / channels) * channels` entries long. It is made of
    /// blocks of `channels` entries; each block starts with the sync channel and is
    /// otherwise a seeded shuffle of every other channel, so each channel appears
    /// exactly once per block.
    pub fn build(seed: u32, domain: &Domain) -> Self {
        let usable = domain.channels as usize;
        let sync = domain.sync_channel();
        let count = (SEQUENCE_LEN / usable) * usable;
        let mut seq = [0u8; SEQUENCE_LEN];

        // Initial fill: sync channel first in each block; the slot that would have
        // held the sync channel's own index gets channel 0 instead.
        for (i, slot) in seq.iter_mut().enumerate().take(count) {
            let index = i % usable;
            *slot = if index == 0 {
                sync
            } else if index == sync as usize {
                0
            } else {
                index as u8
            };
        }

        // Shuffle within each block, never moving the block's first (sync) entry.
        let mut rng = Lcg::new(seed);
        for i in 0..count {
            if i % usable != 0 {
                let offset = (i / usable) * usable;
                let rand = rng.next_n((usable - 1) as u8) as usize + 1;
                seq.swap(i, offset + rand);
            }
        }

        HopSequence { seq, len: count as u16 }
    }

    /// Number of entries in the sequence.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Always false: a sequence has at least one block.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The channel visited at hop number `i` (wraps around the sequence).
    pub fn channel_at(&self, i: usize) -> u8 {
        self.seq[i % self.len as usize]
    }

    /// The sequence as a slice of channel indices.
    pub fn as_slice(&self) -> &[u8] {
        &self.seq[..self.len as usize]
    }
}
