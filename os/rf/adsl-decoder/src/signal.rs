// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From samples of one channel to packets.
//!
//! On 868.2 and 868.4 MHz a packet is a carrier that stands 50 kHz over or under the
//! channel's middle for ten microseconds at a time, a *chip* (GFSK, 100 000 chips a second).
//! Two chips make a bit: under then over is a 1, over then under is a 0 (Manchester). A
//! preamble comes first, then the two bytes [`SYNC`], the length and the packet, each byte
//! with its highest bit first.
//!
//! In one chip the phase turns half a turn, and from one chip to the next that looks the
//! same either way round. So a [`Reader`] averages over half a chip and compares halves: a
//! quarter turn forward or back. A bit is then the turn in its second chip against the turn
//! in its first. A carrier that is not where the receiver is tuned adds the same to both
//! and falls out, so no offset is measured or tried. It does this for every place a bit may
//! begin among the samples, each followed by itself: there is no clock to recover and no
//! level to set. The check sequence says which of them read a packet.
//!
//! **Only packets as long as a traffic report are read.** At any other length the place
//! goes back to looking for the sync word, and nothing of the packet is held. A signature
//! after a packet is not received.
//!
//! What it cannot do: choose a channel out of a wider band (the caller hands over samples
//! of one channel, with the others filtered out); read two packets on top of each other;
//! read the two faster and slower forms used at 869.525 MHz; or correct anything.

use crate::{read, Packet, TRAFFIC_LENGTH};

/// Chips a second on air. Two make a bit.
pub const CHIP_RATE: u32 = 100_000;
/// The bytes before the length.
pub const SYNC: [u8; 2] = [0x72, 0x4B];
/// The fewest and the most samples to a chip: 400 000 to 2 000 000 samples a second. The
/// number has to be even.
pub const MIN_PER_CHIP: usize = 4;
pub const MAX_PER_CHIP: usize = 20;

const HELD: usize = 1 + TRAFFIC_LENGTH as usize;

/// A packet found in the samples, whose check sequence holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub packet: Packet,
    /// The sample in which the packet was complete, counted from 0. Good to about a chip.
    pub last_sample: u64,
}

/// Running counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub samples: u64,
    /// Stretches of the right length behind a sync word, for each of which the check
    /// sequence is worked out. One packet is counted once for every place among the
    /// samples from which it could be read.
    pub tries: u64,
    /// Packets handed on.
    pub packets: u64,
}

/// The bits read from one place among the samples.
#[derive(Clone, Copy)]
struct Bits {
    /// The last 16 bits.
    last: u16,
    /// Bits since the sync word. `None` while looking for it.
    since: Option<u16>,
    held: [u8; HELD],
}

impl Bits {
    const NONE: Bits = Bits { last: 0, since: None, held: [0; HELD] };

    /// The next bit. True when a whole packet is held.
    fn next(&mut self, one: bool) -> bool {
        self.last = self.last << 1 | one as u16;
        let Some(before) = self.since else {
            self.since = (self.last == u16::from_be_bytes(SYNC)).then_some(0);
            return false;
        };
        let count = before + 1;
        self.since = Some(count);
        if count % 8 != 0 {
            return false;
        }
        let at = count as usize / 8 - 1;
        self.held[at] = self.last as u8;
        let whole = at + 1 == HELD;
        if whole || self.held[0] != TRAFFIC_LENGTH {
            (self.since, self.last) = (None, 0);
        }
        whole
    }
}

/// Reads samples of one channel.
#[derive(Clone)]
pub struct Reader {
    per_chip: usize,
    /// The samples of the last half chip, and their sum.
    samples: [[i16; 2]; MAX_PER_CHIP / 2],
    sum: [i32; 2],
    /// The sums over the half chip before.
    sums: [[i32; 2]; MAX_PER_CHIP / 2],
    /// The place in both.
    half: usize,
    /// The turns of the last chip, and the place in them.
    turns: [i64; MAX_PER_CHIP],
    chip: usize,
    /// The bits read from each place in a bit.
    bits: [Bits; 2 * MAX_PER_CHIP],
    at: usize,
    last_packet: Option<u64>,
    stats: Stats,
}

impl Reader {
    /// `None` unless the rate is an even number of samples a chip, [`MIN_PER_CHIP`] to
    /// [`MAX_PER_CHIP`].
    pub fn new(rate_hz: u32) -> Option<Self> {
        let per_chip = (rate_hz / CHIP_RATE) as usize;
        if !rate_hz.is_multiple_of(2 * CHIP_RATE) || !(MIN_PER_CHIP..=MAX_PER_CHIP).contains(&per_chip) {
            return None;
        }
        Some(Reader {
            per_chip,
            samples: [[0; 2]; MAX_PER_CHIP / 2],
            sum: [0; 2],
            sums: [[0; 2]; MAX_PER_CHIP / 2],
            half: 0,
            turns: [0; MAX_PER_CHIP],
            chip: 0,
            bits: [Bits::NONE; 2 * MAX_PER_CHIP],
            at: 0,
            last_packet: None,
            stats: Stats::default(),
        })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The next samples, I and Q, in pieces of any length. `sink` is given each packet
    /// once.
    pub fn push(&mut self, samples: &[[i16; 2]], mut sink: impl FnMut(Received)) {
        for sample in samples {
            let gone = core::mem::replace(&mut self.samples[self.half], *sample);
            for ((sum, new), old) in self.sum.iter_mut().zip(sample).zip(gone) {
                *sum += *new as i32 - old as i32;
            }
            let [old_i, old_q] = core::mem::replace(&mut self.sums[self.half], self.sum).map(i64::from);
            let [i, q] = self.sum.map(i64::from);
            self.half = (self.half + 1) % (self.per_chip / 2);
            // forward positive
            let turn = q * old_i - i * old_q;
            let first = core::mem::replace(&mut self.turns[self.chip], turn);
            self.chip = (self.chip + 1) % self.per_chip;
            let now = self.stats.samples;
            self.stats.samples += 1;
            let bits = &mut self.bits[self.at];
            self.at = (self.at + 1) % (2 * self.per_chip);
            if !bits.next(turn > first) {
                continue;
            }
            self.stats.tries += 1;
            // the same packet, read from another place
            if self.last_packet.is_some_and(|last| now - last < 2 * self.per_chip as u64) {
                continue;
            }
            if let Ok(packet) = read(&bits.held) {
                self.last_packet = Some(now);
                self.stats.packets += 1;
                sink(Received { packet, last_sample: now });
            }
        }
    }
}

/// Prints counts only: what was received is somebody's position.
impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader").field("per_chip", &self.per_chip).field("stats", &self.stats).finish_non_exhaustive()
    }
}
