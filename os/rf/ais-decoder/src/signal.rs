// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From samples of one ship channel to reports.
//!
//! A message is on air at 9600 bits a second as a carrier whose phase turns a quarter
//! turn forward or back in each bit (GMSK). What is sent is laid down in steps, undone
//! here in the other order:
//!
//! | Step | What |
//! |---|---|
//! | direction of the turn | it changes for a data bit 0 and stays for a 1 (NRZI), so which way is "forward" does not matter |
//! | flags | `01111110` before and after the message |
//! | stuffing | a 0 put in after every five 1s in between, taken out again |
//! | check sequence | the last 16 bits, over all before them (CRC-16, x¹⁶ + x¹² + x⁵ + 1, starting from all ones, sent inverted) |
//! | order | each byte is sent with its last bit first |
//!
//! A [`Reader`] averages the samples over three quarters of a bit, compares each average
//! with the one a bit earlier, and takes the way the phase turned. A carrier that is not
//! where the receiver is tuned turns the phase too, so it does this under five assumed
//! offsets ([`OFFSETS`]), and for every place a bit may begin among the samples. Each of
//! those is followed by itself: there is no clock to recover, no offset to measure and no
//! level to set. The check sequence says which of them read a message.
//!
//! **The check sequence has 16 bits, and that is little.** Noise alone gives some hundred
//! stretches of the right length a minute at 96 000 samples a second (made-up noise, in
//! this crate's tests). One in 65 536 of those passes the check by chance: twice a day on
//! a channel with nothing on it, and four message types in 64 are position reports. One
//! report of a sender never heard before or again is worth little.
//!
//! **Only messages of 168 bits are read**, the length of both position reports. Of a
//! longer one, such as the one with a vessel's name, no more than the first 192 bits are
//! ever held, and they are never looked at. Of a message of 168 bits that is not a
//! position report the type is handed on and nothing else.
//!
//! What it cannot do: choose a channel out of a wider band (the caller hands over
//! samples of one channel, with the others filtered out); read two messages on top of
//! each other; or correct anything.

use crate::{decode_whole, Payload, Report, REPORT_BITS};

/// Bits a second on air.
pub const BIT_RATE: u32 = 9_600;
/// The fewest and the most samples to a bit: 38 400 to 192 000 samples a second.
pub const MIN_PER_BIT: usize = 4;
pub const MAX_PER_BIT: usize = 20;
/// The offsets of the carrier each message is tried under, as the turn they give in one
/// bit: cosine and sine of 0, 20 and 40 degrees either way, times 256. Twenty degrees a
/// bit are 533 Hz.
pub const OFFSETS: [[i64; 2]; 5] = [[256, 0], [241, 88], [241, -88], [196, 165], [196, -165]];
const CHECK_BITS: usize = 16;
/// Six 1s and the 0 before them are taken for data before the flag they belong to ends.
const FLAG_HEAD: usize = 7;

/// A message found in the samples, whose check sequence holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub report: Report,
    /// The sample in which the flag after the message was complete, counted from 0. Good
    /// to about a bit.
    pub last_sample: u64,
}

/// Running counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub samples: u64,
    /// Stretches of the right length between two flags, for each of which the check
    /// sequence is worked out. One message is counted once for every place among the
    /// samples and every offset under which it could be read.
    pub tries: u64,
    /// Messages handed on.
    pub messages: u64,
}

/// What is known of the bits read from one place among the samples under one offset.
#[derive(Clone, Copy)]
struct Bits {
    forward: bool,
    /// Data bits 1 in a row.
    ones: u8,
    /// A flag was seen and nothing since that cannot be a message.
    open: bool,
    /// Bits held; stops at the end of `held`.
    len: usize,
    /// The first bit in the lowest place of the first byte: the order of sending undone.
    held: [u8; 24],
}

impl Bits {
    const NONE: Bits = Bits { forward: false, ones: 0, open: false, len: 0, held: [0; 24] };

    fn hold(&mut self, bit: bool) {
        if self.len < 8 * self.held.len() {
            let (byte, at) = (self.len / 8, self.len % 8);
            self.held[byte] = self.held[byte] & !(1 << at) | (bit as u8) << at;
            self.len += 1;
        }
    }

    /// The next bit. True when it ends a flag with as many bits before it as a report
    /// and its check sequence have.
    fn next(&mut self, forward: bool) -> bool {
        let one = forward == self.forward;
        self.forward = forward;
        if one {
            self.ones = self.ones.saturating_add(1);
            // seven 1s are neither data nor a flag
            self.open &= self.ones < 7;
            self.hold(true);
            return false;
        }
        let ones = core::mem::take(&mut self.ones);
        match ones {
            5 => false,
            6 => {
                // the seven bits before this one are the flag's; its first 0 may have been
                // taken for a stuffed one, and then what is held is a bit too long
                let whole = self.open && self.len == REPORT_BITS + CHECK_BITS + FLAG_HEAD && self.held[23] & 0x7f == 0x7e;
                (self.open, self.len) = (true, 0);
                whole
            }
            _ => {
                self.hold(false);
                false
            }
        }
    }

    /// Reads what is held if the check sequence is right.
    fn report(&self) -> Option<Report> {
        let (data, sent) = self.held.split_at(REPORT_BITS / 8);
        if check_sequence(data) != u16::from_le_bytes([sent[0], sent[1]]) {
            return None;
        }
        let mut chars = [0u8; REPORT_BITS / 6];
        for (k, c) in chars.iter_mut().enumerate() {
            let six = (0..6).fold(0u8, |six, n| {
                let at = 6 * k + n;
                six << 1 | data[at / 8] >> (7 - at % 8) & 1
            });
            *c = if six < 40 { six + 48 } else { six + 56 };
        }
        decode_whole(&Payload { chars: &chars, fill: 0 }).ok()
    }
}

/// The check sequence of whole bytes whose lowest bit is sent first.
pub fn check_sequence(data: &[u8]) -> u16 {
    let mut rest = 0xffffu16;
    for byte in data {
        rest ^= *byte as u16;
        for _ in 0..8 {
            rest = if rest & 1 != 0 { rest >> 1 ^ 0x8408 } else { rest >> 1 };
        }
    }
    !rest
}

/// Reads samples of one channel.
#[derive(Clone)]
pub struct Reader {
    /// Samples to a bit.
    per_bit: usize,
    /// The last samples, as many as are averaged; the oldest at `oldest`.
    samples: [[i16; 2]; MAX_PER_BIT],
    averaged: usize,
    oldest: usize,
    sum: [i32; 2],
    /// The sums over the last bit, and the bits read from each place in it. `at` is the
    /// place in both.
    sums: [[i32; 2]; MAX_PER_BIT],
    bits: [[Bits; OFFSETS.len()]; MAX_PER_BIT],
    at: usize,
    last_message: Option<u64>,
    stats: Stats,
}

impl Reader {
    /// `None` unless the rate is a whole number of samples a bit, [`MIN_PER_BIT`] to
    /// [`MAX_PER_BIT`].
    pub fn new(rate_hz: u32) -> Option<Self> {
        let per_bit = (rate_hz / BIT_RATE) as usize;
        if !rate_hz.is_multiple_of(BIT_RATE) || !(MIN_PER_BIT..=MAX_PER_BIT).contains(&per_bit) {
            return None;
        }
        Some(Reader {
            per_bit,
            samples: [[0; 2]; MAX_PER_BIT],
            averaged: per_bit * 3 / 4,
            oldest: 0,
            sum: [0; 2],
            sums: [[0; 2]; MAX_PER_BIT],
            bits: [[Bits::NONE; OFFSETS.len()]; MAX_PER_BIT],
            at: 0,
            last_message: None,
            stats: Stats::default(),
        })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The next samples, I and Q, in pieces of any length. `sink` is given each message
    /// once.
    pub fn push(&mut self, samples: &[[i16; 2]], mut sink: impl FnMut(Received)) {
        for sample in samples {
            let gone = core::mem::replace(&mut self.samples[self.oldest], *sample);
            self.oldest = (self.oldest + 1) % self.averaged;
            for ((sum, new), old) in self.sum.iter_mut().zip(sample).zip(gone) {
                *sum += *new as i32 - old as i32;
            }
            let [i, q] = self.sum.map(i64::from);
            let [old_i, old_q] = core::mem::replace(&mut self.sums[self.at], self.sum).map(i64::from);
            // the angle from the average a bit ago to this one, as sine and cosine
            let (sine, cosine) = (q * old_i - i * old_q, i * old_i + q * old_q);
            let now = self.stats.samples;
            for (bits, [cos, sin]) in self.bits[self.at].iter_mut().zip(OFFSETS) {
                if !bits.next(sine * cos > cosine * sin) {
                    continue;
                }
                self.stats.tries += 1;
                // the same message, read from another place or under another offset
                if self.last_message.is_some_and(|last| now - last < 2 * self.per_bit as u64) {
                    continue;
                }
                if let Some(report) = bits.report() {
                    self.last_message = Some(now);
                    self.stats.messages += 1;
                    sink(Received { report, last_sample: now });
                }
            }
            self.at = (self.at + 1) % self.per_bit;
            self.stats.samples += 1;
        }
    }
}

/// Prints counts only: what was received is somebody's position.
impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader").field("per_bit", &self.per_bit).field("stats", &self.stats).finish_non_exhaustive()
    }
}
