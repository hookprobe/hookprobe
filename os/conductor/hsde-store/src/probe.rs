// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The speed test of phase 1b: what a processor needs to pack, unpack, filter and group, one core, in memory.
//!
//! It answers two questions before the format is fixed: is the interleaved layout faster than the plain one on an
//! A76, and how many numbers a second can a core read. It needs no disk, no network and no allocation: the caller lends the
//! memory and a clock. **It checks every result,** so a fast wrong answer shows as [`Row::wrong`].
//!
//! Lend much more memory than the processor's caches hold (4 MiB or more on a CM5), or the figures are those of the
//! cache. The blocks hold generated numbers that have exactly the width of the row and no exceptions.
use crate::pack::{pack, unpack, Values, BLOCK, HEAD};

/// The widths tested: a flag, a kind, a node number, a port, a time, a byte count.
pub const WIDTHS: [u32; 6] = [2, 4, 12, 16, 20, 24];
/// Groups of the grouping step.
pub const GROUPS: usize = 2048;

/// The memory of the test beside the packed bytes: 24 KiB, too large for a worker core's stack.
pub struct Work {
    a: Values,
    b: Values,
    groups: [u64; GROUPS],
}

impl Work {
    /// Empty working memory, for a `static` or an arena.
    pub const fn new() -> Self {
        Work { a: [0; BLOCK], b: [0; BLOCK], groups: [0; GROUPS] }
    }
}

impl Default for Work {
    fn default() -> Self {
        Self::new()
    }
}

/// One width. The times are the clock's own ticks for all `numbers` together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub width: u32,
    /// Numbers read by each step.
    pub numbers: u64,
    /// Making the numbers is not in it.
    pub pack: u64,
    /// The layout of [`crate::pack`], with the sum of the numbers.
    pub interleaved: u64,
    /// The same numbers in the plain layout, one after the other, with their sum.
    pub plain: u64,
    /// Unpack, keep the numbers under the middle, count them and add them up.
    pub filter: u64,
    /// Unpack and add one to a group chosen by the number.
    pub group: u64,
    /// Blocks or totals that were not what they had to be. Anything but 0 makes the row worthless.
    pub wrong: u32,
}

/// The generated number at a place: the same on every machine.
fn number(block: usize, i: usize, width: u32) -> u32 {
    let x = (((block * BLOCK + i) as u64) ^ 0x9E37_79B9).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let v = (x >> 40) as u32 & ((1u32 << width) - 1);
    // The first two keep the base at 0 and the width at `width`.
    match i {
        0 => 0,
        1 => (1u32 << width) - 1,
        _ => v,
    }
}

/// The plain layout: number after number in 64-bit words, for a width of at most 32.
fn plain_unpack(bytes: &[u8], width: usize, out: &mut Values) -> Option<()> {
    let words = bytes.as_chunks::<8>().0;
    let mask = (1u64 << width) - 1;
    for (i, to) in out.iter_mut().enumerate() {
        let (k, shift) = (i * width / 64, i * width % 64);
        let mut x = u64::from_le_bytes(*words.get(k)?) >> shift;
        if shift + width > 64 {
            x |= u64::from_le_bytes(*words.get(k + 1)?) << (64 - shift);
        }
        *to = (x & mask) as u32;
    }
    Some(())
}

fn plain_pack(values: &Values, width: usize, out: &mut [u8]) -> Option<()> {
    out.fill(0);
    let words = out.as_chunks_mut::<8>().0;
    for (i, v) in values.iter().enumerate() {
        let (k, shift) = (i * width / 64, i * width % 64);
        let wide = u128::from(*v) << shift;
        for (k, part) in [(k, wide as u64), (k + 1, (wide >> 64) as u64)] {
            if part != 0 {
                let w = words.get_mut(k)?;
                *w = (u64::from_le_bytes(*w) | part).to_le_bytes();
            }
        }
    }
    Some(())
}

fn sum(v: &Values) -> u64 {
    v.iter().map(|x| u64::from(*x)).sum()
}

/// Run one width over as many blocks as `memory` holds, both layouts one after the other in the same memory.
/// `None` if it does not hold one block.
pub fn row(width: u32, memory: &mut [u8], work: &mut Work, clock: &mut dyn FnMut() -> u64) -> Option<Row> {
    if !WIDTHS.contains(&width) {
        return None;
    }
    let size = HEAD + BLOCK / 8 * width as usize;
    let blocks = memory.len() / size;
    if blocks == 0 {
        return None;
    }
    let mut r = Row { width, numbers: (blocks * BLOCK) as u64, ..Row::default() };
    let half = 1u32 << (width - 1);
    let (mut total, mut under, mut under_sum) = (0u64, 0u64, 0u64);
    for (b, place) in memory.chunks_exact_mut(size).enumerate() {
        for (i, v) in work.a.iter_mut().enumerate() {
            *v = number(b, i, width);
            total += u64::from(*v);
            if *v < half {
                under += 1;
                under_sum += u64::from(*v);
            }
        }
        let t = clock();
        let used = pack(&work.a, place);
        r.pack += clock().wrapping_sub(t);
        r.wrong += u32::from(used != Ok(size));
    }

    let t = clock();
    let mut got = 0u64;
    for place in memory.chunks_exact(size) {
        r.wrong += u32::from(unpack(place, &mut work.a) != Ok((BLOCK, size)));
        got = got.wrapping_add(sum(&work.a));
    }
    r.interleaved = clock().wrapping_sub(t);
    r.wrong += u32::from(got != total);

    let t = clock();
    let (mut n, mut s) = (0u64, 0u64);
    for place in memory.chunks_exact(size) {
        r.wrong += u32::from(unpack(place, &mut work.a).is_err());
        let mut some = 0u32;
        for v in &work.a {
            let keep = u32::from(*v < half);
            some += keep;
            s += u64::from(*v & keep.wrapping_neg());
        }
        n += u64::from(some);
    }
    r.filter = clock().wrapping_sub(t);
    r.wrong += u32::from((n, s) != (under, under_sum));

    work.groups.fill(0);
    let t = clock();
    for place in memory.chunks_exact(size) {
        r.wrong += u32::from(unpack(place, &mut work.a).is_err());
        for v in &work.a {
            if let Some(g) = work.groups.get_mut(*v as usize % GROUPS) {
                *g += 1;
            }
        }
    }
    r.group = clock().wrapping_sub(t);
    r.wrong += u32::from(work.groups.iter().sum::<u64>() != r.numbers);

    for (b, place) in memory.chunks_exact_mut(size).enumerate() {
        for (i, v) in work.b.iter_mut().enumerate() {
            *v = number(b, i, width);
        }
        r.wrong += u32::from(plain_pack(&work.b, width as usize, place).is_none());
    }
    let t = clock();
    let mut got = 0u64;
    for place in memory.chunks_exact(size) {
        r.wrong += u32::from(plain_unpack(place, width as usize, &mut work.b).is_none());
        got = got.wrapping_add(sum(&work.b));
    }
    r.plain = clock().wrapping_sub(t);
    r.wrong += u32::from(got != total);
    Some(r)
}
