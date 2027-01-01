// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One block of up to [`BLOCK`] numbers in as few bits as they need.
//!
//! **How.** The smallest value is the base; each number is kept as its difference to the base, in `width` bits. A few
//! numbers that need more bits stand behind the block as exceptions, when that is smaller. The width is the one that
//! gives the fewest bytes.
//!
//! **Interleaved.** Number `i` stands in lane `i % 32`, row `i / 32`. Each lane is a stream of 32-bit words of its own, and
//! word `k` of all lanes lies together. Unpacking one row is then the same shift and mask on 32 neighbours, which a
//! processor with vector instructions does several at a time, and one without them does no slower than the plain
//! layout. The idea is published as FastLanes (Afroozeh and Boncz, VLDB 2023); this code is our own.
//!
//! | Bytes | Meaning |
//! |---|---|
//! | 2 | how many numbers, 1 to 1,024 |
//! | 1 | `width`, 0 to 32 |
//! | 1 | zero |
//! | 4 | the base |
//! | 2 | how many exceptions |
//! | 2 | zero |
//! | 128 x `width` | the words, little-endian |
//! | 6 each | exceptions: place (2), difference (4), in order of place |
//!
//! **Damaged input.** [`unpack`] checks every length and place before it uses them and never panics. It cannot know
//! whether a number is the one that was packed: that is the duty of the segment's encryption tag. A number that is a
//! place in a list has to be checked against that list by whoever uses it.

/// Numbers in a full block.
pub const BLOCK: usize = 1024;
/// Lanes, and rows, of a block.
pub const LANES: usize = 32;
/// Bytes before the words.
pub const HEAD: usize = 12;
/// Bytes of one word of every lane.
pub const ROW: usize = LANES * 4;
/// Bytes of one exception.
pub const EXCEPTION: usize = 6;
/// The most bytes one block can take: 32 bits a number and no exception.
pub const MAX_PACKED: usize = HEAD + 32 * ROW;

/// Why a block was not packed or not unpacked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No number, or more than [`BLOCK`].
    Count,
    /// The room for the packed bytes is too small.
    Room,
    /// The input ends inside the block.
    Truncated,
    /// A width over 32, or a byte that must be zero is not.
    Head,
    /// An exception out of order, outside the block, or one that would have fitted.
    Exception,
}

/// The numbers of one block; the ones after the count are of no meaning.
pub type Values = [u32; BLOCK];

fn bits(x: u32) -> usize {
    (32 - x.leading_zeros()) as usize
}

/// The width that gives the fewest bytes, with the number of exceptions it leaves.
fn best_width(values: &[u32], base: u32) -> (usize, usize) {
    let mut need = [0usize; 33];
    for v in values {
        if let Some(n) = need.get_mut(bits(v.wrapping_sub(base))) {
            *n += 1;
        }
    }
    let (mut best, mut width, mut left, mut over) = (usize::MAX, 0, 0, values.len());
    for (w, n) in need.iter().enumerate() {
        over -= n;
        let cost = w * ROW + over * EXCEPTION;
        if cost < best {
            (best, width, left) = (cost, w, over);
        }
    }
    (width, left)
}

/// The bytes that [`pack`] would take.
pub fn size(values: &[u32]) -> usize {
    let base = values.iter().min().copied().unwrap_or(0);
    let (width, over) = best_width(values, base);
    HEAD + width * ROW + over * EXCEPTION
}

/// Pack 1 to [`BLOCK`] numbers into `out` and return the bytes used. [`MAX_PACKED`] bytes are always enough.
pub fn pack(values: &[u32], out: &mut [u8]) -> Result<usize, Error> {
    let count = u16::try_from(values.len()).map_err(|_| Error::Count)?;
    if values.len() > BLOCK {
        return Err(Error::Count);
    }
    let base = *values.iter().min().ok_or(Error::Count)?;
    let (width, over) = best_width(values, base);
    let words = width * ROW;
    let used = HEAD + words + over * EXCEPTION;
    let out = out.get_mut(..used).ok_or(Error::Room)?;
    out.fill(0);
    let (head, rest) = out.split_at_mut_checked(HEAD).ok_or(Error::Room)?;
    let (body, tail) = rest.split_at_mut_checked(words).ok_or(Error::Room)?;
    let [c, w, b, e] = [&count.to_le_bytes()[..], &[width as u8, 0], &base.to_le_bytes(), &(over as u16).to_le_bytes()];
    for (to, from) in head.iter_mut().zip(c.iter().chain(w).chain(b).chain(e)) {
        *to = *from;
    }
    let mut tail = tail.as_chunks_mut::<EXCEPTION>().0.iter_mut();
    for (i, v) in values.iter().enumerate() {
        let d = v.wrapping_sub(base);
        if bits(d) > width {
            let ([p0, p1], [d0, d1, d2, d3]) = ((i as u16).to_le_bytes(), d.to_le_bytes());
            *tail.next().ok_or(Error::Room)? = [p0, p1, d0, d1, d2, d3];
            continue;
        }
        let (lane, bit) = (i % LANES, i / LANES * width);
        let wide = u64::from(d) << (bit % 32);
        for (k, part) in [(bit / 32, wide as u32), (bit / 32 + 1, (wide >> 32) as u32)] {
            if part != 0 {
                let at = k * ROW + lane * 4;
                let word: &mut [u8; 4] = body.get_mut(at..at + 4).and_then(|w| w.try_into().ok()).ok_or(Error::Room)?;
                *word = (u32::from_le_bytes(*word) | part).to_le_bytes();
            }
        }
    }
    Ok(used)
}

/// One row: the same shift and mask on 32 neighbours.
#[inline(always)]
fn rows<const W: usize>(words: &[[u8; ROW]], base: u32, out: &mut Values) -> Option<()> {
    let mask = if W == 32 { u32::MAX } else { (1u32 << W) - 1 };
    for (r, to) in out.as_chunks_mut::<LANES>().0.iter_mut().enumerate() {
        let (k, shift) = (r * W / 32, r * W % 32);
        let low = words.get(k)?.as_chunks::<4>().0;
        if shift + W > 32 {
            let high = words.get(k + 1)?.as_chunks::<4>().0;
            for ((t, a), b) in to.iter_mut().zip(low).zip(high) {
                let x = u32::from_le_bytes(*a) >> shift | u32::from_le_bytes(*b) << (32 - shift);
                *t = (x & mask).wrapping_add(base);
            }
        } else {
            for (t, a) in to.iter_mut().zip(low) {
                *t = (u32::from_le_bytes(*a) >> shift & mask).wrapping_add(base);
            }
        }
    }
    Some(())
}

macro_rules! by_width {
    ($width:expr, $words:expr, $base:expr, $out:expr; $($n:literal)*) => {
        match $width {
            0 => { $out.fill($base); Some(()) }
            $($n => rows::<$n>($words, $base, $out),)*
            _ => None,
        }
    };
}

/// How many bytes the block that begins like this takes. [`unpack`] checks the rest of what the first bytes say.
pub fn need(head: &[u8; HEAD]) -> usize {
    let [_, _, width, _, _, _, _, _, e0, e1, _, _] = *head;
    HEAD + usize::from(width) * ROW + usize::from(u16::from_le_bytes([e0, e1])) * EXCEPTION
}

/// Unpack the block at the start of `bytes` into `out`. Returns how many numbers it holds and how many bytes it took.
/// After an error `out` holds nothing of use.
pub fn unpack(bytes: &[u8], out: &mut Values) -> Result<(usize, usize), Error> {
    let (head, rest) = bytes.split_first_chunk::<HEAD>().ok_or(Error::Truncated)?;
    let [c0, c1, width, z0, b0, b1, b2, b3, e0, e1, z1, z2] = *head;
    let (count, over) = (usize::from(u16::from_le_bytes([c0, c1])), usize::from(u16::from_le_bytes([e0, e1])));
    let base = u32::from_le_bytes([b0, b1, b2, b3]);
    if count == 0 || count > BLOCK {
        return Err(Error::Count);
    }
    if width > 32 || [z0, z1, z2] != [0; 3] {
        return Err(Error::Head);
    }
    let width = usize::from(width);
    let (words, rest) = rest.split_at_checked(width * ROW).ok_or(Error::Truncated)?;
    let exceptions = rest.get(..over * EXCEPTION).ok_or(Error::Truncated)?;
    let words = words.as_chunks::<ROW>().0;
    by_width!(width, words, base, out; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)
        .ok_or(Error::Truncated)?;
    let mut next = 0;
    for [p0, p1, d0, d1, d2, d3] in exceptions.as_chunks::<EXCEPTION>().0 {
        let (place, d) = (usize::from(u16::from_le_bytes([*p0, *p1])), u32::from_le_bytes([*d0, *d1, *d2, *d3]));
        if place < next || place >= count || bits(d) <= width {
            return Err(Error::Exception);
        }
        *out.get_mut(place).ok_or(Error::Exception)? = base.wrapping_add(d);
        next = place + 1;
    }
    Ok((count, HEAD + words.len() * ROW + exceptions.len()))
}
