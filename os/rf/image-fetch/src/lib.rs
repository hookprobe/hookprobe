// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # image-fetch
//!
//! How the bytes of an update image reach a sensor unit. The command "offer an update
//! image" (`sensor-command`) names an image by its version counter, length and
//! measurement and carries none of it. This is the rest: **the unit asks for one block at
//! a time, in order, and the node answers.**
//!
//! ```text
//! node ── offer: counter, length, measurement ─────────► unit
//! node ◄── request: which image, from which byte, how many ── unit   ┐ until the
//! node ── block: which image, from which byte, the bytes ──► unit   ┘ last byte
//! ```
//!
//! - **The unit sets the pace.** One request is out at a time, and a shortest time lies
//!   between two, so that an update does not crowd out observations. A node that is asked
//!   nothing sends nothing.
//! - **A lost datagram is asked for again**, a set number of times. Then the fetch has
//!   failed, and a new offer starts a new one.
//! - **A block is taken only if it is the one asked for**: that image, that byte, that many
//!   bytes. So the unit's writer is handed each byte once, in order, and never past the
//!   length that was offered.
//! - **The node keeps nothing** between two requests ([`serve`]).
//!
//! ## Layout, version 0
//!
//! **A proposal**: the telemetry contract (`docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`,
//! section 5) does not say how an image travels. Little-endian. A request is the first 20
//! bytes alone; a block is the same 20 and then its bytes.
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | Major version (0) |
//! | 1 | 1 | Minor version |
//! | 2 | 1 | Type (1 request, 2 block) |
//! | 3 | 1 | Reserved, zero |
//! | 4 | 8 | The first eight bytes of the image's measurement: which image |
//! | 12 | 4 | The offset of the first byte |
//! | 16 | 2 | How many bytes: asked for, or following. A block of none: the node does not have them |
//! | 18 | 2 | Reserved, zero |
//!
//! ## Not here
//!
//! - **Whether the image is the offered one, or genuine.** The caller hashes what it is
//!   handed and compares it with the measurement, and the first stage checks the signatures
//!   at the next start. Nothing here trusts a byte.
//! - **The channel.** Both kinds travel inside it, in a stream of their own. Without it
//!   anybody on the wire could make a fetch fail, though not make a unit run anything.
//! - **Storage.** What `sensor-update` asks to be stored before the first byte is written is
//!   the caller's to store.
//!
//! No time here has been measured on a unit, so nothing has a default. `no_std`, no heap.

pub const MAJOR: u8 = 0;
pub const MINOR: u8 = 0;
/// Bytes of a request, and of a block before its image bytes.
pub const HEADER_LEN: usize = 20;
/// The most image bytes in one block: with the header and the channel's own bytes it stays
/// inside one Ethernet frame.
pub const MAX_BLOCK: usize = 1024;
pub const MEASUREMENT_LEN: usize = 32;

const REQUEST: u8 = 1;
const BLOCK: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How many bytes to ask for at a time, 1 to [`MAX_BLOCK`].
    pub block: u16,
    /// How long a request waits for its block.
    pub answer_within_us: u64,
    /// How often one block is asked for before the fetch has failed. Not zero.
    pub tries: u8,
    /// The shortest time from one request to the next.
    pub gap_us: u64,
}

/// The image on offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    pub length: u32,
    pub measurement: [u8; MEASUREMENT_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Send this.
    Ask([u8; HEADER_LEN]),
    Nothing,
    /// One block was asked for as often as allowed. It stays so.
    Failed,
}

/// The bytes that come next in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block<'a> {
    pub offset: u32,
    pub bytes: &'a [u8],
    /// The image is whole now.
    pub last: bool,
}

/// Why a datagram was not taken. None but [`Refusal::Gone`] changes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It does not read as a block.
    Malformed,
    UnknownVersion { major: u8 },
    /// Another image, another place, another length, or nothing was asked for: a late or
    /// repeated answer.
    NotAsked,
    /// The node does not have what was asked for. The fetch has failed.
    Gone,
}

/// The unit's side: one image being fetched.
#[derive(Debug, Clone, Copy)]
pub struct Fetch {
    cfg: Config,
    image: Image,
    /// Bytes handed out so far.
    taken: u32,
    /// Requests for the block that comes next.
    asked: u8,
    /// When the last request went out.
    asked_us: Option<u64>,
    /// An answer to it is still waited for.
    waiting: bool,
    failed: bool,
}

impl Fetch {
    /// `None`: a value of `cfg` cannot work, or the image is empty.
    pub fn new(cfg: Config, image: Image) -> Option<Fetch> {
        let works = cfg.block > 0 && cfg.block as usize <= MAX_BLOCK && cfg.tries > 0 && image.length > 0;
        works.then_some(Fetch { cfg, image, taken: 0, asked: 0, asked_us: None, waiting: false, failed: false })
    }

    pub fn image(&self) -> &Image {
        &self.image
    }
    /// How many bytes were handed out.
    pub fn taken(&self) -> u32 {
        self.taken
    }
    pub fn whole(&self) -> bool {
        self.taken == self.image.length
    }

    fn next_len(&self) -> u16 {
        (self.image.length - self.taken).min(self.cfg.block as u32) as u16
    }

    /// What to do now. To be called only while there is a channel.
    pub fn step(&mut self, now_us: u64) -> Step {
        if self.failed {
            return Step::Failed;
        }
        let since = self.asked_us.map_or(u64::MAX, |at| now_us.saturating_sub(at));
        if self.whole() || since < self.cfg.gap_us || (self.waiting && since < self.cfg.answer_within_us) {
            return Step::Nothing;
        }
        if self.asked == self.cfg.tries {
            self.failed = true;
            return Step::Failed;
        }
        self.asked += 1;
        self.asked_us = Some(now_us);
        self.waiting = true;
        Step::Ask(header(REQUEST, &self.image.measurement, self.taken, self.next_len()))
    }

    /// The channel is gone, and with it any answer under way. The fetch goes on where it was
    /// when there is a new one, and the block that comes next has all its tries again.
    pub fn link_down(&mut self) {
        (self.asked, self.waiting) = (0, false);
    }

    /// A datagram of the image stream.
    pub fn on_block<'a>(&mut self, d: &'a [u8]) -> Result<Block<'a>, Refusal> {
        let (head, bytes) = read(d, BLOCK)?;
        // a late answer to an earlier try is as good as one to the last
        if self.failed || self.asked == 0 || head.tag != tag(&self.image.measurement) || head.offset != self.taken {
            return Err(Refusal::NotAsked);
        }
        if head.len as usize != bytes.len() {
            return Err(Refusal::Malformed);
        }
        if bytes.is_empty() {
            self.failed = true;
            return Err(Refusal::Gone);
        }
        if head.len != self.next_len() {
            return Err(Refusal::NotAsked);
        }
        self.taken += head.len as u32;
        (self.asked, self.waiting) = (0, false);
        Ok(Block { offset: head.offset, bytes, last: self.whole() })
    }
}

/// The node's side: the answer to one request, written to `out`, and its length. `image` is
/// the image on offer and `measurement` what the offer said of it; a request for anything
/// else is answered with a block of no bytes. `None`: it is no request, or `out` is shorter
/// than the answer.
pub fn serve(request: &[u8], measurement: &[u8; MEASUREMENT_LEN], image: &[u8], out: &mut [u8]) -> Option<usize> {
    let (head, rest) = read(request, REQUEST).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let from = image.get(head.offset as usize..).filter(|_| head.tag == tag(measurement)).unwrap_or(&[]);
    let bytes = &from[..from.len().min(head.len as usize).min(MAX_BLOCK)];
    let to = out.get_mut(..HEADER_LEN + bytes.len())?;
    let mut answer = header(BLOCK, measurement, head.offset, bytes.len() as u16);
    // the image that was asked for, which may not be the one on offer
    answer[4..12].copy_from_slice(&head.tag);
    to[..HEADER_LEN].copy_from_slice(&answer);
    to[HEADER_LEN..].copy_from_slice(bytes);
    Some(to.len())
}

struct Head {
    tag: [u8; 8],
    offset: u32,
    len: u16,
}

fn tag(measurement: &[u8; MEASUREMENT_LEN]) -> [u8; 8] {
    core::array::from_fn(|i| measurement[i])
}

fn header(kind: u8, measurement: &[u8; MEASUREMENT_LEN], offset: u32, len: u16) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    (h[0], h[1], h[2]) = (MAJOR, MINOR, kind);
    h[4..12].copy_from_slice(&tag(measurement));
    h[12..16].copy_from_slice(&offset.to_le_bytes());
    h[16..18].copy_from_slice(&len.to_le_bytes());
    h
}

/// The header of a datagram of this kind, and what follows it. A later minor version may have
/// used the reserved bytes.
fn read(d: &[u8], kind: u8) -> Result<(Head, &[u8]), Refusal> {
    let (h, rest) = d.split_first_chunk::<HEADER_LEN>().ok_or(Refusal::Malformed)?;
    if h[0] != MAJOR {
        return Err(Refusal::UnknownVersion { major: h[0] });
    }
    if h[2] != kind || (h[1] == MINOR && (h[3], h[18], h[19]) != (0, 0, 0)) {
        return Err(Refusal::Malformed);
    }
    let head = Head {
        tag: core::array::from_fn(|i| h[4 + i]),
        offset: u32::from_le_bytes([h[12], h[13], h[14], h[15]]),
        len: u16::from_le_bytes([h[16], h[17]]),
    };
    Ok((head, rest))
}

#[cfg(test)]
mod tests;
