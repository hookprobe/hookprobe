// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The control-message encoding of HSP: deterministic CBOR (RFC 8949) in a strict profile.
//!
//! **The profile.** A message is one CBOR data item. Allowed: unsigned and negative integers, byte strings,
//! text strings (valid UTF-8), arrays, maps, `false`, `true`, `null`. Refused: tags, floating-point and every
//! other simple value, indefinite lengths, and anything that is not in deterministic form (RFC 8949 section
//! 4.2.1): an integer or a length not in its shortest form, map keys not in the bytewise order of their
//! encodings, duplicate keys. Map keys are integers or text strings. Nothing may follow the item.
//!
//! **Why so strict.** The specification (section 5) requires a receiver to reject duplicate keys, non-canonical
//! encodings, oversized messages and deep nesting, and to never size anything from a length field before
//! checking it. With exactly one encoding per value, a message has one meaning, and a signature over its bytes
//! covers that meaning.
//!
//! **How it is used.** [`validate`] checks a whole message once against [`Limits`]. A [`Reader`] then walks the
//! validated bytes as a sequence of [`Item`]s and cannot meet anything the profile refuses. A [`Writer`] writes
//! the same profile into a caller's buffer and refuses to write keys out of order. Strings are borrowed from the
//! input: nothing is copied or allocated.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside an item, or a length runs past it.
    Truncated,
    /// Bytes after the one item.
    Trailing,
    /// A tag, a floating-point value, a simple value other than false/true/null, or a reserved encoding.
    Unsupported,
    /// An indefinite length.
    Indefinite,
    /// An integer or a length not in its shortest form.
    NotShortest,
    /// Map keys out of order, or a key twice.
    KeyOrder,
    /// A map key that is not an integer or a text string.
    KeyType,
    /// A text string that is not UTF-8.
    Utf8,
    /// Over a limit of [`Limits`].
    TooLarge,
    /// Nested deeper than [`Limits::depth`].
    TooDeep,
    /// The output buffer is full ([`Writer`]).
    Full,
}

/// The bounds a receiver enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of a whole message.
    pub size: usize,
    /// Arrays and maps inside one another.
    pub depth: usize,
    /// Items in the whole message (every key, value and element counts).
    pub items: usize,
}

impl Limits {
    /// The specification's bounds for a control message: 64 KiB, nesting 8.
    pub const CONTROL: Limits = Limits { size: 64 * 1024, depth: 8, items: 4096 };
}

/// One item of a message, in the order the bytes hold them. Arrays and maps give their length; their elements
/// (for a map: key, value, key, value) follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    Uint(u64),
    /// The integer `-1 - n`.
    Nint(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(u64),
    Map(u64),
    Bool(bool),
    Null,
}

/// The head of an item: its major type, the argument, and where its payload starts.
fn head(b: &[u8], at: usize) -> Result<(u8, u64, usize), Error> {
    let first = *b.get(at).ok_or(Error::Truncated)?;
    let (major, info) = (first >> 5, first & 0x1f);
    let (arg, len) = match info {
        0..=23 => (u64::from(info), 0),
        24..=27 => {
            let n = 1usize << (info - 24);
            let bytes = b.get(at + 1..at + 1 + n).ok_or(Error::Truncated)?;
            let v = bytes.iter().fold(0u64, |v, x| (v << 8) | u64::from(*x));
            // Shortest form: the value must not fit the next smaller encoding.
            let smallest = match n {
                1 => 24,
                2 => 1 << 8,
                4 => 1 << 16,
                _ => 1 << 32,
            };
            if v < smallest {
                return Err(Error::NotShortest);
            }
            (v, n)
        }
        31 => return Err(Error::Indefinite),
        _ => return Err(Error::Unsupported),
    };
    Ok((major, arg, at + 1 + len))
}

/// The item at `at` and where the next one starts. Strings are checked to lie inside `b`.
fn item(b: &[u8], at: usize) -> Result<(Item<'_>, usize), Error> {
    let (major, arg, p) = head(b, at)?;
    let span = |n: u64| -> Result<(&[u8], usize), Error> {
        let n = usize::try_from(n).map_err(|_| Error::Truncated)?;
        let end = p.checked_add(n).ok_or(Error::Truncated)?;
        Ok((b.get(p..end).ok_or(Error::Truncated)?, end))
    };
    Ok(match major {
        0 => (Item::Uint(arg), p),
        1 => (Item::Nint(arg), p),
        2 => {
            let (s, e) = span(arg)?;
            (Item::Bytes(s), e)
        }
        3 => {
            let (s, e) = span(arg)?;
            (Item::Text(core::str::from_utf8(s).map_err(|_| Error::Utf8)?), e)
        }
        4 => (Item::Array(arg), p),
        5 => (Item::Map(arg), p),
        6 => return Err(Error::Unsupported),
        _ => match (arg, p - at) {
            (20, 1) => (Item::Bool(false), p),
            (21, 1) => (Item::Bool(true), p),
            (22, 1) => (Item::Null, p),
            _ => return Err(Error::Unsupported),
        },
    })
}

struct Check<'l> {
    limits: &'l Limits,
    items: usize,
}

impl Check<'_> {
    /// Validate the item at `at` (and everything inside it): where the next item starts.
    fn value(&mut self, b: &[u8], at: usize, depth: usize) -> Result<usize, Error> {
        self.items += 1;
        if self.items > self.limits.items {
            return Err(Error::TooLarge);
        }
        let (it, mut p) = item(b, at)?;
        match it {
            Item::Array(n) | Item::Map(n) => {
                if depth >= self.limits.depth {
                    return Err(Error::TooDeep);
                }
                // Each element needs at least one byte (a map entry two): a count larger than the bytes left
                // cannot be real, and is refused before anything is done per element.
                let per = if matches!(it, Item::Map(_)) { 2 } else { 1 };
                let left = (b.len() - p.min(b.len())) as u64;
                if n.saturating_mul(per) > left {
                    return Err(Error::Truncated);
                }
                let mut last_key: Option<&[u8]> = None;
                for _ in 0..n {
                    if matches!(it, Item::Map(_)) {
                        let k_start = p;
                        let (k, k_end) = item(b, p)?;
                        if !matches!(k, Item::Uint(_) | Item::Nint(_) | Item::Text(_)) {
                            return Err(Error::KeyType);
                        }
                        self.items += 1;
                        if self.items > self.limits.items {
                            return Err(Error::TooLarge);
                        }
                        let key = b.get(k_start..k_end).ok_or(Error::Truncated)?;
                        if last_key.is_some_and(|l| key <= l) {
                            return Err(Error::KeyOrder);
                        }
                        last_key = Some(key);
                        p = k_end;
                    }
                    p = self.value(b, p, depth + 1)?;
                }
                Ok(p)
            }
            _ => Ok(p),
        }
    }
}

/// Check that `msg` is exactly one item in the profile and within `limits`.
pub fn validate(msg: &[u8], limits: &Limits) -> Result<(), Error> {
    if msg.len() > limits.size {
        return Err(Error::TooLarge);
    }
    let end = Check { limits, items: 0 }.value(msg, 0, 0)?;
    if end != msg.len() {
        return Err(Error::Trailing);
    }
    Ok(())
}

/// Walks a message that [`validate`] accepted, item by item.
pub struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader over `msg`, which must pass [`validate`] with `limits`; otherwise the error.
    pub fn new(msg: &'a [u8], limits: &Limits) -> Result<Self, Error> {
        validate(msg, limits)?;
        Ok(Self { b: msg, at: 0 })
    }

    /// Where the reader is, in bytes from the start of the message: the span of a value is the positions before
    /// and after [`Reader::skip`], and is a message of its own.
    pub fn position(&self) -> usize {
        self.at
    }

    /// The next item, or `None` at the end.
    pub fn next_item(&mut self) -> Option<Item<'a>> {
        let (it, p) = item(self.b, self.at).ok()?;
        self.at = p;
        Some(it)
    }

    /// Skip one whole value (with everything inside it), for a key whose value is not wanted.
    pub fn skip(&mut self) -> Option<()> {
        let mut pending = 1u64;
        while pending > 0 {
            pending -= 1;
            match self.next_item()? {
                Item::Array(n) => pending = pending.checked_add(n)?,
                Item::Map(n) => pending = pending.checked_add(n.checked_mul(2)?)?,
                _ => {}
            }
        }
        Some(())
    }
}

/// Writes the profile into a caller's buffer. Map keys must be written in order; a key out of order, or any item
/// that does not fit, is an error and the writer stops (every later call fails too).
pub struct Writer<'a> {
    out: &'a mut [u8],
    n: usize,
    failed: Option<Error>,
    /// Open maps: for each, the span of its last key, as written.
    keys: [(usize, usize); 8],
    depth: usize,
    /// Items still to come in each open container, and whether it is a map (whose items alternate key, value).
    left: [(u64, bool); 8],
}

impl<'a> Writer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self { out, n: 0, failed: None, keys: [(0, 0); 8], depth: 0, left: [(0, false); 8] }
    }

    /// The bytes written, if nothing failed and every container is complete.
    pub fn finish(self) -> Result<&'a [u8], Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.depth != 0 {
            return Err(Error::Truncated);
        }
        let n = self.n;
        self.out.get(..n).ok_or(Error::Full)
    }

    fn raw(&mut self, bytes: &[u8]) {
        if self.failed.is_some() {
            return;
        }
        match self.out.get_mut(self.n..self.n + bytes.len()) {
            Some(d) => {
                d.copy_from_slice(bytes);
                self.n += bytes.len();
            }
            None => self.failed = Some(Error::Full),
        }
    }

    fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        match v {
            0..=23 => self.raw(&[m | v as u8]),
            24..=0xff => self.raw(&[m | 24, v as u8]),
            0x100..=0xffff => {
                self.raw(&[m | 25]);
                self.raw(&(v as u16).to_be_bytes())
            }
            0x1_0000..=0xffff_ffff => {
                self.raw(&[m | 26]);
                self.raw(&(v as u32).to_be_bytes())
            }
            _ => {
                self.raw(&[m | 27]);
                self.raw(&v.to_be_bytes())
            }
        }
    }

    /// Bookkeeping for one item about to be written at `self.n`, of which `is_key` says whether it is a map key.
    fn begin(&mut self) -> Option<bool> {
        if self.failed.is_some() {
            return None;
        }
        let Some(d) = self.depth.checked_sub(1) else { return Some(false) };
        let (left, map) = *self.left.get(d)?;
        if left == 0 {
            self.failed = Some(Error::TooLarge);
            return None;
        }
        // In a map, an even count left means a key comes next.
        Some(map && left % 2 == 0)
    }

    /// After an item is complete: count it, close finished containers, check key order.
    fn end(&mut self, start: usize, is_key: bool) {
        if self.failed.is_some() {
            return;
        }
        if is_key {
            if let Some(d) = self.depth.checked_sub(1) {
                let (ks, ke) = self.keys.get(d).copied().unwrap_or((0, 0));
                let prev = self.out.get(ks..ke).unwrap_or(&[]);
                let this = self.out.get(start..self.n).unwrap_or(&[]);
                if ke > ks && this <= prev {
                    self.failed = Some(Error::KeyOrder);
                    return;
                }
                if let Some(k) = self.keys.get_mut(d) {
                    *k = (start, self.n);
                }
            }
        }
        while let Some(d) = self.depth.checked_sub(1) {
            let Some(l) = self.left.get_mut(d) else { return };
            l.0 -= 1;
            if l.0 > 0 {
                return;
            }
            // This container is complete: it counts as one item of its parent.
            self.depth = d;
            let Some(pd) = self.depth.checked_sub(1) else { return };
            let Some(pl) = self.left.get_mut(pd) else { return };
            if pl.0 > 1 {
                pl.0 -= 1;
                return;
            }
        }
    }

    fn scalar(&mut self, major: u8, v: u64, payload: &[u8], key_ok: bool) {
        let Some(is_key) = self.begin() else { return };
        if is_key && !key_ok {
            self.failed = Some(Error::KeyType);
            return;
        }
        let start = self.n;
        self.head(major, v);
        self.raw(payload);
        self.end(start, is_key);
    }

    pub fn uint(&mut self, v: u64) {
        self.scalar(0, v, &[], true);
    }

    /// The integer `-1 - n`.
    pub fn nint(&mut self, n: u64) {
        self.scalar(1, n, &[], true);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.scalar(2, b.len() as u64, b, false);
    }

    pub fn text(&mut self, s: &str) {
        self.scalar(3, s.len() as u64, s.as_bytes(), true);
    }

    pub fn bool(&mut self, v: bool) {
        self.scalar(7, if v { 21 } else { 20 }, &[], false);
    }

    pub fn null(&mut self) {
        self.scalar(7, 22, &[], false);
    }

    fn open(&mut self, major: u8, n: u64, map: bool) {
        let Some(is_key) = self.begin() else { return };
        if is_key {
            self.failed = Some(Error::KeyType);
            return;
        }
        let start = self.n;
        self.head(major, n);
        let items = if map { n.saturating_mul(2) } else { n };
        if items == 0 {
            self.end(start, false);
            return;
        }
        if self.depth >= self.left.len() {
            self.failed = Some(Error::TooDeep);
            return;
        }
        if let (Some(l), Some(k)) = (self.left.get_mut(self.depth), self.keys.get_mut(self.depth)) {
            *l = (items, map);
            *k = (0, 0);
        }
        self.depth += 1;
    }

    /// An array of `n` elements; the elements follow.
    pub fn array(&mut self, n: u64) {
        self.open(4, n, false);
    }

    /// A map of `n` entries; key, value, key, value follow, keys in order.
    pub fn map(&mut self, n: u64) {
        self.open(5, n, true);
    }
}
