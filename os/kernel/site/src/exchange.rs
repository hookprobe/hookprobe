// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the isolated page server says to the kernel about one request, and the kernel's answer made of it. The server writes with
//! [`Server::page`], the kernel reads with [`take`]; the bytes between them are the output of one call.
//!
//! **They are numbers, and no byte that goes to a visitor.** The kernel writes the answer itself ([`crate::head`]), from the front
//! that it has proven. A stranger who got hold of the server could show other visitors a wrong page of this website, and nothing else.
//!
//! | Bytes | What |
//! |---|---|
//! | none at all | the head of the request is not complete: ask again when more of it is there |
//! | 0..4 | status, u32 |
//! | 4..8 | bytes of the input that were this request, u32. 0: the connection ends |
//! | 8..12 | the number of the entry, u32. The highest number: none |
//! | 12..16 | 1: the entry is in the second package. 2: only the head was asked for. 3: both. u32 |
//! | 16..24 | where in the input the question stands, and how long it is, u32 each. With status 100: 0, and how many bytes of a form follow |
//!
//! Little-endian.
use crate::{front, head, say, Answer, Said, Served, Site, HEAD_MAX, OUT};

/// The bytes that the server says, and the longest request that needs one call.
pub const SAID: usize = 24;
pub const REQUEST_MAX: usize = HEAD_MAX;

/// The page server of one website, with what it keeps from one request to the next.
pub struct Server<'a>(Option<Served<'a>>);

impl<'a> Server<'a> {
    pub const fn new() -> Self {
        Self(None)
    }

    /// Reads all of the front, once after each start. The front of a second package follows it without a gap. `false`: one of
    /// them is not good, and there is nothing to serve. After that the kernel starts it with the signed front alone.
    pub fn start(&mut self, fronts: &'a [u8]) -> bool {
        self.0 = front(fronts).and_then(|n| fronts.split_at_checked(n)).and_then(|(signed, second)| {
            let mut served = Served::from(Site::open(signed).ok()?);
            if !second.is_empty() {
                served.add(second).ok()?;
            }
            Some(served)
        });
        self.0.is_some()
    }

    /// The bytes that it said, in `out`, 0 for "read more". `None` without a website, or if `out` is smaller than [`SAID`].
    pub fn page(&self, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let site = self.0.as_ref()?;
        let out = out.first_chunk_mut::<SAID>()?;
        let Some(s) = say(site, input) else { return Some(0) };
        let number = |n: usize| u32::try_from(n).ok();
        let entry = match s.entry {
            Some(n) => number(n)?,
            None => u32::MAX,
        };
        let numbers = [u32::from(s.status), number(s.used)?, entry, u32::from(s.added) | u32::from(s.head_only) << 1, number(s.question.0)?, number(s.question.1)?];
        for (to, n) in out.as_chunks_mut::<4>().0.iter_mut().zip(numbers) {
            *to = n.to_le_bytes();
        }
        Some(SAID)
    }
}

impl Default for Server<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// The kernel's side: the answer to the request in `input`, the one that the server was given. `out` is what the server said, and not
/// empty; `site` is the kernel's own, proven. The head goes to `to`. `None`: the server broke the rules; close the connection and treat
/// it like a fault.
pub fn take(out: &[u8], site: &Served<'_>, input: &[u8], to: &mut [u8; OUT]) -> Option<Answer> {
    if out.len() != SAID {
        return None;
    }
    let mut numbers = [0u32; 6];
    for (n, from) in numbers.iter_mut().zip(out.as_chunks::<4>().0) {
        *n = u32::from_le_bytes(*from);
    }
    let [status, used, entry, flags, at, len] = numbers;
    let number = |n: u32| usize::try_from(n).ok();
    if flags > 3 {
        return None;
    }
    let said = Said {
        status: u16::try_from(status).ok()?,
        used: number(used)?,
        entry: if entry == u32::MAX { None } else { Some(number(entry)?) },
        added: flags & 1 != 0,
        head_only: flags & 2 != 0,
        question: (number(at)?, number(len)?),
    };
    head(site, &said, input, to)
}
