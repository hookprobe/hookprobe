// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! An answer on its way from the isolated page server to the kernel, which sends it. The server writes with [`Server::page`],
//! the kernel reads with [`take_from`]; the bytes between them are the output of one call.
//!
//! | Bytes | What |
//! |---|---|
//! | none at all | the head of the request is not complete: ask again when more of it is there |
//! | 0..4 | status, u16, and 1 if the connection may stay open, u16 |
//! | 4..8 | bytes of the input that were this request, u32 |
//! | 8..16 | which bytes of the package follow the head: from where, u64 |
//! | 16..24 | and how many, u64 |
//! | 24..32 | 0: they are in the signed package. 1: in the second one, u64 |
//! | the rest | the head, as it goes to the visitor |
//!
//! Little-endian.
use crate::{answer_from, front, Served, Site, HEAD_MAX, OUT};

/// The bytes in front of the head.
pub const PLACE: usize = 32;
/// Room for one answer, and for the longest request that needs one call.
pub const ANSWER_MAX: usize = PLACE + OUT;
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

    /// The bytes of the answer in `out`, 0 for "read more". `None` without a website, or if `out` is smaller than [`ANSWER_MAX`].
    pub fn page(&self, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let site = self.0.as_ref()?;
        let (place, rest) = out.split_first_chunk_mut::<PLACE>()?;
        let Some(a) = answer_from(site, input, rest.first_chunk_mut()?) else { return Some(0) };
        let all = u32::from(a.status) | u32::from(a.keep) << 16;
        let numbers = [u64::from(all) | u64::from(u32::try_from(a.used).ok()?) << 32, u64::try_from(a.from).ok()?, u64::try_from(a.bytes).ok()?, u64::from(a.added)];
        for (to, n) in place.as_chunks_mut::<8>().0.iter_mut().zip(numbers) {
            *to = n.to_le_bytes();
        }
        PLACE.checked_add(a.head)
    }
}

impl Default for Server<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// An answer as the kernel may use it: every number is checked against what the kernel knows itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Taken<'o> {
    pub status: u16,
    pub head: &'o [u8],
    /// Which bytes of the package follow the head. They lie in the package, behind its front: everything there is public.
    pub from: usize,
    pub bytes: usize,
    /// The second package, not the signed one.
    pub added: bool,
    pub keep: bool,
    pub used: usize,
}

/// Reads an answer that is not empty. `input` is how many bytes the server was given, `front` and `package` how long those two
/// are. `None`: the server broke the rules; close the connection and treat it like a fault.
pub fn take(out: &[u8], input: usize, front: usize, package: usize) -> Option<Taken<'_>> {
    take_from(out, input, (front, package), None)
}

/// The same for a website with a second package: of each, how long its front is and how long all of it.
pub fn take_from(out: &[u8], input: usize, signed: (usize, usize), second: Option<(usize, usize)>) -> Option<Taken<'_>> {
    let (place, head) = out.split_first_chunk::<PLACE>()?;
    let mut numbers = [0u64; 4];
    for (n, from) in numbers.iter_mut().zip(place.as_chunks::<8>().0) {
        *n = u64::from_le_bytes(*from);
    }
    let [all, from, bytes, which] = numbers;
    let (front, package) = match which {
        0 => signed,
        1 => second?,
        _ => return None,
    };
    let (status, keep, used) = (u16::try_from(all & 0xffff).ok()?, (all >> 16) & 0xffff, usize::try_from(all >> 32).ok()?);
    let (from, bytes) = (usize::try_from(from).ok()?, usize::try_from(bytes).ok()?);
    let in_the_pages = bytes == 0 || (from >= front && from.checked_add(bytes)? <= package);
    let whole = head.starts_with(b"HTTP/1.1 ") && head.ends_with(b"\r\n\r\n") && head.len() <= OUT;
    // an open connection must have got further, or the same request would be answered for ever
    let ends = used <= input && (keep == 0 || (keep == 1 && used > 0));
    ((200..600).contains(&status) && whole && in_the_pages && ends).then_some(Taken { status, head, from, bytes, added: which == 1, keep: keep == 1, used })
}
