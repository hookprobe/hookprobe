// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The pages of a public website on a cloud machine: from "a package lies on the disk" (`hal::pagestore`) to "it may be shown"
//! (`heqk_site::signed`). Every package goes this way, when it comes in and at each start.
//!
//! **Pages have a key of their own** (operator, 2027-01-01), and it is not a slot of `trustkeys`: an empty slot there falls back to
//! the boot key. Here no key means that no package is shown, and the boot key is not in reach of this file.
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Verifier};
use hal::pagestore::{Checked, Medium, Refusal};
use heqk_site::signed::{self, Bad, Proof};
use heqk_site::Site;

/// Ed25519 and SLH-DSA-SHA2-128s. Both signatures have to be right.
#[derive(Clone, Copy)]
pub struct Pair {
    pub ed: [u8; 32],
    pub slh: [u8; 32],
}

/// The key that signs pages and nothing else: the two public halves that `heqk-sign keygen` writes. A new
/// one is a new image, and what the old one signed is not shown by it.
pub const KEY: Option<Pair> = Some(Pair {
    ed: [
        0x51, 0x49, 0x9c, 0x90, 0xc7, 0xa6, 0x85, 0x95, 0xa0, 0xed, 0xfb, 0x27, 0xbf, 0x68, 0xbc, 0xed,
        0x26, 0xec, 0xcc, 0xf6, 0x70, 0xa7, 0x29, 0xa1, 0x03, 0xdf, 0xa2, 0xd0, 0x66, 0xbb, 0x7a, 0x7f,
    ],
    slh: [
        0x67, 0xa4, 0xf3, 0x71, 0x72, 0xd2, 0x58, 0xe2, 0x95, 0xe4, 0xab, 0xea, 0x1d, 0xe2, 0x89, 0xa2,
        0x98, 0x23, 0xbd, 0x80, 0xce, 0xff, 0xff, 0x6e, 0xd6, 0x55, 0x99, 0x95, 0xe7, 0xad, 0x32, 0x73,
    ],
});

/// The gate's key, only while the gate runs. In `sitegate` from the start: that image is for tests, and shows a website to a browser.
#[cfg(any(feature = "scsigate", feature = "sitegate"))]
static mut TEST: Option<Pair> = if cfg!(feature = "sitegate") { Some(test_key::TEST_KEY) } else { None };
#[cfg(feature = "sitegate")]
pub static TEST_SITE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pages/one"));

/// Without a key nothing is right, and nothing on the disk may be called wrong for that.
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn has_key() -> bool {
    key().is_some()
}

fn key() -> Option<Pair> {
    #[cfg(any(feature = "scsigate", feature = "sitegate"))]
    // SAFETY: core 0 only, written by the gate around its own calls.
    if let Some(p) = unsafe { *core::ptr::addr_of!(TEST) } {
        return Some(p);
    }
    KEY
}

fn signed_by_us(digest: &[u8; 32], ed: &[u8; signed::ED25519], slh: &[u8; signed::SLHDSA]) -> bool {
    let Some(k) = key() else { return false };
    let classic = ed25519_compact::PublicKey::new(k.ed).verify(digest, &ed25519_compact::Signature::new(*ed)).is_ok();
    classic && slh_dsa_sha2_128s::PublicKey::try_from_bytes(&k.slh).is_ok_and(|k| k.verify(digest, slh, signed::CONTEXT))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Store(Refusal),
    /// Its front is longer than the kernel has room for.
    Room,
    Package(Bad),
}

impl Why {
    /// Whether the package itself is at fault, so that `Store::failed` may take it away: only if it is not what was written. Whatever the table names was proven
    /// before it was named. So anything else says that THIS kernel cannot show it: it is older than the package's format or its key. Another one can, and finds it again.
    pub fn is_the_package(self) -> bool {
        self == Why::Store(Refusal::Damaged)
    }
}

/// Fills `out` with the package from its first byte on.
fn first<M: Medium + ?Sized>(m: &M, c: &Checked, out: &mut [u8], room: &mut [u8]) -> Result<(), Why> {
    let mut at = 0;
    while at < out.len() {
        let piece = c.read(m, at as u64, room).map_err(Why::Store)?;
        let n = piece.len().min(out.len() - at);
        if n == 0 {
            return Err(Why::Package(Bad::Shape)); // shorter than it says
        }
        out[at..at + n].copy_from_slice(&piece[..n]);
        at += n;
    }
    Ok(())
}

/// Reads the whole package once more: its front and both signatures at once, then every page against its sum in that front, a piece for each
/// [`Proving::step`], so that the machine goes on answering. Only a package that comes through here may be named and served. `room`: 512 bytes
/// at least, more is faster. Each call gets the package that it began with.
pub struct Proving<'f> {
    proof: Proof<'f>,
    at: u64,
}

impl<'f> Proving<'f> {
    pub fn begin<M: Medium + ?Sized>(m: &M, c: &Checked, front: &'f mut [u8], room: &mut [u8]) -> Result<Self, Why> {
        let p = *c.package();
        let head = front.get_mut(..signed::FIRST).ok_or(Why::Room)?;
        first(m, c, head, room)?;
        let n = signed::begins(head).ok_or(Why::Package(Bad::Shape))?;
        let front = front.get_mut(..n).ok_or(Why::Room)?;
        first(m, c, front, room)?;
        Ok(Self { proof: Proof::begin(front, p.len, p.version, signed_by_us).map_err(Why::Package)?, at: n as u64 })
    }

    /// The next piece. `true`: that was all of it.
    pub fn step<M: Medium + ?Sized>(&mut self, m: &M, c: &Checked, room: &mut [u8]) -> Result<bool, Why> {
        let piece = c.read(m, self.at, room).map_err(Why::Store)?;
        self.proof.feed(piece).map_err(Why::Package)?;
        self.at += piece.len() as u64;
        Ok(piece.is_empty())
    }

    pub fn done(self) -> Result<Site<'f>, Why> {
        self.proof.done().map_err(Why::Package)
    }
}

/// All of it in one go.
#[cfg(feature = "scsigate")]
fn proven<'f, M: Medium + ?Sized>(m: &M, c: &Checked, front: &'f mut [u8], room: &mut [u8]) -> Result<Site<'f>, Why> {
    let mut p = Proving::begin(m, c, front, room)?;
    while !p.step(m, c, room)? {}
    p.done()
}

/// The public halves of the key that `build.rs` makes for the gate.
#[cfg(any(feature = "scsigate", feature = "sitegate"))]
pub mod test_key {
    use super::Pair;
    include!(concat!(env!("OUT_DIR"), "/pages/key.rs"));
}

/// `[P-pages-signed]` (feature `scsigate`, QEMU gate only), on a disk in memory: a signed website is taken and read back, the next
/// one takes its place, and nothing else gets in. The key is made for this build (`build.rs`); no machine knows it.
#[cfg(feature = "scsigate")]
pub fn gate() -> bool {
    use hal::pagestore::{Store, HALF, HEAD};
    use hal::BlockErr;
    use test_key::TEST_KEY;
    static ONE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pages/one"));
    static TWO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pages/two"));
    /// Signed with another key.
    static OTHER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pages/other"));
    const N: usize = 96;
    /// The sectors that are used: the table, and the beginning of each half.
    struct Ram(&'static mut [[u8; 512]; 3 * N]);
    impl Ram {
        fn at(lba: u64) -> Result<usize, BlockErr> {
            let places = [(0, 0), (HEAD, N), (HEAD + HALF, 2 * N)];
            places.iter().find_map(|&(from, to)| lba.checked_sub(from).filter(|n| *n < N as u64).map(|n| to + n as usize)).ok_or(BlockErr::WriteRefused)
        }
    }
    impl Medium for Ram {
        fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
            for (i, s) in out.chunks_exact_mut(512).enumerate() {
                s.copy_from_slice(&self.0[Ram::at(lba + i as u64)?]);
            }
            Ok(())
        }
        fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
            for (i, s) in data.chunks_exact(512).enumerate() {
                self.0[Ram::at(lba + i as u64)?].copy_from_slice(s);
            }
            Ok(())
        }
        fn flush(&mut self) -> Result<(), BlockErr> {
            Ok(())
        }
    }
    static mut DISK: [[u8; 512]; 3 * N] = [[0; 512]; 3 * N];
    static mut FRONT: [u8; 16 * 1024] = [0; 16 * 1024];
    static mut ROOM: [u8; 4096] = [0; 4096];
    // SAFETY: core 0, once at the start; nothing else knows these three.
    let (mut m, front, room) = unsafe { (Ram(&mut *core::ptr::addr_of_mut!(DISK)), &mut *core::ptr::addr_of_mut!(FRONT), &mut *core::ptr::addr_of_mut!(ROOM)) };

    /// Brings `file` in as `version`, with the byte at `flip` changed on the way: what the disk checks is right, so only the signatures
    /// and the sums are left to find it.
    fn bring(s: &mut Store, m: &mut Ram, file: &[u8], version: u64, flip: Option<usize>, front: &mut [u8], room: &mut [u8]) -> Result<usize, Why> {
        let mut i = s.begin(m, version, file.len() as u64).map_err(Why::Store)?;
        for (k, piece) in file.chunks(1000).enumerate() {
            let p = &mut room[..piece.len()];
            p.copy_from_slice(piece);
            if let Some(b) = flip.and_then(|f| f.checked_sub(k * 1000)).and_then(|f| p.get_mut(f)) {
                *b ^= 1;
            }
            i.write(m, p).map_err(Why::Store)?;
        }
        let mut c = i.finish(m).map_err(Why::Store)?;
        let c = loop {
            if let Some(c) = c.step(m, room).map_err(Why::Store)? {
                break c;
            }
        };
        let n = proven(m, &c, front, room)?.len();
        let c = s.name(m, c).map_err(Why::Store)?;
        s.serve(m, c).map_err(Why::Store)?;
        Ok(n)
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-pages-signed] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let mut s = Store::new(0);
    let refused = |why| Err(Why::Package(why));
    row("without the gate's key: what it signed is not shown, by this image's own key or none", bring(&mut s, &mut m, ONE, 1, None, front, room) == refused(Bad::Signature));
    // SAFETY: as above
    unsafe { *core::ptr::addr_of_mut!(TEST) = Some(TEST_KEY) };
    let from = crate::clock::ticks();
    let n = bring(&mut s, &mut m, ONE, 1, None, front, room);
    let ms = crate::clock::ticks().wrapping_sub(from) * 1000 / crate::clock::freq().max(1);
    row("with the key it is taken and served", n.is_ok_and(|n| n > 0) && s.hold().is_some_and(|h| { let v = h.package().version; s.release(h); v == 1 }));
    row("signed with another key", bring(&mut s, &mut m, OTHER, 3, None, front, room) == refused(Bad::Signature));
    row("another generation than it came in with", bring(&mut s, &mut m, TWO, 9, None, front, room) == refused(Bad::Generation));
    row("one bit of a page", bring(&mut s, &mut m, TWO, 2, Some(TWO.len() - 1), front, room) == refused(Bad::Pages));
    row("one bit of each signature", [8, 72].iter().all(|at| bring(&mut s, &mut m, TWO, 2, Some(*at), front, room) == refused(Bad::Signature)));
    row("one bit of the front", bring(&mut s, &mut m, TWO, 2, Some(signed::PLACE + 100), front, room).is_err());
    // the fields of a later format: whole on the disk, and no reason to take it away
    row("a package of a format that it does not know", bring(&mut s, &mut m, TWO, 2, Some(signed::PLACE + 60), front, room).is_err_and(|why| why == Why::Package(Bad::Front(heqk_site::Refusal::Unknown)) && !why.is_the_package()));
    row("a room that is too small", bring(&mut s, &mut m, TWO, 2, None, &mut front[..signed::FIRST], room) == Err(Why::Room));
    let old = s.hold();
    row("after all that the first one is still served", old.as_ref().is_some_and(|h| h.package().version == 1));
    row("the next one takes its place, while somebody reads the first", bring(&mut s, &mut m, TWO, 2, None, front, room).is_ok() && old.as_ref().is_some_and(|h| h.read(&m, 0, room).is_ok_and(|b| b == &ONE[..b.len()])));
    // what a start does
    let mut again = Store::new(0);
    let found = again.table(&m).ok().and_then(|t| again.check(&t)).and_then(|mut c| loop {
        match c.step(&m, room) {
            Ok(Some(c)) => break Some(c),
            Ok(None) => {}
            Err(_) => break None,
        }
    });
    row("after a start the second one is found", found.as_ref().is_some_and(|c| c.package().version == 2));
    good &= found.is_some_and(|c| crate::visitors::gate(&mut m, &mut again, c, TWO, room));
    // SAFETY: as above
    unsafe { *core::ptr::addr_of_mut!(TEST) = None };
    kprint!(" [P-pages-signed] {} the key for pages in this image: {}; a package of {} bytes, in and proven, {} ms\n", if good { "PASS" } else { "FAIL" }, if KEY.is_some() { "there" } else { "none, so none is shown" }, ONE.len(), ms);
    good
}
