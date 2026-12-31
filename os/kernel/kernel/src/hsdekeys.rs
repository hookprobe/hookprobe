// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! KR-16 (bench feature `hsdekeys`): the kernel's half of sealing the event store HSDE. HSDE names a page ([`Name`]) and never
//! gets a key; `hal::pagekeys` has the keys and keeps them on the data partition; the cipher is here.
//!
//! The last 64 bytes of a page:
//!
//! | Bytes | |
//! |---|---|
//! | 0..24 | the nonce: a keyed hash over the page's name, its data and bytes 40..64. Two pages share one only when they are the same, whatever the random numbers are worth |
//! | 24..40 | the check value (XChaCha20-Poly1305) over the name, the data and bytes 40..64 |
//! | 40..44 | the number of the key |
//! | 44..64 | 0 |
//!
//! **Not in any image, and no key is made on a device:** nothing calls this outside of its test. The store on a device is a
//! decision of the operator's of its own.

use hal::pagekeys::{Cipher, Fault, Of as Set, PageKeys, COPY, HEAD, SAVED};
use hal::BlockDev;
use hsde_store::log::Page;
use hsde_store::round::{Keys, Of};
use hsde_store::seal::{Name, Seal, DATA};

const NO: usize = DATA + 40;
/// A page's name and what is covered of its tail.
const COVERED: usize = 19 + 24;

/// Whoever seals for HSDE.
pub struct Holder<D: BlockDev> {
    pub dev: D,
    keys: PageKeys,
    root: Root,
    random: fn(&mut [u8; 32]) -> bool,
}
impl<D: BlockDev> Holder<D> {
    /// `at`: the first sector for the keys (`datavol::PAGE_KEYS`). `random`: a real source, or `false`.
    pub fn new(dev: D, at: u64, srk: &[u8; 32], random: fn(&mut [u8; 32]) -> bool) -> Self {
        let prk = boot_abi::kdf::hkdf_extract(b"HQ-pagekeys-v1", srk);
        Holder { dev, keys: PageKeys::new(at, crate::datavol::PAGE_KEYS.1 / 2), root: Root(boot_abi::kdf::hkdf_expand32(&prk, b"pagekeys")), random }
    }
    /// A tenant leaves: its keys are overwritten, and with them all it had here.
    pub fn forget(&mut self, tenant: u16) -> Result<(), Fault> {
        self.keys.forget(&mut self.dev, &self.root, tenant)
    }
}

/// Seals the two copies of the keys, under the device's own secret.
struct Root([u8; 32]);
impl Cipher for Root {
    fn seal(&self, copy: &mut [u8; COPY], gen: u64) -> bool {
        const _: () = assert!(HEAD == crate::seal::SEAL_HDR_LEN);
        crate::seal::seal_in_place(&self.0, &crate::seal::cfg_policy(0), copy, SAVED, gen).is_ok()
    }
    fn open(&self, copy: &mut [u8; COPY]) -> Option<u64> {
        crate::seal::unseal_in_place(&self.0, &crate::seal::cfg_policy(0), copy).ok().filter(|(n, _)| *n == SAVED).map(|(_, gen)| gen)
    }
    fn was(&self, copy: &[u8; COPY]) -> bool {
        copy.starts_with(crate::seal::SEAL_MAGIC)
    }
}

fn set(of: Of) -> Set {
    match of {
        Of::Machine => Set::Machine,
        Of::Tenant(t) => Set::Tenant(t),
    }
}
fn whose(name: &Name) -> Set {
    match name {
        Name::Chapter { tenant, .. } => Set::Tenant(*tenant),
        Name::Log(_) | Name::List { .. } => Set::Machine,
    }
}
fn number(page: &Page) -> u32 {
    page[NO..].first_chunk().map_or(0, |b| u32::from_le_bytes(*b))
}
fn covered(name: &Name, tail: &[u8]) -> [u8; COVERED] {
    let mut b = [0; COVERED];
    b[..19].copy_from_slice(&name.bytes());
    b[19..].copy_from_slice(&tail[40..64]);
    b
}

impl<D: BlockDev> Seal for Holder<D> {
    type Error = Fault;
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), Fault> {
        use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
        let (no, key) = self.keys.newest(&mut self.dev, &self.root, whose(name), &mut self.random)?;
        let (data, tail) = page.split_at_mut(DATA);
        tail.fill(0);
        tail[40..44].copy_from_slice(&no.to_le_bytes());
        let c = covered(name, tail);
        let h = boot_abi::kdf::hmac_sha256_2(&boot_abi::kdf::hmac_sha256(key, b"nonce"), &c, data);
        let t = XChaCha20Poly1305::new(key.into()).encrypt_in_place_detached(XNonce::from_slice(&h[..24]), &c, data).map_err(|_| Fault::Random)?;
        tail[..24].copy_from_slice(&h[..24]);
        tail[24..40].copy_from_slice(&t);
        Ok(())
    }
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, Fault> {
        use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
        let Some(key) = self.keys.numbered(&mut self.dev, &self.root, whose(name), number(page))? else { return Ok(false) };
        let (data, tail) = page.split_at_mut(DATA);
        let c = covered(name, tail);
        Ok(XChaCha20Poly1305::new(key.into()).decrypt_in_place_detached(XNonce::from_slice(&tail[..24]), &c, data, Tag::from_slice(&tail[24..40])).is_ok())
    }
}
impl<D: BlockDev> Keys for Holder<D> {
    fn two(&mut self, of: Of) -> Result<bool, Fault> {
        self.keys.two(&mut self.dev, &self.root, set(of))
    }
    fn begin(&mut self, of: Of) -> Result<(), Fault> {
        self.keys.begin(&mut self.dev, &self.root, set(of), &mut self.random)
    }
    fn end(&mut self, of: Of) -> Result<(), Fault> {
        self.keys.end(&mut self.dev, &self.root, set(of))
    }
    fn old(&self, name: &Name, page: &Page) -> bool {
        self.keys.is_older(whose(name), number(page))
    }
}

/// `[P-hsdekeys]`: the store's own round through these calls, on disks in memory.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use hsde_store::catalogue::{Catalogue, Shelf};
    use hsde_store::intake::{Clock, Event, Intake, Kind, Taken, Writer};
    use hsde_store::log::{Got, Log, Store};
    use hsde_store::round::{Gone, Memory, Round, Step};
    use hsde_store::seal::Sealed;
    const RING: u64 = 6;
    const N: usize = (crate::datavol::PAGE_KEYS.1 / 2 + COPY as u64 / 512) as usize;
    static mut KEYDISK: [[u8; 512]; N] = [[0; 512]; N];
    /// The log's head and ring, then the list's head. `None`: nothing there.
    static mut PAGES: [Option<Page>; RING as usize + 2] = [None; RING as usize + 2];
    static mut WAS: [Option<Page>; RING as usize + 1] = [None; RING as usize + 1];
    static mut IN: Intake<256> = Intake::new();
    static mut COLS: [[u32; hsde_store::pack::BLOCK]; hsde_store::segment::COLUMNS] = [[0; hsde_store::pack::BLOCK]; hsde_store::segment::COLUMNS];
    static mut LEFT: u32 = u32::MAX;
    static mut DRAWN: u8 = 0;
    struct Mem;
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            N as u64
        }
        fn read_block(&self, at: u64, out: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            *out = *unsafe { &*core::ptr::addr_of!(KEYDISK) }.get(at as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, at: u64, b: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if unsafe { LEFT } == 0 {
                return Err(hal::BlockErr::Io);
            }
            unsafe { LEFT -= 1 }
            *unsafe { &mut *core::ptr::addr_of_mut!(KEYDISK) }.get_mut(at as usize).ok_or(hal::BlockErr::OutOfRange)? = *b;
            Ok(())
        }
    }
    struct Pages;
    impl Pages {
        fn at(&mut self, i: u64) -> &mut Option<Page> {
            unsafe { &mut (*core::ptr::addr_of_mut!(PAGES))[i as usize] }
        }
        fn read(&mut self, i: u64, out: &mut Page) -> Result<Got, ()> {
            Ok(match self.at(i) {
                Some(p) => { *out = *p; Got::Page }
                None => Got::Nothing,
            })
        }
    }
    impl Store for Pages {
        type Error = ();
        fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, ()> {
            self.read(key, out)
        }
        fn put(&mut self, key: u64, page: &Page) -> Result<(), ()> {
            *self.at(key) = Some(*page);
            Ok(())
        }
        fn commit(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }
    /// The list's head only: no chapter is made here.
    impl Shelf for Pages {
        type Error = ();
        fn get(&mut self, thing: u64, page: u64, _: Option<u16>, out: &mut Page) -> Result<Got, ()> {
            if (thing, page) == (0, 0) { self.read(RING + 1, out) } else { Ok(Got::Nothing) }
        }
        fn put(&mut self, thing: u64, page: u64, _: Option<u16>, from: &Page) -> Result<(), ()> {
            *(if (thing, page) == (0, 0) { Ok(self.at(RING + 1)) } else { Err(()) })? = Some(*from);
            Ok(())
        }
        fn remove(&mut self, _: u64) -> Result<(), ()> {
            Ok(())
        }
        fn after(&mut self, _: u64) -> Result<Option<u64>, ()> {
            Ok(None)
        }
        fn commit(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }
    struct Goes(u32);
    impl Gone for Goes {
        fn device(&self, _: u16, device: u32) -> bool {
            device == self.0
        }
        fn place(&self, _: u16, _: u32) -> bool {
            false
        }
    }
    // not random: every key of this test is another one, and that is all it needs
    fn draw(b: &mut [u8; 32]) -> bool {
        unsafe { DRAWN += 1; b.fill(DRAWN) }
        true
    }
    let holder = |srk: u8| Holder::new(Mem, 0, &[srk; 32], draw);
    let keydisk = || unsafe { &mut *core::ptr::addr_of_mut!(KEYDISK) };
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        arch_aarch64::_print(format_args!("   [P-hsdekeys] {} {}\n", if ok { "ok  " } else { "FAIL" }, what));
    };

    let mut h = holder(7);
    let ch = |tenant, page| Name::Chapter { tenant, thing: 5, page };
    let plain = |x: u8| { let mut p = [0; hsde_store::log::PAGE]; p[..DATA].iter_mut().enumerate().for_each(|(i, b)| *b = i as u8 ^ x); p };
    let mut sealed = plain(1);
    let ok = h.seal(&ch(1, 0), &mut sealed).is_ok();
    let clear = sealed[..DATA].windows(8).any(|w| plain(1)[..DATA].windows(8).take(256).any(|p| p == w));
    let mut p = sealed;
    let ok = ok && !clear && holder(7).open(&ch(1, 0), &mut p) == Ok(true) && p[..DATA] == plain(1)[..DATA];
    row("a page is sealed, and opens after a restart", ok);
    let mut other = [ch(1, 1), ch(2, 0), Name::Log(5), Name::List { thing: 5, page: 0 }].into_iter();
    let ok = other.all(|n| { let mut p = sealed; h.open(&n, &mut p) == Ok(false) && p == sealed });
    row("under another name, or for another tenant, it does not", ok);
    let ok = (0..DATA).step_by(97).chain(DATA..DATA + 64).all(|i| { let mut p = sealed; p[i] ^= 0x10; h.open(&ch(1, 0), &mut p) == Ok(false) });
    row("nor with one bit changed: 42 places of the data, and every byte of the tail", ok);
    let (mut a, mut b) = (plain(2), plain(3));
    let ok = h.seal(&ch(1, 0), &mut a).is_ok() && h.seal(&ch(1, 0), &mut b).is_ok() && a[DATA..DATA + 24] != b[DATA..DATA + 24];
    row("the same page written twice with other bytes has another nonce", ok);

    // the store's own round: device 3 goes, device 5 stays
    let mut inn = unsafe { &mut *core::ptr::addr_of_mut!(IN) };
    let who = Writer::new(0, 1, true, &[Kind::Detection]);
    let mut seq = 0;
    let mut come = |inn: &mut Intake<256>, device, n| (0..n).all(|_| {
        seq += 1;
        let e = Event { kind: Kind::Detection, schema: 1, clock: Clock::Own, start: 1, seq, occurred: seq, device, body: [device; 8] };
        inn.take(&who, &e.write(), seq) == Taken::Kept
    });
    let mut place = Sealed { under: Pages, keys: h };
    let round = (|| {
        let mut log = Log::open(&mut place, RING).ok()?;
        log.hold(0);
        let mut c = Catalogue::<4>::open(&mut place, 100, Some(1)).ok()?;
        let mut came = true;
        for _ in 0..2 {
            came &= come(inn, 3, 25) && come(inn, 5, 25);
            log.save(&mut place, &mut inn, 1).ok()?;
        }
        // what a thief copied before
        let (was, pages) = unsafe { (&mut *core::ptr::addr_of_mut!(WAS), &*core::ptr::addr_of!(PAGES)) };
        was.copy_from_slice(&pages[..RING as usize + 1]);
        let mut opened = |k: &mut Holder<Mem>| unsafe { &*core::ptr::addr_of!(WAS) }.iter().enumerate().filter(|(i, p)| p.is_some_and(|mut p| k.open(&Name::Log(*i as u64), &mut p) == Ok(true))).count();
        let before = opened(&mut place.keys);
        // everything has another home now, so the log may let go
        log.hold(u64::MAX - 1);
        let (mut r, mut waits) = (Round::begin(&mut log, &mut place, &[1]).ok()?, 0);
        let two = place.keys.two(Of::Machine) == Ok(true) && place.keys.two(Of::Tenant(1)) == Ok(true);
        for _ in 0..200 {
            let mut m = Memory { old: &mut [], new: &mut [], parts: &mut [], events: &mut [], sort: &mut [], used: &mut [], notes: &mut [], columns: unsafe { &mut *core::ptr::addr_of_mut!(COLS) } };
            match r.step(&mut c, &log, &mut place, &Goes(3), &mut m).ok()? {
                Step::More => {}
                Step::Log => {
                    waits += 1;
                    came &= come(inn, 5, 60);
                    log.save(&mut place, &mut inn, 2).ok()?;
                    log.clear(&mut place, RING).ok()?;
                }
                Step::Done => {
                    let after = opened(&mut place.keys);
                    let one = place.keys.two(Of::Machine) == Ok(false) && place.keys.two(Of::Tenant(1)) == Ok(false);
                    let mut b = [0; hsde_store::log::PAGE];
                    let all = log.pages().all(|p| log.read(&mut place, p, &mut b).is_ok_and(|mut e| e.all(|(_, e)| !matches!(e, hsde_store::log::Entry::Event(s) if s.event.device == 3))));
                    return Some((came, before, two, waits, after, one, all && !log.pages().is_empty()));
                }
            }
        }
        None
    })();
    row("a round of the store: the pages from before it open until its end and never again, and device 5 is still there",
        matches!(round, Some((true, 3.., true, 1.., 0, true, true))));
    let mut old = sealed;
    row("a chapter's page from before it neither", place.keys.open(&ch(1, 0), &mut old) == Ok(false));

    let mut h = place.keys;
    let mut p = plain(4);
    let ok = h.seal(&ch(2, 0), &mut p).is_ok() && h.forget(2) == Ok(()) && { let mut q = p; h.open(&ch(2, 0), &mut q) == Ok(false) };
    let ok = ok && h.seal(&ch(2, 0), &mut plain(4)).is_ok() && h.open(&ch(2, 0), &mut p) == Ok(false);
    row("a tenant that left: its pages do not open, also not for one that gets its number", ok);
    unsafe { LEFT = 2 }
    let (a, b) = (h.begin(Of::Machine), h.two(Of::Machine));
    unsafe { LEFT = u32::MAX }
    row("the power goes between the two copies: no answer, and after a start the new key is there", (a, b) == (Err(Fault::Disk), Err(Fault::Disk)) && holder(7).two(Of::Machine) == Ok(true));
    let mut q = plain(5);
    row("the disk in another device: an error, not \"damaged\", and nothing is written over", holder(8).seal(&ch(1, 0), &mut q) == Err(Fault::Lost) && holder(7).two(Of::Machine) == Ok(true));
    let ok = !keydisk().iter().any(|b| (1..=unsafe { DRAWN }).any(|k| b.windows(16).any(|w| w == [k; 16])));
    row("no key can be read on the disk", ok);
    keydisk().fill([0; 512]);
    row("after a factory reset: new keys, and nothing from before opens", { let mut h = holder(7); let mut p = sealed; h.seal(&ch(1, 0), &mut plain(1)).is_ok() && h.open(&ch(1, 0), &mut p) == Ok(false) });
    arch_aarch64::_print(format_args!(" [P-hsdekeys] {} — KR-16: the kernel seals the pages of the event store; two generations of keys for the machine and {} tenants, two sealed copies ({:?})\n", if good { "PASS" } else { "FAIL" }, hal::pagekeys::TENANTS, round));
    good
}
