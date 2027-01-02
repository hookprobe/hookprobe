// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D2, rights `Store` and `Timer` (bench `apps`): what an installed program keeps, and who wakes it. The form on
//! the disk is `hal::appdata`, the exchange is `hal::appabi`.
//!
//! A program has no way to the disk. It ends its call with the wish for a block, the kernel does it, and calls it again. So
//! [`call`] is [`Program::call`] with the wishes in between. The program names a number and nothing else.
//!
//! - **The key** comes from the device's secret, the program's name and random bytes that are erased when the program is taken
//!   away. Two programs have two keys, and an update of a program has the same as before.
//! - **Limits.** One request has so much time, disk and program together, and one program so many written blocks a day: a
//!   program that writes without end would wear out the device's memory.

use crate::apps::{Answer, Program};
use hal::appabi as abi;
use hal::appdata::{self as data, Got, DATA, PAGE};
use hal::BlockDev;

/// So long one request may take, with all blocks and pieces. Nothing else runs meanwhile.
pub const MOST_US: u64 = if crate::apps::REAL { 40_000 } else { 4_000_000 };
/// Blocks one program may write in a day since its start: all it can have, twice.
const WRITES: u32 = 2 * data::BLOCKS;
const DAY_MS: u64 = 24 * 3600 * 1000;

/// Where the device keeps the data of all programs, and with what.
#[derive(Clone, Copy)]
pub struct Vault {
    /// The first sector.
    pub start: u64,
    /// From the device's secret, for this only.
    pub root: [u8; 32],
    pub random: fn() -> Option<[u8; 16]>,
}

pub struct Key {
    pub cipher: [u8; 32],
    pub nonce: [u8; 32],
}
impl Key {
    fn new(root: &[u8; 32], name: &[u8; 16], random: &[u8; 32]) -> Key {
        use boot_abi::kdf::{hkdf_expand32, hkdf_extract};
        let mut salt = [0; 48];
        salt[..16].copy_from_slice(name);
        salt[16..].copy_from_slice(random);
        let prk = hkdf_extract(&salt, root);
        Key { cipher: hkdf_expand32(&prk, b"HQ-app-data-v1 cipher"), nonce: hkdf_expand32(&prk, b"HQ-app-data-v1 nonce") }
    }
}
impl Key {
    /// Closes `d`. The first 40 bytes of `tail` are for it.
    pub fn close(&self, named: &[u8], d: &mut [u8], tail: &mut [u8]) -> bool {
        use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
        let h = boot_abi::kdf::hmac_sha256_2(&self.nonce, named, d);
        tail[..24].copy_from_slice(&h[..24]);
        let Ok(t) = XChaCha20Poly1305::new((&self.cipher).into()).encrypt_in_place_detached(XNonce::from_slice(&h[..24]), named, d) else { return false };
        tail[24..40].copy_from_slice(&t);
        true
    }
    pub fn open(&self, named: &[u8], d: &mut [u8], tail: &[u8]) -> bool {
        use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
        XChaCha20Poly1305::new((&self.cipher).into()).decrypt_in_place_detached(XNonce::from_slice(&tail[..24]), named, d, Tag::from_slice(&tail[24..40])).is_ok()
    }
}
/// XChaCha20-Poly1305. The nonce is a keyed hash over the name and the data, so it repeats only for the same block with the
/// same content, whatever the random numbers are worth.
impl data::Seal for Key {
    fn seal(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool {
        let (d, tail) = page.split_at_mut(DATA);
        self.close(named, d, tail)
    }
    fn open(&self, named: &[u8], page: &mut [u8; PAGE]) -> bool {
        let (d, tail) = page.split_at_mut(DATA);
        Key::open(self, named, d, tail)
    }
}

/// What the kernel knows about the data and the clock of the program in one place.
pub struct Kept {
    vault: Option<Vault>,
    place: usize,
    name: [u8; 16],
    store_kib: u32,
    /// Found or begun at the first wish.
    open: Option<(data::Place, Key)>,
    since_ms: u64,
    writes: u32,
    /// The clock's last call, or the start.
    called_ms: Option<u64>,
}

impl Kept {
    pub const NONE: Kept = Kept { vault: None, place: 0, name: [0; 16], store_kib: 0, open: None, since_ms: 0, writes: 0, called_ms: None };

    pub fn new(vault: Option<Vault>, place: usize, name: &[u8; 16], blocks: u32) -> Kept {
        Kept { vault, place, name: *name, store_kib: blocks * 4, since_ms: crate::superv::now_ms(), ..Kept::NONE }
    }

    /// Its place and key. `begin`: it has none yet and is about to write.
    fn open<D: BlockDev + ?Sized>(&mut self, dev: &mut D, begin: bool) -> Result<Option<&(data::Place, Key)>, ()> {
        if self.open.is_none() {
            let v = self.vault.ok_or(())?;
            let r = match data::random(dev, v.start, self.place, &self.name).map_err(|_| ())? {
                Some(r) => r,
                None if !begin => return Ok(None),
                None => {
                    let (a, b) = ((v.random)().ok_or(())?, (v.random)().ok_or(())?);
                    let mut r = [0; 32];
                    r[..16].copy_from_slice(&a);
                    r[16..].copy_from_slice(&b);
                    data::begin(dev, v.start, self.place, &self.name, &r).map_err(|_| ())?;
                    r
                }
            };
            self.open = Some((data::Place::new(v.start, self.place, &r, self.store_kib), Key::new(&v.root, &self.name, &r)));
        }
        Ok(self.open.as_ref())
    }

    fn read<D: BlockDev + ?Sized>(&mut self, dev: &mut D, n: u32, page: &mut [u8; PAGE]) -> u32 {
        let Ok(o) = self.open(dev, false) else { return abi::BLOCK_NOT };
        match o.map(|(p, key)| p.read(dev, key, n, page)) {
            None | Some(Ok(Got::Empty)) => abi::BLOCK_EMPTY,
            Some(Ok(Got::Data)) => abi::BLOCK_DATA,
            Some(Ok(Got::Damaged)) => abi::BLOCK_DAMAGED,
            Some(Err(_)) => abi::BLOCK_NOT,
        }
    }

    fn write<D: BlockDev + ?Sized>(&mut self, dev: &mut D, n: u32, page: &mut [u8; PAGE], room: &mut [u8; PAGE]) -> u32 {
        let now = crate::superv::now_ms();
        if now.saturating_sub(self.since_ms) >= DAY_MS {
            (self.since_ms, self.writes) = (now, 0);
        }
        if self.writes >= WRITES {
            return abi::BLOCK_NOT;
        }
        self.writes += 1;
        match self.open(dev, true) {
            Ok(Some((p, key))) if p.write(dev, key, n, page, room).is_ok() => abi::BLOCK_KEPT,
            _ => abi::BLOCK_NOT,
        }
    }
}

/// `p.call`, and every block the program asks for on the way. An answer that takes too long is given up: [`Answer::NotNow`],
/// and the program hears of it with its next command.
pub fn call<D: BlockDev + ?Sized>(p: &mut Program, k: &mut Kept, dev: &mut D, cmd: u32, input: &[u8]) -> Answer {
    static mut IN: [u8; abi::BLOCK_MAX] = [0; abi::BLOCK_MAX];
    static mut PAGES: [[u8; PAGE]; 2] = [[0; PAGE]; 2];
    // SAFETY: core 0, and nothing below comes back here
    let (to, [page, room]) = unsafe { (&mut *core::ptr::addr_of_mut!(IN), &mut *core::ptr::addr_of_mut!(PAGES)) };
    let t = crate::clock::ticks();
    let mut a = p.call(cmd, input);
    while let Answer::Block { write, number } = a {
        if crate::clock::ticks().wrapping_sub(t) * 1_000_000 / crate::clock::freq().max(1) > MOST_US {
            return Answer::NotNow;
        }
        let word = if write {
            p.output(0, to);
            page[..DATA].copy_from_slice(&to[4..]);
            k.write(dev, number, page, room)
        } else {
            k.read(dev, number, page)
        };
        to[..4].copy_from_slice(&word.to_le_bytes());
        let n = if word == abi::BLOCK_DATA {
            to[4..].copy_from_slice(&page[..DATA]);
            to.len()
        } else {
            4
        };
        a = p.call(abi::CMD_BLOCK, &to[..n]);
    }
    a
}

/// Call the program if its clock says so. The first time comes one period after its start.
pub fn clock<D: BlockDev + ?Sized>(p: &mut Program, k: &mut Kept, dev: &mut D, now_ms: u64) {
    if p.timer_s == 0 {
        return;
    }
    let last = *k.called_ms.get_or_insert(now_ms);
    if now_ms.saturating_sub(last) < p.timer_s as u64 * 1000 {
        return;
    }
    let a = call(p, k, dev, abi::CMD_TIMER, &(crate::ioc::now_unix() as u64).to_le_bytes());
    if let Answer::Out { more: true, .. } = a {
        p.too_long();
    }
    // One that waits after a failure, or has used its second, is asked again soon. One that was given up is not.
    if a != Answer::NotNow || p.ran_ms() >= now_ms {
        k.called_ms = Some(now_ms);
    }
}

/// `[P-app-data]`: two programs that keep something on one disk, from the first block to the removal.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn selftest() -> bool {
    use crate::applive::{Live, State};
    use crate::apps::testdisk::{Disk, KEPT, ROOM, SECTORS_KEPT, START};
    use crate::apps::{self, NotIn, Why};
    use hal::appstore::{self as st, PLACES};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    macro_rules! pkg { ($n:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/app/", $n, ".hqw")) }; }
    static KEEP: &[u8] = pkg!("keep");
    static KEEP2: &[u8] = pkg!("keep2");
    static OTHER: &[u8] = pkg!("other");
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    if KEEP.is_empty() {
        kprint!(" [P-app-data] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-data] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    // SAFETY: boot, core 0, this function only; the rooms are handed out again only after everything in them has ended
    let mut d = unsafe { Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS)) };
    let rooms = || unsafe { &mut *core::ptr::addr_of_mut!(ROOMS) }.each_mut().map(|r| &mut r[..]);
    let used = || (arch_aarch64::framefree::stats().in_use, apps::lost(), apps::memory_used());
    let before = used();
    // the test's own: this build has no source of random numbers
    fn random() -> Option<[u8; 16]> {
        static mut N: u8 = 0;
        // SAFETY: boot, core 0
        unsafe {
            N = N.wrapping_add(1);
            Some([N; 16])
        }
    }
    let vault = Some(Vault { start: KEPT, root: [0x5a; 32], random });
    let (k, o) = (*b"app-keep\0\0\0\0\0\0\0\0", *b"app-other\0\0\0\0\0\0\0");
    let none = |_: &[u8; 16]| -> &'static [u8] { &[] };
    // the page of three bytes: the kernel's word, and how the block begins and ends
    fn page(l: &mut Live, d: &mut Disk, name: &[u8; 16], path: &str) -> Result<[u8; 3], Answer> {
        let mut q = [0; 256];
        let n = hal::appweb::ask(false, path, "", &[], &mut q).unwrap_or(0);
        let (p, kept) = l.running(name).ok_or(Answer::NotNow)?;
        p.no_wait();
        let a = call(p, kept, d, abi::CMD_WEB, &q[..n]);
        let mut b = [0; hal::appweb::HEAD + 3];
        if a == (Answer::Out { bytes: b.len(), more: false }) && p.output(0, &mut b) == b.len() {
            Ok([b[hal::appweb::HEAD], b[hal::appweb::HEAD + 1], b[hal::appweb::HEAD + 2]])
        } else {
            Err(a)
        }
    }
    let hash = |p: &[u8]| boot_abi::sha256::digest(p);

    let mut ok = apps::install(&mut d, START, KEEP).is_ok() && st::accept(&mut d, START, &k, &hash(KEEP)).is_ok();
    ok &= apps::install(&mut d, START, OTHER).is_ok() && st::accept(&mut d, START, &o, &hash(OTHER)).is_ok();
    let (mut l, r) = Live::boot(&mut d, START, rooms(), none, None);
    ok &= r.is_ok() && l.seen()[..2].iter().all(|s| s.state == State::Not(NotIn::Program(Why::NoStore))) && l.end() && used() == before;
    row("a device without a place or a key for it does not start a program that keeps something", ok);

    let w0 = d.writes;
    let (mut l, r) = Live::boot(&mut d, START, rooms(), none, vault);
    ok = r.is_ok() && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"1--") && d.writes == w0;
    ok &= page(&mut l, &mut d, &k, "/put/a/x") == Ok(*b"3--") && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx") && page(&mut l, &mut d, &k, "/get/b") == Ok(*b"1--");
    ok &= page(&mut l, &mut d, &o, "/get/a") == Ok(*b"1--") && page(&mut l, &mut d, &o, "/put/a/y") == Ok(*b"3--") && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx");
    row("a block that nobody wrote is empty; a written one comes back; two programs with the same number have two blocks", ok);
    ok = !d.s.iter().any(|s| s.windows(32).any(|w| w == [b'x'; 32] || w == [b'y'; 32]));
    row("nothing of it is readable on the disk", ok);

    ok = l.end();
    let (mut l, _) = Live::boot(&mut d, START, rooms(), none, vault);
    ok &= page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx") && apps::install(&mut d, START, KEEP2).is_ok() && l.again(&mut d, &k) == Ok(State::Runs);
    ok &= page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx") && page(&mut l, &mut d, &o, "/get/a") == Ok(*b"0yy");
    row("it is there after a restart of the device, and after an update", ok);

    let journal = crate::superv::swap(hal::superv::Journal::new()); // the fault to come is the test's own
    ok = page(&mut l, &mut d, &k, "/beyond") == Err(Answer::Failed) && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx");
    let _ = crate::superv::swap(journal);
    let t = crate::clock::ticks();
    ok &= page(&mut l, &mut d, &k, "/forever") == Err(Answer::NotNow);
    let ms = crate::clock::ticks().wrapping_sub(t) * 1000 / crate::clock::freq().max(1);
    ok &= ms < 3 * MOST_US / 1000 && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx");
    row("a block outside its right ends it; one that never stops asking is given up, and answers the next request", ok);
    if let Some((_, kept)) = l.running(&k) {
        kept.writes = WRITES;
    }
    ok = page(&mut l, &mut d, &k, "/put/a/z") == Ok(*b"4--") && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx") && page(&mut l, &mut d, &o, "/put/b/z") == Ok(*b"3--");
    row("after the day's last block it writes no more and still reads; the other program writes on", ok);
    if let Some((_, kept)) = l.running(&k) {
        kept.writes = 0;
    }

    // the clock: block 15 counts its calls
    let count = |l: &mut Live, d: &mut Disk| page(l, d, &k, "/get/p").map(|b| b[1]);
    let beats = |l: &mut Live, d: &mut Disk, ms: u64| (0..PLACES).for_each(|_| l.beat(d, ms));
    let now = crate::superv::now_ms();
    beats(&mut l, &mut d, now);
    beats(&mut l, &mut d, now + 9_999);
    ok = page(&mut l, &mut d, &k, "/get/p") == Ok(*b"1--");
    beats(&mut l, &mut d, now + 10_000);
    beats(&mut l, &mut d, now + 10_001);
    ok &= count(&mut l, &mut d) == Ok(1);
    beats(&mut l, &mut d, now + 19_999);
    ok &= count(&mut l, &mut d) == Ok(1);
    beats(&mut l, &mut d, now + 20_000);
    ok &= count(&mut l, &mut d) == Ok(2) && page(&mut l, &mut d, &o, "/get/p") == Ok(*b"1--");
    row("the clock calls it every ten seconds and not before, and only the program with that right", ok);

    d.dead = true;
    ok = page(&mut l, &mut d, &k, "/put/a/z") == Ok(*b"4--") && page(&mut l, &mut d, &k, "/get/a") == Ok(*b"4--");
    d.dead = false;
    ok &= page(&mut l, &mut d, &k, "/get/a") == Ok(*b"0xx");
    row("a disk that stops answering: the program hears it and goes on, and nothing is lost", ok);

    // taken away; and once with a power cut right after the removal
    ok = st::remove(&mut d, START, &k).is_ok() && l.again(&mut d, &k) == Ok(State::Empty) && l.running(&k).is_none();
    ok &= hal::appdata::random(&d, KEPT, 0, &k) == Ok(None) && page(&mut l, &mut d, &o, "/get/a") == Ok(*b"0yy");
    ok &= apps::install(&mut d, START, KEEP2).is_ok() && st::accept(&mut d, START, &k, &hash(KEEP2)).is_ok() && l.again(&mut d, &k) == Ok(State::Runs);
    ok &= page(&mut l, &mut d, &k, "/get/a") == Ok(*b"1--") && page(&mut l, &mut d, &k, "/put/a/v") == Ok(*b"3--");
    ok &= st::remove(&mut d, START, &k).is_ok() && l.end();
    let (mut l, _) = Live::boot(&mut d, START, rooms(), none, vault);
    ok &= hal::appdata::random(&d, KEPT, 0, &k) == Ok(None) && page(&mut l, &mut d, &o, "/get/a") == Ok(*b"0yy");
    ok &= l.end() && used() == before;
    row("taken away: what it kept is gone, also when the power went in between, and a new installation starts with nothing", ok);
    kprint!(" [P-app-data] {} — ADR 0095 D2: an installed program keeps up to 16 MiB, sealed, over restarts and updates, until it is taken away, and a clock wakes it; {} writes in all\n", if good { "PASS" } else { "FAIL" }, d.writes);
    good
}
