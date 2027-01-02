// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HPSF on a real NVMe drive, with the kernel's own driver and no operating system.
//!
//! **On the M5:** `pci enum; nvme scan` in U-Boot, then `booti` with the device tree (bench runbook, section 7). Keys on the console:
//!
//! - `r` reads only: what the drive says of itself, how fast it reads, and that it reads the same twice. **Nothing is written.**
//! - `E` and then the word `ERASE`: makes a volume of 1 GiB in the second GiB of the drive, and tests it. **This destroys what is there,**
//!   and with it the partition around it. Any other word, and nothing happens.
//! - `p` writes on and on until the power goes, and says each commit that the drive has confirmed. Then cut the power.
//! - `v` after that: the volume has to hold the last commit that was said or a later one, whole. Nothing but HPSF's own roots is written.
//! - `x` puts the drive to rest and switches the machine off.
//!
//! **Without a serial reader:** `setenv bootargs disk-proof=read` before `booti`. The program then does `r` by itself, and only that,
//! and starts the machine again. What it said lies at 0x6000_0000 (`KEPT`): U-Boot shows it with `md.b 0x60000000 0x1000`, over its
//! network console if it has one. That the memory keeps it through the restart is likely and not yet seen on this board.
//!
//! `p` and `v` refuse a drive that `E` has not prepared. **On QEMU this tests the program; only a board tests the drive.**
#![no_std]
#![no_main]

use core::arch::asm;
use core::fmt::Write;
use hpsf::{Block, BlockDev, Fs, FsError, IoError, Space, BLOCK};

mod entry;

/// The kernel's driver, the very file.
// its lints are the kernel's own business
#[allow(dead_code, clippy::manual_is_multiple_of)]
#[path = "../../../kernel/arch-aarch64/src/nvme.rs"]
mod nvme;
mod pci;
mod mmu {
    /// The map is one to one (entry.rs).
    pub struct Mmu;
    impl Mmu {
        pub fn map_mmio(&self, pa: usize) -> Option<usize> {
            // registers below 1 GiB, and QEMU's configuration space
            (pa < 1 << 30 || pa >> 30 == 256).then_some(pa)
        }
    }
}
use nvme::{Nvme, NvmeErr};

pub fn r32(a: usize) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
pub fn w32(a: usize, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}

/// The console: where it is, and is it the M5's (DesignWare) or QEMU's (PL011)?
static mut UART: (usize, bool) = (0, false);
pub struct Con;
impl Con {
    fn put(c: u8) {
        let (at, m5) = unsafe { UART };
        let free = || if m5 { r32(at + 0x14) >> 5 & 1 == 1 } else { r32(at + 0x18) >> 5 & 1 == 0 };
        let _ = (0..10_000_000).any(|_| free());
        w32(at, c.into());
    }
    fn get() -> u8 {
        let (at, m5) = unsafe { UART };
        while !(if m5 { r32(at + 0x14) & 1 == 1 } else { r32(at + 0x18) >> 4 & 1 == 0 }) {
            core::hint::spin_loop();
        }
        r32(at) as u8
    }
}
/// Where the report stays for U-Boot: a mark, its length, then the text. Far from where U-Boot puts anything of its own.
const KEPT: usize = 0x6000_0000;
const KEPT_MOST: usize = 64 * 1024;
const MARK: [u8; 8] = *b"DISKPRF1";
/// 0: with a console and keys. Otherwise nobody is there, and the report is this long so far (the 16 bytes of its head included).
static mut ALONE: usize = 0;
fn keep(b: u8) {
    unsafe {
        if ALONE == 0 || ALONE == KEPT_MOST {
            return;
        }
        ((KEPT + ALONE) as *mut u8).write_volatile(b);
        ALONE += 1;
        ((KEPT + 8) as *mut u64).write_volatile(ALONE as u64 - 16);
        // out to the memory itself, letter by letter: a fault may come at any time
        asm!("dc cvac, {}", "dc cvac, {}", "dsb sy", in(reg) KEPT + ALONE - 1, in(reg) KEPT);
    }
}
impl Write for Con {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        s.bytes().for_each(|b| {
            keep(b);
            if b == b'\n' {
                Con::put(b'\r');
            }
            Con::put(b);
        });
        Ok(())
    }
}
#[macro_export]
macro_rules! say {
    ($($t:tt)*) => {{
        use core::fmt::Write as _;
        let _ = write!($crate::Con, "[disk-proof] ");
        let _ = writeln!($crate::Con, $($t)*);
    }};
}

fn now() -> u64 {
    let v: u64;
    unsafe { asm!("isb", "mrs {}, cntpct_el0", out(reg) v) };
    v
}
fn us(since: u64) -> u64 {
    let f: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f) };
    ((now() - since) as u128 * 1_000_000 / f.max(1) as u128) as u64
}
fn el() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, CurrentEL", out(reg) v) };
    v >> 2
}
const OFF: u64 = 0x8400_0008;
const RESTART: u64 = 0x8400_0009;
fn power(what: u64) -> ! {
    unsafe {
        if el() == 2 {
            asm!("smc #0", in("x0") what, clobber_abi("C"));
        } else {
            asm!("hvc #0", in("x0") what, clobber_abi("C"));
        }
    }
    loop {
        unsafe { asm!("wfe") };
    }
}
/// Nothing more to do: stay, or with nobody there start the machine again, so that U-Boot can show the report.
fn rest() -> ! {
    if unsafe { ALONE } != 0 {
        power(RESTART)
    }
    loop {
        unsafe { asm!("wfe") };
    }
}
#[panic_handler]
fn panic(i: &core::panic::PanicInfo) -> ! {
    say!("FAIL {i}");
    rest()
}
#[no_mangle]
extern "C" fn stopped(esr: u64, far: u64, elr: u64) -> ! {
    say!("FAIL the processor stopped: ESR {esr:#x}, address {far:#x}, at image + {elr:#x}");
    rest()
}

/// The second GiB of the drive, in blocks of 4 KiB.
const FIRST: u64 = 1 << 18;
const BLOCKS: u64 = 1 << 18;
const WORDS: usize = BLOCKS as usize / 64;
/// The volume's own name: `p` and `v` touch no other.
const VOLUME: [u8; 16] = *b"disk-proof-v1-m5";

/// The part of the drive that is the volume. The longest wait for a write and for a flush is kept.
struct Part<'n> {
    n: &'n Nvme,
    most: [u64; 2],
    flushes: u64,
}
fn io(e: NvmeErr) -> IoError {
    if Nvme::is_media_error(e) { IoError::Device } else { IoError::Unavailable }
}
impl BlockDev for Part<'_> {
    fn blocks(&self) -> u64 {
        BLOCKS
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        if n >= BLOCKS {
            return Err(IoError::Range);
        }
        self.n.read_4k((FIRST + n) * 8, out).map_err(io)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        if n >= BLOCKS {
            return Err(IoError::Range);
        }
        let t = now();
        self.n.write_4k((FIRST + n) * 8, data).map_err(io)?;
        self.most[0] = self.most[0].max(us(t));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        let t = now();
        self.n.flush().map_err(io)?;
        self.most[1] = self.most[1].max(us(t));
        self.flushes += 1;
        Ok(())
    }
}

static mut BITS: [u64; WORDS] = [0; WORDS];
static mut NODE: Block = [0; BLOCK];
/// Only one volume is open at a time: each key does its work and is done with it.
fn mount(n: &Nvme) -> Result<Fs<'static, Part<'_>>, FsError> {
    assert_eq!(WORDS, Space::words(BLOCKS));
    let (bits, node) = unsafe { (&mut *core::ptr::addr_of_mut!(BITS), &mut *core::ptr::addr_of_mut!(NODE)) };
    bits.fill(0);
    Fs::mount(Part { n, most: [0; 2], flushes: 0 }, bits, node)
}
fn ours(n: &Nvme) -> Option<Fs<'static, Part<'_>>> {
    match mount(n) {
        Ok(fs) if fs.identity().volume == VOLUME => Some(fs),
        Ok(_) => {
            say!("there is a volume, and it is not this program's: left alone");
            None
        }
        Err(e) => {
            say!("no volume of this program here ({e:?}): `E` makes one");
            None
        }
    }
}

/// A block that says which commit and which key it belongs to, all through.
fn fill(out: &mut Block, commit: u64, key: u64) {
    let mut x = commit.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ key.wrapping_mul(0xd6e8_feb8_6659_fd93);
    for w in out.as_chunks_mut::<8>().0 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *w = x.to_le_bytes();
    }
    out[..8].copy_from_slice(&commit.to_le_bytes());
}
fn is(b: &Block, commit: u64, key: u64) -> bool {
    let mut want = [0; BLOCK];
    fill(&mut want, commit, key);
    *b == want
}

/// Keys 0 to 15 are written in every commit, and one of the ring behind them.
const EACH: u64 = 16;
const RING: u64 = 4_096;
fn commit<D: BlockDev>(fs: &mut Fs<'_, D>, k: u64) -> Result<(), FsError> {
    let mut b = [0; BLOCK];
    for again in [false, true] {
        let done = fs.run(|fs| {
            for key in (0..EACH).chain([EACH + k % RING]) {
                fill(&mut b, k, key);
                fs.put(key, &b)?;
            }
            fs.commit()
        });
        match done {
            Err(FsError::Full) if !again => fs.reclaim()?,
            done => return done,
        }
    }
    Ok(())
}
/// The last commit that is there, if everything of it and of those before it is as it was written.
fn last<D: BlockDev>(fs: &mut Fs<'_, D>) -> Result<Result<u64, u64>, FsError> {
    let mut b = [0; BLOCK];
    if !fs.get(0, &mut b)? {
        return Ok(Ok(0));
    }
    let k = u64::from_le_bytes(*b.first_chunk().unwrap_or(&[0; 8]));
    for key in 0..EACH {
        if !fs.get(key, &mut b)? || !is(&b, k, key) {
            return Ok(Err(key));
        }
    }
    for back in 0..RING.min(k) {
        let (of, key) = (k - back, EACH + (k - back) % RING);
        if !fs.get(key, &mut b)? || !is(&b, of, key) {
            return Ok(Err(key));
        }
    }
    Ok(Ok(k))
}

#[repr(C, align(4096))]
struct Large([u8; 256 * 1024]);
static mut LARGE: Large = Large([0; 256 * 1024]);

/// Reads only. Is anything there?
fn read(n: &Nvme) -> Result<(), NvmeErr> {
    let all = n.sectors() / 8;
    say!("drive: {} blocks of 4 KiB ({} GB), {} KiB at most in one request, write cache {:?}", all, all * 4096 / 1_000_000_000, n.max_xfer() / 1024, n.volatile_cache());
    if let Some(h) = n.health() {
        say!("drive: {} C, {} % of its life used, warnings {:#x}, {} unsafe shutdowns, {} media errors", i32::from(h.kelvin) - 273, h.used_pct, h.warning, h.unsafe_shutdowns, h.media_errors);
    }
    let mut b = [0; BLOCK];
    n.read_4k(0, &mut b)?;
    say!("first block: {}, partition table: {}", if b.iter().all(|x| *x == 0) { "empty" } else { "in use" }, if b[512..520] == *b"EFI PART" { "GPT" } else if b[510..512] == [0x55, 0xaa] { "MBR" } else { "none" });
    let (at, len) = (core::ptr::addr_of_mut!(LARGE) as u64, n.max_xfer().min(256 * 1024));
    nvme::allow_dma_window_mapped(at, at + u64::from(len), at);
    let piece = |lba: u64| -> Result<u64, NvmeErr> {
        n.read_into_pa(lba, at, len)?;
        // words added up: enough to see that a second reading gives the same
        let words = unsafe { core::slice::from_raw_parts(at as *const u64, len as usize / 8) };
        Ok(words.iter().fold(lba, |h, w| (h ^ w).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(31)))
    };
    let pieces = (n.sectors() / u64::from(len / 512)).min(1_024);
    let mut sums = [0; 2];
    let mut took = 0;
    for s in sums.iter_mut() {
        let t = now();
        for i in 0..pieces {
            *s ^= piece(i * u64::from(len / 512))?;
        }
        took = us(t);
    }
    let bytes = pieces * u64::from(len);
    say!("{} read in order: {} MB/s, one request at a time, sums included; twice the same: {}", bytes, bytes / took.max(1), sums[0] == sums[1]);
    let (mut x, mut most, t) = (7_u64, 0, now());
    for _ in 0..4_000 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let t = now();
        n.read_4k((x >> 20) % all * 8, &mut b)?;
        most = most.max(us(t));
    }
    say!("4000 single blocks anywhere: {} us each, {} us at most", us(t) / 4_000, most);
    say!("{} read", if sums[0] == sums[1] { "PASS" } else { "FAIL" });
    Ok(())
}

const COMMITS: u64 = 1_000;
/// A new volume, then commits, an opening again, and all of it read back.
fn write(n: &Nvme) -> Result<(), FsError> {
    let mut part = Part { n, most: [0; 2], flushes: 0 };
    Fs::format_volume(&mut part, VOLUME, None)?;
    let mut fs = mount(n)?;
    let t = now();
    for k in 1..=COMMITS {
        commit(&mut fs, k)?;
        if k % 250 == 0 {
            say!("{k} commits");
        }
    }
    let took = us(t);
    let p = fs.dev_mut();
    say!("{COMMITS} commits of 17 blocks: {} us each; at most {} us for a block, {} us for a flush ({} flushes)", took / COMMITS, p.most[0], p.most[1], p.flushes);
    // without a commit: it has to be gone after the next opening
    fs.put(0, &[0xee; BLOCK])?;
    let mut fs = mount(n)?;
    let t = now();
    let found = last(&mut fs)?;
    say!("opened again and read {} blocks in {} ms: {found:?}", EACH + COMMITS.min(RING), us(t) / 1_000);
    say!("{} write", if found == Ok(COMMITS) { "PASS" } else { "FAIL" });
    Ok(())
}

fn verify(n: &Nvme) -> Result<(), FsError> {
    let Some(mut fs) = ours(n) else { return Ok(()) };
    match last(&mut fs)? {
        Ok(k) => say!("PASS whole: the last commit is {k}. It has to be the last one that was said before the cut, or the one after it"),
        Err(key) => say!("FAIL key {key} is not as it was written"),
    }
    Ok(())
}
fn on_and_on(n: &Nvme) -> Result<(), FsError> {
    let Some(mut fs) = ours(n) else { return Ok(()) };
    let Ok(mut k) = last(&mut fs)? else {
        say!("FAIL the volume is damaged already: `v`");
        return Ok(());
    };
    say!("cut the power at any moment");
    loop {
        k += 1;
        commit(&mut fs, k)?;
        say!("confirmed {k}");
    }
}

/// The word, letter by letter, until Enter.
fn word(want: &[u8]) -> bool {
    let (mut n, mut same) = (0, true);
    loop {
        match Con::get() {
            b'\r' | b'\n' => return same && n == want.len(),
            c => {
                Con::put(c);
                same &= want.get(n) == Some(&c);
                n += 1;
            }
        }
    }
}

#[no_mangle]
extern "C" fn main(tree: *const u8) -> ! {
    // The device tree (entry.rs has copied it here) says which machine this is. Without one, nothing is known and nothing is
    // touched, the console included.
    let blob = unsafe { core::slice::from_raw_parts(tree, (u32::from_be(r32(tree as usize + 4)) as usize).min(0x8_0000)) };
    let has = |name: &[u8]| blob.windows(name.len()).any(|w| w == name);
    let m5 = has(b"rockchip,rk3576\0");
    if !m5 && !has(b"linux,dummy-virt\0") {
        rest();
    }
    unsafe { UART = if m5 { (0x2ad4_0000, true) } else { (0x0900_0000, false) } };
    pci::machine(m5);
    if has(b"disk-proof=read") {
        unsafe {
            (KEPT as *mut [u8; 8]).write_volatile(MARK);
            ((KEPT + 8) as *mut u64).write_volatile(0);
            ALONE = 16;
        }
    }
    say!("HPSF on NVMe, no operating system; machine {}, EL{}", if m5 { "RK3576" } else { "QEMU virt" }, el());
    let Some(n) = Nvme::open() else {
        say!("FAIL no drive that the driver takes");
        rest()
    };
    if n.sectors() / 8 < FIRST + BLOCKS {
        say!("FAIL the drive is smaller than 2 GiB");
        rest();
    }
    if unsafe { ALONE } != 0 {
        if let Err(e) = read(&n) {
            say!("FAIL {e:?}");
        }
        say!("the drive is at rest: {}", n.shutdown());
        rest();
    }
    loop {
        say!("r read | E then ERASE: new volume, DESTROYS DATA | p until the power goes | v after that | x off");
        let done = match Con::get() {
            b'r' => read(&n).map_err(|e| FsError::Io(io(e))),
            b'E' => {
                say!("this destroys what is on the drive. Type ERASE and Enter:");
                let yes = word(b"ERASE");
                let _ = writeln!(Con);
                if yes {
                    write(&n)
                } else {
                    say!("nothing was written");
                    Ok(())
                }
            }
            b'v' => verify(&n),
            b'p' => on_and_on(&n),
            b'x' => {
                say!("the drive is at rest: {}", n.shutdown());
                power(OFF)
            }
            _ => continue,
        };
        if let Err(e) = done {
            say!("FAIL {e:?}");
        }
    }
}
