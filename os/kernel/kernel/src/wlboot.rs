// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0074 D3 (KR-2 PR-3): boot admission of signed HQW1 workloads from the artifact store, behind `kr2` (QEMU gate
//! via `smpboot`; bench only until PR-4 after the soak, the MVP image does not change).
//!
//! Two kinds, one rule each:
//! - **Kind 2 (worker-core engine)** is decided once, after the DataVolume bounds are known and before the first
//!   `start_core`: the active `wl_engine` half is read by polled reads into RAM, verified there (the bytes that are
//!   checked are the bytes that are loaded: no second read from the disk), then refused for ADR 0074 D5's extra
//!   reasons (a writable segment, more than 8 segments, an unaligned VA, an entry outside an executable segment,
//!   anything outside the engine window). Then the choice is made once: the store copy, else the built-in, else none.
//!   `smp::engine_load` is called once, with that image.
//! - **Kind 1 (EL0 server, `el0-harness`)** is decided after the store mounts and before the AP loop: verify, then
//!   `elf::parse` + the window / `mem_max` / W^X checks; the host loads the chosen image into a fresh address space
//!   (`harness::load_from`) and registers it with the supervisor.
//!
//! Kind 2 verifies under the boot trust root (`boot_abi::verify`, the key pair that signs the OS image; fixed by D3), kind 1
//! under the workloads' own key (`trustkeys.rs`; QEMU: the boot root), both over the `HQ-workload-v1` digest.
//!
//! The architect's conditions:
//! - **K2.** The per-name SVN floor lives in the store's floor table (store sectors 4/5, two alternating sealed
//!   copies: the manifests use 0..3, the slots start at 64). It advances ONLY in [`commit`], which the boot calls after
//!   the slot is committed (the `[HBoot-AB]` confirm), to the svn admitted from the store this boot. Activation never
//!   touches it, so an activated package that the next boot refuses leaves the previous half usable.
//! - **K3.** Each real admission prints a `[WL-TIMING]` line: the polled read and the verify, as cntpct deltas. It
//!   runs inside HBoot's 15 s trial window.
//! - **K4.** A refused or missing workload with no built-in leaves the kernel booted in Degrade: nothing is mapped,
//!   the workload is reported "not loaded: <reason>" in `/api/capabilities` and the journal. Never a STOP.

#![cfg_attr(any(not(feature = "smpboot"), feature = "kr2-degrade"), allow(dead_code))]

use crate::artstore::{self, Ty};
use hal::workload as wl;
use hal::BlockDev;

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// The IO-page ABI version the kernel host speaks for each name (the manifest's `abi` must equal it).
pub const ABI_HARNESS: u32 = 1;
pub const ABI_ENGINE: u32 = 1;
/// The per-excursion budget cap for kind 1 (the harness host's own constant, checked equal in harness.rs).
#[cfg(feature = "cm5")]
pub const HARNESS_BUDGET_CAP_US: u32 = 20_000;
#[cfg(not(feature = "cm5"))]
pub const HARNESS_BUDGET_CAP_US: u32 = 2_000_000;
/// Review item 6: a kind-1 budget below this is refused (a 0 / 1 us budget would make every excursion a budget overrun
/// and reset-loop the store copy that replaced the built-in).
pub const HARNESS_BUDGET_MIN_US: u32 = 1_000;
#[cfg(feature = "cm5")]
const HARNESS_BASE: usize = hal::conductorabi::BASE_CM5;
#[cfg(not(feature = "cm5"))]
const HARNESS_BASE: usize = hal::conductorabi::BASE_QEMU;
/// The harness window the manifest must name: `[BASE, BASE + IMAGE_MAX)` (`hal::conductorabi`).
pub const HARNESS_WIN: (usize, usize) = (HARNESS_BASE, HARNESS_BASE + hal::conductorabi::IMAGE_MAX);
/// The engine window (`arch_aarch64::smp::{ENGINE_VA, ENGINE_MAX}`).
#[cfg(feature = "smp-gates")]
pub const ENGINE_WIN: (usize, usize) = (arch_aarch64::smp::ENGINE_VA, arch_aarch64::smp::ENGINE_VA + arch_aarch64::smp::ENGINE_MAX);
#[cfg(not(feature = "smp-gates"))]
pub const ENGINE_WIN: (usize, usize) = (0xB000_0000, 0xB020_0000);
const ENGINE_MAX_SEGS: usize = 8;
const TARGET: u8 = if cfg!(feature = "cm5") { wl::TARGET_CM5_A76 } else { wl::TARGET_QEMU_VIRT };

/// Why a store package was not admitted (the text is what the journal and `/api/capabilities` say).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    NoPackage,
    Io,
    /// The store descriptor (`HQLSIG1`) is missing or malformed.
    Descriptor,
    /// The bytes read do not hash to the descriptor / the manifest entry.
    Digest,
    Format(wl::Refusal),
    Kind,
    Name,
    Target,
    /// The descriptor's generation is not the manifest's svn.
    SvnMismatch,
    /// Either signature does not verify under the key of its kind over the `HQ-workload-v1` digest.
    Signature,
    BelowFloor,
    Abi,
    /// The manifest window is not the kernel's constant for that name.
    Window,
    Budget,
    /// The kernel has no host (supervisor entry) for this name.
    NoHost,
    Elf(crate::elf::ElfError),
    Writable,
    TooManySegments,
    OutsideWindow,
    MemMax,
}

impl Why {
    pub fn text(self) -> &'static str {
        use crate::elf::ElfError as E;
        match self {
            Why::NoPackage => "no package in the store",
            Why::Io => "store read failed",
            Why::Descriptor => "store descriptor missing or malformed",
            Why::Digest => "package bytes do not match the store digest",
            Why::Format(_) => "malformed HQW1 package",
            Why::Kind => "wrong kind for this slot",
            Why::Name => "name has no host in this slot",
            Why::Target => "built for another target",
            Why::SvnMismatch => "descriptor generation is not the manifest svn",
            Why::Signature => "signature does not verify under the key of its kind",
            Why::BelowFloor => "svn below the committed floor (rollback)",
            Why::Abi => "IO-page ABI the kernel does not speak",
            Why::Window => "manifest window is not the kernel's",
            Why::Budget => "excursion budget outside the kernel's range",
            Why::NoHost => "no supervisor entry for this name",
            Why::Elf(E::Unaligned) => "a segment VA is not page-aligned",
            Why::Elf(E::TooManySegments) | Why::TooManySegments => "more than 8 segments",
            Why::Elf(E::VaOutOfWindow) | Why::OutsideWindow => "a segment outside the window",
            Why::Elf(E::EntryNotExecutable) => "entry point outside an executable segment",
            Why::Elf(E::WxViolation) => "a W+X segment",
            Why::Elf(_) => "malformed ELF",
            Why::Writable => "a writable segment (the engine has no mutable state)",
            Why::MemMax => "segments exceed the manifest mem_max",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Src {
    Store,
    Builtin,
    None,
}

/// The one decision per name, made once per boot.
#[derive(Clone, Copy, Debug)]
pub struct Decision {
    pub decided: bool,
    pub src: Src,
    /// Store: the half (1 = A, 2 = B), the manifest's svn / version, where the ELF sits in the RAM copy.
    pub half: u8,
    pub svn: u64,
    pub version: u32,
    /// The ELF is `buf[elf_off..elf_end]` of the RAM copy.
    pub elf_off: usize,
    pub elf_end: usize,
    pub budget_us: u32,
    /// Why the ACTIVE store half was not admitted (None: admitted, or nothing to say).
    pub why: Option<Why>,
}
const D0: Decision = Decision { decided: false, src: Src::None, half: 0, svn: 0, version: 0, elf_off: 0, elf_end: 0, budget_us: 0, why: None };

/// [harness, engine]
static mut DEC: [Decision; 2] = [D0; 2];
fn idx(t: Ty) -> usize {
    if t == Ty::WlHarness { 0 } else { 1 }
}
fn host_name(t: Ty) -> &'static str {
    if t == Ty::WlHarness { "el0-harness" } else { "engine" }
}
pub fn decision(t: Ty) -> Decision {
    unsafe { (*core::ptr::addr_of!(DEC))[idx(t)] }
}

/// The RAM copies: the engine's is read once, verified, handed to `engine_load` (which copies it into the worker
/// image) and is scratch after that; the harness's stays, the host resets the server from it.
#[repr(C, align(4096))]
struct Buf([u8; wl::MAX_PACKAGE]);
static mut ENGINE_BUF: Buf = Buf([0; wl::MAX_PACKAGE]);
static mut HARNESS_BUF: Buf = Buf([0; wl::MAX_PACKAGE]);

fn now() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c
}
fn freq() -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f.max(1)
}
fn us(dt: u64) -> u64 {
    dt.saturating_mul(1_000_000) / freq()
}

// ---- the floor table (K2) -------------------------------------------------------------------------------------

const FLOOR_MAGIC: &[u8; 8] = b"HQWLFLR1";
/// Store sectors 4 and 5 (the manifests use 0..3, the type slots start at `artstore::MAN_SECT` = 64).
const FLOOR_SECT: u64 = 4;
const _: () = assert!(FLOOR_SECT + 2 <= artstore::MAN_SECT);

fn decode_floors(s: &[u8; 512]) -> Option<(u64, [u64; 2])> {
    if &s[..8] != FLOOR_MAGIC || boot_abi::sha256::digest(&s[..480])[..] != s[480..] {
        return None;
    }
    let rd = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap_or([0; 8]));
    Some((rd(8), [rd(16), rd(24)]))
}

/// (seq, [harness floor, engine floor]); (0, [0, 0]) when the table was never written.
fn read_floors<D: BlockDev + ?Sized>(dev: &D) -> (u64, [u64; 2]) {
    let Some(store) = artstore::store_region(dev) else { return (0, [0; 2]) };
    let mut best = (0, [0; 2]);
    let mut s = [0u8; 512];
    for k in 0..2 {
        if dev.read_block(store.0 + FLOOR_SECT + k, &mut s).is_ok() {
            if let Some(f) = decode_floors(&s) {
                if f.0 >= best.0 {
                    best = f;
                }
            }
        }
    }
    best
}

fn write_floors<D: BlockDev + ?Sized>(dev: &mut D, seq: u64, f: [u64; 2]) -> bool {
    let Some(store) = artstore::store_region(&*dev) else { return false };
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(FLOOR_MAGIC);
    s[8..16].copy_from_slice(&seq.to_le_bytes());
    s[16..24].copy_from_slice(&f[0].to_le_bytes());
    s[24..32].copy_from_slice(&f[1].to_le_bytes());
    let d = boot_abi::sha256::digest(&s[..480]);
    s[480..].copy_from_slice(&d);
    let lba = store.0 + FLOOR_SECT + (seq & 1);
    let mut back = [0u8; 512];
    dev.write_block(lba, &s).is_ok() && dev.read_block(lba, &mut back).is_ok() && back == s
}

/// The committed svn floor of a workload type (0 = none committed).
pub fn floor_of<D: BlockDev + ?Sized>(dev: &D, t: Ty) -> u64 {
    read_floors(dev).1[idx(t)]
}

/// K2: the boot is committed (the `[HBoot-AB]` confirm). Each name's floor advances to the svn admitted from the
/// store this boot; nothing else moves a floor (not activate, not a refused package, not an uncommitted boot).
/// Returns the floors in force.
pub fn commit_with<D: BlockDev + ?Sized>(dev: &mut D, dec: &[Decision; 2]) -> Option<[u64; 2]> {
    let (seq, mut f) = read_floors(&*dev);
    let mut changed = false;
    for (k, d) in dec.iter().enumerate() {
        if d.decided && d.src == Src::Store && d.svn > f[k] {
            f[k] = d.svn;
            changed = true;
        }
    }
    if changed && !write_floors(dev, seq + 1, f) {
        return None;
    }
    Some(f)
}

// ---- admission ------------------------------------------------------------------------------------------------

fn identity(t: Ty) -> (&'static str, u8) {
    if t == Ty::WlHarness { ("el0-harness", wl::KIND_EL0) } else { ("engine", wl::KIND_ENGINE) }
}

/// Polled read of one half into `buf` through the read-only plaintext view: the descriptor, then the package.
/// Ok((descriptor generation, package length, descriptor digest)).
fn read_half<D: BlockDev + ?Sized>(dev: &D, t: Ty, half: u8, buf: &mut [u8]) -> Result<(u64, usize, [u8; 32]), Why> {
    let store = artstore::store_region(dev).ok_or(Why::NoPackage)?;
    let (sl, dl) = artstore::slot(store, t, half);
    let p = artstore::Plain::new(dev);
    let mut sig = [0u8; 512];
    p.read_block(sl, &mut sig).map_err(|_| Why::Io)?;
    if &sig[..8] != b"HQLSIG1\0" {
        return Err(Why::Descriptor);
    }
    let gen = u64::from_le_bytes(sig[8..16].try_into().unwrap_or([0; 8]));
    let len = u64::from_le_bytes(sig[16..24].try_into().unwrap_or([0; 8])) as usize;
    let mut want = [0u8; 32];
    want.copy_from_slice(&sig[24..56]);
    if len > buf.len() || len > wl::MAX_PACKAGE || len < wl::HEADER_LEN + wl::SIGS_LEN {
        return Err(Why::Descriptor);
    }
    let mut sec = [0u8; 512];
    for k in 0..len.div_ceil(512) {
        p.read_block(dl + k as u64, &mut sec).map_err(|_| Why::Io)?;
        let o = k * 512;
        let n = (len - o).min(512);
        buf[o..o + n].copy_from_slice(&sec[..n]);
    }
    if boot_abi::sha256::digest(&buf[..len]) != want {
        return Err(Why::Digest);
    }
    Ok((gen, len, want))
}

/// Kind 2, ADR 0074 D5: beyond `parse_in`'s own refusals (unaligned, too many, out of window, W+X, entry), no
/// writable segment and at most 8 segments, every segment inside the engine window.
pub fn engine_elf(elf: &[u8], mem_max: u64) -> Result<(), Why> {
    let (lo, hi) = ENGINE_WIN;
    if mem_max > (hi - lo) as u64 {
        return Err(Why::MemMax);
    }
    let p = crate::elf::parse_in(elf, lo, hi).map_err(Why::Elf)?;
    if p.nsegs > ENGINE_MAX_SEGS {
        return Err(Why::TooManySegments);
    }
    for s in p.segs[..p.nsegs].iter() {
        if s.writable() {
            return Err(Why::Writable);
        }
        if s.vaddr % 0x1000 != 0 {
            return Err(Why::Elf(crate::elf::ElfError::Unaligned));
        }
        if s.vaddr < lo || s.vaddr.checked_add(s.memsz).is_none_or(|e| e > hi) {
            return Err(Why::OutsideWindow);
        }
        if (s.vaddr + s.memsz - lo) as u64 > mem_max {
            return Err(Why::MemMax);
        }
    }
    if !p.segs[..p.nsegs].iter().any(|s| s.executable() && p.entry >= s.vaddr && p.entry < s.vaddr + s.memsz) {
        return Err(Why::Elf(crate::elf::ElfError::EntryNotExecutable));
    }
    Ok(())
}

/// Kind 1, ADR 0074 D3: `elf::parse` (the EL0 window, W^X), then every segment inside `[window_lo, window_lo +
/// IMAGE_MAX)` and inside `[window_lo, window_lo + mem_max)`.
pub fn harness_elf(elf: &[u8], mem_max: u64) -> Result<(), Why> {
    let (lo, hi) = HARNESS_WIN;
    let p = crate::elf::parse(elf).map_err(Why::Elf)?;
    for s in p.segs[..p.nsegs].iter() {
        let end = s.vaddr.checked_add(s.memsz).ok_or(Why::OutsideWindow)?;
        if s.vaddr < lo || end > hi {
            return Err(Why::OutsideWindow);
        }
        if s.executable() && s.writable() {
            return Err(Why::Elf(crate::elf::ElfError::WxViolation));
        }
        if (end - lo) as u64 > mem_max {
            return Err(Why::MemMax);
        }
    }
    Ok(())
}

/// Check a package already in RAM (pure: no device access). `desc_gen` is the store descriptor's generation.
/// Ok((manifest, end of the ELF in `pkg`)).
pub fn check(t: Ty, pkg: &[u8], desc_gen: u64, floor: u64) -> Result<(wl::Manifest, usize), Why> {
    let w = wl::parse(pkg).map_err(|r| if r == wl::Refusal::Budget { Why::Budget } else { Why::Format(r) })?;
    let m = w.manifest;
    let (name, kind) = identity(t);
    if m.kind != kind {
        return Err(Why::Kind);
    }
    if m.name_str() != name {
        return Err(Why::Name);
    }
    if m.target != TARGET {
        return Err(Why::Target);
    }
    if m.svn != desc_gen {
        return Err(Why::SvnMismatch);
    }
    // Kind 2 (the engine): the boot trust root only, the pair HBoot verifies the OS image with. Kind 1: the workload
    // key's slot (TC-08), which is the boot root while it is empty. Over the HQ-workload-v1 digest.
    let d = w.digest();
    let sig_ok = if kind == wl::KIND_EL0 { crate::trustkeys::verify(crate::trustkeys::Use::Workload, &d, w.ed25519, w.slhdsa) } else { boot_abi::verify::verify_ed25519(&d, w.ed25519) && boot_abi::verify::verify_slhdsa(&d, w.slhdsa) };
    if !sig_ok {
        return Err(Why::Signature);
    }
    if m.svn < floor {
        return Err(Why::BelowFloor);
    }
    let (abi, win) = if kind == wl::KIND_EL0 { (ABI_HARNESS, HARNESS_WIN) } else { (ABI_ENGINE, ENGINE_WIN) };
    if m.abi != abi {
        return Err(Why::Abi);
    }
    if (m.window_lo, m.window_hi) != (win.0 as u64, win.1 as u64) {
        return Err(Why::Window);
    }
    if kind == wl::KIND_EL0 {
        if m.budget_us > HARNESS_BUDGET_CAP_US || m.budget_us < HARNESS_BUDGET_MIN_US {
            return Err(Why::Budget);
        }
        if hal::superv::entry(name).is_none() {
            return Err(Why::NoHost);
        }
        harness_elf(w.elf, m.mem_max)?;
    } else {
        engine_elf(w.elf, m.mem_max)?;
    }
    Ok((m, wl::HEADER_LEN + w.elf.len()))
}

/// Decide one name: the active half, else the other half (the previous package), each read + verified in RAM; else
/// the built-in; else none. Read-only (the store is never written here). `loud`: print the K3 timing.
pub fn decide<D: BlockDev + ?Sized>(dev: &D, t: Ty, builtin: bool, buf: &mut [u8], loud: bool) -> Decision {
    let floor = floor_of(dev, t);
    let e = artstore::entry(dev, t).unwrap_or(artstore::E0);
    let mut why = Some(Why::NoPackage);
    if e.half != 0 {
        for (k, half) in [e.half, if e.half == 1 { 2 } else { 1 }].into_iter().enumerate() {
            let t0 = now();
            let r = read_half(dev, t, half, buf);
            let t1 = now();
            let r = r.and_then(|(gen, len, dg)| {
                if k == 0 && dg != e.digest {
                    return Err(Why::Digest); // the active half must be what the manifest committed
                }
                check(t, &buf[..len], gen, floor)
            });
            let t2 = now();
            if loud && !(k == 1 && r == Err(Why::Descriptor)) {
                kprint!(
                    " [WL-TIMING] {} half {}: polled read {} us, verify {} us (cntpct; inside HBoot's 15 s trial window) -> {}\n",
                    t.info().name, if half == 1 { 'A' } else { 'B' }, us(t1.wrapping_sub(t0)), us(t2.wrapping_sub(t1)), match r { Ok(_) => "admitted", Err(w) => w.text() }
                );
            }
            match r {
                Ok((m, end)) => {
                    return Decision { decided: true, src: Src::Store, half, svn: m.svn, version: m.version, elf_off: wl::HEADER_LEN, elf_end: end, budget_us: m.budget_us, why: if k == 0 { None } else { why } };
                }
                Err(w) if k == 0 => why = Some(w),
                Err(_) => {}
            }
        }
    }
    Decision { decided: true, src: if builtin { Src::Builtin } else { Src::None }, why, ..D0 }
}

/// K4: say what was decided — a store refusal in the journal, a missing workload as "not loaded: <reason>" (the
/// capabilities document reads the decision). Never stops anything.
fn report(t: Ty, d: &Decision) {
    let name = host_name(t);
    match (d.src, d.why) {
        (Src::Store, w) => {
            kprint!(" [WL] {} admitted from the store: half {} svn {} v{}{}\n", name, if d.half == 1 { 'A' } else { 'B' }, d.svn, d.version, if d.why.is_some() { " (the active half was refused: the previous package)" } else { "" });
            if let Some(w) = w {
                kprint!(" [WL] {}: the activated package was refused ({}): never silent — journaled, in /api/capabilities\n", name, w.text());
                journal(t, w, false);
            }
        }
        (Src::Builtin, Some(Why::NoPackage)) | (Src::Builtin, None) => kprint!(" [WL] {}: no store package, the built-in runs\n", name),
        (Src::Builtin, Some(w)) => {
            kprint!(" [WL] {}: store package refused ({}), nothing mapped from it; the built-in runs\n", name, w.text());
            journal(t, w, false);
        }
        (Src::None, w) => {
            let w = w.unwrap_or(Why::NoPackage);
            kprint!(" [WL] {} not loaded: {} — Degrade (the device runs without it; no stop)\n", name, w.text());
            journal(t, w, true);
        }
    }
}

/// Gates set this so their synthetic refusals never reach the owner audit journal (review item 3).
static mut AUDIT_OFF: bool = false;

fn journal(t: Ty, w: Why, not_loaded: bool) {
    if not_loaded {
        let _ = crate::superv::server_init_refused(host_name(t));
    }
    #[cfg(feature = "netsvc")]
    if !unsafe { AUDIT_OFF } {
        let mut r = [0u8; 64];
        let txt = w.text().as_bytes();
        let n = txt.len().min(r.len());
        r[..n].copy_from_slice(&txt[..n]);
        let _ = crate::ownerapi::audit_artifact(t.info().name, 2, &r[..n], [0; 4], crate::superv::now_ms());
    }
    #[cfg(not(feature = "netsvc"))]
    let _ = (t, w);
}

/// `/api/capabilities`: a workload that is not loaded is denied with its reason (appended inside `denied`).
#[cfg(feature = "netsvc")]
pub fn render_denied(w: &mut crate::mcstate::JsonBuf) {
    for t in [Ty::WlHarness, Ty::WlEngine] {
        let d = decision(t);
        let key = if t == Ty::WlHarness { ",\"workload_el0_harness\":\"" } else { ",\"workload_engine\":\"" };
        match (d.decided, d.src, d.why) {
            (true, Src::None, why) => {
                w.raw(key);
                w.raw("not loaded: ");
                w.raw(why.unwrap_or(Why::NoPackage).text());
                w.raw("\"");
            }
            // review item 2: a refused activation is never silent, even while an older copy serves
            (true, Src::Store | Src::Builtin, Some(why)) if why != Why::NoPackage => {
                w.raw(key);
                w.raw("store package refused: ");
                w.raw(why.text());
                w.raw(if d.src == Src::Store { " (the previous package runs)" } else { " (the built-in runs)" });
                w.raw("\"");
            }
            _ => {}
        }
    }
}

fn set(t: Ty, d: Decision) {
    unsafe { (*core::ptr::addr_of_mut!(DEC))[idx(t)] = d };
}

/// Kind 2 on a device: decide once (a second call keeps the first decision) and report.
pub fn admit_engine<D: BlockDev + ?Sized>(dev: &D, builtin: bool) -> Decision {
    if decision(Ty::WlEngine).decided {
        return decision(Ty::WlEngine);
    }
    let buf = unsafe { &mut (*core::ptr::addr_of_mut!(ENGINE_BUF)).0 };
    let d = decide(dev, Ty::WlEngine, builtin, buf, true);
    set(Ty::WlEngine, d);
    report(Ty::WlEngine, &d);
    d
}

/// Kind 1 on a device: decide once and report.
pub fn admit_harness<D: BlockDev + ?Sized>(dev: &D, builtin: bool) -> Decision {
    if decision(Ty::WlHarness).decided {
        return decision(Ty::WlHarness);
    }
    let buf = unsafe { &mut (*core::ptr::addr_of_mut!(HARNESS_BUF)).0 };
    let d = decide(dev, Ty::WlHarness, builtin, buf, true);
    set(Ty::WlHarness, d);
    report(Ty::WlHarness, &d);
    d
}

static mut ENGINE_FROM_STORE: bool = false;
/// `load_worker_engine` asked and got no image (K4: the workers start without an engine).
static mut ENGINE_NONE_SERVED: bool = false;
static mut HARNESS_FROM_STORE: bool = false;
static mut HARNESS_GATE: Option<bool> = None;
static mut BUILTIN_ENGINE: &[u8] = &[];
static mut BUILTIN_HARNESS: &[u8] = &[];

/// The image `engine_load` gets: the decided one. Before any admission ran (a build without a store), the built-in.
pub fn engine_image(builtin: &'static [u8]) -> Option<&'static [u8]> {
    unsafe { BUILTIN_ENGINE = builtin };
    let d = decision(Ty::WlEngine);
    match (d.decided, d.src) {
        (false, _) | (true, Src::Builtin) => Some(builtin),
        (true, Src::None) => {
            unsafe { ENGINE_NONE_SERVED = true };
            None
        }
        (true, Src::Store) => {
            unsafe { ENGINE_FROM_STORE = true };
            let b = unsafe { &(*core::ptr::addr_of!(ENGINE_BUF)).0 };
            b.get(d.elf_off..d.elf_end)
        }
    }
}

/// The image (and budget) the harness host loads: the decided one (QEMU: admitted here, from the QEMU store).
pub fn harness_image(builtin: &'static [u8], budget_us: u64) -> Option<(&'static [u8], u64)> {
    unsafe { BUILTIN_HARNESS = builtin };
    #[cfg(feature = "smpboot")]
    let d = admit_harness(&*qemu::store(), !builtin.is_empty() && !cfg!(feature = "kr2-degrade"));
    #[cfg(not(feature = "smpboot"))]
    let d = decision(Ty::WlHarness);
    match (d.decided, d.src) {
        (false, _) | (true, Src::Builtin) => Some((builtin, budget_us)),
        (true, Src::None) => None,
        (true, Src::Store) => {
            unsafe { HARNESS_FROM_STORE = true };
            let b = unsafe { &(*core::ptr::addr_of!(HARNESS_BUF)).0 };
            b.get(d.elf_off..d.elf_end).map(|img| (img, (d.budget_us as u64).min(budget_us)))
        }
    }
}

/// `[P-harness]` ran (with whichever image was admitted): its verdict, for `[P-wl-load]`.
pub fn note_harness_gate(pass: bool) {
    unsafe { HARNESS_GATE = Some(pass) };
}

// ---- QEMU: the DataVolume store, pre-populated with the build host's dev-key packages ----------------------------

#[cfg(feature = "smpboot")]
pub mod qemu {
    use super::*;

    /// The packages build.rs signed with the dev boot key (`heqk-sign workload`); empty files when the build host had
    /// no key (then the `[P-wl-*]` rows say SKIP and validate.sh does not add them).
    macro_rules! pkg { ($n:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/wl/", $n, ".hqw")) }; }
    pub static SIGNED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wl/signed"));
    pub static H1: &[u8] = pkg!("h1");
    pub static E1REAL: &[u8] = pkg!("e1real");
    pub static E1: &[u8] = pkg!("e1");
    pub static E2: &[u8] = pkg!("e2");
    pub static EW3: &[u8] = pkg!("ew3");
    pub static E9: &[u8] = pkg!("e9");
    pub static EUN: &[u8] = pkg!("eun");
    pub static EENT: &[u8] = pkg!("eent");
    pub static EOUT: &[u8] = pkg!("eout");
    pub static EKEY: &[u8] = pkg!("ekey");
    pub static ETGT: &[u8] = pkg!("etgt");
    pub static EABI: &[u8] = pkg!("eabi");
    pub static EMEM: &[u8] = pkg!("emem");
    pub static HBUD: &[u8] = pkg!("hbud");
    pub static HWX: &[u8] = pkg!("hwx");
    pub static HOUT: &[u8] = pkg!("hout");
    pub static HMEM: &[u8] = pkg!("hmem");
    pub static HWIN: &[u8] = pkg!("hwin");
    pub static HNAME: &[u8] = pkg!("hname");

    pub fn signed() -> bool {
        SIGNED.first() == Some(&b'1')
    }

    /// One slot = its descriptor sector + 1 MiB of data sectors.
    const SLOT_SECT: u64 = 1 + (wl::MAX_PACKAGE as u64) / 512;
    const MISC: usize = 32;

    /// A RAM disk with the test MBR (p2 = a 0xDA DataVolume of the registry's minimum size), sparse for the small
    /// sectors (MBR, manifests, floor table) and flat for the four workload slots (A/B of wl_harness / wl_engine).
    pub struct WinDisk {
        misc_lba: [u64; MISC],
        misc: [[u8; 512]; MISC],
        n: usize,
        size: u64,
        base: [u64; 4],
        win: [u8; 4 * SLOT_SECT as usize * 512],
    }

    impl WinDisk {
        fn win_of(&self, lba: u64) -> Option<usize> {
            self.base.iter().position(|&b| b != 0 && lba >= b && lba < b + SLOT_SECT).map(|i| i * SLOT_SECT as usize * 512 + (lba - self.base[i]) as usize * 512)
        }
        /// Back to an empty store (a fresh device).
        pub fn reset(&mut self) {
            self.n = 0;
            self.base = [0; 4];
            self.win.fill(0);
            self.size = crate::datavol::MIN_SECT + 300_000;
            let mut mbr = [0u8; 512];
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            let e = 446 + 16;
            mbr[e + 4] = 0xDA;
            mbr[e + 8..e + 12].copy_from_slice(&(200_000u32).to_le_bytes());
            mbr[e + 12..e + 16].copy_from_slice(&(crate::datavol::MIN_SECT as u32).to_le_bytes());
            let _ = self.write_block(0, &mbr);
            if let Some(st) = artstore::store_region(&*self) {
                for (i, (t, h)) in [(Ty::WlHarness, 1u8), (Ty::WlHarness, 2), (Ty::WlEngine, 1), (Ty::WlEngine, 2)].into_iter().enumerate() {
                    self.base[i] = artstore::slot(st, t, h).0;
                }
            }
        }
    }

    impl BlockDev for WinDisk {
        fn block_count(&self) -> u64 {
            self.size
        }
        fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            if lba >= self.size {
                return Err(hal::BlockErr::OutOfRange);
            }
            if let Some(o) = self.win_of(lba) {
                buf.copy_from_slice(&self.win[o..o + 512]);
                return Ok(());
            }
            *buf = match self.misc_lba[..self.n].iter().position(|&l| l == lba) {
                Some(i) => self.misc[i],
                None => [0; 512],
            };
            Ok(())
        }
        fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if lba >= self.size {
                return Err(hal::BlockErr::WriteRefused);
            }
            if let Some(o) = self.win_of(lba) {
                self.win[o..o + 512].copy_from_slice(buf);
                return Ok(());
            }
            match self.misc_lba[..self.n].iter().position(|&l| l == lba) {
                Some(i) => self.misc[i] = *buf,
                None if self.n < MISC => {
                    self.misc_lba[self.n] = lba;
                    self.misc[self.n] = *buf;
                    self.n += 1;
                }
                None => return Err(hal::BlockErr::WriteRefused),
            }
            Ok(())
        }
    }

    static mut DISK: WinDisk = WinDisk { misc_lba: [0; MISC], misc: [[0; 512]; MISC], n: 0, size: 0, base: [0; 4], win: [0; 4 * SLOT_SECT as usize * 512] };
    static mut READY: bool = false;

    /// The QEMU DataVolume store. First use: validate's store contents — the dev-key el0-harness and engine packages
    /// (svn 1) activated through the real artifact-store path (inactive half, read-back, manifest commit).
    pub fn store() -> &'static mut WinDisk {
        let d = unsafe { &mut *core::ptr::addr_of_mut!(DISK) };
        if !unsafe { READY } {
            unsafe { READY = true };
            d.reset();
            if signed() && cfg!(feature = "kr2-degrade") {
                // the K4 boot (bench feature kr2-degrade): no built-in is used, the engine slot holds a wrong-key
                // package and the harness slot is empty
                let ok = stage(d, Ty::WlEngine, EKEY);
                kprint!(" [WL] QEMU store (kr2-degrade): a wrong-key engine package, no harness package, built-ins not used: {}\n", if ok { "ok" } else { "FAILED" });
            } else if signed() {
                let ok = stage(d, Ty::WlHarness, H1) && stage(d, Ty::WlEngine, E1REAL);
                kprint!(" [WL] QEMU store: dev-key el0-harness ({} B) + engine ({} B) packages activated (svn 1): {}\n", H1.len(), E1REAL.len(), if ok { "ok" } else { "FAILED" });
            } else {
                kprint!(" [WL] QEMU store: no dev-key packages (the build host had no boot key): the built-ins run\n");
            }
        }
        d
    }

    /// Activate a package into a workload slot the way an upload does after its verify: the descriptor
    /// (HQLSIG1 | generation | length | sha256) + the bytes, through `artstore::activate_from`.
    pub fn stage_gen(d: &mut WinDisk, t: Ty, pkg: &[u8], gen: u64) -> bool {
        let digest = boot_abi::sha256::digest(pkg);
        let mut desc = [0u8; 512];
        desc[..8].copy_from_slice(b"HQLSIG1\0");
        desc[8..16].copy_from_slice(&gen.to_le_bytes());
        desc[16..24].copy_from_slice(&(pkg.len() as u64).to_le_bytes());
        desc[24..56].copy_from_slice(&digest);
        artstore::activate_from(d, t, &desc, artstore::Src::Ram(pkg), gen, pkg.len() as u64, &digest).is_ok()
    }
    pub fn stage(d: &mut WinDisk, t: Ty, pkg: &[u8]) -> bool {
        let gen = wl::parse_header(pkg).map_or(0, |(m, _)| m.svn);
        !pkg.is_empty() && stage_gen(d, t, pkg, gen)
    }
}

/// QEMU boot, before the first `start_core`: the store's bounds are known (the QEMU DataVolume), decide the engine.
#[cfg(feature = "smpboot")]
pub fn boot_engine_qemu(builtin: &'static [u8]) {
    unsafe { BUILTIN_ENGINE = builtin };
    crate::trustkeys::line();
    let _ = admit_engine(&*qemu::store(), !builtin.is_empty() && !cfg!(feature = "kr2-degrade"));
}

/// CM5 (bench `wlmetal`): the eMMC with its DataVolume bounds set, or the step that failed. Before P10 the eMMC host's
/// clock is not set yet (it shares `clk-emmc2` with the Wi-Fi SDHCI); set it as `p_model_emmc` does, three tries.
#[cfg(any(feature = "wlmetal", feature = "apengine"))]
fn metal_dev() -> Result<arch_aarch64::emmc::Emmc, &'static str> {
    let _ = arch_aarch64::mailbox::set_clock_rate(arch_aarch64::mailbox::CLK_EMMC2, 100_000_000);
    let mut probed = arch_aarch64::emmc::Emmc::probe();
    for _ in 0..2 {
        if probed.is_ok() {
            break;
        }
        let t = now();
        while now().wrapping_sub(t) < freq() / 20 {} // 50 ms
        probed = arch_aarch64::emmc::Emmc::probe();
    }
    let mut dev = probed.map_err(|_| "eMMC probe failed")?;
    let mut mbr = [0u8; 512];
    dev.read_block(0, &mut mbr).map_err(|_| "MBR read failed")?;
    let dv = crate::datavol::DataVol::from_mbr(&mbr).ok_or("no DataVolume")?;
    let (lo, hi) = dv.bounds();
    dev.set_data_volume(lo, hi);
    Ok(dev)
}

/// CM5 boot, kind 2 (bench `wlmetal`): decided once from the real artifact store, before the first `start_core`. The
/// read is polled and the verify runs on core 0, both inside HBoot's trial window (K3 prints the two times). A store
/// that cannot be read is K4: the built-in when the image has one, else no engine; never a stop.
#[cfg(any(feature = "wlmetal", feature = "apengine"))]
pub fn boot_engine_metal(builtin: &'static [u8]) {
    crate::trustkeys::line();
    unsafe { BUILTIN_ENGINE = builtin };
    let t0 = now();
    match metal_dev() {
        Ok(dev) => {
            let d = admit_engine(&dev, !builtin.is_empty());
            // bench `apjoin`: kind 1 too, from the same store (the image carries no el0-harness)
            #[cfg(feature = "apjoin")]
            admit_harness(&dev, false);
            kprint!(" [WL] engine decision on metal: {} in {} ms (probe + read + verify), built-in in this image: {}\n",
                match d.src { Src::Store => "store", Src::Builtin => "built-in", Src::None => "none" }, us(now().wrapping_sub(t0)) / 1000, !builtin.is_empty());
        }
        Err(why) => {
            let d = Decision { decided: true, src: if builtin.is_empty() { Src::None } else { Src::Builtin }, why: Some(Why::Io), ..D0 };
            set(Ty::WlEngine, d);
            kprint!(" [WL] engine store not readable on metal ({}):\n", why);
            report(Ty::WlEngine, &d);
        }
    }
}

/// CM5, after the `[HBoot-AB]` confirm (bench `wlmetal`): the slot is committed, so the engine's floor may advance to
/// the svn admitted from the store this boot (K2). Only the two floor sectors are opened for writing.
#[cfg(any(feature = "wlmetal", feature = "apengine"))]
pub fn on_confirm_metal(committed: bool) {
    let dec = unsafe { *core::ptr::addr_of!(DEC) };
    if !dec.iter().any(|d| d.decided && d.src == Src::Store) {
        return;
    }
    if !committed {
        kprint!(" [WL] the boot is not committed: svn floors stay\n");
        return;
    }
    let mut dev = match metal_dev() {
        Ok(d) => d,
        Err(why) => {
            kprint!(" [WL] boot committed but the store is not readable ({}): floors unchanged\n", why);
            return;
        }
    };
    let Some(store) = artstore::store_region(&dev) else {
        kprint!(" [WL] boot committed but there is no store region: floors unchanged\n");
        return;
    };
    let win = (store.0 + FLOOR_SECT, store.0 + FLOOR_SECT + 2);
    if dev.arm_write_window(win.0, win.1) != win {
        kprint!(" [WL] boot committed but the floor sectors could not be opened for writing: floors unchanged\n");
        return;
    }
    match commit_with(&mut dev, &dec) {
        Some(f) => kprint!(" [WL] boot committed: svn floors el0-harness {} engine {} (K2: advanced only after admission + commit)\n", f[0], f[1]),
        None => kprint!(" [WL] boot committed but the floor table write failed: floors unchanged\n"),
    }
}

/// QEMU boot, the `[HBoot-AB]` confirm: the slot is committed, so the floors may advance (K2).
#[cfg(feature = "smpboot")]
pub fn on_confirm() {
    let dec = unsafe { *core::ptr::addr_of!(DEC) };
    if !dec.iter().any(|d| d.decided) {
        return;
    }
    match commit_with(qemu::store(), &dec) {
        Some(f) => kprint!(" [WL] boot committed: svn floors el0-harness {} engine {} (K2: advanced only after admission + commit)\n", f[0], f[1]),
        None => kprint!(" [WL] boot committed but the floor table write failed: floors unchanged\n"),
    }
}

// ---- QEMU gates ------------------------------------------------------------------------------------------------

#[cfg(feature = "smpboot")]
static mut GATES_RAN: bool = false;

/// `[P-wl-load]`, `[P-wl-refuse]`, `[P-wl-update]`, `[P-wl-degrade]` — after the boot's own admission + commit.
#[cfg(feature = "smpboot")]
pub fn gates() {
    if unsafe { GATES_RAN } {
        return;
    }
    unsafe { GATES_RAN = true };
    #[cfg(feature = "kr2-degrade")]
    {
        p_wl_degrade_boot();
        return;
    }
    #[cfg(not(feature = "kr2-degrade"))]
    if !qemu::signed() {
        for g in ["P-wl-load", "P-wl-refuse", "P-wl-update", "P-wl-degrade"] {
            kprint!(" [{}] SKIP no dev-key HQW1 packages: the build host had no boot key (HEQK_KEYDIR)\n", g);
        }
        return;
    }
    #[cfg(not(feature = "kr2-degrade"))]
    p_wl_load();
    #[cfg(not(feature = "kr2-degrade"))]
    p_wl_refuse();
    #[cfg(not(feature = "kr2-degrade"))]
    p_wl_update();
    #[cfg(not(feature = "kr2-degrade"))]
    p_wl_degrade();
    #[cfg(not(feature = "kr2-degrade"))]
    p_trust_slot();
    // leave a fresh store behind (nothing after this reads it)
    #[cfg(not(feature = "kr2-degrade"))]
    qemu::store().reset();
}

#[cfg(feature = "smpboot")]
fn p_wl_load() {
    let he = decision(Ty::WlHarness);
    let en = decision(Ty::WlEngine);
    let ebuf = unsafe { &(*core::ptr::addr_of!(ENGINE_BUF)).0 };
    let hbuf = unsafe { &(*core::ptr::addr_of!(HARNESS_BUF)).0 };
    let (be, bh) = unsafe { (BUILTIN_ENGINE, BUILTIN_HARNESS) };
    // the store copies are byte-identical ELFs to the built-ins (the same build), so "answers exactly as" is the gates'
    // own checks: [P-smp-simd] / [P-smp-engine] ran on the engine this boot loaded (they stop the boot on a failure)
    let engine = en.src == Src::Store && en.svn == 1 && ebuf.get(en.elf_off..en.elf_end) == Some(be) && unsafe { ENGINE_FROM_STORE };
    let harness = he.src == Src::Store && he.svn == 1 && hbuf.get(he.elf_off..he.elf_end) == Some(bh) && unsafe { HARNESS_FROM_STORE };
    let harness_gate = unsafe { HARNESS_GATE } == Some(true);
    let d = qemu::store();
    let floors = read_floors(&*d).1 == [1, 1];
    // the PR-2 store verifier (upload / activate) accepts the same dev-key packages
    let pr2 = [Ty::WlHarness, Ty::WlEngine].iter().all(|&t| artstore::entry(&*d, t).is_some_and(|e| artstore::verify_half(&*d, t, e.half, &[0; 32]).is_some_and(|(g, _, _)| g == 1)));
    // CM5 2026-12-07: the boot's seal-at-rest migration must leave a workload alone. With a seal key present it copied
    // the 345 KB engine package through a 64 KiB buffer and panicked on every boot of an AP image.
    artstore::set_cfg_seal(Some([0x5a; 32]), 1);
    let _ = artstore::migrate(d, false);
    artstore::clear_cfg_seal();
    let plain = [Ty::WlHarness, Ty::WlEngine].iter().all(|&t| artstore::entry(&*d, t).is_some_and(|e| e.sealed == 0 && artstore::verify_half(&*d, t, e.half, &[0; 32]).is_some_and(|(g, _, _)| g == 1)));
    let pass = engine && harness && harness_gate && floors && pr2 && plain;
    kprint!(
        " [P-wl-load] {} — ADR 0074 D3: the dev-key engine (kind 2, {} B ELF) admitted from the store before the first start_core, decided once, engine_load'ed, and [P-smp-simd] / [P-smp-engine] answered with it={} | el0-harness (kind 1, {} B ELF) admitted from the store, loaded through harness::load_from into a fresh address space + supervisor entry, [P-harness] PASS with it={}/{} | K2 floors after the [HBoot-AB] commit = 1/1={} | the PR-2 store verifier accepts both={} ([WL-TIMING] lines above: K3) | the seal-at-rest migration (a seal key present) leaves both packages plaintext and verifiable={}\n",
        if pass { "PASS" } else { "FAIL" }, en.elf_end.saturating_sub(en.elf_off), engine, he.elf_end.saturating_sub(he.elf_off), harness, harness_gate, floors, pr2, plain
    );
}

#[cfg(feature = "smpboot")]
fn scratch() -> &'static mut [u8] {
    unsafe { &mut (*core::ptr::addr_of_mut!(ENGINE_BUF)).0 }
}

/// A fresh store holding `pkg` in `t`'s slot (and `floor` committed), decided with a built-in present.
#[cfg(feature = "smpboot")]
fn refused_as(t: Ty, pkg: &[u8], gen: Option<u64>, floor: u64, builtin: bool) -> Decision {
    let d = qemu::store();
    d.reset();
    if floor > 0 {
        let mut f = [0u64; 2];
        f[idx(t)] = floor;
        let _ = write_floors(d, 1, f);
    }
    let staged = match gen {
        Some(g) => qemu::stage_gen(d, t, pkg, g),
        None => qemu::stage(d, t, pkg),
    };
    if !staged {
        return D0;
    }
    decide(&*d, t, builtin, scratch(), false)
}

#[cfg(feature = "smpboot")]
/// `[P-trust-slot]` (TC-08 / TC-09, the slot's logic): the dev boot pair stands in for a dedicated key. Not a proof
/// that a real key is in place.
#[cfg(not(feature = "kr2-degrade"))]
fn p_trust_slot() {
    use crate::trustkeys::{self as tk, Use};
    use qemu::*;
    let other = { let mut p = tk::BOOT_PAIR; p.ed[0] ^= 1; p.slh[0] ^= 1; p };
    let half_ed = { let mut p = tk::BOOT_PAIR; p.ed[0] ^= 1; p };
    let half_slh = { let mut p = tk::BOOT_PAIR; p.slh[0] ^= 1; p };
    let h = |t, pkg| check(t, pkg, 1, 0);
    // in this build the slots read as empty whatever is committed (the committed keys apply to CM5 builds only), so
    // both uses verify under the boot root and the dev packages are admitted
    let empty = !tk::dedicated(Use::Workload) && !tk::dedicated(Use::Model) && h(Ty::WlHarness, H1).is_ok() && h(Ty::WlEngine, E1).is_ok();
    // a filled workload slot holding the signer's key: the kind 1 package is admitted through the slot's verifier
    let own = tk::with_test(Use::Workload, tk::BOOT_PAIR, || tk::dedicated(Use::Workload) && h(Ty::WlHarness, H1).is_ok());
    // a filled slot holding another key: the package signed under the boot root is refused for its signature; one
    // wrong half is enough
    let refused = [other, half_ed, half_slh].iter().all(|p| tk::with_test(Use::Workload, *p, || h(Ty::WlHarness, H1) == Err(Why::Signature)));
    // kind 2 stays under the boot root whatever the workload slot holds; the model slot is another slot
    let engine = tk::with_test(Use::Workload, other, || h(Ty::WlEngine, E1).is_ok());
    let apart = tk::with_test(Use::Model, other, || !tk::dedicated(Use::Workload) && h(Ty::WlHarness, H1).is_ok());
    // the model use, on the same verifier: its slot filled with the signer's key verifies, with another refuses
    let model = wl::parse(H1).is_ok_and(|w| {
        let d = w.digest();
        tk::verify(Use::Model, &d, w.ed25519, w.slhdsa)
            && tk::with_test(Use::Model, tk::BOOT_PAIR, || tk::verify(Use::Model, &d, w.ed25519, w.slhdsa))
            && tk::with_test(Use::Model, other, || !tk::verify(Use::Model, &d, w.ed25519, w.slhdsa))
    });
    let pass = empty && own && refused && engine && apart && model && !tk::dedicated(Use::Workload) && !tk::dedicated(Use::Model);
    kprint!(
        " [P-trust-slot] {} — TC-08 / TC-09 key slots, their logic only (the dev boot pair stands in for a dedicated key; this row does not show that a real key works). Committed: workload key {}, model key {} (they apply to CM5 builds only). In this build both slots read empty and the boot root verifies={} | a filled workload slot with the signer's key admits the kind 1 package={} | with another key (both halves, or either one) the boot-root package is refused for its signature={} | kind 2 stays under the boot root={} | the model slot does not change the workload's={} | the model use: verifies under its key, refuses under another={}\n",
        if pass { "PASS" } else { "FAIL" }, if tk::committed(Use::Workload).is_some() { "FILLED" } else { "empty" }, if tk::committed(Use::Model).is_some() { "FILLED" } else { "empty" }, empty, own, refused, engine, apart, model
    );
}

#[cfg(feature = "smpboot")]
fn p_wl_refuse() {
    use crate::elf::ElfError as E;
    use qemu::*;
    let mut svn_edit = [0u8; 16 * 1024];
    let n = E1.len().min(svn_edit.len());
    svn_edit[..n].copy_from_slice(&E1[..n]);
    svn_edit[8 + 24..8 + 32].copy_from_slice(&5u64.to_le_bytes()); // manifest svn 1 -> 5 after signing (PR-2 follow-up)
    let mut tamper = [0u8; 16 * 1024];
    tamper[..n].copy_from_slice(&E1[..n]);
    tamper[wl::HEADER_LEN + 70] ^= 1; // one ELF byte after signing
    let cases: [(&str, Ty, &[u8], Option<u64>, u64, Why); 21] = [
        ("writable", Ty::WlEngine, EW3, None, 0, Why::Writable),
        ("9-segments", Ty::WlEngine, E9, None, 0, Why::Elf(E::TooManySegments)),
        ("unaligned-va", Ty::WlEngine, EUN, None, 0, Why::Elf(E::Unaligned)),
        ("entry-not-x", Ty::WlEngine, EENT, None, 0, Why::Elf(E::EntryNotExecutable)),
        ("outside-window", Ty::WlEngine, EOUT, None, 0, Why::Elf(E::VaOutOfWindow)),
        ("wrong-key", Ty::WlEngine, EKEY, None, 0, Why::Signature),
        ("wrong-kind", Ty::WlEngine, H1, None, 0, Why::Kind),
        ("wrong-target", Ty::WlEngine, ETGT, None, 0, Why::Target),
        ("wrong-abi", Ty::WlEngine, EABI, None, 0, Why::Abi),
        ("engine-mem_max", Ty::WlEngine, EMEM, None, 0, Why::MemMax),
        ("old-svn", Ty::WlEngine, E1, None, 5, Why::BelowFloor),
        ("svn-edited", Ty::WlEngine, &svn_edit[..n], Some(5), 0, Why::Signature),
        ("tampered", Ty::WlEngine, &tamper[..n], None, 0, Why::Signature),
        ("gen-mismatch", Ty::WlEngine, E1, Some(2), 0, Why::SvnMismatch),
        ("engine-in-harness", Ty::WlHarness, E1, None, 0, Why::Kind),
        ("harness-w+x", Ty::WlHarness, HWX, None, 0, Why::Elf(E::WxViolation)),
        ("harness-outside", Ty::WlHarness, HOUT, None, 0, Why::OutsideWindow),
        ("harness-mem_max", Ty::WlHarness, HMEM, None, 0, Why::MemMax),
        ("harness-window", Ty::WlHarness, HWIN, None, 0, Why::Window),
        ("unknown-name", Ty::WlHarness, HNAME, None, 0, Why::Name),
        ("harness-budget-1us", Ty::WlHarness, HBUD, None, 0, Why::Budget),
    ];
    let mut bad = 0u32;
    let mut n_ok = 0;
    for (k, (label, t, pkg, gen, floor, want)) in cases.iter().enumerate() {
        let d = refused_as(*t, pkg, *gen, *floor, true);
        let ok = d.decided && d.src == Src::Builtin && d.why == Some(*want);
        if ok {
            n_ok += 1;
        } else {
            bad |= 1 << k;
            kprint!(" [P-wl-refuse] case {} expected '{}' got decided={} src={:?} why={:?}\n", label, want.text(), d.decided, d.src, d.why);
        }
    }
    // a descriptor whose digest does not match the slot bytes (the slot changed at rest after activation)
    let digest = {
        let d = qemu::store();
        d.reset();
        let st = qemu::stage(d, Ty::WlEngine, E1);
        let e = artstore::entry(&*d, Ty::WlEngine).unwrap_or(artstore::E0);
        let lba = artstore::store_region(&*d).map(|s| artstore::slot(s, Ty::WlEngine, e.half).1 + 1).unwrap_or(0);
        let mut s = [0u8; 512];
        let _ = d.read_block(lba, &mut s);
        s[3] ^= 0x40;
        let _ = d.write_block(lba, &s);
        let r = decide(&*d, Ty::WlEngine, true, scratch(), false);
        st && r.src == Src::Builtin && r.why == Some(Why::Digest)
    };
    // PR-2 follow-up: the upload/activate verifier (artstore, streaming) refuses the svn-edited package too, and accepts
    // the same package unedited
    let pr2_svn = {
        let d = qemu::store();
        d.reset();
        let a = qemu::stage_gen(d, Ty::WlEngine, &svn_edit[..n], 5);
        let h = artstore::entry(&*d, Ty::WlEngine).map_or(0, |e| e.half);
        let edited_refused = a && artstore::verify_half(&*d, Ty::WlEngine, h, &[0; 32]).is_none();
        let b = qemu::stage(d, Ty::WlEngine, E1);
        let h = artstore::entry(&*d, Ty::WlEngine).map_or(0, |e| e.half);
        edited_refused && b && artstore::verify_half(&*d, Ty::WlEngine, h, &[0; 32]).is_some_and(|(g, _, _)| g == 1)
    };
    // the D5 checks on their own (the same functions the admission runs): the engine image is never mapped on refusal
    let unit = engine_elf(&[0u8; 8], 0x1000).is_err() && harness_elf(&[0u8; 8], 0x1000).is_err();
    let pass = bad == 0 && digest && unit && pr2_svn;
    kprint!(
        " [P-wl-refuse] {} — {}/{} refused for the right reason with the built-in still chosen (kind 2 D5: writable segment, >8 segments, unaligned VA, entry outside an executable segment, outside the engine window; wrong key, wrong kind, wrong target, wrong ABI, over mem_max, svn below the committed floor, svn edited after signing (PR-2 follow-up), ELF byte flipped after signing, descriptor generation != manifest svn; kind 1: engine package in the harness slot, W+X, segment outside the window, over mem_max, manifest window != the kernel's, unknown name, a 1 us budget) + slot changed at rest (digest)={} + the PR-2 store verifier refuses the svn-edited package and accepts it unedited={} + malformed ELFs refused={}; refused = nothing read into a mapping, engine_load / harness::load_from never called with it (failing cases {:#x})\n",
        if pass { "PASS" } else { "FAIL" }, n_ok, cases.len(), digest, pr2_svn, unit, bad
    );
}

#[cfg(feature = "smpboot")]
fn p_wl_update() {
    use qemu::*;
    let d = qemu::store();
    d.reset();
    let boot = |d: &qemu::WinDisk| decide(d, Ty::WlEngine, true, scratch(), false);
    let pair = |x: Decision| [D0, x];
    // boot 1: svn 1 activated -> admitted; the floor moves only at the commit
    let a1 = stage(d, Ty::WlEngine, E1);
    let b1 = boot(&*d);
    let f_before = floor_of(&*d, Ty::WlEngine);
    let c1 = commit_with(d, &pair(b1)).map(|f| f[1]);
    let s1 = a1 && b1.src == Src::Store && b1.svn == 1 && f_before == 0 && c1 == Some(1);
    // activate svn 2: the floor does not move at activate (K2); the next boot admits it; a boot that is never committed
    // leaves the floor; the committed boot advances it
    let a2 = stage(d, Ty::WlEngine, E2);
    let f_act = floor_of(&*d, Ty::WlEngine);
    let b2 = boot(&*d);
    let f_uncommitted = floor_of(&*d, Ty::WlEngine);
    let b2b = boot(&*d);
    let c2 = commit_with(d, &pair(b2b)).map(|f| f[1]);
    let s2 = a2 && f_act == 1 && b2.src == Src::Store && b2.svn == 2 && f_uncommitted == 1 && b2b.svn == 2 && c2 == Some(2);
    // a refused newer package (svn 3, writable segment) leaves the previous package (svn 2); the floor stays 2
    let a3 = stage(d, Ty::WlEngine, EW3);
    let b3 = boot(&*d);
    let c3 = commit_with(d, &pair(b3)).map(|f| f[1]);
    let s3 = a3 && b3.src == Src::Store && b3.svn == 2 && b3.why == Some(Why::Writable) && c3 == Some(2);
    // after the commit an older svn is refused, the previous half (svn 2) serves (svn 2 re-activated first so that it
    // is the other half: an activation always writes the inactive half)
    let a4 = stage(d, Ty::WlEngine, E2) && stage(d, Ty::WlEngine, E1);
    let b4 = boot(&*d);
    let s4 = a4 && b4.src == Src::Store && b4.svn == 2 && b4.why == Some(Why::BelowFloor) && floor_of(&*d, Ty::WlEngine) == 2;
    let pass = s1 && s2 && s3 && s4;
    kprint!(
        " [P-wl-update] {} — svn 1 admitted, floor 0 until the commit, then 1={} | svn 2 activated: floor still 1 at activate (K2), admitted at the next boot, still 1 after an uncommitted boot, 2 after the commit={} | svn 3 refused (writable segment): the previous half (svn 2) serves, the floor stays 2={} | svn 1 activated after that commit: refused (below the floor), the previous half (svn 2) serves={}\n",
        if pass { "PASS" } else { "FAIL" }, s1, s2, s3, s4
    );
}

#[cfg(feature = "smpboot")]
fn p_wl_degrade() {
    use qemu::*;
    // no built-in in this flavour, a refused engine package and an empty harness slot
    let en = refused_as(Ty::WlEngine, EKEY, None, 0, false);
    let he = {
        let d = qemu::store();
        d.reset();
        decide(&*d, Ty::WlHarness, false, scratch(), false)
    };
    let decided = en.src == Src::None && en.why == Some(Why::Signature) && he.src == Src::None && he.why == Some(Why::NoPackage);
    // K4: reported, never stopped — swap the decisions in (and a fresh journal), report + render, then restore
    let saved = unsafe { *core::ptr::addr_of!(DEC) };
    let j0 = crate::superv::swap(hal::superv::Journal::new());
    unsafe { AUDIT_OFF = true }; // synthetic refusals: never in the owner audit journal
    set(Ty::WlHarness, he);
    set(Ty::WlEngine, en);
    report(Ty::WlHarness, &he);
    report(Ty::WlEngine, &en);
    let journaled = crate::superv::journal().total() == 2;
    let img_none = engine_image(unsafe { BUILTIN_ENGINE }).is_none();
    #[cfg(feature = "netsvc")]
    let caps = {
        let mut b = [0u8; 4096];
        let mut w = crate::mcstate::JsonBuf::new(&mut b[..]);
        crate::capabilities::render(&mut w);
        let n = w.len;
        let s = core::str::from_utf8(&b[..n]).unwrap_or("");
        s.contains("\"workload_engine\":\"not loaded: signature does not verify under the key of its kind\"") && s.contains("\"workload_el0_harness\":\"not loaded: no package in the store\"") && s.ends_with('}')
    };
    #[cfg(not(feature = "netsvc"))]
    let caps = true;
    let _ = crate::superv::swap(j0);
    unsafe { AUDIT_OFF = false };
    unsafe { *core::ptr::addr_of_mut!(DEC) = saved };
    let pass = decided && journaled && img_none && caps;
    kprint!(
        " [P-wl-degrade] {} — K4: no built-in + a refused engine (wrong key) + an empty harness slot -> both 'none'={} | engine_load gets no image (workers run without an engine)={} | journaled (2 init-refused entries)={} | /api/capabilities denies workload_engine / workload_el0_harness with 'not loaded: <reason>'={} | the kernel carries on (this line), no STOP and no watchdog fallback\n",
        if pass { "PASS" } else { "FAIL" }, decided, img_none, journaled, caps
    );
}

/// `[P-wl-degrade-boot]` (bench feature `kr2-degrade`, its own QEMU boot): K4 through the REAL boot path — no built-in
/// used, a wrong-key engine package and no harness package. The engine decision is "none", `load_worker_engine` got no
/// image, `p_smp_boot` started the workers without an engine (its engine gates skipped) instead of failing the boot,
/// the harness host loaded nothing and its gate carried on; both are "not loaded: <reason>" in /api/capabilities; and
/// the boot reached the confirm (this line).
#[cfg(all(feature = "smpboot", feature = "kr2-degrade"))]
fn p_wl_degrade_boot() {
    let en = decision(Ty::WlEngine);
    let he = decision(Ty::WlHarness);
    let engine = en.src == Src::None && en.why == Some(Why::Signature) && unsafe { ENGINE_NONE_SERVED } && unsafe { !ENGINE_FROM_STORE };
    let harness = he.src == Src::None && he.why == Some(Why::NoPackage) && unsafe { HARNESS_GATE } == Some(false) && unsafe { !HARNESS_FROM_STORE };
    #[cfg(feature = "netsvc")]
    let caps = {
        let mut b = [0u8; 4096];
        let mut w = crate::mcstate::JsonBuf::new(&mut b[..]);
        crate::capabilities::render(&mut w);
        let n = w.len;
        let s = core::str::from_utf8(&b[..n]).unwrap_or("");
        s.contains("\"workload_engine\":\"not loaded: signature does not verify under the key of its kind\"") && s.contains("\"workload_el0_harness\":\"not loaded: no package in the store\"")
    };
    #[cfg(not(feature = "netsvc"))]
    let caps = true;
    let pass = qemu::signed() && engine && harness && caps;
    kprint!(
        " [P-wl-degrade-boot] {} — K4 on the real boot path: engine refused (wrong key), no built-in -> load_worker_engine got no image and p_smp_boot started the workers without an engine (engine gates skipped, no smp_gate_fail)={} | no harness package, no built-in -> the harness host loaded nothing and the boot went on={} | /api/capabilities: both 'not loaded: <reason>'={} | the boot reached the [HBoot-AB] confirm (this line): no STOP, no watchdog fallback\n",
        if pass { "PASS" } else { "FAIL" }, engine, harness, caps
    );
}
