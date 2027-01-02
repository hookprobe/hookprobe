// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 step 2 — the RESIDENT EL0 driver-server substrate, first used by `el0-wifi`.
//!
//! What the kernel keeps (ADR 0065 D1) is all here:
//! - one device-mapping grant (step 2: a fake device, one RAM page; step 4: the SDHCI register page);
//! - the two frame rings (`hal::el0ring`), reached through the physical frames — every index and length the
//!   server wrote is re-checked on the way in;
//! - supervision: a fault (or a budget overrun) resets the server's writable memory, zeroes its control page and
//!   rings, counts the restart and holds the next call off for a backoff that doubles per fault (bounded), so a
//!   crashing driver cannot spin the CPU.
//!
//! "Resident": the server is mapped once and keeps its `.data` / `.bss` between commands (unlike `el0-lansvc`, which
//! is stateless by contract). Each command is still one bounded synchronous excursion (the heqk model; measured on
//! metal at 388 ns per round trip, ADR 0065 step 1).

#[cfg(feature = "mctls")]
pub use imp::*;

#[cfg(feature = "mctls")]
mod imp {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use hal::el0ring::{self as ring, RingMem};
    use hal::wifisrvabi::*;

    crate::packed::packed_elf!(fn wifi_elf = "el0_wifi.elf");
    // ADR 0065 step 4g (S1): el0-wpa, the separate WPA security server.
    crate::packed::packed_elf!(fn wpa_elf = "el0_wpa.elf");
    const WPA_STATE_PAGES: usize = hal::wpasrvabi::STATE_PAGES;
    #[cfg(feature = "cm5")]
    pub const WPA_BASE: usize = hal::wpasrvabi::BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    pub const WPA_BASE: usize = hal::wpasrvabi::BASE_QEMU;
    const _: () = assert!(WPA_BASE + hal::wpasrvabi::WINDOW_END <= crate::elf::USER_VA_HI);
    // both servers' images, stacks and control pages sit at the same offsets from their bases
    const _: () = assert!(hal::wpasrvabi::IMAGE_MAX == IMAGE_MAX && hal::wpasrvabi::STACK_OFF == STACK_OFF
        && hal::wpasrvabi::STACK_SIZE == STACK_SIZE && hal::wpasrvabi::CTRL_OFF == CTRL_OFF);

    /// The key-transfer page (one frame, shared: RW in el0-wpa, RO in el0-wifi; never in any other space).
    static mut KEYX_FRAME: usize = 0;
    fn keyx_frame() -> usize {
        unsafe {
            if KEYX_FRAME == 0 {
                KEYX_FRAME = alloc();
                if KEYX_FRAME != 0 {
                    zero(KEYX_FRAME);
                }
            }
            KEYX_FRAME
        }
    }
    /// Selftests only (QEMU `[P-el0srv-keyer]` / `[P-el0srv-sae]`; never called on the CM5): the key-transfer record in
    /// `slot` — the test station knows that key anyway. No product path reads the page.
    #[cfg_attr(feature = "cm5", allow(dead_code))]
    pub fn keyx_test_read(slot: u8) -> Option<hal::wpasrvabi::keyx::Rec> {
        let f = keyx_frame();
        let off = slot as usize * hal::wpasrvabi::keyx::SLOT_SIZE;
        hal::wpasrvabi::keyx::decode(unsafe { core::slice::from_raw_parts((f + off) as *const u8, hal::wpasrvabi::keyx::SLOT_SIZE) })
    }
    /// Zero the key-transfer page (the kernel writes zeros; it never reads it).
    pub fn keyx_zero() {
        let f = unsafe { KEYX_FRAME };
        if f != 0 {
            zero(f);
        }
    }

    /// What a resident server is: its image, its window, and what the kernel maps for it.
    struct Spec {
        name: &'static str,
        /// The signed ELF, unpacked at every call (a load, a restore: never a RAM copy kept from an earlier one).
        elf: fn() -> &'static [u8],
        #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
        base: usize,
        magic: u32,
        /// RX / TX frame rings (el0-wifi).
        rings: bool,
        /// Persistent state pages at `state_off` (el0-wpa): kept across a restart, zeroed by a full wipe.
        state_off: usize,
        state_pages: usize,
        /// The key-transfer page: (offset, writable).
        keyx: Option<(usize, bool)>,
        /// The excursion budget per call (µs).
        budget_us: u64,
    }
    /// el0-wpa's budget: management calls only (a handful per join), the heaviest = setup (H2E PT + the PBKDF2 PSK)
    /// — never the frame path. A larger budget than the bus server's, so a slow setup is not a fault (a fault in a
    /// call about no station full-wipes).
    #[cfg(feature = "cm5")]
    const WPA_BUDGET_US: u64 = 250_000;
    #[cfg(not(feature = "cm5"))]
    const WPA_BUDGET_US: u64 = BUDGET_US;

    #[cfg(feature = "cm5")]
    pub const BASE: usize = BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    pub const BASE: usize = BASE_QEMU;
    // the whole window must stay inside the platform's EL0 window
    const _: () = assert!(BASE + WINDOW_END <= crate::elf::USER_VA_HI && BASE >= crate::elf::USER_VA_LO);
    const _: () = assert!(CTRL_OFF >= STACK_OFF + STACK_SIZE && DEV_OFF > CTRL_OFF && RX_OFF > DEV_OFF);

    const STACK_PAGES: usize = STACK_SIZE / 0x1000;
    const RING_PAGES: usize = ring::RING_BYTES / 0x1000;
    const RW_MAX: usize = 24; // M3.5d: the bus server keeps a 48-KiB superframe buffer for its stream
    #[cfg(feature = "cm5")]
    const BUDGET_US: u64 = 20_000;
    #[cfg(not(feature = "cm5"))]
    const BUDGET_US: u64 = 2_000_000;
    /// First restart backoff (the supervisor table's, `hal::superv::TABLE`: doubles per consecutive fault, capped).
    #[cfg_attr(feature = "cm5", allow(dead_code))] // the QEMU self-tests wait it out
    pub const BACKOFF_MS: u64 = 50;

    /// A ring as the kernel sees it: its physical frames, in order.
    pub struct PagedRing {
        frames: [usize; RING_PAGES],
    }
    impl RingMem for PagedRing {
        fn read(&self, mut off: usize, mut out: &mut [u8]) {
            while !out.is_empty() && off < ring::RING_BYTES {
                let (pg, po) = (off / 0x1000, off % 0x1000);
                let n = out.len().min(0x1000 - po);
                unsafe { core::ptr::copy_nonoverlapping((self.frames[pg] + po) as *const u8, out.as_mut_ptr(), n) };
                off += n;
                out = &mut out[n..];
            }
        }
        fn write(&mut self, mut off: usize, mut data: &[u8]) {
            while !data.is_empty() && off < ring::RING_BYTES {
                let (pg, po) = (off / 0x1000, off % 0x1000);
                let n = data.len().min(0x1000 - po);
                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), (self.frames[pg] + po) as *mut u8, n) };
                off += n;
                data = &data[n..];
            }
        }
        // M3.5a: the index words as single 32-bit accesses (the server may run on another core); M3.5d: any word of
        // the header page (the stream's words). 4-byte aligned, inside the first frame.
        fn load32(&self, off: usize) -> u32 {
            let w = unsafe { core::sync::atomic::AtomicU32::from_ptr((self.frames[0] + (off & 0xffc)) as *mut u32) };
            u32::from_le(w.load(core::sync::atomic::Ordering::Acquire))
        }
        fn store32(&mut self, off: usize, v: u32) {
            let w = unsafe { core::sync::atomic::AtomicU32::from_ptr((self.frames[0] + (off & 0xffc)) as *mut u32) };
            w.store(v.to_le(), core::sync::atomic::Ordering::Release);
        }
    }

    /// The outcome of one command.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Call {
        /// The server answered: (status, r0, commands this incarnation has served).
        Done(u32, u32, u32),
        /// It faulted or overran: it was reset; the next call waits for the backoff.
        Fault,
        /// Refused: still inside the restart backoff.
        Backoff,
    }

    /// The device page of the server whose excursion runs now; 0 = none.
    static DEV_NOW: AtomicUsize = AtomicUsize::new(0);
    /// Its address space, as it is in TTBR0 while it runs.
    static DEV_AS: AtomicU64 = AtomicU64::new(0);
    /// The call that was refused last, for the log: number (0 = none), x0, x1.
    static REFUSED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    /// A call of the running excursion that writes to its device. None = not such a call, or the running program has no
    /// device; Some(false) = a write it may not make (the caller ends it as a fault, and the server starts again).
    pub fn dev_call(num: u64, a0: u64, a1: u64) -> Option<bool> {
        let dev = DEV_NOW.load(Ordering::Relaxed);
        if dev == 0 || !(abi::SYS_DEV_WRITE..=abi::SYS_DEV_SHAPE).contains(&num) {
            return None;
        }
        let space: u64;
        unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) space, options(nomem, nostack)) };
        if space != DEV_AS.load(Ordering::Relaxed) {
            return None;
        }
        let ok = dev_do(dev, num, a0, a1);
        if !ok {
            for (to, v) in REFUSED.iter().zip([num, a0, a1]) {
                to.store(v, Ordering::Relaxed);
            }
        }
        Some(ok)
    }
    fn dev_do(dev: usize, num: u64, a0: u64, a1: u64) -> bool {
        use core::ptr::{read_volatile, write_volatile};
        let put = |off: usize, width: usize, v: u64| {
            hal::sdio::el0_may_write(off, width, v) && {
                unsafe {
                    match width {
                        1 => write_volatile((dev + off) as *mut u8, v as u8),
                        2 => write_volatile((dev + off) as *mut u16, v as u16),
                        _ => write_volatile((dev + off) as *mut u32, v as u32),
                    }
                }
                true
            }
        };
        // all of them or none: a refused call leaves the page as it was
        let all = |w: [(usize, usize, u64); 3]| w.iter().all(|&(off, width, v)| hal::sdio::el0_may_write(off, width, v)) && w.iter().all(|&(off, width, v)| put(off, width, v));
        match num {
            abi::SYS_DEV_WRITE => return put((a0 & 0xFFFF) as usize, (a0 >> 16) as usize, a1),
            abi::SYS_DEV_START => return all([(hal::sdio::INT_STATUS, 4, 0xFFFF_FFFF), (hal::sdio::ARG1, 4, a0 & 0xFFFF_FFFF), (hal::sdio::CMD_XFER + 2, 2, a0 >> 32)]),
            abi::SYS_DEV_SHAPE => return all([(hal::sdio::BLK_SIZE_CNT, 2, a0 & 0xFFFF), (hal::sdio::BLK_SIZE_CNT + 2, 2, a0 >> 16 & 0xFFFF), (hal::sdio::CMD_XFER, 2, a0 >> 32)]),
            _ => {}
        }
        let (va, n) = (a0 as usize, a1 as usize);
        if n == 0 || n > 512 || va.checked_add(n).is_none() {
            return false;
        }
        // its own bytes: each page as IT may read it (at most two), through the kernel's own mapping
        let first = (0x1000 - (va & 0xFFF)).min(n);
        let (Some(p), Some(q)) = (crate::el0as::el0_reads(va), if first < n { crate::el0as::el0_reads(va + first) } else { Some(0) }) else {
            return false;
        };
        let at = |i: usize| if i < first { p + i } else { q + i - first };
        for i in (0..n).step_by(4) {
            let w = if (i + 4 <= first || i >= first && i + 4 <= n) && at(i) % 4 == 0 {
                unsafe { read_volatile(at(i) as *const u32) }
            } else {
                u32::from_le_bytes(core::array::from_fn(|k| if i + k < n { unsafe { read_volatile(at(i + k) as *const u8) } } else { 0 }))
            };
            unsafe { write_volatile((dev + hal::sdio::BUF_DATA) as *mut u32, w) };
        }
        true
    }

    /// `Server::dma_watch`: the check (before = false, after = true; -> still off?) and the turn-off.
    pub type DmaWatch = (fn(bool) -> bool, fn());

    pub struct Server {
        #[allow(dead_code)] // name() — reports
        name: &'static str,
        /// The signed ELF, unpacked at every call (a load, a restore: never a RAM copy kept from an earlier one).
        elf: fn() -> &'static [u8],
        #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
        base: usize,
        magic: u32,
        /// The excursion budget per call (µs).
        budget_us: u64,
        /// Has frame rings (el0-wifi); never touch `rx` / `tx` otherwise (their frames are 0).
        rings: bool,
        state: [usize; WPA_STATE_PAGES],
        pub nstate: usize,
        /// Full wipes (persistent state zeroed: every secret it held is gone).
        pub wipes: u64,
        entry: usize,
        aspace: crate::el0as::El0As,
        sp_top: usize,
        ctrl: usize,
        pub rx: PagedRing,
        pub tx: PagedRing,
        rw: [(usize, usize, usize); RW_MAX],
        nrw: usize,
        /// H6 (swifi campaign only): every image page (frame, file offset, file bytes, class 0 text / 1 read-only data /
        /// 2 writable data).
        #[cfg(feature = "swifi")]
        swifi_img: alloc::vec::Vec<(usize, usize, usize, u8)>,
        pub calls: u64,
        pub faults: u64,
        pub restarts: u64,
        /// Frames the kernel refused from a bad RX ring (resyncs).
        pub bad_rings: u64,
        /// `crate::clock::ticks()` at the last fault / overrun (0 = none) — `/api/health` wifi_driver.
        pub last_fault_ticks: u64,
        /// H2: the restart state under the supervisor table's policy (the fault streak, the hold-off).
        sup: hal::superv::Sup,
        /// H5: the component id the CPU accounting is charged to.
        cid: u8,
        /// Run once after each fault / budget overrun, before the server's next call (the bus server: recover the SDHCI
        /// controller if the fault left a transfer in flight — ADR 0065 claims C1/C5).
        pub on_fault: Option<fn() -> u8>,
        /// The DMA check around each call of a server that holds a DMA-capable device it must drive by PIO:
        /// (before = false / after = true -> still off?, turn it off). None = no such device.
        pub dma_watch: Option<DmaWatch>,
        /// The device page (physical) that this server's `SYS_DEV_WRITE` goes to; 0 = it has none.
        dev: usize,
        pages: Pages,
        /// M3.5c: the worker core this server runs on as a stream (None = excursions on core 0).
        #[cfg(feature = "el0stream")]
        stream: Option<Stream>,
        /// M3.5d: stream incarnations ended (a fault, an overrun, a hang), and H_STREAM_TXSENT of the last one that
        /// ended (the keyer rewinds the SDPCM sequence by what it had queued beyond that).
        #[cfg(feature = "el0stream")]
        stream_ended: u32,
        #[cfg(feature = "el0stream")]
        stream_txsent: u32,
    }

    /// M3.5c: a server on a worker core of its own.
    #[cfg(feature = "el0stream")]
    struct Stream {
        port: arch_aarch64::smp::Port,
        /// What the loop moves (`STREAM_FAKE` / `STREAM_BUS` / 0), with the bus parameters.
        mode: u32,
        sdb: u32,
        flags: u32,
        /// The task is inside its loop (false: parked after a fault, waiting for the hold-off).
        running: bool,
        /// H_BEAT at the last liveness check, and when it last moved.
        beat: u32,
        beat_t: u64,
    }

    fn alloc() -> usize {
        #[cfg(feature = "cm5")]
        {
            arch_aarch64::mmu_cm5::alloc_frame()
        }
        #[cfg(not(feature = "cm5"))]
        {
            use hal::Mmu as _;
            arch_aarch64::Mmu.alloc_frame()
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Code,
        Data,
        DataRo,
        /// A real MMIO grant (step 4: the SDHCI register page): Device-nGnRE, EL0 reads, never executable. A worker core's
        /// stream (bench) still writes it itself.
        Dev,
        /// Step 2's fake device: a RAM page, mapped as data.
        FakeDev,
    }
    /// Every page of a server as mapped (va, frame, kind): what a worker core's tables need to host it (M3.5c).
    const PAGES_MAX: usize = 192;
    struct Pages {
        list: [(usize, usize, Kind); PAGES_MAX],
        n: usize,
        /// More pages than the list holds: the server runs as excursions, never as a stream.
        over: bool,
    }
    /// `map`, recorded.
    fn mapr(a: &crate::el0as::El0As, pg: &mut Pages, va: usize, pa: usize, k: Kind) -> bool {
        if pg.n < PAGES_MAX {
            pg.list[pg.n] = (va, pa, k);
            pg.n += 1;
        } else {
            pg.over = true;
        }
        map(a, va, pa, k)
    }
    /// Map one page into THIS server's own address space (ADR 0065 S0).
    fn map(a: &crate::el0as::El0As, va: usize, pa: usize, k: Kind) -> bool {
        use crate::el0as::Map;
        a.map(va, pa, match k {
            Kind::Code => Map::Code,
            Kind::Data | Kind::FakeDev => Map::Data,
            Kind::DataRo => Map::DataRo,
            Kind::Dev => Map::Dev,
        })
    }
    fn zero(f: usize) {
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
    }
    fn now_ms() -> u64 {
        crate::clock::ticks() / (crate::clock::freq() / 1000).max(1)
    }

    /// Load `el0-wifi` with its device grant (step 2: a fake device;
    /// step 3 needs none: the bus stays in EL1; step 4 grants the SDHCI page).
    /// What device page, if any, the server is granted.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Grant {
        None,
        /// Step 2's fake device: a RAM frame the caller owns.
        Fake(usize),
        /// A real MMIO page (step 4: the SDHCI registers), mapped Device-nGnRE. Granted on the CM5 AP boot only.
        #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
        Mmio(usize),
    }

    pub fn load(grant: Grant) -> Result<Server, &'static str> {
        load_spec(&Spec { name: "el0-wifi", elf: wifi_elf, base: BASE, magic: MAGIC, rings: true, state_off: 0, state_pages: 0,
            keyx: Some((KEYX_OFF, false)), budget_us: BUDGET_US }, grant)
    }
    /// ADR 0065 step 4g (S1): load el0-wpa — its own address space, persistent state pages, the key-transfer page RW,
    /// no device, no rings.
    pub fn load_wpa() -> Result<Server, &'static str> {
        load_spec(&Spec { name: "el0-wpa", elf: wpa_elf, base: WPA_BASE, magic: hal::wpasrvabi::MAGIC, rings: false,
            state_off: hal::wpasrvabi::STATE_OFF, state_pages: WPA_STATE_PAGES, keyx: Some((hal::wpasrvabi::KEYX_OFF, true)),
            budget_us: WPA_BUDGET_US }, Grant::None)
    }

    #[optimize(size)] fn load_spec(sp: &Spec, grant: Grant) -> Result<Server, &'static str> {
        const BASE: usize = 0; // shadow the el0-wifi constant: every address below comes from the spec
        let _ = BASE;
        let base = sp.base;
        let img = (sp.elf)();
        let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
        let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
        let mut pages = Pages { list: [(0, 0, Kind::Data); PAGES_MAX], n: 0, over: false };
        let mut s = Server {
            name: sp.name,
            elf: sp.elf,
            base,
            magic: sp.magic,
            budget_us: sp.budget_us,
            rings: sp.rings,
            state: [0; WPA_STATE_PAGES],
            nstate: 0,
            wipes: 0,
            entry: parsed.entry,
            aspace,
            sp_top: base + STACK_OFF + STACK_SIZE,
            ctrl: 0,
            rx: PagedRing { frames: [0; RING_PAGES] },
            tx: PagedRing { frames: [0; RING_PAGES] },
            rw: [(0, 0, 0); RW_MAX],
            nrw: 0,
            #[cfg(feature = "swifi")]
            swifi_img: alloc::vec::Vec::new(),
            calls: 0,
            faults: 0,
            restarts: 0,
            bad_rings: 0,
            last_fault_ticks: 0,
            sup: hal::superv::Sup::new(hal::superv::entry(sp.name).unwrap_or(&hal::superv::TABLE[0])),
            cid: hal::superv::component_id(sp.name),
            on_fault: None,
            dma_watch: None,
            dev: match grant { Grant::None => 0, Grant::Fake(d) | Grant::Mmio(d) => d },
            pages: Pages { list: [(0, 0, Kind::Data); PAGES_MAX], n: 0, over: false },
            #[cfg(feature = "el0stream")]
            stream: None,
            #[cfg(feature = "el0stream")]
            stream_ended: 0,
            #[cfg(feature = "el0stream")]
            stream_txsent: 0,
        };
        for g in parsed.segs[..parsed.nsegs].iter() {
            if g.vaddr < base || g.vaddr + g.memsz > base + IMAGE_MAX {
                return Err("segment outside the window");
            }
            for p in 0..(g.memsz + 0xFFF) >> 12 {
                let f = alloc();
                if f == 0 {
                    return Err("out of frames (image)");
                }
                let voff = p * 0x1000;
                let n = g.filesz.saturating_sub(voff).min(0x1000);
                zero(f);
                if n > 0 {
                    unsafe { if let Some(src) = img.get(g.offset + voff..g.offset + voff + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) } };
                }
                #[cfg(feature = "swifi")]
                s.swifi_img.push((f, g.offset + voff, n, if g.executable() { 0 } else if g.writable() { 2 } else { 1 }));
                let k = if g.executable() {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                    Kind::Code
                } else if g.writable() {
                    if s.nrw == RW_MAX {
                        return Err("too many RW pages");
                    }
                    s.rw[s.nrw] = (f, g.offset + voff, n);
                    s.nrw += 1;
                    Kind::Data
                } else {
                    Kind::DataRo
                };
                if !mapr(&aspace, &mut pages, g.vaddr + voff, f, k) {
                    return Err("map image page refused");
                }
            }
        }
        for p in 0..STACK_PAGES {
            let f = alloc();
            if f == 0 || !mapr(&aspace, &mut pages, base + STACK_OFF + p * 0x1000, f, Kind::Data) {
                return Err("map stack refused");
            }
        }
        let c = alloc();
        if c == 0 || !mapr(&aspace, &mut pages, base + CTRL_OFF, c, Kind::Data) {
            return Err("map control page refused");
        }
        zero(c);
        s.ctrl = c;
        match grant {
            Grant::None => {}
            Grant::Fake(d) => {
                if !mapr(&aspace, &mut pages, base + DEV_OFF, d, Kind::FakeDev) {
                    return Err("map device refused");
                }
            }
            Grant::Mmio(d) => {
                if !mapr(&aspace, &mut pages, base + DEV_OFF, d, Kind::Dev) {
                    return Err("map device refused");
                }
                if aspace.writes(base + DEV_OFF) {
                    return Err("the device page is writable for it");
                }
            }
        }
        for (off, r) in [(RX_OFF, &mut s.rx), (TX_OFF, &mut s.tx)].into_iter().filter(|_| sp.rings) {
            for p in 0..RING_PAGES {
                let f = alloc();
                if f == 0 || !mapr(&aspace, &mut pages, base + off + p * 0x1000, f, Kind::Data) {
                    return Err("map ring refused");
                }
                zero(f);
                r.frames[p] = f;
            }
        }
        for p in 0..sp.state_pages.min(WPA_STATE_PAGES) {
            let f = alloc();
            if f == 0 || !mapr(&aspace, &mut pages, base + sp.state_off + p * 0x1000, f, Kind::Data) {
                return Err("map state refused");
            }
            zero(f);
            s.state[p] = f;
            s.nstate = p + 1;
        }
        if let Some((off, writable)) = sp.keyx {
            let f = keyx_frame();
            if f == 0 || !mapr(&aspace, &mut pages, base + off, f, if writable { Kind::Data } else { Kind::DataRo }) {
                return Err("map key-transfer page refused");
            }
        }
        s.pages = pages;
        crate::el0as::register(sp.name, s.entry, s.aspace);
        Ok(s)
    }

    impl Server {
        fn w32(&self, off: usize, v: u32) {
            unsafe { core::ptr::write_volatile((self.ctrl + off) as *mut u32, v) };
        }
        fn r32(&self, off: usize) -> u32 {
            unsafe { core::ptr::read_volatile((self.ctrl + off) as *const u32) }
        }
        fn excursion(&self) -> crate::Excursion {
            DEV_AS.store(self.aspace.ttbr0(), Ordering::Relaxed);
            DEV_NOW.store(self.dev, Ordering::Relaxed);
            let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, self.budget_us);
            DEV_NOW.store(0, Ordering::Relaxed);
            if REFUSED[0].load(Ordering::Relaxed) != 0 {
                let [num, a0, a1] = [0, 1, 2].map(|i| REFUSED[i].swap(0, Ordering::Relaxed));
                if self.faults < 40 {
                    arch_aarch64::_print(format_args!(" [EL0SRV] {} ended: the kernel refused its device call {} ({:#x}, {:#x})\n", self.name, num, a0, a1));
                }
            }
            how
        }
        /// One command: a bounded excursion; a fault or overrun resets the server and starts the backoff.
        pub fn call(&mut self, cmd: u32) -> Call {
            let t = now_ms();
            if !self.sup.ready(t) || !crate::superv::cpu_admit_at(self.cid, t) {
                return Call::Backoff;
            }
            // M3.5c: a stream that is parked is sent back in first (it reads the entry command from the same header).
            #[cfg(feature = "el0stream")]
            if self.stream.is_some() && !self.stream_tick() {
                return Call::Backoff;
            }
            self.w32(H_MAGIC, self.magic);
            self.w32(H_CMD, cmd);
            self.w32(H_STATUS, ST_PANIC);
            self.calls += 1;
            // (not around INIT: it touches no device register, and the controller's clock may not be on yet)
            let watch = self.dma_watch.filter(|_| cmd != CMD_INIT);
            if let Some((check, _)) = watch {
                let _ = check(false);
            }
            let t0 = crate::clock::ticks();
            #[cfg(feature = "el0stream")]
            let how = if self.stream.is_some() {
                self.remote()
            } else {
                self.excursion()
            };
            #[cfg(not(feature = "el0stream"))]
            let how = self.excursion();
            crate::superv::cpu_charge(self.cid, t0); // H5
            let quiet = watch.is_none_or(|(check, _)| check(true));
            let st = if how == crate::Excursion::Exited && quiet { self.r32(H_STATUS) } else { ST_PANIC };
            if st == ST_PANIC {
                self.faults += 1;
                self.last_fault_ticks = crate::clock::ticks();
                // M3.5d: the task must be off its core before anything else touches its device or its memory (an
                // overrun leaves it running)
                #[cfg(feature = "el0stream")]
                self.stream_park();
                let rec = self.on_fault.map_or(9, |h| h());
                if let (false, Some((_, off))) = (quiet, watch) {
                    off();
                    arch_aarch64::_print(format_args!(" [EL0-FAULT] {} turned the controller's own DMA on (cmd={}): turned off, the server is reset\n", self.name, cmd));
                }
                // claims C1/C5: every fault of a recovering server, with what it was doing and how it ended
                if self.on_fault.is_some() && self.faults <= 40 {
                    let us = crate::clock::ticks().saturating_sub(t0) / (crate::clock::freq() / 1_000_000).max(1);
                    arch_aarch64::_print(format_args!(" [EL0-FAULT] {} fault #{}: cmd={} kind={} after {} us (budget {} us) streak={} controller recover={}\n",
                        self.name, self.faults, self.r32(H_CMD), match how { crate::Excursion::Timeout => "budget-overrun", crate::Excursion::Fault => "exception", _ => "panic-status" },
                        us, self.budget_us, self.sup.streak + 1, ["nothing in flight", "reset+abort+terminate", "reset did NOT clear", "-", "-", "-", "-", "-", "-", "n/a"][rec as usize]));
                }
                let _ = crate::superv::server_fault(self.name, how == crate::Excursion::Timeout); // H1: one journal entry per episode
                self.reset();
                let _ = self.sup.fault(now_ms()); // H2: the table's capped exponential hold-off
                return Call::Fault;
            }
            if self.sup.ok() {
                crate::superv::server_ok(self.name); // H1: the first good call after a fault closes the entry
            }
            Call::Done(st, self.r32(H_R0), self.r32(H_SERVED))
        }
        /// M3.5c: grant every page of this server to worker `idx` (before that worker starts). False = refused (the
        /// worker already runs, an address is taken, or the server has more pages than the list holds).
        #[cfg(feature = "el0stream")]
        pub fn stream_grant(&self, idx: usize) -> bool {
            use arch_aarch64::smp::{grant_el0, El0Kind};
            !self.pages.over
                && self.pages.list[..self.pages.n].iter().all(|&(va, pa, k)| {
                    let kind = match k {
                        Kind::Code => El0Kind::Text,
                        Kind::DataRo => El0Kind::Rodata,
                        Kind::Data | Kind::FakeDev => El0Kind::Data,
                        // a worker maps it writable: only for the bench (`wifi-core`), never in a product
                        Kind::Dev if cfg!(any(feature = "wifi-core", not(feature = "cm5"))) => El0Kind::Device,
                        Kind::Dev => return false,
                    };
                    grant_el0(idx, va as u64, pa as u64, 0x1000, kind).is_ok()
                })
        }
        /// M3.5c: run this server as a stream on the worker behind `port` (granted with [`Self::stream_grant`], in
        /// its executive). `mode` is what its loop moves; `sdb` / `flags` are the bus parameters. On a refusal the
        /// port comes back and the server stays on excursions.
        #[cfg(feature = "el0stream")]
        pub fn stream_start(&mut self, port: arch_aarch64::smp::Port, mode: u32, sdb: u32, flags: u32) -> Result<(), arch_aarch64::smp::Port> {
            self.restore(); // a fresh incarnation: image data, control page and rings as loaded
            self.stream = Some(Stream { port, mode, sdb, flags, running: false, beat: 0, beat_t: 0 });
            if self.stream_enter() {
                return Ok(());
            }
            let st = self.stream.take();
            self.restore();
            match st {
                Some(st) => Err(st.port),
                None => unreachable!(),
            }
        }
        /// Write the entry command and send the worker into the task; true once its loop beats (within 1 s).
        #[cfg(feature = "el0stream")]
        fn stream_enter(&mut self) -> bool {
            use arch_aarch64::smp::worker::job::{op, Job};
            let (entry, sp, magic) = (self.entry as u64, self.sp_top as u64, self.magic);
            let Some((mode, sdb, flags)) = self.stream.as_ref().map(|s| (s.mode, s.sdb, s.flags)) else { return false };
            self.w32(H_MAGIC, magic);
            self.w32(H_CMD, CMD_STREAM);
            self.w32(H_STREAM_SDB, sdb);
            self.w32(H_STREAM_FLAGS, flags);
            // M3.5e: on a worker that takes the core back, the server waits with the yield svc.
            #[cfg(feature = "el0lend")]
            let mode = mode | hal::wifisrvabi::STREAM_YIELD;
            self.w32(H_STREAM, mode);
            unsafe { core::arch::asm!("dsb ish", options(nostack)) };
            let Some(st) = self.stream.as_mut() else { return false };
            if !st.port.submit(Job { id: 0x57F1, op: op::EL0_ENTER, a: entry, b: sp }) {
                return false;
            }
            // one ring, once the worker has an interrupt mask: a second one would arrive inside the task and end it
            let t0 = crate::clock::ticks();
            while !st.port.doorbell() {
                if crate::clock::ticks().wrapping_sub(t0) > crate::clock::freq() {
                    return false;
                }
                core::hint::spin_loop();
            }
            let ctrl = self.ctrl;
            let beat = || unsafe { core::ptr::read_volatile((ctrl + H_BEAT) as *const u32) };
            loop {
                if beat() != 0 {
                    st.running = true;
                    st.beat = beat();
                    st.beat_t = crate::clock::ticks();
                    return true;
                }
                let (ended, refused) = (st.port.el0_exit(), st.port.poll());
                if ended.is_some() || refused.is_some() || crate::clock::ticks().wrapping_sub(t0) > crate::clock::freq() {
                    // Why, in one line: the task ended at once (ESR / FAR), the worker refused the request (its
                    // answer), or neither within 1 s (then the task may be running without beating: stop it).
                    arch_aarch64::_print(format_args!(
                        " [EL0-STREAM] {} did not start on core {}: ended {:x?} refused {:?} entry {:#x} stack {:#x}\n",
                        self.name, st.port.idx, ended, refused.map(|d| (d.status, d.value)), self.entry, self.sp_top
                    ));
                    if ended.is_none() && refused.is_none() {
                        let _ = st.port.el0_stop();
                    }
                    if st.port.el0_exit().is_some() {
                        let _ = arch_aarch64::smp::recover_worker(&mut st.port);
                    }
                    return false;
                }
                core::hint::spin_loop();
            }
        }
        /// One command to the running stream: advance H_REQ, wake the worker, wait for H_ACK within the budget.
        #[cfg(feature = "el0stream")]
        fn remote(&mut self) -> crate::Excursion {
            let req = self.r32(H_REQ).wrapping_add(1);
            let word = |off: usize| unsafe { core::sync::atomic::AtomicU32::from_ptr((self.ctrl + off) as *mut u32) };
            word(H_REQ).store(req, core::sync::atomic::Ordering::Release);
            unsafe { core::arch::asm!("sev", options(nomem, nostack)) };
            let Some(st) = self.stream.as_ref() else { return crate::Excursion::Fault };
            let (t0, budget) = (crate::clock::ticks(), self.budget_us.saturating_mul(crate::clock::freq() / 1_000_000));
            loop {
                if word(H_ACK).load(core::sync::atomic::Ordering::Acquire) == req {
                    return crate::Excursion::Exited;
                }
                if st.port.el0_exit().is_some() {
                    return crate::Excursion::Fault;
                }
                if crate::clock::ticks().wrapping_sub(t0) > budget {
                    return crate::Excursion::Timeout;
                }
                core::hint::spin_loop();
            }
        }
        /// Take the task off its core (stopped from outside if it still runs) and bring the worker back into its
        /// executive. After this the server's memory is core 0's alone.
        #[cfg(feature = "el0stream")]
        fn stream_park(&mut self) {
            let Some(st) = self.stream.as_mut() else { return };
            if !st.running {
                return;
            }
            st.running = false;
            self.stream_ended = self.stream_ended.wrapping_add(1);
            self.stream_txsent = unsafe { core::ptr::read_volatile((self.ctrl + H_STREAM_TXSENT) as *const u32) };
            if st.port.el0_exit().is_none() && !st.port.el0_stop() {
                arch_aarch64::_print(format_args!(" [EL0-STREAM] core {} did not stop: it is left out, the server goes back to excursions\n", st.port.idx));
                self.stream = None; // the core is lost to us; never reset memory under a running task twice
                return;
            }
            if arch_aarch64::smp::recover_worker(&mut st.port).is_err() {
                arch_aarch64::_print(format_args!(" [EL0-STREAM] core {} did not come back: the server goes back to excursions\n", st.port.idx));
                self.stream = None;
            }
        }
        /// The stream's supervision, from core 0's loop (and before every command). A task that ended on its own (a
        /// fault outside a command) is counted and reset like a faulted call; a parked one is sent back in once the
        /// hold-off is over. True = the stream is running.
        #[cfg(feature = "el0stream")]
        pub fn stream_tick(&mut self) -> bool {
            let ctrl = self.ctrl;
            let Some(st) = self.stream.as_mut() else { return false };
            if st.running {
                if st.port.el0_exit().is_some() {
                    self.stream_fault(false);
                    return false;
                }
                // liveness: the loop beats every pass (an idle one wakes on the core's event stream); one that stopped
                // beating for a second is hung in a wait or a loop of its own
                let (b, now) = (unsafe { core::ptr::read_volatile((ctrl + H_BEAT) as *const u32) }, crate::clock::ticks());
                if b != st.beat {
                    (st.beat, st.beat_t) = (b, now);
                } else if now.wrapping_sub(st.beat_t) > crate::clock::freq() {
                    self.stream_fault(true);
                    return false;
                }
                return true;
            }
            if !self.sup.ready(now_ms()) {
                return false;
            }
            self.stream_enter()
        }
        /// The stream ended outside a command (its task faulted, or it hangs: `overrun`): counted, taken off its core,
        /// the device recovered, the server reset and held off - as a faulted call.
        #[cfg(feature = "el0stream")]
        pub fn stream_fault(&mut self, overrun: bool) {
            if !self.stream.as_ref().is_some_and(|s| s.running) {
                return;
            }
            self.faults += 1;
            self.last_fault_ticks = crate::clock::ticks();
            let why = self.stream.as_ref().and_then(|s| s.port.el0_exit());
            self.stream_park();
            let rec = self.on_fault.map_or(9, |h| h());
            if self.faults <= 40 {
                arch_aarch64::_print(format_args!(" [EL0-FAULT] {} fault #{}: stream {} (esr, far {:x?}) streak={} controller recover={}\n",
                    self.name, self.faults, if overrun { "stopped beating" } else { "ended" }, why, self.sup.streak + 1, rec));
            }
            let _ = crate::superv::server_fault(self.name, overrun);
            self.reset();
            let _ = self.sup.fault(now_ms());
        }
        /// M3.5d: a stream exists (running or parked) / is running now / (incarnations ended, the last one's sent count).
        #[cfg(feature = "el0stream")]
        pub fn has_stream(&self) -> bool {
            self.stream.is_some()
        }
        #[cfg(feature = "el0stream")]
        pub fn stream_running(&self) -> bool {
            self.stream.as_ref().is_some_and(|s| s.running)
        }
        #[cfg(feature = "el0stream")]
        pub fn stream_ended(&self) -> (u32, u32) {
            (self.stream_ended, self.stream_txsent)
        }
        #[cfg(feature = "el0stream")]
        pub fn stream_core(&self) -> Option<usize> {
            self.stream.as_ref().map(|s| s.port.idx)
        }
        /// (running, the loop's beat counter, frames into the RX ring, frames out of the TX ring, of those sent).
        #[cfg(feature = "el0stream")]
        pub fn stream_stats(&self) -> (bool, u32, u32, u32, u32) {
            (self.stream.as_ref().is_some_and(|s| s.running), self.r32(H_BEAT), self.r32(H_STREAM_RX), self.r32(H_STREAM_TXPOP), self.r32(H_STREAM_TXSENT))
        }
        /// M3.5e: give the stream's core a job to run while the server waits. False: no stream, or its ring is full.
        #[cfg(feature = "el0lend")]
        pub fn lend_submit(&mut self, j: arch_aarch64::smp::worker::job::Job) -> bool {
            let Some(st) = self.stream.as_mut().filter(|s| s.running) else { return false };
            st.port.submit(j)
        }
        /// M3.5e: the finished job, if one finished.
        #[cfg(feature = "el0lend")]
        pub fn lend_poll(&mut self) -> Option<arch_aarch64::smp::worker::job::Done> {
            self.stream.as_mut()?.port.poll()
        }
        /// M3.5e: interrupt the job on the stream's core: the server has work.
        #[cfg(feature = "el0lend")]
        pub fn lend_kick(&self) {
            if let Some(st) = self.stream.as_ref() {
                st.port.doorbell();
            }
        }
        /// M3.5e: (times a job was interrupted for the server, times the server ran).
        #[cfg(feature = "el0lend")]
        pub fn lend_stats(&self) -> (u64, u64) {
            self.stream.as_ref().map_or((0, 0), |s| s.port.lend_stats())
        }
        /// End the stream and hand the worker back (in its executive). The server is reset and serves excursions.
        #[cfg(feature = "el0stream")]
        pub fn stream_stop(&mut self) -> Option<arch_aarch64::smp::Port> {
            self.stream_park();
            let st = self.stream.take()?;
            self.restore();
            Some(st.port)
        }
        /// Restore the image's writable pages, zero the control page and both rings (nothing a crashed driver left
        /// behind is trusted by its next incarnation).
        fn reset(&mut self) {
            self.restarts += 1;
            self.restore();
        }
        /// `reset` without counting a restart (a full wipe right after the fault that already counted one).
        fn restore(&mut self) {
            let img = (self.elf)();
            for i in 0..self.nrw {
                let (f, off, n) = self.rw[i];
                zero(f);
                if n > 0 {
                    unsafe { if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) } };
                }
            }
            zero(self.ctrl);
            if self.rings {
                ring::reset(&mut self.rx);
                ring::reset(&mut self.tx);
                // M3.5d: the stream's words in the RX ring's header page (a hold or a count of the last incarnation
                // must not reach the next)
                self.rx.write(hal::wifisrvabi::SX_WANT, &[0u8; hal::wifisrvabi::SX_LEN]);
            }
        }
        /// D1: a functional probe found the server answering wrongly without a fault: reset it (image + control page;
        /// persistent state kept), counted for the restart policy unless `counted` is false (a self-test's tamper).
        pub fn probe_reset(&mut self, counted: bool) {
            if counted {
                let _ = self.sup.fault(now_ms());
            } else {
                self.sup.fault_uncounted();
            }
            self.reset();
        }
        /// H7: a wipe the caller did not see as a fault (the server refused its saved state): open the episode, so
        /// the next good call closes the journal entry. Not counted for the restart policy.
        pub fn wipe_opened(&mut self) {
            self.sup.fault_uncounted();
        }
        /// H7 test hook (QEMU self-test; on metal only the bench `wifi-inject` image): flip one bit of the persistent
        /// state the server would load next — a data byte of slot 0 when that slot is the selected one, else the
        /// selected slot's check word. False = nothing saved yet.
        #[cfg(any(all(feature = "wpa3", not(feature = "cm5")), feature = "wifi-inject"))]
        pub fn corrupt_state(&mut self) -> bool {
            if self.nstate == 0 {
                return false;
            }
            let p = self.state[0];
            unsafe {
                if core::ptr::read_volatile(p as *const u64) == 0 {
                    return false; // never saved
                }
                let sel = (core::ptr::read_volatile((p + 8) as *const u64) & 1) as usize;
                let at = if sel == 0 { p + 0x40 + 7 } else { p + 16 + 8 * sel };
                core::ptr::write_volatile(at as *mut u8, core::ptr::read_volatile(at as *const u8) ^ 0x10);
            }
            true
        }
        /// H7 metal (bench `wifi-inject` only): restart the server now (image + control page restored, the state pages
        /// kept) — its next call loads the saved state again, as after a fault.
        #[cfg(feature = "wifi-inject")]
        pub fn restart_now(&mut self) {
            self.reset();
        }
        /// A full wipe (ADR 0065 step 4g): the reset, AND the persistent state pages zeroed — every secret the server
        /// held is gone. The next call starts a fresh, empty incarnation.
        pub fn full_wipe(&mut self) {
            self.restore(); // S4 metal: the fault that led here already counted the restart (it was counted twice)
            for &f in &self.state[..self.nstate] {
                zero(f);
            }
            self.wipes += 1;
        }
        /// H6 (swifi campaign only): one flipped bit in a random image page. Returns the class hit.
        #[cfg(feature = "swifi")]
        pub fn swifi_flip(&mut self, r: u64) -> Option<u8> {
            if self.swifi_img.is_empty() {
                return None;
            }
            let (f, _, n, class) = self.swifi_img[(r as usize) % self.swifi_img.len()];
            let span = if n > 0 { n } else { 0x1000 };
            let bit = ((r >> 16) as usize) % (span * 8);
            unsafe { *((f + bit / 8) as *mut u8) ^= 1 << (bit % 8) };
            if class == 0 {
                arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
            }
            Some(class)
        }
        /// H6: every image page back from the signed ELF, the control page / rings / persistent state zeroed, the
        /// restart state fresh — each injection starts from a clean, empty server (not counted as a restart or wipe).
        #[cfg(feature = "swifi")]
        pub fn swifi_restore(&mut self) {
            let img = (self.elf)();
            for i in 0..self.swifi_img.len() {
                let (f, off, n, class) = self.swifi_img[i];
                zero(f);
                if n > 0 {
                    unsafe { if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) } };
                }
                if class == 0 {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                }
            }
            self.restore();
            for &f in &self.state[..self.nstate] {
                zero(f);
            }
            self.sup = hal::superv::Sup::new(self.sup.entry);
        }
        /// The server's name (the isolation report, the beat).
        #[allow(dead_code)]
        pub fn name(&self) -> &'static str {
            self.name
        }
        /// Its window's base VA.
        #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
        pub fn base(&self) -> usize {
            self.base
        }
        /// The kernel takes one received frame (the driver's RX ring; every value in it re-checked).
        pub fn rx_pop(&mut self, out: &mut [u8]) -> ring::Pop {
            if !self.rings {
                return ring::Pop::Empty;
            }
            let p = ring::pop(&mut self.rx, out);
            if p == ring::Pop::Bad {
                self.bad_rings += 1;
            }
            p
        }
        /// The kernel queues one frame for the driver to send.
        pub fn tx_push(&mut self, frame: &[u8]) -> bool {
            self.rings && ring::push(&mut self.tx, frame)
        }
        /// A command with input (IN area) and output (OUT area, copied into `out`, then scrubbed on the shared page:
        /// a Keyed reply carries a TK — the 2A / D3 wipe discipline). Returns the call and the output length.
        pub fn call_io(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> (Call, usize) {
            let n = input.len().min(IN_MAX);
            unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), (self.ctrl + IN_OFF) as *mut u8, n) };
            self.w32(H_IN_LEN, n as u32);
            self.w32(H_OUT_LEN, 0);
            let c = self.call(cmd);
            let mut k = 0;
            if matches!(c, Call::Done(ST_OK, ..)) {
                k = (self.r32(H_OUT_LEN) as usize).min(OUT_MAX).min(out.len());
                unsafe { core::ptr::copy_nonoverlapping((self.ctrl + OUT_OFF) as *const u8, out.as_mut_ptr(), k) };
            }
            for i in 0..OUT_MAX {
                unsafe { core::ptr::write_volatile((self.ctrl + OUT_OFF + i) as *mut u8, 0) };
            }
            for i in 0..IN_MAX {
                unsafe { core::ptr::write_volatile((self.ctrl + IN_OFF + i) as *mut u8, 0) };
            }
            (c, k)
        }
        /// The hot-path variant of [`Self::call_io`] for commands that carry no key material (the frame read): only the
        /// bytes used are copied and cleared. The output length is still clamped by the kernel, never trusted.
        pub fn call_lean(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> (Call, usize) {
            let n = input.len().min(IN_MAX);
            unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), (self.ctrl + IN_OFF) as *mut u8, n) };
            self.w32(H_IN_LEN, n as u32);
            self.w32(H_OUT_LEN, 0);
            let c = self.call(cmd);
            let mut k = 0;
            if matches!(c, Call::Done(ST_OK, ..)) {
                let m = (self.r32(H_OUT_LEN) as usize).min(OUT_MAX);
                k = m.min(out.len());
                unsafe { core::ptr::copy_nonoverlapping((self.ctrl + OUT_OFF) as *const u8, out.as_mut_ptr(), k) };
                unsafe { core::ptr::write_bytes((self.ctrl + OUT_OFF) as *mut u8, 0, m) };
            }
            unsafe { core::ptr::write_bytes((self.ctrl + IN_OFF) as *mut u8, 0, n) };
            (c, k)
        }
        /// Is any byte of the control page's IN / OUT areas non-zero? (the selftest's "no key left behind")
        pub fn io_clean(&self) -> bool {
            (0..IN_MAX).all(|i| unsafe { core::ptr::read_volatile((self.ctrl + IN_OFF + i) as *const u8) } == 0)
                && (0..OUT_MAX).all(|i| unsafe { core::ptr::read_volatile((self.ctrl + OUT_OFF + i) as *const u8) } == 0)
        }
        /// Milliseconds until the next call is allowed (0 = now).
        pub fn backoff_left_ms(&self) -> u64 {
            self.sup.left_ms(now_ms())
        }
    }

    /// `[P-el0srv-split]` (QEMU) — ADR 0065 step 4g S1 (operator decision 2026-11-15): the bus server (el0-wifi) and
    /// the WPA security server (el0-wpa) are independently supervised, in separate address spaces.
    pub fn split_selftest() -> bool {
        use hal::wpasrvabi as wp;
        let dev = alloc();
        zero(dev);
        let (Ok(mut w), Ok(mut p)) = (load(Grant::Fake(dev)), load_wpa()) else {
            arch_aarch64::_print(format_args!(" [P-el0srv-split] FAIL — a server did not load\n"));
            return false;
        };
        let wait = |ms: u64| {
            let t = now_ms();
            while now_ms() < t + ms {}
        };
        let init = w.call(CMD_INIT) == Call::Done(ST_OK, 0, 1) && p.call(wp::CMD_INIT) == Call::Done(ST_OK, 0, 1);
        // the security server's persistent state survives ITS OWN restart (a fault resets image + control only)
        let bumped = p.call(wp::CMD_STATE_BUMP) == Call::Done(ST_OK, 1, 2) && p.call(wp::CMD_STATE_BUMP) == Call::Done(ST_OK, 2, 3);
        let own_fault = p.call(wp::CMD_SELFTEST_FAULT) == Call::Fault && p.restarts == 1;
        wait(BACKOFF_MS + 5);
        // a fresh incarnation (served counter from 1) still holds the state
        let kept = p.call(wp::CMD_STATE_READ) == Call::Done(ST_OK, 2, 1);
        // a BUS fault (and its reset) never touches the security server: its restarts, faults and state unchanged
        let (pr, pf) = (p.restarts, p.faults);
        let bus_fault = w.call(CMD_SELFTEST_FAULT) == Call::Fault && w.restarts == 1;
        let untouched = bus_fault && p.restarts == pr && p.faults == pf && p.call(wp::CMD_STATE_READ) == Call::Done(ST_OK, 2, 2);
        // the key-transfer page: el0-wpa writes it, el0-wifi reads it, el0-wifi cannot write it
        let pat: [u8; 16] = core::array::from_fn(|i| 0xC0 ^ i as u8);
        let mut o = [0u8; 16];
        let put = matches!(p.call_io(wp::CMD_KEYX_PUT, &pat, &mut []), (Call::Done(ST_OK, 16, _), _));
        wait(BACKOFF_MS + 5);
        let (pc, pn) = w.call_io(CMD_KEYX_PEEK, &[], &mut o);
        let peek = matches!(pc, Call::Done(ST_OK, ..)) && pn == 16 && o == pat;
        let ro = w.call(CMD_SELFTEST_KEYX_WRITE) == Call::Fault
            && unsafe { core::slice::from_raw_parts(keyx_frame() as *const u8, 16) } == pat;
        keyx_zero();
        // S3c: the bus server installs ONLY the record the kernel asked for: a key record for station A in slot 0;
        // an install for station B is refused (R0 5); for A it builds + writes the request (the fake device refuses the
        // write: R0 4); an empty slot is refused
        let install = {
            use hal::wpasrvabi::keyx;
            let a = [2, 0x5a, 0, 0, 0, 9];
            let rec = keyx::Rec { index: 0, algo: hal::bcdc::CRYPTO_ALGO_AES_CCM, flags: 0, ea: a, klen: 16, key: [0x77; 32] };
            let mut b = [0u8; keyx::SLOT_SIZE];
            keyx::encode(&rec, &mut b);
            wait(BACKOFF_MS * 4 + 5);
            let put = matches!(p.call_io(wp::CMD_KEYX_PUT, &b, &mut []), (Call::Done(ST_OK, ..), _));
            let r0 = |w: &mut Server, ea: &[u8; 6]| match w.call_lean(hal::wpasrvabi::CMD_KEY_INSTALL, &keyx::encode_install(1, 0, 7, keyx::SLOT_TK, ea, 0), &mut []).0 {
                Call::Done(ST_OK, r, _) => r,
                _ => 0,
            };
            let wrong = r0(&mut w, &[2, 0x5b, 0, 0, 0, 0x0b]) == 5;
            let right = r0(&mut w, &a) == 4;
            keyx_zero();
            let empty = r0(&mut w, &a) == 5;
            put && wrong && right && empty
        };
        // a full wipe zeroes the persistent state (every secret gone): a fresh, empty incarnation
        wait(BACKOFF_MS + 5);
        p.full_wipe();
        wait(4 * BACKOFF_MS + 5);
        let wiped = p.call(wp::CMD_STATE_READ) == Call::Done(ST_OK, 0, 1) && p.wipes == 1;
        // both are in their own address spaces (the el0as report, run after this, covers them)
        let spaces = w.aspace != p.aspace;
        let pass = init && bumped && own_fault && kept && untouched && put && peek && ro && wiped && spaces && install;
        arch_aarch64::_print(format_args!(
            " [P-el0srv-split] {} — ADR 0065 step 4g S1: bus server el0-wifi + WPA security server el0-wpa, supervised apart: both load + answer={} el0-wpa persistent state written={} its own fault resets it={} and the restarted server still holds the state={} a BUS fault leaves el0-wpa's restarts / faults / state untouched={} key-transfer page: el0-wpa writes={} el0-wifi reads={} el0-wifi cannot write (faults, page intact)={} a full wipe zeroes the state={} separate address spaces={} S3c: the bus server installs only the record asked for (other station refused, right one written, empty slot refused)={}\n",
            if pass { "PASS" } else { "FAIL" }, init, bumped, own_fault, kept, untouched, put, peek, ro, wiped, spaces, install
        ));
        pass
    }

    /// `[P-el0srv-regs]` (QEMU) — the device page as on the CM5: the server reads it and cannot write it. Its writes go through
    /// the kernel, which passes what the bus needs and nothing else: no DMA address, no DMA bit, no clock, power or full
    /// reset. A refused write ends the server and leaves the page as it was.
    #[cfg(not(feature = "cm5"))]
    pub fn regs_selftest() -> bool {
        let dev = alloc();
        zero(dev);
        let Ok(mut s) = load(Grant::Mmio(dev)) else {
            arch_aarch64::_print(format_args!(" [P-el0srv-regs] FAIL — the server did not load\n"));
            return false;
        };
        let saved = crate::superv::swap(hal::superv::Journal::new()); // faults on purpose: not in the real journal
        let reg = |o: usize| unsafe { core::ptr::read_volatile((dev + o) as *const u32) };
        let set = |o: usize, v: u32| unsafe { core::ptr::write_volatile((dev + o) as *mut u32, v) };
        let sum = || (0..0x400).fold(0u32, |a, i| a.rotate_left(5) ^ reg(i * 4));
        // no answer yet = it waits after a fault; ask again
        let ask = |s: &mut Server, k: u64, a: u64, b: u64| {
            let mut i = [0u8; 24];
            for (d, v) in i.chunks_mut(8).zip([k, a, b]) {
                d.copy_from_slice(&v.to_le_bytes());
            }
            let t = now_ms();
            loop {
                match s.call_lean(CMD_SELFTEST_DEV, &i, &mut []).0 {
                    Call::Backoff if now_ms() < t + 5_000 => {}
                    c => return matches!(c, Call::Done(ST_OK, ..)),
                }
            }
        };
        let w = |off: u64, width: u64| off | width << 16;
        let passed = ask(&mut s, 0, w(0x08, 4), 0x1234_5678) && reg(0x08) == 0x1234_5678
            && ask(&mut s, 0, w(0x0C, 2), 0x32) && ask(&mut s, 0, w(0x0E, 2), 0x353A) && reg(0x0C) == 0x353A_0032
            && ask(&mut s, 0, w(0x04, 2), 512) && ask(&mut s, 0, w(0x06, 2), 3) && reg(0x04) == 0x0003_0200
            && ask(&mut s, 0, w(0x34, 4), 0x1FF) && ask(&mut s, 0, w(0x2F, 1), 6) && reg(0x2C) == 0x0600_0000
            && ask(&mut s, 4, 0xABCD_0001 | 0x341A << 32, 0) && reg(0x08) == 0xABCD_0001 && reg(0x30) == u32::MAX && reg(0x0C) == 0x341A_0032
            && ask(&mut s, 5, 64 | 7 << 16 | 0x22 << 32, 0) && reg(0x04) == 0x0007_0040 && reg(0x0C) == 0x341A_0022
            && s.faults == 0;
        // its own bytes into the data port, the last word filled up
        let filled = ask(&mut s, 3, 4, 0x4433_2211) && reg(0x20) == 0x4433_2211 && ask(&mut s, 3, 7, 0xFF77_6655_4433_2211) && reg(0x20) == 0x0077_6655;
        // and some that lie across two pages
        let two = s.rx.frames;
        unsafe {
            core::ptr::write_volatile((two[0] + 0xFFC) as *mut u32, 0x0403_0201);
            core::ptr::write_volatile(two[1] as *mut u32, 0x0807_0605);
        }
        let filled = filled && ask(&mut s, 2, (BASE + RX_OFF + 0xFFE) as u64, 4) && reg(0x20) == 0x0605_0403;
        unsafe {
            core::ptr::write_volatile((two[0] + 0xFFC) as *mut u32, 0);
            core::ptr::write_volatile(two[1] as *mut u32, 0);
        }
        set(0x58, 0xAAAA_0000);
        let _ = ask(&mut s, 0, w(0x08, 4), 0x1234_5678); // as after each refusal below
        let (before, f0, r0) = (sum(), s.faults, s.restarts);
        let no: [(u64, u64, u64); 25] = [
            (2, BASE as u64 + CTRL_OFF as u64, 0), (2, (BASE + DEV_OFF + 0x24) as u64, 4), (2, (BASE + DEV_OFF + 0xE00) as u64, 4), (2, (BASE + DEV_OFF - 2) as u64, 4), // nothing; the device's own page; half of it there
            (4, 0x1_341A << 32, 0), (5, 64 | 7 << 16 | 0x23 << 32, 0), (5, 0x7040, 0), // a command too wide, the DMA bit, the DMA boundary
            (1, 0x08, 1), // not through the kernel
            (0, w(0x00, 4), 0x8000), (0, w(0x58, 4), 0x8000), (0, w(0x5C, 4), 0), // DMA addresses
            (0, w(0x0C, 2), 0x33), (0, w(0x0C, 2), 0x36), (0, w(0x0C, 4), 0x353A_0032), (0, w(0x04, 2), 0x7200), // the DMA bit, auto command, both halves, DMA boundary
            (0, w(0x28, 1), 0x18), (0, w(0x29, 1), 0), (0, w(0x2C, 2), 0), (0, w(0x2F, 1), 1), (0, w(0x38, 4), 1), // DMA kind, power, clock, full reset, interrupt line
            (0, w(0x08, 8), 1), (0, w(0x1008, 4), 1), // width, beside the page
            (2, dev as u64, 4), (2, BASE as u64 + CTRL_OFF as u64, 513), (2, u64::MAX - 1, 4), // bytes it may not read, too many, past the end
        ];
        let (mut stopped, mut first) = (0, None);
        for (i, (k, a, b)) in no.into_iter().enumerate() {
            let (ok, r) = (ask(&mut s, k, a, b), s.restarts);
            if !ok && sum() == before && s.faults == f0 + i as u64 + 1 && r == r0 + i as u64 + 1 {
                stopped += 1;
            } else {
                first = first.or(Some(i));
            }
            let _ = ask(&mut s, 0, w(0x08, 4), 0x1234_5678); // a good call: the next wait is the short one again
        }
        let _ = crate::superv::swap(saved);
        // outside its excursion nobody has these calls
        let mut nobody = dev_call(abi::SYS_DEV_WRITE, w(0x08, 4), 1).is_none();
        // nor has another address space while the device's server is the one that runs
        DEV_AS.store(s.aspace.ttbr0(), Ordering::Relaxed);
        DEV_NOW.store(dev, Ordering::Relaxed);
        nobody &= dev_call(abi::SYS_DEV_WRITE, w(0x08, 4), 1).is_none();
        DEV_NOW.store(0, Ordering::Relaxed);
        // a second server of the same kind, without a device
        nobody &= load(Grant::None).is_ok_and(|mut other| {
            let _ = ask(&mut other, 0, w(0x08, 4), 1);
            sum() == before
        });
        let pass = passed && filled && stopped == no.len() && nobody;
        arch_aarch64::_print(format_args!(
            " [P-el0srv-regs] {} — the Wi-Fi server reads its device page and cannot write it; what the bus writes passes through the kernel={} its own bytes into the data port={} refused, the server ends and the page stays as it was: {} of {} (first that did not: {:?}) nobody else has the calls={}\n",
            if pass { "PASS" } else { "FAIL" }, passed, filled, stopped, no.len(), first, nobody
        ));
        pass
    }

    /// `[P-el0srv]` (QEMU): the resident substrate with the fake device.
    /// M3.5c gate `[P-el0srv-stream]` (QEMU `-smp 2`, feature `smpstream-gate`): el0-wifi with the fake device runs
    /// as a stream on core 1. Frames go both ways through the rings while both cores run; commands are served
    /// between them; a fault inside a command, a command that never answers and a fault of the loop itself each end
    /// in a reset and a restart on the same core; at the end the core is handed back and serves a job.
    #[cfg(all(feature = "smpstream-gate", not(feature = "cm5")))]
    pub fn stream_selftest() -> bool {
        use arch_aarch64::smp::{self, worker::job::{op, status, Job}, Port, StartResult};
        let fail = |why: &str| -> bool {
            arch_aarch64::_print(format_args!(" [P-el0srv-stream] FAIL — {}\n", why));
            false
        };
        let dev = alloc();
        if dev == 0 {
            return fail("no frame for the fake device");
        }
        zero(dev);
        let mut s = match load(Grant::Fake(dev)) {
            Ok(s) => s,
            Err(why) => return fail(why),
        };
        s.budget_us = 200_000; // the spin case waits this long once
        if !s.stream_grant(1) {
            return fail("the server's pages were not granted to core 1");
        }
        hal::IrqController::init(&arch_aarch64::Gic);
        let Some(port) = Port::prepare(1) else { return fail("core 1 has no port") };
        // SAFETY: core 0, on the kernel's own tables, core 1 never started in this build.
        let (r, port) = unsafe { smp::start_core(1, 1, 0x5EED_0000_0000_1234, false, Some(port)) };
        let (StartResult::Up, Some(port)) = (r, port) else { return fail("core 1 did not start (QEMU needs -smp 2)") };
        if s.stream_start(port, STREAM_FAKE, 0, 0).is_err() {
            return fail("the stream did not start");
        }
        let d16 = |off: usize| unsafe { core::ptr::read_volatile((dev + off) as *const u16) };
        let set16 = |off: usize, v: u16| unsafe {
            core::ptr::write_volatile((dev + off) as *mut u16, v);
            core::arch::asm!("dsb ish", "sev", options(nostack));
        };
        let wait = |cond: &mut dyn FnMut() -> bool| -> bool {
            let t0 = crate::clock::ticks();
            loop {
                if cond() {
                    return true;
                }
                if crate::clock::ticks().wrapping_sub(t0) > crate::clock::freq() {
                    return false;
                }
                core::hint::spin_loop();
            }
        };
        // Frames both ways, `n` each, lengths and bytes varying; the kernel pops and pushes while the server runs.
        let mut flow = |s: &mut Server, n: u32, tag: u8| -> bool {
            let mut out = [0u8; ring::FRAME_MAX];
            for i in 0..n {
                let len = 60 + (i as usize * 53) % 1400;
                let byte = |k: usize| (i as usize + k) as u8 ^ tag;
                // device -> RX ring -> kernel
                for k in 0..len {
                    unsafe { core::ptr::write_volatile((dev + FDEV_RX_DATA + k) as *mut u8, byte(k)) };
                }
                set16(FDEV_RX_LEN, len as u16);
                let mut got = ring::Pop::Empty;
                if !wait(&mut || {
                    got = s.rx_pop(&mut out);
                    got != ring::Pop::Empty
                }) || got != ring::Pop::Frame(len)
                    || !(0..len).all(|k| out[k] == byte(k))
                {
                    return false;
                }
                // kernel -> TX ring -> device
                for (k, b) in out[..len].iter_mut().enumerate() {
                    *b = !byte(k);
                }
                if !s.tx_push(&out[..len]) {
                    return false;
                }
                unsafe { core::arch::asm!("sev", options(nomem, nostack)) };
                if !wait(&mut || d16(FDEV_TX_LEN) as usize == len)
                    || !(0..len).all(|k| unsafe { core::ptr::read_volatile((dev + FDEV_TX_DATA + k) as *const u8) } == !byte(k))
                {
                    return false;
                }
                set16(FDEV_TX_LEN, 0);
            }
            true
        };
        const N: u32 = 300;
        if !flow(&mut s, N, 0x00) {
            return fail("a frame did not cross whole and in order (first run)");
        }
        let (run, beat, rx, txp, txs) = s.stream_stats();
        if !(run && beat > 0 && rx == N && txp == N && txs == N) {
            return fail("the stream's counters do not match the frames moved");
        }
        // Commands between frames: served by the loop, with the same answers as an excursion.
        let cmds = matches!(s.call(CMD_INIT), Call::Done(ST_OK, 0, 1))
            && matches!(s.call(0x7777), Call::Done(ST_BAD_CMD, ..))
            && matches!(s.call(CMD_STREAM), Call::Done(ST_BAD_CMD, ..))
            && {
                let mut o = [0u8; 16];
                matches!(s.call_io(CMD_KEYX_PEEK, &[], &mut o), (Call::Done(ST_OK, ..), 16))
            }
            && flow(&mut s, 20, 0x11);
        if !cmds {
            return fail("a command to the running stream was not answered as an excursion answers it");
        }
        // M3.5e: a job on the server's core. It runs while the server waits and is interrupted for it: frames keep
        // crossing while the job spins, and the job ends by its own deadline with work done.
        #[cfg(feature = "el0lend")]
        {
            let (t0, p0) = s.lend_stats();
            if !s.lend_submit(Job { id: 0x1E4D, op: op::SPIN, a: u64::MAX, b: crate::clock::freq() / 4 }) {
                return fail("the stream's core did not take a job");
            }
            s.lend_kick();
            if !flow(&mut s, 40, 0x44) {
                return fail("frames did not cross while a job ran on the server's core");
            }
            let mut d = None;
            if !wait(&mut || {
                d = s.lend_poll();
                d.is_some()
            }) || !d.is_some_and(|d| d.id == 0x1E4D && d.status == status::DEADLINE && d.value > 0)
            {
                return fail("the job on the server's core did not end by its deadline with work done");
            }
            let (t1, p1) = s.lend_stats();
            if t1 == t0 || !s.stream_running() || !flow(&mut s, 20, 0x55) {
                return fail("the job was never interrupted for the server, or the stream did not go on after it");
            }
            arch_aarch64::_print(format_args!(
                " [P-el0srv-lend] PASS — a 250 ms SPIN job ran on the stream's core while 40 frames crossed each way: {} iterations done, the job interrupted {} times for the server, the server ran {} times; 20 more frames after it\n",
                d.map_or(0, |d| d.value), t1 - t0, p1 - p0
            ));
        }
        // A fault inside a command: counted, the server reset, the core recovered; after the hold-off it streams again.
        let again = |s: &mut Server| -> bool {
            let t0 = crate::clock::ticks();
            while !s.stream_tick() {
                if crate::clock::ticks().wrapping_sub(t0) > 2 * crate::clock::freq() {
                    return false;
                }
                core::hint::spin_loop();
            }
            true
        };
        let f0 = s.faults;
        if s.call(CMD_SELFTEST_FAULT) != Call::Fault || s.faults != f0 + 1 || s.call(CMD_INIT) != Call::Backoff {
            return fail("a faulting command was not contained and counted");
        }
        if !again(&mut s) || s.stream_stats().2 != 0 || !flow(&mut s, 20, 0x22) || !matches!(s.call(CMD_INIT), Call::Done(ST_OK, 0, 1)) {
            return fail("the stream did not come back clean after a faulting command");
        }
        // A command that never answers: the budget ends it, core 0 stops the task from outside.
        if s.call(CMD_SELFTEST_SPIN) != Call::Fault || s.faults != f0 + 2 {
            return fail("a command that never answers was not ended by the budget");
        }
        if !again(&mut s) || !flow(&mut s, 20, 0x33) {
            return fail("the stream did not come back after a stopped command");
        }
        // A hostile producer index while the stream runs: the kernel refuses the ring and resyncs, as with excursions.
        let bad0 = s.bad_rings;
        s.rx.store32(0, 5000);
        let mut out = [0u8; ring::FRAME_MAX];
        if s.rx_pop(&mut out) != ring::Pop::Bad || s.bad_rings != bad0 + 1 {
            return fail("a hostile RX index was not refused");
        }
        // Hand the core back: the task is stopped, the worker serves a job again.
        let Some(mut port) = s.stream_stop() else { return fail("the stream did not stop") };
        let echo = port.submit(Job { id: 3, op: op::ECHO, a: 6, b: 10 }) && port.doorbell() && {
            let mut d = None;
            wait(&mut || {
                d = port.poll();
                d.is_some()
            }) && d.is_some_and(|d| d.id == 3 && d.status == status::OK && d.value == 6 ^ 10)
        };
        if !echo || !matches!(s.call(CMD_INIT), Call::Done(ST_OK, 0, 1)) {
            return fail("after the stream ended the core did not serve a job, or the server did not serve an excursion");
        }
        arch_aarch64::_print(format_args!(
            " [P-el0srv-stream] PASS — el0-wifi (fake device) ran as a stream on core 1, an EL0 task on that core's own tables: {} + 60 frames each way through the two rings with both cores running, every one whole and in order; commands served by the loop between frames (INIT, an unknown one, the entry command refused, a reply with data); a faulting command and a command that never answers each ended in a counted fault ({} in all), a reset and a restart on the same core after the hold-off; a hostile RX index was refused and resynced; the core was handed back and served a job, and the server answered an excursion again\n",
            N, s.faults - f0
        ));
        true
    }

    pub fn selftest() -> bool {
        let dev = alloc();
        if dev == 0 {
            return false;
        }
        zero(dev);
        let mut s = match load(Grant::Fake(dev)) {
            Ok(s) => s,
            Err(why) => {
                arch_aarch64::_print(format_args!(" [P-el0srv] FAIL — el0-wifi did not load: {}\n", why));
                return false;
            }
        };
        let d16 = |off: usize| unsafe { core::ptr::read_volatile((dev + off) as *const u16) };
        let set_d16 = |off: usize, v: u16| unsafe { core::ptr::write_volatile((dev + off) as *mut u16, v) };
        let d = |off: usize, n: usize| unsafe { core::slice::from_raw_parts_mut((dev + off) as *mut u8, n) };
        let init = s.call(CMD_INIT) == Call::Done(ST_OK, 0, 1);
        // device RX -> the driver -> the RX ring -> the kernel
        let frame: [u8; 60] = core::array::from_fn(|i| i as u8 ^ 0xa5);
        d(FDEV_RX_DATA, 60).copy_from_slice(&frame);
        set_d16(FDEV_RX_LEN, 60);
        let p1 = s.call(CMD_POLL);
        let mut out = [0u8; 1600];
        let rx = p1 == Call::Done(ST_OK, 1, 2) && s.rx_pop(&mut out) == ring::Pop::Frame(60) && out[..60] == frame && d16(FDEV_RX_LEN) == 0;
        // the kernel -> the TX ring -> the driver -> device TX
        let big = [0x3cu8; 1514];
        let tx = s.tx_push(&big) && s.call(CMD_POLL) == Call::Done(ST_OK, 1, 3) && d16(FDEV_TX_LEN) == 1514 && d(FDEV_TX_DATA, 1514)[..] == big[..];
        // resident: the served counter kept counting across the three calls above (its .bss persisted)
        let resident = matches!(s.call(CMD_INIT), Call::Done(ST_OK, 0, 4));
        // a hostile driver's RX ring is refused, counted, resynced
        let hostile = s.call(CMD_SELFTEST_BAD_RING) == Call::Done(ST_OK, 0, 5)
            && s.rx_pop(&mut out) == ring::Pop::Bad && s.bad_rings == 1 && s.rx_pop(&mut out) == ring::Pop::Empty;
        // step 4a: the server reads the granted page's identity registers (here: a known pattern in the fake device)
        for (i, off) in PROBE_REGS.iter().enumerate() {
            unsafe { core::ptr::write_volatile((dev + off) as *mut u32, 0x4a00_0000 | (i as u32) << 8 | *off as u32) };
        }
        let mut po = [0u8; PROBE_REGS.len() * 4];
        let (pc, pn) = s.call_io(CMD_BUS_PROBE, &[], &mut po);
        let probe = matches!(pc, Call::Done(ST_OK, ..)) && pn == po.len()
            && PROBE_REGS.iter().enumerate().all(|(i, off)| u32::from_le_bytes([po[i * 4], po[i * 4 + 1], po[i * 4 + 2], po[i * 4 + 3]]) == 0x4a00_0000 | (i as u32) << 8 | *off as u32);
        // step 4b-2b: the frame read runs `hal::sdio::Bus::read_frame` over the grant. On the fake page every SDHCI
        // command fails at once (the all-ones INT_STATUS clear reads back as an error), so the first read reports the
        // mailbox interrupt (all ones includes I_HMB_HOST_INT) and a re-read past it reports dry; the lean call
        // leaves no bytes on the IO page
        let rxr = |skip: bool, s: &mut Server| {
            let mut i = [0u8; hal::wifisrvabi::rxmsg::IN_LEN];
            hal::wifisrvabi::rxmsg::encode_in(0x1800_2000, 0, skip, false, 2048, &mut i);
            let mut o = [0u8; OUT_MAX];
            let (c, n) = s.call_lean(CMD_RX_READ, &i, &mut o);
            let mut rx = [0u8; 2048];
            (matches!(c, Call::Done(ST_OK, ..))).then(|| hal::wifisrvabi::rxmsg::decode_out(&o[..n], &mut rx)).flatten().map(|r| r.0)
        };
        let rx_el0 = rxr(false, &mut s) == Some(hal::sdio::RxRead::HostInt) && rxr(true, &mut s) == Some(hal::sdio::RxRead::Dry) && s.io_clean();
        // a dry budget never makes the server wait or touch the counter (metal k4d: it trapped on the CM5, where EL0 has
        // no counter access; QEMU grants it for P17) — it polls once and answers
        let f0 = s.faults;
        // as on the CM5: no EL0 counter access during this call (QEMU's P17 grants it); restored after
        let kctl: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntkctl_el1", out(reg) kctl, options(nomem, nostack));
            core::arch::asm!("msr cntkctl_el1, {}", "isb", in(reg) kctl & !0b11, options(nomem, nostack));
        }
        let rx_nowait = {
            let mut i = [0u8; hal::wifisrvabi::rxmsg::IN_LEN];
            hal::wifisrvabi::rxmsg::encode_in(0x1800_2000, 800, true, false, 2048, &mut i);
            let mut o = [0u8; OUT_MAX];
            let (c, n) = s.call_lean(CMD_RX_READ, &i, &mut o);
            let mut rx = [0u8; 2048];
            matches!(c, Call::Done(ST_OK, ..)) && hal::wifisrvabi::rxmsg::decode_out(&o[..n], &mut rx).map(|r| r.0) == Some(hal::sdio::RxRead::Dry)
        } && s.faults == f0;
        unsafe { core::arch::asm!("msr cntkctl_el1, {}", "isb", in(reg) kctl, options(nomem, nostack)) };
        let rx_el0 = rx_el0 && rx_nowait;
        // step 4c: a data frame built + written in EL0 over the grant: a small frame is attempted (the fake page fails
        // every command: Failed, byte mode); a 1514-B frame with block TX off is refused before the bus (TooBig); a
        // malformed request is refused (BAD_CMD); the lean call leaves no bytes on the IO page
        let txw = |eth: &[u8], big: bool, s: &mut Server| {
            let mut i = [0u8; hal::wifisrvabi::txmsg::HDR + hal::wifisrvabi::txmsg::ETH_MAX];
            let n = hal::wifisrvabi::txmsg::encode_in(5, 0, big, eth, &mut i).unwrap_or(0);
            match s.call_lean(CMD_TX_DATA, &i[..n], &mut []).0 {
                Call::Done(ST_OK, r0, _) => hal::wifisrvabi::txmsg::decode_r0(r0),
                _ => None,
            }
        };
        let tx_el0 = txw(&[0x66; 60], false, &mut s) == Some(hal::sdio::TxWrite::Failed { block: false })
            && txw(&[0x66; 1514], false, &mut s) == Some(hal::sdio::TxWrite::TooBig)
            && matches!(s.call_lean(CMD_TX_DATA, &[1, 2], &mut []).0, Call::Done(ST_BAD_CMD, ..))
            && s.io_clean();
        // step 4d: a control request built + written in EL0: attempted (the fake page fails the write: R0 4); a
        // malformed request is refused; the lean call leaves no bytes on the IO page
        let ctl_el0 = {
            let mut i = [0u8; hal::wifisrvabi::ctlmsg::HDR + 8];
            let n = hal::wifisrvabi::ctlmsg::encode_in(7, 0, 262, 0, 0x55, 64, b"ver\0", &mut i).unwrap_or(0);
            matches!(s.call_lean(CMD_TX_CTL, &i[..n], &mut []).0, Call::Done(ST_OK, 4, _))
                && matches!(s.call_lean(CMD_TX_CTL, &[1, 2, 3], &mut []).0, Call::Done(ST_BAD_CMD, ..))
                && s.io_clean()
        };
        // a fault: reset + restart counted, the next call held off by the backoff, then a fresh incarnation
        let tx_left = s.tx_push(&[1, 2, 3]);
        // H1: the fault is journaled — exactly one entry (kind exception, rung restart), closed Recovered by the first good
        // call after the backoff (the journal is swapped out for the test and restored after it)
        let saved = crate::superv::swap(hal::superv::Journal::new());
        let fault = s.call(CMD_SELFTEST_FAULT) == Call::Fault && s.faults == 1 && s.restarts == 1 && s.call(CMD_INIT) == Call::Backoff;
        let opened = {
            let j = crate::superv::journal();
            j.total() == 1 && j.get(1).is_some_and(|r| r.kind == hal::superv::Kind::Exception && r.rung == hal::superv::Rung::Restart && r.outcome == hal::superv::Outcome::Pending)
        };
        let t0 = now_ms();
        while now_ms() < t0 + BACKOFF_MS + 5 {}
        let fresh = s.call(CMD_INIT) == Call::Done(ST_OK, 0, 1);
        let journaled = opened && {
            let j = crate::superv::journal();
            j.total() == 1 && j.get(1).is_some_and(|r| r.outcome == hal::superv::Outcome::Recovered && r.duration_ms().is_some_and(|d| d >= BACKOFF_MS))
        };
        // the rings were wiped by the reset: the frame queued before the fault is not handed to the new incarnation
        let wiped = tx_left && s.call(CMD_POLL) == Call::Done(ST_OK, 0, 2) && ring::pending(&s.rx) == 0;
        // consecutive faults (no good call between them) double the backoff; a good call resets the streak
        let f1 = s.call(CMD_SELFTEST_FAULT) == Call::Fault && s.backoff_left_ms() <= BACKOFF_MS;
        let t1 = now_ms();
        while now_ms() < t1 + BACKOFF_MS + 5 {}
        let doubled = f1 && s.call(CMD_SELFTEST_FAULT) == Call::Fault && s.backoff_left_ms() > BACKOFF_MS;
        let _ = crate::superv::swap(saved); // the doubled faults above stay out of the real journal too
        let pass = init && rx && tx && resident && hostile && probe && rx_el0 && tx_el0 && ctl_el0 && fault && fresh && wiped && doubled && journaled;
        arch_aarch64::_print(format_args!(
            " [P-el0srv] {} — ADR 0065 step 2, the resident EL0 driver substrate (el0-wifi + a fake device): loads with a device grant + two rings, INIT answers={} device RX -> driver -> RX ring -> kernel={} kernel -> TX ring -> driver -> device (1514 B)={} resident (served counter kept across calls)={} a hostile RX ring is refused, counted, resynced={} step 4a: the device page's identity registers read through the grant={} step 4b-2b: a frame read in EL0 over the grant (mailbox, then dry; a dry budget never waits in EL0; IO page clean)={} step 4c: a data frame written in EL0 (attempted, too-big refused, bad request refused; IO page clean)={} step 4d: a control request written in EL0 (attempted, bad request refused; IO page clean)={} a fault resets + is counted + the next call waits for the backoff={} then a fresh incarnation (counter from 1)={} rings wiped by the reset={} consecutive faults double the backoff={} H1: the fault journaled once, closed Recovered after the backoff={}\n",
            if pass { "PASS" } else { "FAIL" }, init, rx, tx, resident, hostile, probe, rx_el0, tx_el0, ctl_el0, fault, fresh, wiped, doubled, journaled
        ));
        pass
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ADR 0065 step 3b: the WPA 4-way authenticator runs in el0-wifi (its keys live there, operator D3 2026-11-15). The
// driver calls it through the hook below; when the server is absent, faulted or in backoff the hook answers None and
// the driver uses its in-kernel copy of the same state machine (D5). A fault forgets the server's handshakes: those
// stations' 4-ways time out and they re-associate.
#[cfg(feature = "mctls")]
// the bridge is reached through the CM5 driver hook (and, for SAE, the wpa3 selftest): unused in other QEMU builds
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub mod keyer {
    use super::imp::{Call, Server};
    #[cfg(feature = "cm5")]
    use super::imp::{load, Grant};
    use hal::wifisrvabi::{keymsg, saemsg, *};
    use hal::wpakeyer::{Out, Start};

    pub static mut WIFI: crate::slot::Slot<Server> = crate::slot::Slot::empty();
    /// ADR 0065 step 4g (S1): the WPA security server, loaded beside el0-wifi in its own address space (S2 moves the
    /// authenticator, SAE and PMKSA into it).
    pub static mut WPA: crate::slot::Slot<Server> = crate::slot::Slot::empty();
    /// Handshakes started in el0-wifi (the metal proof that the EL0 path, not the in-kernel copy, served them).
    pub static mut EL0_STARTS: u64 = 0;

    /// The WPA security server (S2: every keying / SAE / PMKSA call goes here — never to the bus server).
    fn srv() -> Option<&'static mut Server> {
        unsafe { (*core::ptr::addr_of_mut!(WPA)).as_mut() }
    }
    /// The bus server (frames, control requests, the SDHCI grant).
    fn bus_srv() -> Option<&'static mut Server> {
        unsafe { (*core::ptr::addr_of_mut!(WIFI)).as_mut() }
    }

    // ---- S2: fault containment for the security server (design docs/design/wifi-el0-split.md §4) ----
    /// The station whose call faulted last, and the follow-up owed once the backoff is over: (station, poisoned =
    /// its second fault in a row: its PMKSA entry goes too).
    static mut FAULT_STA: Option<[u8; 6]> = None;
    static mut PENDING: Option<([u8; 6], bool)> = None;
    static mut CONSEC: u32 = 0;
    /// Contained faults (one station forgotten), poisoned stations (PMKSA entry dropped), full wipes signalled.
    pub static mut CONTAINED: u64 = 0;
    pub static mut POISONED: u64 = 0;
    /// H7: saved states refused by el0-wpa's integrity check (each one full-wiped, never reused).
    pub static mut STATE_BAD: u64 = 0;
    /// Set by a full wipe; the driver takes it (deauthenticate everyone, re-provision the passphrase).
    static mut WIPED: bool = false;
    /// A full wipe: every secret el0-wpa held is gone, every station must re-authenticate. `bad_state` = the server
    /// refused its saved state (H7: its integrity check), else a fault that could not be contained.
    fn full_wipe(bad_state: bool) {
        let mut pages = 0;
        if let Some(s) = srv() {
            s.full_wipe();
            pages = s.nstate;
            let _ = crate::superv::state_wiped("el0-wpa", bad_state); // H7: journaled, rung wipe
            if bad_state {
                s.wipe_opened();
            }
        }
        super::imp::keyx_zero();
        arch_aarch64::_print(format_args!(" [EL0-WPA] FULL WIPE: {} state page(s) + the key-transfer page zeroed (the PMKSA cache, SAE state, PMKs and group keys are gone)\n", pages));
        unsafe {
            WIPED = true;
            PENDING = None;
            FAULT_STA = None;
            CONSEC = 0;
        }
    }
    // ---- D-c (operator 2026-11-16): the kernel keeps the TRNG and feeds el0-wpa's DRBG ----
    const RESEED_EVERY_MS: u64 = 3_600_000;
    pub static mut SEEDS: u64 = 0;
    pub static mut SEED_FAILS: u64 = 0;
    static mut LAST_SEED_MS: u64 = 0;
    /// R9 (code review 2026-11-18): the last hourly-reseed ATTEMPT — a failed reseed used to be retried on every later
    /// call (TRNG reads + an extra excursion on the keying path); now at most once per `RESEED_RETRY_MS`.
    static mut LAST_RESEED_TRY_MS: u64 = 0;
    const RESEED_RETRY_MS: u64 = 60_000;
    fn now_ms() -> u64 {
        crate::clock::ticks() / (crate::clock::freq() / 1000).max(1)
    }
    /// `DRBG_SEED_LEN` bytes of fresh entropy, or None (fail closed). On the CM5: the hardware TRNG, strict (both FIFO
    /// halves, health-checked). QEMU has no RNG200: its selftests seed from a counter-derived TEST pattern — this path is
    /// not compiled in a CM5 build (the `entropy.rs` rule: no seeded source exists on metal).
    fn trng_seed() -> Option<[u8; hal::wpasrvabi::DRBG_SEED_LEN]> {
        let mut e = [0u8; hal::wpasrvabi::DRBG_SEED_LEN];
        #[cfg(feature = "cm5")]
        for k in 0..hal::wpasrvabi::DRBG_SEED_LEN / 8 {
            e[k * 8..k * 8 + 8].copy_from_slice(&arch_aarch64::rng200::next_word_strict()?.to_le_bytes());
        }
        // QEMU integration-test profile: virtio-rng, fail closed (the counter TEST pattern below is not in this profile)
        #[cfg(all(any(feature = "cloud", feature = "qemu-itest"), not(feature = "cm5")))]
        for k in 0..hal::wpasrvabi::DRBG_SEED_LEN / 8 {
            e[k * 8..k * 8 + 8].copy_from_slice(&arch_aarch64::vm_word_strict()?.to_le_bytes());
        }
        #[cfg(not(any(feature = "cm5", feature = "cloud", feature = "qemu-itest")))]
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29) ^ (unsafe { SEEDS } as u8).wrapping_add(0x5c);
        }
        Some(e)
    }
    /// Seed (or reseed) el0-wpa's DRBG. False = the TRNG or the server refused (the caller fails closed).
    fn seed_with(s: &mut Server) -> bool {
        let Some(mut e) = trng_seed() else {
            unsafe { SEED_FAILS += 1 };
            if unsafe { SEED_FAILS } == 1 {
                arch_aarch64::_print(format_args!(" [EL0-WPA] DRBG seed: the TRNG refused — el0-wpa generates nothing (fail closed)\n"));
            }
            return false;
        };
        let ok = matches!(s.call_io(hal::wpasrvabi::CMD_DRBG_SEED, &e, &mut []).0, Call::Done(ST_OK, 1, _));
        hal::wpaauth::wipe(&mut e);
        if ok {
            unsafe {
                SEEDS += 1;
                LAST_SEED_MS = now_ms();
            }
        } else {
            unsafe { SEED_FAILS += 1 };
        }
        ok
    }
    /// (seeds delivered, seed failures) — the `[WIFI-SPLIT]` line.
    pub fn drbg_stats() -> (u64, u64) {
        unsafe { (SEEDS, SEED_FAILS) }
    }
    /// Taken by the driver after a full wipe (it then deauthenticates every station and re-sends the passphrase).
    #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
    pub(crate) fn take_wiped() -> bool {
        unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(WIPED), false) }
    }
    /// One call to the security server with containment. `sta` = the station the call is about (None = a call about
    /// no single station: a fault there is not containable and wipes).
    fn wpa_call(cmd: u32, inp: &[u8], out: &mut [u8], sta: Option<[u8; 6]>) -> Option<(Call, usize)> {
        let s = srv()?;
        // S4 metal: another station's fault must not reach this one. Right after a contained fault the server sits
        // out a short backoff (50 ms, doubling per consecutive fault); a call about a station inside it would fail
        // and, at the keying decision, turn into "unknown PMKID — refused" for a station whose PMKSA is intact. Wait a
        // short backoff out (<= 100 ms: well inside the loop-gap gate) instead of failing.
        if sta.is_some() {
            let left = s.backoff_left_ms();
            if left > 0 && left <= 100 {
                let ms = |t: u64| t / (crate::clock::freq() / 1000).max(1);
                let until = ms(crate::clock::ticks()) + left + 1;
                while ms(crate::clock::ticks()) < until {
                    core::hint::spin_loop();
                }
            }
        }
        // the follow-up owed for a contained fault, once the server answers again
        if s.backoff_left_ms() == 0 {
            if let Some((p, poison)) = unsafe { (*core::ptr::addr_of_mut!(PENDING)).take() } {
                let _ = s.call_io(CMD_KEY_ABORT, &p, &mut []);
                let mut f = [0u8; 15];
                f[..6].copy_from_slice(&p);
                f[14] = 1; // forget this station's SAE state outright
                let _ = s.call_io(CMD_SAE_FORGET, &f, &mut [0u8; 1]);
                if poison {
                    let mut r = [0u8; 7];
                    r[..6].copy_from_slice(&p);
                    let _ = s.call_io(CMD_PMKSA_REMOVE, &r, &mut []);
                    unsafe { POISONED += 1 };
                }
            }
        }
        // D-c: reseed hourly with fresh TRNG bytes (a failure leaves the DRBG on its current seed until its interval)
        // (R9: a failed attempt waits RESEED_RETRY_MS; the fail-closed ST_NEED_SEED path below is unchanged)
        let now = now_ms();
        if cmd != hal::wpasrvabi::CMD_DRBG_SEED && unsafe { SEEDS } > 0 && now.saturating_sub(unsafe { LAST_SEED_MS }) >= RESEED_EVERY_MS
            && now.saturating_sub(unsafe { LAST_RESEED_TRY_MS }) >= RESEED_RETRY_MS
        {
            unsafe { LAST_RESEED_TRY_MS = now };
            let _ = seed_with(s);
        }
        let (mut c, mut n) = s.call_io(cmd, inp, out);
        // D-c: an unseeded / exhausted DRBG refused the call and changed nothing: seed it, retry once; a TRNG failure
        // fails closed (the call's refusal stands)
        if matches!(c, Call::Done(st, ..) if st == hal::wpasrvabi::ST_NEED_SEED) && cmd != hal::wpasrvabi::CMD_DRBG_SEED && seed_with(s) {
            (c, n) = s.call_io(cmd, inp, out);
        }
        match c {
            Call::Done(st, ..) if st == hal::wpasrvabi::ST_STATE_BAD => {
                unsafe { STATE_BAD += 1 };
                full_wipe(true);
                return Some((Call::Fault, 0));
            }
            Call::Fault => unsafe {
                CONSEC += 1;
                match sta {
                    Some(x) if CONSEC < 3 => {
                        let poison = FAULT_STA == Some(x);
                        FAULT_STA = Some(x);
                        PENDING = Some((x, poison));
                        CONTAINED += 1;
                    }
                    _ => full_wipe(false),
                }
            },
            Call::Done(..) => unsafe { CONSEC = 0 },
            Call::Backoff => {}
        }
        Some((c, n))
    }

    fn out_call(cmd: u32, inp: &[u8], frame: &mut [u8], sta: Option<[u8; 6]>) -> Option<Out> {
        let mut o = [0u8; keymsg::OUT_MAX];
        let (c, n) = wpa_call(cmd, inp, &mut o, sta)?;
        let r = match c {
            Call::Done(ST_OK, ..) => keymsg::decode_out(&o[..n], frame),
            _ => None,
        };
        hal::wpaauth::wipe(&mut o);
        r
    }
    fn start(st: &Start, now: u64, frame: &mut [u8]) -> Option<Out> {
        let mut inp = [0u8; keymsg::START_LEN + 8];
        keymsg::encode_start(st, &mut inp);
        inp[keymsg::START_LEN..].copy_from_slice(&now.to_le_bytes());
        let r = out_call(CMD_KEY_START, &inp, frame, Some(st.sta));
        hal::wpaauth::wipe(&mut inp);
        if r.is_some() {
            unsafe { EL0_STARTS += 1 };
        }
        r
    }
    fn expect(sta: &[u8; 6]) -> Option<Option<(bool, u64)>> {
        let mut o = [0u8; 10];
        let (c, n) = wpa_call(CMD_KEY_EXPECT, sta, &mut o, Some(*sta))?;
        if !matches!(c, Call::Done(ST_OK, ..)) || n != 10 {
            return None;
        }
        let mut r = [0u8; 8];
        r.copy_from_slice(&o[2..10]);
        Some((o[0] != 0).then_some((o[1] != 0, u64::from_le_bytes(r))))
    }
    pub(crate) fn eapol(sta: &[u8; 6], m: &[u8], now: u64, frame: &mut [u8]) -> Option<Out> {
        let mut inp = [0u8; IN_MAX];
        if m.len() > IN_MAX - 14 {
            return Some(Out::None);
        }
        inp[..6].copy_from_slice(sta);
        inp[6..14].copy_from_slice(&now.to_le_bytes());
        inp[14..14 + m.len()].copy_from_slice(m);
        let r = out_call(CMD_KEY_EAPOL, &inp[..14 + m.len()], frame, Some(*sta));
        hal::wpaauth::wipe(&mut inp);
        r
    }
    #[cfg(feature = "cm5")] // only the CM5 AP loop (main.rs cm5_p10_probe) wires the keyer in
    fn tick(now: u64, frame: &mut [u8]) -> Option<Out> {
        out_call(CMD_KEY_TICK, &now.to_le_bytes(), frame, None)
    }
    #[cfg(any(feature = "cm5", feature = "wpa3"))] // the CM5 AP loop (main.rs cm5_p10_probe) and `[P-relogin]`
    pub(crate) fn abort(sta: &[u8; 6]) {
        let _ = wpa_call(CMD_KEY_ABORT, sta, &mut [], Some(*sta));
    }

    // ---- steps 3c / 3d: SAE + PMKSA in el0-wifi (the SAE PMK never enters the kernel) ----
    /// A security-server call that answers ST_OK + bytes; the station it is about comes from the message layout.
    fn ok_call(cmd: u32, inp: &[u8], out: &mut [u8]) -> Option<usize> {
        let mac = |o: usize| inp.get(o..o + 6).map(|b| <[u8; 6]>::try_from(b).unwrap_or([0; 6]));
        let sta = match cmd {
            CMD_SAE_RX => mac(6),
            CMD_SAE_KEYING | CMD_SAE_FORGET | CMD_PMKSA_REMOVE => mac(0),
            _ => None,
        };
        let (c, n) = wpa_call(cmd, inp, out, sta)?;
        matches!(c, Call::Done(ST_OK, ..)).then_some(n)
    }
    pub(crate) fn sae_setup(mode: u8, clear: bool, ssid: &[u8], pw: &[u8]) -> bool {
        let mut inp = [0u8; 1 + 1 + 1 + 32 + 1 + 64];
        let (sl, pl) = (ssid.len().min(32), pw.len().min(64));
        inp[0] = mode;
        inp[1] = clear as u8;
        inp[2] = sl as u8;
        inp[3..3 + sl].copy_from_slice(&ssid[..sl]);
        inp[35] = pl as u8;
        inp[36..36 + pl].copy_from_slice(&pw[..pl]);
        let mut o = [0u8; 1];
        let r = ok_call(CMD_SAE_SETUP, &inp, &mut o) == Some(1) && o[0] == 1;
        hal::wpaauth::wipe(&mut inp);
        r
    }
    /// D-c: no kernel randomness crosses — the IN rnd region is reserved (zeros); el0-wpa draws from its DRBG.
    pub(crate) fn sae_rx(ap: &[u8; 6], sta: &[u8; 6], now: u64, body: &[u8]) -> Option<saemsg::SaeRx> {
        let pre = 6 + 6 + 8 + SAE_RND;
        if body.len() > IN_MAX - pre {
            return None;
        }
        let mut inp = [0u8; IN_MAX];
        inp[..6].copy_from_slice(ap);
        inp[6..12].copy_from_slice(sta);
        inp[12..20].copy_from_slice(&now.to_le_bytes());
        inp[pre..pre + body.len()].copy_from_slice(body);
        let mut o = [0u8; saemsg::RX_OUT_LEN];
        let n = ok_call(CMD_SAE_RX, &inp[..pre + body.len()], &mut o);
        hal::wpaauth::wipe(&mut inp);
        if n != Some(saemsg::RX_OUT_LEN) {
            return None;
        }
        saemsg::decode_rx(&o)
    }
    pub(crate) fn sae_keying(sta: &[u8; 6], now: u64, offers: u8, rsn: Option<&hal::rsnassoc::AssocRsn>) -> Option<(hal::rsnassoc::Keying, bool, (u8, u64))> {
        let mut inp = [0u8; 15 + saemsg::RSN_LEN];
        inp[..6].copy_from_slice(sta);
        inp[6..14].copy_from_slice(&now.to_le_bytes());
        inp[14] = offers;
        saemsg::encode_rsn(rsn, &mut inp[15..]);
        let mut o = [0u8; 12];
        if ok_call(CMD_SAE_KEYING, &inp, &mut o)? != 12 {
            return None;
        }
        let how = saemsg::keying_from(o[0], o[1])?;
        let mut a = [0u8; 8];
        a.copy_from_slice(&o[3..11]);
        Some((how, o[11] != 0, (o[2], u64::from_le_bytes(a))))
    }
    pub(crate) fn key_start_sae(st: &Start, now: u64, src: u8, pmkid: &[u8; 16], frame: &mut [u8]) -> Option<Out> {
        let mut inp = [0u8; keymsg::START_LEN + 8 + 1 + 16];
        keymsg::encode_start(st, &mut inp);
        inp[keymsg::START_LEN..keymsg::START_LEN + 8].copy_from_slice(&now.to_le_bytes());
        inp[keymsg::START_LEN + 8] = src;
        inp[keymsg::START_LEN + 9..].copy_from_slice(pmkid);
        let r = out_call(CMD_KEY_START_SAE, &inp, frame, Some(st.sta));
        hal::wpaauth::wipe(&mut inp);
        if matches!(r, Some(Out::Send(_))) {
            unsafe { EL0_STARTS += 1 };
        }
        r
    }
    pub(crate) fn sae_forget(sta: &[u8; 6], now: u64, op: u8) -> Option<bool> {
        let mut inp = [0u8; 15];
        inp[..6].copy_from_slice(sta);
        inp[6..14].copy_from_slice(&now.to_le_bytes());
        inp[14] = op;
        let mut o = [0u8; 1];
        (ok_call(CMD_SAE_FORGET, &inp, &mut o)? == 1).then_some(o[0] != 0)
    }
    pub(crate) fn pmksa_remove(sta: &[u8; 6], all: bool) {
        let mut inp = [0u8; 7];
        inp[..6].copy_from_slice(sta);
        inp[6] = all as u8;
        let _ = ok_call(CMD_PMKSA_REMOVE, &inp, &mut []);
    }

    // ---- step 4b-2b: the RX frame read in el0-wifi ----
    /// Frame reads served by el0-wifi; replies refused by the kernel's re-check (each terminates the frame).
    pub static mut RX_EL0: u64 = 0;
    pub static mut RX_REFUSED: u64 = 0;
    /// One frame read through el0-wifi (one poll). None = no server, backoff, a fault, or a refused reply (the driver
    /// reads in-kernel instead).
    pub(crate) fn rx_read(sdb: u32, max_dry: u32, skip: bool, block: bool, rx: &mut [u8]) -> Option<(hal::sdio::RxRead, u32)> {
        use hal::wifisrvabi::rxmsg;
        let s = bus_srv()?;
        let mut inp = [0u8; rxmsg::IN_LEN];
        rxmsg::encode_in(sdb, max_dry, skip, block, rx.len(), &mut inp);
        if cfg!(feature = "sdio-cardint") {
            rxmsg::set_cardint(&mut inp); // M3.2: the poll is gated on the host's CARD_INT bit
        }
        let mut o = [0u8; OUT_MAX];
        let (c, n) = s.call_lean(CMD_RX_READ, &inp, &mut o);
        if !matches!(c, Call::Done(ST_OK, ..)) {
            return None;
        }
        match rxmsg::decode_out(&o[..n], rx) {
            Some(r) => {
                unsafe { RX_EL0 += 1 };
                Some(r)
            }
            None => {
                unsafe { RX_REFUSED += 1 };
                None
            }
        }
    }

    /// ADR 0067 E1: vectored reads served, frames they delivered, frames the server took off the bus and did not
    /// deliver, replies that disagreed with the ring (or calls that faulted).
    pub static mut RXV: [u64; 4] = [0; 4];
    #[cfg_attr(not(feature = "wifi-vec-rx"), allow(dead_code))]
    pub fn rxv_stats() -> [u64; 4] {
        unsafe { RXV }
    }
    /// ADR 0067 E1 — one vectored read: el0-wifi reads up to `max` frames into the RX ring. The ring is the truth and
    /// the reply only explains it (`rxvmsg::rx_reconcile`): Some((frames to pop, stop code, drained, blk_diag)).
    /// None = the server could not serve it (absent, backoff, fault, an undecodable request): read in-kernel.
    pub(crate) fn rx_readv(sdb: u32, skip: bool, block: bool, max: u8) -> Option<(usize, u8, bool, u32)> {
        use hal::wifisrvabi::rxvmsg;
        let s = bus_srv()?;
        #[cfg(feature = "wifi-core")]
        if let Some(r) = wcore::rx(s) {
            return r; // M3.5d: the stream fills the ring on its own core; nothing is asked of it here
        }
        let max = max.clamp(1, VEC_MAX as u8);
        let before = hal::el0ring::pending(&s.rx);
        if before != 0 {
            // frames of an earlier batch are still unread: the caller pops them first, in order
            return Some((before.min(VEC_MAX), hal::wifisrvabi::VecStop::Limit as u8, false, 0));
        }
        let mut inp = [0u8; rxvmsg::IN_LEN];
        rxvmsg::encode_in(&rxvmsg::In { sdb, skip_int: skip, block_rx: block, max, cap: hal::el0ring::FRAME_MAX as u16, cardint: cfg!(feature = "sdio-cardint") }, &mut inp);
        let mut o = [0u8; rxvmsg::OUT_LEN];
        let (c, n) = s.call_lean(CMD_RX_READV, &inp, &mut o);
        if matches!(c, Call::Backoff) {
            return None; // in the restart hold-off: nothing was asked of the server (not a refused reply)
        }
        let reply = if matches!(c, Call::Done(ST_OK, ..)) && n == rxvmsg::OUT_LEN { rxvmsg::decode_out(&o) } else { None };
        let after = hal::el0ring::pending(&s.rx);
        let r = rxvmsg::rx_reconcile(max, before, after, reply.as_ref());
        unsafe {
            RXV[0] += 1;
            RXV[1] += r.take as u64;
            RXV[2] += r.lost as u64;
            RXV[3] += r.lied as u64;
        }
        match reply {
            Some(out) if !r.lied => Some((r.take, out.stop as u8, out.drained, out.blk_diag)),
            // a fault (the reset emptied the rings) or a reply that does not match the ring: take what the ring holds,
            // as a batch that ended on a bus error — the caller then reads in-kernel
            _ if r.take > 0 => Some((r.take, hal::wifisrvabi::VecStop::BusError as u8, false, 0)),
            _ => None,
        }
    }
    /// The next frame of the last vectored read (the kernel's ONE copy of it).
    pub(crate) fn rx_vec_pop(out: &mut [u8]) -> Option<usize> {
        match bus_srv()?.rx_pop(out) {
            hal::el0ring::Pop::Frame(n) => Some(n),
            _ => None,
        }
    }

    /// ADR 0067 E1: vectored writes served, frames they sent, frames that left the ring unsent, frames left in the ring
    /// (dropped by the kernel: they stay in ITS queue and are sent again with new sequence numbers), replies that
    /// disagreed with the ring (or calls that faulted).
    pub static mut TXV: [u64; 5] = [0; 5];
    #[cfg_attr(not(feature = "wifi-vec"), allow(dead_code))]
    pub fn txv_stats() -> [u64; 5] {
        unsafe { TXV }
    }
    /// Queue one data frame, with its sequence, for the next vectored write.
    pub(crate) fn tx_vec_push(seq: u8, ifidx: u8, big: bool, eth: &[u8]) -> bool {
        use hal::wifisrvabi::txvmsg;
        let Some(s) = bus_srv() else { return false };
        let mut slot = [0u8; hal::el0ring::FRAME_MAX];
        match txvmsg::slot_encode(seq, ifidx, big, eth, &mut slot) {
            Some(n) => s.tx_push(&slot[..n]),
            None => false,
        }
    }
    /// ADR 0067 E1 — one vectored write of the `n` frames just queued. Some((sent, failed)) — `sent` frames reached
    /// the device, in order; `failed` = a bus write failed or the call faulted (the driver terminates the write in
    /// the device). Whatever was not sent is taken out of the ring: the caller still holds those frames and sends
    /// them again. None = the server could not serve it (nothing was sent; the ring is empty again).
    pub(crate) fn tx_datav(n: u8) -> Option<(usize, bool)> {
        use hal::wifisrvabi::{txvmsg, VecStop};
        let s = bus_srv()?;
        #[cfg(feature = "wifi-core")]
        if let Some(r) = wcore::tx(s, n) {
            unsafe {
                TXV[0] += 1;
                TXV[1] += r.0 as u64;
            }
            return Some(r); // M3.5d: accepted; the stream writes them, a failure comes back through `settle`
        }
        let before = hal::el0ring::pending(&s.tx);
        let mut inp = [0u8; txvmsg::IN_LEN];
        txvmsg::encode_in(n.clamp(1, VEC_MAX as u8), &mut inp);
        let mut o = [0u8; txvmsg::OUT_LEN];
        let (c, len) = s.call_lean(CMD_TX_DATAV, &inp, &mut o);
        if matches!(c, Call::Backoff) {
            hal::el0ring::reset(&mut s.tx); // nothing was sent; the caller keeps the frames
            return None;
        }
        let served = matches!(c, Call::Done(ST_OK, ..)) && len == txvmsg::OUT_LEN;
        let reply = if served { txvmsg::decode_out(&o) } else { None };
        let after = hal::el0ring::pending(&s.tx);
        let r = txvmsg::tx_reconcile(n, before, after, reply.as_ref());
        // nothing stays queued in the ring between calls: a leftover would be sent later with a stale sequence
        if after != 0 {
            hal::el0ring::reset(&mut s.tx);
        }
        unsafe {
            TXV[0] += 1;
            TXV[1] += r.sent as u64;
            TXV[2] += r.dropped as u64;
            TXV[3] += r.left as u64;
            TXV[4] += r.lied as u64;
        }
        let failed = r.lied || matches!(reply.map(|x| x.stop), Some(VecStop::BusError) | Some(VecStop::Ring) | None);
        Some((if r.lied && reply.is_none() { 0 } else { r.sent }, failed))
    }

    // ---- M3.5d (bench feature `wifi-core`): el0-wifi as a stream on a worker core of its own ----
    /// Core 0's side of the stream on the SDIO bus. The server reads frames into the RX ring and writes the TX ring
    /// out by itself (`hal::sdio::stream_pass`); core 0 pops, pushes and keeps the SDPCM sequence and credit. What
    /// keeps that correct with two cores:
    /// - the server works the bus only while core 0 asked within its lease (`SX_WANT`), so a kernel that stops
    ///   asking (firmware reload, radio off) has the bus to itself after one acknowledged hold;
    /// - every direct bus access of the driver (`cyw43::bus()`) first takes a hold (`SX_HOLD` / `SX_HELD`); the next
    ///   frame call releases it;
    /// - writes are accepted before they happen, so the sequence runs ahead: after a failed write the server sends
    ///   nothing more and discards its ring, and `settle` rewinds the sequence by the frames that did not go out;
    ///   a control request waits (`settle(true)`) until the ring is empty, so its sequence is true;
    /// - a stream that ended (fault, overrun, hang) is rewound the same way, and the driver terminates the write
    ///   that may have been cut off.
    #[cfg(feature = "wifi-core")]
    pub(crate) mod wcore {
        use super::{bus_srv, Server, VEC_MAX};
        use hal::el0ring::{self as ring, RingMem};
        use hal::wifisrvabi::{VecStop, STREAM_BUS, SX_HELD, SX_HOLD, SX_HOSTINT, SX_POLLS, SX_RXERR, SX_RXLOST, SX_TXDROP, SX_TXFAIL, SX_TXGO, SX_WANT};

        struct K {
            /// A stream was started (it may be parked, or gone with its core).
            active: bool,
            /// Frames accepted for this incarnation / of those accounted as not sent.
            pushed: u32,
            lost: u32,
            hostint: u32,
            rxerr: u32,
            txgo: u32,
            want: u32,
            /// The hold in force (0 = none) and the last value used.
            hold: u32,
            hold_seq: u32,
            /// Incarnations ended, as last seen.
            ended: u32,
            /// Owed to the driver: the sequence rewind, and a TX terminate in the device.
            rewind: u8,
            terminate: bool,
        }
        static mut K: K = K { active: false, pushed: 0, lost: 0, hostint: 0, rxerr: 0, txgo: 0, want: 0, hold: 0, hold_seq: 0, ended: 0, rewind: 0, terminate: false };
        /// holds taken, holds / settles the stream did not answer (it was faulted for it), settles that waited,
        /// frames rewound, incarnations ended, frames accepted.
        pub static mut STATS: [u64; 6] = [0; 6];
        fn k() -> &'static mut K {
            // SAFETY: core 0 only (the single-threaded kernel).
            unsafe { &mut *core::ptr::addr_of_mut!(K) }
        }
        fn stat(i: usize, by: u64) {
            unsafe { STATS[i] += by };
        }
        fn sev() {
            unsafe { core::arch::asm!("sev", options(nomem, nostack)) };
            // M3.5e: a job on the server's core does not see an event; the doorbell interrupts it.
            #[cfg(feature = "wifi-lend")]
            if unsafe { LEND.out } {
                if let Some(s) = bus_srv() {
                    s.lend_kick();
                }
            }
        }
        /// M3.5e bench: one timed SPIN job at a time on the server's core.
        #[cfg(feature = "wifi-lend")]
        struct Lend {
            out: bool,
            jobs: u32,
            refused: u32,
            last: u64,
            last_status: u32,
            /// The stream incarnation count when the outstanding job was given, and jobs lost with a core.
            given_at: u32,
            lost: u32,
        }
        #[cfg(feature = "wifi-lend")]
        static mut LEND: Lend = Lend { out: false, jobs: 0, refused: 0, last: 0, last_status: 0, given_at: 0, lost: 0 };
        /// M3.5e bench: collect the finished job and start the next. Each job spins for one second of wall time
        /// (status DEADLINE, value = iterations done), so the value is the share of the core the job got. Called
        /// from the status block; the stream must run.
        #[cfg(feature = "wifi-lend")]
        fn lend_step(s: &mut Server) {
            use arch_aarch64::smp::worker::job::{op, Job};
            // SAFETY: core 0's AP loop is the only user.
            let l = unsafe { &mut *core::ptr::addr_of_mut!(LEND) };
            if l.out {
                if let Some(d) = s.lend_poll() {
                    (l.out, l.last, l.last_status) = (false, d.value, d.status);
                    l.jobs += 1;
                } else if !s.stream_running() || s.stream_ended().0 != l.given_at {
                    // the core went with a server fault and its job with it (metal 2026-12-06: the stream may be
                    // back before this runs, so the incarnation count decides, not "running")
                    l.out = false;
                    l.lost += 1;
                }
            }
            if !l.out && s.stream_running() {
                if s.lend_submit(Job { id: 0x1E4D, op: op::SPIN, a: u64::MAX, b: crate::clock::freq() }) {
                    l.out = true;
                    l.given_at = s.stream_ended().0;
                    s.lend_kick();
                } else {
                    l.refused += 1;
                }
            }
            let (ticks, passes) = s.lend_stats();
            arch_aarch64::_print(format_args!(
                "   [WIFI-LEND] jobs done={} (1 s SPIN each on the server core) last: status {:#x} iterations={} | job interrupted for the server={} server runs={} | outstanding={} refused={} lost with a server fault={}\n",
                l.jobs, l.last_status, l.last, ticks, passes, l.out, l.refused, l.lost
            ));
        }
        /// Spin until `done` or `ms` passed.
        fn within(ms: u64, mut done: impl FnMut() -> bool) -> bool {
            let (t0, span) = (crate::clock::ticks(), ms * (crate::clock::freq() / 1000).max(1));
            loop {
                if done() {
                    return true;
                }
                if crate::clock::ticks().wrapping_sub(t0) > span {
                    return false;
                }
                core::hint::spin_loop();
            }
        }
        /// An incarnation ended since the last look: what it had accepted and not sent goes back to the sequence, the
        /// write it may have been inside is terminated by the driver, and the next incarnation starts from nothing.
        fn sync(s: &Server) {
            let k = k();
            let (ended, txsent) = s.stream_ended();
            if !k.active || ended == k.ended {
                return;
            }
            k.ended = ended;
            let lost = k.pushed.wrapping_sub(txsent).wrapping_sub(k.lost);
            k.rewind = k.rewind.wrapping_add(lost as u8);
            k.terminate = true;
            (k.pushed, k.lost, k.hostint, k.rxerr, k.txgo, k.want, k.hold) = (0, 0, 0, 0, 0, 0, 0);
            stat(3, (lost as u8) as u64);
            stat(4, 1);
        }
        /// Core 0 asks for frames: renew the lease and release a hold.
        fn touch(s: &mut Server) {
            let k = k();
            if k.hold != 0 {
                s.rx.store32(SX_HOLD, 0);
                k.hold = 0;
            }
            k.want = k.want.wrapping_add(1);
            s.rx.store32(SX_WANT, k.want);
        }
        /// `rx_readv` with a stream: Some(answer). None = no stream (the excursion path serves).
        pub(super) fn rx(s: &mut Server) -> Option<Option<(usize, u8, bool, u32)>> {
            if !s.has_stream() {
                return None;
            }
            let live = s.stream_tick();
            sync(s);
            if !live {
                return Some(None); // parked (hold-off) or gone: the single-frame path decides (backoff -> in-kernel)
            }
            touch(s);
            let pend = ring::pending(&s.rx);
            if pend != 0 {
                return Some(Some((pend.min(VEC_MAX), VecStop::Limit as u8, false, 0)));
            }
            let k = k();
            let (h, e) = (s.rx.load32(SX_HOSTINT), s.rx.load32(SX_RXERR));
            if h != k.hostint {
                k.hostint = h;
                return Some(Some((0, VecStop::HostInt as u8, false, 0)));
            }
            if e != k.rxerr {
                k.rxerr = e;
                return Some(Some((0, VecStop::BusError as u8, true, 0))); // terminated in the device by the server
            }
            Some(Some((0, VecStop::Drained as u8, false, 0)))
        }
        /// `tx_datav` with a running stream: the `n` frames just pushed are accepted.
        pub(super) fn tx(s: &mut Server, n: u8) -> Option<(usize, bool)> {
            if !s.stream_running() {
                return None;
            }
            touch(s);
            k().pushed = k().pushed.wrapping_add(n as u32);
            stat(5, n as u64);
            sev();
            Some((n as usize, false))
        }
        /// The driver's hook before it reads its sequence: (frames to rewind it by, terminate a write in the device).
        /// `wait` (a control request): first let the stream empty the TX ring, so the sequence is final.
        pub fn settle(wait: bool) -> (u8, bool) {
            let Some(s) = bus_srv() else { return (0, false) };
            if !k().active {
                return (0, false);
            }
            sync(s);
            if s.stream_running() {
                let popped = |s: &Server| s.stream_stats().3;
                if wait && popped(s) != k().pushed {
                    touch(s);
                    sev();
                    stat(2, 1);
                    let (pushed, go) = (k().pushed, k().txgo);
                    if !within(50, || popped(s) == pushed || s.rx.load32(SX_TXFAIL) != go) {
                        stat(1, 1);
                        s.stream_fault(true);
                        sync(s);
                    }
                }
                let f = s.rx.load32(SX_TXFAIL);
                if s.stream_running() && f != k().txgo {
                    // the server discards what is behind the failed frame (memory only: no lease needed)
                    sev();
                    if within(50, || ring::pending(&s.tx) == 0) {
                        let k = k();
                        let lost = k.pushed.wrapping_sub(s.stream_stats().4).wrapping_sub(k.lost);
                        k.lost = k.lost.wrapping_add(lost);
                        k.rewind = k.rewind.wrapping_add(lost as u8);
                        k.txgo = f;
                        s.rx.store32(SX_TXGO, f);
                        stat(3, (lost as u8) as u64);
                    } else {
                        stat(1, 1);
                        s.stream_fault(true);
                        sync(s);
                    }
                }
            }
            let k = k();
            (core::mem::take(&mut k.rewind), core::mem::take(&mut k.terminate))
        }
        /// The driver's hook before a bus access of its own: the stream stops working the bus and says so.
        pub fn hold() {
            let Some(s) = bus_srv() else { return };
            if !s.stream_running() || k().hold != 0 {
                return;
            }
            let k = k();
            k.hold_seq = k.hold_seq.wrapping_add(1).max(1);
            let h = k.hold_seq;
            s.rx.store32(SX_HOLD, h);
            sev();
            if within(50, || s.rx.load32(SX_HELD) == h) {
                k.hold = h;
                stat(0, 1);
            } else {
                stat(1, 1);
                s.stream_fault(true); // off its core: the bus is core 0's
            }
        }
        /// Every page of the bus server to worker `idx` (before that core starts).
        pub fn grant(idx: usize) -> bool {
            bus_srv().is_some_and(|s| s.stream_grant(idx))
        }
        /// Run the bus server as a stream on the worker behind `port`. Err = refused: the port comes back and the
        /// server stays on excursions (as without the feature).
        pub fn start(port: arch_aarch64::smp::Port) -> Result<usize, arch_aarch64::smp::Port> {
            let Some(s) = bus_srv() else { return Err(port) };
            let idx = port.idx;
            let flags = cfg!(feature = "wifi-bigrx") as u32 | (cfg!(feature = "sdio-cardint") as u32) << 1 | (ring::FRAME_MAX as u32) << 16;
            s.stream_start(port, STREAM_BUS, arch_aarch64::cyw43::sdio_core(), flags)?;
            *k() = K { active: true, pushed: 0, lost: 0, hostint: 0, rxerr: 0, txgo: 0, want: 0, hold: 0, hold_seq: 0, ended: s.stream_ended().0, rewind: 0, terminate: false };
            unsafe { arch_aarch64::cyw43::EL0_STREAM = Some(arch_aarch64::cyw43::El0Stream { settle, hold, on, room }) };
            Ok(idx)
        }
        /// The stream is serving now.
        pub fn on() -> bool {
            bus_srv().is_some_and(|s| s.stream_running())
        }
        /// Free slots in the TX ring.
        pub fn room() -> usize {
            bus_srv().map_or(0, |s| ring::SLOTS - ring::pending(&s.tx).min(ring::SLOTS))
        }
        /// The status block's line.
        pub fn report() {
            let Some(s) = bus_srv() else { return };
            if !k().active {
                return;
            }
            #[cfg(feature = "wifi-lend")]
            lend_step(s);
            let (run, beat, rx, pop, sent) = s.stream_stats();
            let st = unsafe { STATS };
            arch_aarch64::_print(format_args!(
                "   [EL0-WIFI-CORE] stream running={} core={:?} beat={} bus_reads={} rx_frames={} tx_popped={} tx_sent={} tx_failures={} tx_discarded={} mailbox_ints={} rx_errors={} rx_lost={} | core0: accepted={} rewound={} holds={} unanswered={} settles_waited={} incarnations_ended={}\n",
                run, s.stream_core(), beat, s.rx.load32(SX_POLLS), rx, pop, sent, s.rx.load32(SX_TXFAIL), s.rx.load32(SX_TXDROP), s.rx.load32(SX_HOSTINT), s.rx.load32(SX_RXERR), s.rx.load32(SX_RXLOST),
                st[5], st[3], st[0], st[1], st[2], st[4]
            ));
            arch_aarch64::_print(format_args!("   [EL0-WIFI-CORE] direct bus accesses by driver line (line, count): {:?} | last rx stop {:#x} | superframes read by the server={}\n", unsafe { arch_aarch64::cyw43::BUS_DIRECT }, s.rx.load32(hal::wifisrvabi::SX_RXWHY), s.rx.load32(hal::wifisrvabi::SX_GLOMS)));
        }
    }

    /// `[P-el0wpa-contain]` (QEMU) — ADR 0065 step 4g S2, operator evidence items 4 and 5 in miniature: a fault in one
    /// station's call forgets only that station (another station's handshake and the PMKSA cache survive the server's
    /// restart); a second fault on it in a row also drops its PMKSA entry; a fault outside any station call full-wipes.
    /// Runs on the loaded el0-wpa after `sae_selftest` left a PMKSA entry for `a`.
    #[cfg(feature = "wpa3")]
    pub(crate) fn contain_selftest(a: &[u8; 6]) -> bool {
        use hal::wpakeyer::{KeyData, FRAME_MAX};
        use hal::wpasrvabi as wp;
        let wait = || {
            let ms = |t: u64| t / (crate::clock::freq() / 1000).max(1);
            let t0 = ms(crate::clock::ticks());
            while ms(crate::clock::ticks()) < t0 + super::imp::BACKOFF_MS * 4 + 5 {}
        };
        let count = || match wpa_call(wp::CMD_PMKSA_COUNT, &[], &mut [], None) {
            Some((Call::Done(ST_OK, n, _), _)) => Some(n),
            _ => None,
        };
        let b = [2, 0x5b, 0, 0, 0, 0x0b];
        let c0 = count();
        // station A also has a handshake in progress
        let mut rsne = [0u8; 40];
        rsne[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let st = Start { sta: *a, aa: [2, 0xaa, 0, 0, 0, 1], pmk: [0x11; 32], akm8: false, pmkid: None, anonce: [0x22; 32],
            kd: KeyData { rsne, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let mut fr = [0u8; FRAME_MAX];
        let a_hs = matches!(start(&st, 6_000, &mut fr), Some(Out::Send(_))) && expect(a).is_some_and(|e| e.is_some());
        // B's call faults: contained — the follow-up (forget B) runs once the server answers again
        let (k0, p0) = unsafe { (CONTAINED, POISONED) };
        let _ = wpa_call(wp::CMD_SELFTEST_ARM_FAULT, &b, &mut [], None);
        let b_fault = matches!(wpa_call(CMD_KEY_EXPECT, &b, &mut [0u8; 10], Some(b)), Some((Call::Fault, _))) && unsafe { CONTAINED } == k0 + 1;
        wait();
        // the restarted server still has A's handshake and the PMKSA cache; B is forgotten
        let a_kept = expect(a).is_some_and(|e| e.is_some());
        let cache_kept = c0.is_some_and(|n| n >= 1) && count() == c0;
        let b_gone = expect(&b) == Some(None);
        // B faults again in a row: poisoned — its PMKSA entry is dropped too (the cache keeps A's)
        let _ = wpa_call(wp::CMD_SELFTEST_ARM_FAULT, &b, &mut [], None);
        let _ = wpa_call(CMD_KEY_EXPECT, &b, &mut [0u8; 10], Some(b));
        wait();
        let poisoned = count() == c0 && unsafe { POISONED } == p0 + 1;
        // a fault in a call about no single station: full wipe — every secret gone, the driver told to re-key everyone
        let w0 = srv().map_or(0, |s| s.wipes);
        let _ = take_wiped();
        let wiped_call = matches!(wpa_call(hal::wpasrvabi::CMD_SELFTEST_FAULT, &[], &mut [], None), Some((Call::Fault, _)));
        wait();
        let wiped = wiped_call && srv().is_some_and(|s| s.wipes == w0 + 1) && take_wiped() && count() == Some(0) && expect(a) == Some(None);
        let pass = a_hs && b_fault && a_kept && cache_kept && b_gone && poisoned && wiped;
        arch_aarch64::_print(format_args!(
            " [P-el0wpa-contain] {} — ADR 0065 step 4g S2: per-station fault containment in el0-wpa: station A keying + a PMKSA entry={} a fault in station B's call is contained (not a wipe)={} after the restart A's handshake is still there={} the PMKSA cache is intact ({:?} entries)={} B is forgotten={} B's second fault in a row drops its PMKSA entry only={} a fault outside any station call full-wipes (cache empty, A forgotten, the driver told to re-key everyone)={}\n",
            if pass { "PASS" } else { "FAIL" }, a_hs, b_fault, a_kept, c0, cache_kept, b_gone, poisoned, wiped
        ));
        pass
    }

    /// `[P-el0wpa-state]` (QEMU) — autoheal harness H7, el0-wpa's persistent state is reused only after its integrity
    /// check: the server saves state, a station's call faults (contained: a restart that KEEPS the state pages), one
    /// bit of the saved slot is flipped before the next incarnation loads it -> the server refuses the slot
    /// (ST_STATE_BAD), the kernel full-wipes (never reuses it), tells the driver to re-key every station, journals it
    /// (kind probe, rung wipe) and the next call answers from a fresh, empty state; the entry closes Recovered.
    #[cfg(all(feature = "wpa3", not(feature = "cm5")))]
    pub(crate) fn state_selftest() -> bool {
        use hal::wpasrvabi as wp;
        let wait = || {
            let ms = |t: u64| t / (crate::clock::freq() / 1000).max(1);
            let t0 = ms(crate::clock::ticks());
            while ms(crate::clock::ticks()) < t0 + super::imp::BACKOFF_MS * 4 + 5 {}
        };
        let read = || match wpa_call(wp::CMD_STATE_READ, &[], &mut [], None) {
            Some((Call::Done(ST_OK, n, _), _)) => Some(n),
            _ => None,
        };
        let saved = crate::superv::swap(hal::superv::Journal::new());
        let b = [2, 0x5c, 0, 0, 0, 0x0c];
        // two saves: the selected slot is slot 0, so the flip below lands in the state data itself
        let bump = || matches!(wpa_call(wp::CMD_STATE_BUMP, &[], &mut [], None), Some((Call::Done(ST_OK, ..), _)));
        let saved_state = bump() && bump() && read().is_some_and(|n| n >= 2);
        // a contained fault (one station's call): the server restarts, the state pages are kept
        let w0 = srv().map_or(0, |s| s.wipes);
        let _ = wpa_call(wp::CMD_SELFTEST_ARM_FAULT, &b, &mut [], None);
        let contained = matches!(wpa_call(CMD_KEY_EXPECT, &b, &mut [0u8; 10], Some(b)), Some((Call::Fault, _))) && srv().is_some_and(|s| s.wipes == w0);
        let corrupted = srv().is_some_and(|s| s.corrupt_state());
        wait();
        let bad0 = unsafe { STATE_BAD };
        let _ = take_wiped();
        // the next incarnation's first call: the slot fails its check -> refused, wiped, never reused
        let refused = matches!(wpa_call(wp::CMD_STATE_READ, &[], &mut [], None), Some((Call::Fault, _)));
        let wiped = srv().is_some_and(|s| s.wipes == w0 + 1) && unsafe { STATE_BAD } == bad0 + 1 && take_wiped();
        wait();
        let fresh = read() == Some(0);
        let c = hal::superv::C_WPA;
        let journaled = crate::superv::journal().newest_first().any(|e| e.component == c && e.rung == hal::superv::Rung::Wipe
            && e.kind == hal::superv::Kind::Probe && e.outcome == hal::superv::Outcome::Recovered);
        let _ = crate::superv::swap(saved);
        let pass = saved_state && contained && corrupted && refused && wiped && fresh && journaled;
        arch_aarch64::_print(format_args!(
            " [P-el0wpa-state] {} — autoheal harness H7, el0-wpa state class persistent: state saved={} a contained fault keeps the pages (no wipe)={} one bit of the saved slot flipped={} the next incarnation refuses it (ST_STATE_BAD)={} full wipe + the driver told to re-key every station={} the next call answers from a fresh state={} journaled kind probe, rung wipe, closed Recovered={}\n",
            if pass { "PASS" } else { "FAIL" }, saved_state, contained, corrupted, refused, wiped, fresh, journaled
        ));
        pass
    }

    /// The bridge functions, for `sae_selftest`.
    #[cfg(feature = "wpa3")]
    pub mod test {
        pub(crate) use super::{eapol, key_start_sae, sae_forget, sae_keying, sae_rx, sae_setup};
    }

    /// Load el0-wifi (the bus server). Separate from [`install`] so it can run BEFORE the first-boot bring-up
    /// (step 4e-4); `install` then skips it.
    #[cfg(feature = "cm5")]
    fn load_bus() -> bool {
        match load(if cfg!(feature = "cm5") { Grant::Mmio(SDHCI_PA_CM5) } else { Grant::None }) {
            Ok(mut s) => {
                // claims C1/C5: a bus-server fault inside a CMD53 leaves the controller mid-transfer — recover it once
                #[cfg(feature = "cm5")]
                {
                    s.on_fault = Some(arch_aarch64::cyw43::bus_recover_after_el0_fault);
                    s.dma_watch = Some((arch_aarch64::cyw43::el0_dma_check, arch_aarch64::cyw43::el0_dma_off));
                }
                let ok = matches!(s.call(CMD_INIT), Call::Done(ST_OK, ..));
                unsafe { (*core::ptr::addr_of_mut!(WIFI)).put(s) };
                arch_aarch64::_print(format_args!(" [EL0-WIFI] el0-wifi (the bus server: SDIO / SDPCM / firmware I/O, no keys) loaded at {:#x} init={}\n", super::imp::BASE, ok));
                ok
            }
            Err(why) => {
                arch_aarch64::_print(format_args!(" [EL0-WIFI] el0-wifi FAILED to load ({}) — the bus stays in-kernel\n", why));
                false
            }
        }
    }

    /// ADR 0065 step 4e-4: load the bus server and wire the driver's hooks before the FIRST-BOOT Wi-Fi bring-up, so
    /// the chip probe and the firmware download run in el0-wifi as a reload does. The WPA security server loads later
    /// (`install`), as before; every hook falls back while its server is absent.
    #[cfg(feature = "cm5")]
    pub fn load_bus_early() -> bool {
        let ok = load_bus();
        // only the bus entry points: the full hook table arrives with the WPA server (`install`) — the AP start in
        // between must not see keying hooks with no security server behind them
        #[cfg(feature = "cm5")]
        if ok {
            unsafe { arch_aarch64::cyw43::EL0_BUS = Some((bp_write, bp_reg)) };
        }
        ok
    }

    /// Load el0-wifi (no device: the bus stays in EL1 in step 3) and route the driver's authenticator to it.
    #[cfg(feature = "cm5")] // only the CM5 AP loop (main.rs cm5_p10_probe) wires the keyer in
    /// (the bus server is up, el0-wpa is up and — on the CM5 — its group keys are installed).
    pub fn install() -> (bool, bool) {
        // S2: the WPA security server first and independently — the keying / SAE / PMKSA hooks go to it, the frame and
        // control hooks to the bus server; each hook falls back to the in-kernel path when its server is absent (D5)
        let wpa = match super::imp::load_wpa() {
            Ok(mut p) => {
                let ok = matches!(p.call(hal::wpasrvabi::CMD_INIT), Call::Done(ST_OK, ..));
                // D-c: the DRBG is seeded with fresh TRNG bytes before anything can draw from it (fail closed if not)
                let seeded = ok && seed_with(&mut p);
                arch_aarch64::_print(format_args!(" [EL0-WPA] el0-wpa loaded at {:#x} in its own address space: the WPA 4-way, SAE and the PMKSA cache run here, supervised apart from the bus server (ADR 0065 step 4g S2) init={} DRBG seeded from the kernel TRNG={}\n", p.base(), ok, seeded));
                unsafe { (*core::ptr::addr_of_mut!(WPA)).put(p) };
                ok
            }
            Err(why) => {
                arch_aarch64::_print(format_args!(" [EL0-WPA] el0-wpa FAILED to load ({}) — {}\n", why,
                    if cfg!(all(feature = "apmc", feature = "wpa3")) { "no station can key (S3d: no in-kernel fallback)" } else { "keying stays in-kernel" }));
                false
            }
        };
        // 4e-4: the bus server may already be loaded (before the first-boot bring-up)
        let bus = if unsafe { (*core::ptr::addr_of!(WIFI)).is_some() } { true } else { load_bus() };
        #[cfg(feature = "cm5")]
        unsafe {
            arch_aarch64::cyw43::EL0_KEYER = Some(arch_aarch64::cyw43::El0Keyer { start, expect, eapol, tick, abort, sae_setup, sae_rx, sae_keying, key_start_sae, sae_forget, pmksa_remove, rx_read, rx_readv, rx_vec_pop, tx_data, tx_vec_push, tx_datav, tx_ctl, wpa_wiped: take_wiped, key_install, keyx_done, group_new, bp_write, bp_reg });
        }
        #[cfg(all(feature = "cm5", feature = "wpa3"))]
        let _ = arch_aarch64::cyw43::ap_sae_el0_sync(false); // the security installed before the server loaded
        // S3b: the AP's group keys are replaced by el0-wpa's own (no station has keyed yet: the AP loop has not run)
        #[allow(unused_mut)]
        let mut keyed = wpa;
        #[cfg(feature = "cm5")]
        if wpa {
            let g = arch_aarch64::cyw43::ap_group_keys_el0();
            keyed = g;
            // S3d: the IGTK (WPA3 modes) is installed here too — the bring-up [WPA3] line predates it ("IGTK installed=false")
            #[cfg(feature = "wpa3")]
            let igtk = match arch_aarch64::cyw43::ap_security() != arch_aarch64::cyw43::SEC_WPA2 {
                true => if arch_aarch64::cyw43::wpa3_diag().6 { "IGTK installed" } else { "IGTK FAILED" },
                false => "no IGTK (WPA2)",
            };
            #[cfg(not(feature = "wpa3"))]
            let igtk = "no IGTK (WPA2)";
            arch_aarch64::_print(format_args!(" [EL0-WPA] group keys generated in el0-wpa and installed via the key-transfer page: GTK {}, {} (the kernel holds no GTK / IGTK)\n", if g { "ok" } else { "FAILED" }, igtk));
        }
        #[cfg(feature = "cm5")]
        if bus {
            bus_probe_check();
        }
        // ADR 0065 S0: every resident EL0 server loaded by now is in its own address space (also when a load failed:
        // a failed load must not hide behind the D5 fallback)
        let _ = crate::el0as::report();
        (bus, keyed)
    }

    /// ADR 0065 step 4a: el0-wifi reads the SDHCI identity registers through its Device mapping; they must equal the
    /// kernel's own reads (the grant maps the right page with the right attributes).
    #[cfg(feature = "cm5")]
    fn bus_probe_check() -> bool {
        let el1 = arch_aarch64::cyw43::sdhci_ident();
        let mut o = [0u8; PROBE_REGS.len() * 4];
        let ok = bus_srv().is_some_and(|s| matches!(s.call_io(CMD_BUS_PROBE, &[], &mut o), (Call::Done(ST_OK, ..), n) if n == o.len()));
        let el0: [u32; 6] = core::array::from_fn(|i| u32::from_le_bytes([o[i * 4], o[i * 4 + 1], o[i * 4 + 2], o[i * 4 + 3]]));
        let same = ok && el0 == el1;
        arch_aarch64::_print(format_args!(
            " [EL0-WIFI] step 4a bus probe: el0-wifi read the SDHCI page through its Device grant: caps {:#010x}/{:#010x} ver {:#06x} present {:#010x} hostctl {:#010x} clk {:#010x} — {}\n",
            el0[0], el0[1], el0[2] >> 16, el0[3], el0[4], el0[5],
            if same { "EQUAL to the kernel's reads" } else if ok { "DIFFERS from the kernel's reads" } else { "probe call failed" }
        ));
        same
    }

    /// (calls, faults, restarts, handshakes started in EL0) for the beat / health.
    #[cfg(feature = "cm5")] // only the CM5 AP loop (main.rs cm5_p10_probe) wires the keyer in
    pub fn stats() -> (u64, u64, u64, u64) {
        match bus_srv() {
            Some(s) => (s.calls, s.faults, s.restarts, unsafe { EL0_STARTS }),
            None => (0, 0, 0, 0),
        }
    }

    /// Data frames written by el0-wifi; calls lost to a fault / timeout (the kernel then terminates the write).
    pub static mut TX_EL0: u64 = 0;
    pub static mut TX_LOST: u64 = 0;
    /// Step 4c: one data frame built and written by el0-wifi with sequence `seq`. None = no server / backoff (the
    /// driver writes in-kernel); Some(Failed) after a fault, a timeout or an unknown answer, with
    /// `cyw43::EL0_TX_LOST` set so the driver terminates a write that may have been cut off.
    pub(crate) fn tx_data(seq: u8, ifidx: u8, big: bool, eth: &[u8]) -> Option<hal::sdio::TxWrite> {
        use hal::wifisrvabi::txmsg;
        let s = bus_srv()?;
        let mut inp = [0u8; txmsg::HDR + txmsg::ETH_MAX];
        let n = txmsg::encode_in(seq, ifidx, big, eth, &mut inp)?;
        let (c, _) = s.call_lean(CMD_TX_DATA, &inp[..n], &mut []);
        let w = match c {
            Call::Backoff => return None,
            Call::Done(ST_OK, r0, _) => txmsg::decode_r0(r0),
            _ => None,
        };
        match w {
            Some(w) => {
                unsafe { TX_EL0 += 1 };
                Some(w)
            }
            None => {
                unsafe { TX_LOST += 1 };
                #[cfg(feature = "cm5")]
                unsafe {
                    arch_aarch64::cyw43::EL0_TX_LOST = true;
                }
                Some(hal::sdio::TxWrite::Failed { block: eth.len() + 16 > 512 })
            }
        }
    }

    /// Step 4e: firmware / NVRAM download bytes written by el0-wifi; slices lost to a fault / timeout.
    pub static mut BP_EL0_BYTES: u64 = 0;
    pub static mut BP_LOST: u64 = 0;
    /// One slice of the download (`hal::wifisrvabi::CMD_BP_WRITE`). None = no server / backoff (the driver writes
    /// in-kernel); Some(false) = the write failed or the call faulted.
    pub(crate) fn bp_write(addr: u32, data: &[u8]) -> Option<bool> {
        use hal::wifisrvabi::{BP_WRITE_MAX, CMD_BP_WRITE};
        let s = bus_srv()?;
        if data.is_empty() || data.len() > BP_WRITE_MAX {
            return Some(false);
        }
        let mut inp = [0u8; 4 + BP_WRITE_MAX];
        inp[..4].copy_from_slice(&addr.to_le_bytes());
        inp[4..4 + data.len()].copy_from_slice(data);
        let (c, _) = s.call_lean(CMD_BP_WRITE, &inp[..4 + data.len()], &mut []);
        match c {
            Call::Backoff => None,
            Call::Done(ST_OK, 1, _) => {
                unsafe { BP_EL0_BYTES += data.len() as u64 };
                Some(true)
            }
            Call::Done(ST_OK, 4, _) => Some(false),
            _ => {
                unsafe { BP_LOST += 1 };
                Some(false)
            }
        }
    }

    /// Step 4e-2: register operations of a firmware reload run by el0-wifi; operations lost to a fault / timeout.
    pub static mut REG_EL0_OPS: u64 = 0;
    pub static mut REG_LOST: u64 = 0;
    /// One register operation of a firmware reload (`hal::wifisrvabi::CMD_BP_REG`): Some((ok, value read)); None = no
    /// server / backoff (the driver does it in-kernel). A fault reports (false, all-ones) — a failed bus read.
    /// BENCH (`wifi-inject`): the next reload register op faults the bus server instead (the R1 metal proof: a bus
    /// fault DURING a firmware reload must be recovered in EL1, never through the server that just faulted).
    #[cfg(feature = "wifi-inject")]
    static mut ARM_RELOAD_FAULT: bool = false;
    pub(crate) fn bp_reg(op: u8, fnum: u8, addr: u32, val: u32) -> Option<(bool, u32)> {
        use hal::wifisrvabi::{bp_reg_in, CMD_BP_REG};
        let s = bus_srv()?;
        #[cfg(feature = "wifi-inject")]
        if unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(ARM_RELOAD_FAULT), false) } {
            let c = s.call(CMD_SELFTEST_FAULT);
            arch_aarch64::_print(format_args!(" [WIFI-INJECT] reload-bus-fault: the bus server faulted during a firmware reload ({:?}); recover counts {:?}\n",
                c, unsafe { arch_aarch64::cyw43::BUS_RECOVER }));
            unsafe { REG_LOST += 1 };
            return Some((false, u32::MAX));
        }
        let mut out = [0u8; 8];
        let (c, k) = s.call_lean(CMD_BP_REG, &bp_reg_in(op, fnum, addr, val), &mut out);
        match c {
            Call::Backoff => None,
            Call::Done(ST_OK, _, _) if k == 8 => {
                unsafe { REG_EL0_OPS += 1 };
                Some((out[0] == 1, u32::from_le_bytes([out[4], out[5], out[6], out[7]])))
            }
            _ => {
                unsafe { REG_LOST += 1 };
                Some((false, u32::MAX))
            }
        }
    }

    /// Control requests written by el0-wifi; control writes lost to a fault / timeout.
    pub static mut CTL_EL0: u64 = 0;
    pub static mut CTL_LOST: u64 = 0;
    /// Step 4d: one control request built and written by el0-wifi. None = no server / backoff (the driver writes
    /// in-kernel); Some(false) = the write failed, or the call faulted (then `cyw43::EL0_TX_LOST` is set so the
    /// driver terminates a write that may have been cut off).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tx_ctl(seq: u8, ifidx: u8, cmd: u32, flags: u32, reqid: u16, reply_len: usize, payload: &[u8]) -> Option<bool> {
        use hal::wifisrvabi::ctlmsg;
        let s = bus_srv()?;
        let mut inp = [0u8; ctlmsg::HDR + hal::bcdc::PAYLOAD_MAX];
        let n = ctlmsg::encode_in(seq, ifidx, cmd, flags, reqid, reply_len, payload, &mut inp)?;
        let (c, _) = s.call_lean(CMD_TX_CTL, &inp[..n], &mut []);
        match c {
            Call::Backoff => None,
            Call::Done(ST_OK, 1, _) => {
                unsafe { CTL_EL0 += 1 };
                Some(true)
            }
            Call::Done(ST_OK, 4, _) => {
                unsafe { CTL_EL0 += 1 };
                Some(false)
            }
            _ => {
                unsafe { CTL_LOST += 1 };
                #[cfg(feature = "cm5")]
                unsafe {
                    arch_aarch64::cyw43::EL0_TX_LOST = true;
                }
                Some(false)
            }
        }
    }

    /// `/api/health` wifi_driver.bus: (state, restarts, faults, ticks of the last fault or 0). State: "absent" = the
    /// server is not loaded (the in-kernel driver serves — D5), "handed_to_wifiheal" = Wi-Fi was degraded after a
    /// failed recovery, "backoff" = restarting after a fault, else "running". Only counters, nothing derived.
    /// ADR 0067 E1b: the bus server's counters (None = absent / backoff / an undecodable reply).
    pub fn bus_stats() -> Option<hal::sdio::BusStats> {
        let s = bus_srv()?;
        let mut o = [0u8; hal::sdio::BusStats::LEN];
        match s.call_io(hal::wifisrvabi::CMD_BUS_STATS, &[], &mut o) {
            (Call::Done(ST_OK, ..), n) if n == o.len() => hal::sdio::BusStats::decode(&o),
            _ => None,
        }
    }

    pub fn bus_health() -> (&'static str, u64, u64, u64) {
        let Some(s) = bus_srv() else { return ("absent", 0, 0, 0) };
        let st = if crate::wifiheal::status().0.starts_with("degraded") {
            "handed_to_wifiheal"
        } else if s.backoff_left_ms() > 0 {
            "backoff"
        } else {
            "running"
        };
        (st, s.restarts, s.faults, s.last_fault_ticks)
    }

    /// S3c: ask the bus server to install key-transfer slot `slot` (it must hold the key of `ea` / `index`) as a
    /// WLC_SET_KEY request with this SDPCM seq / request id. No key byte passes through here. Some(1) = written.
    pub(crate) fn key_install(seq: u8, ifidx: u8, reqid: u16, slot: u8, ea: &[u8; 6], index: u32) -> Option<u32> {
        let s = bus_srv()?;
        let inp = hal::wpasrvabi::keyx::encode_install(seq, ifidx, reqid, slot, ea, index);
        match s.call_lean(hal::wpasrvabi::CMD_KEY_INSTALL, &inp, &mut []).0 {
            Call::Done(ST_OK, r, _) => Some(r),
            _ => None,
        }
    }
    /// S3b: new group keys in el0-wpa — from its DRBG (D-c: the 32-byte entropy region of IN is reserved, zeros);
    /// their install records land in the key-transfer page. `igtk` = an IGTK too (PMF).
    /// `again`: the ones made last, only their install records once more.
    pub(crate) fn group_new(igtk: bool, again: bool) -> bool {
        let mut inp = [0u8; 33];
        inp[32] = igtk as u8 | (again as u8) << 1;
        let r = matches!(wpa_call(hal::wpasrvabi::CMD_GROUP_NEW, &inp, &mut [], None), Some((Call::Done(ST_OK, 1, _), _)));
        hal::wpaauth::wipe(&mut inp);
        r
    }
    /// S3c: zero the key-transfer page after an install (the kernel writes zeros; it never reads it).
    pub(crate) fn keyx_done() {
        super::imp::keyx_zero();
    }

    /// (station faults contained, stations poisoned) — the `[WIFI-SPLIT]` line.
    pub fn containment() -> (u64, u64) {
        unsafe { (CONTAINED, POISONED) }
    }

    /// ADR 0065 S4 bench fault injection (feature `wifi-inject`; the request comes from `/api/bench/wifi-inject`).
    /// Returns what was done, for the log and the API reply.
    #[cfg(feature = "wifi-inject")]
    pub fn inject(kind: &str, sta: Option<[u8; 6]>) -> Result<&'static str, &'static str> {
        let r = match kind {
            // 1: the bus server's next CMD53 read stalls (an injected CMD53 timeout) — its budget faults it
            "cmd53-stall" => match bus_srv().map(|s| s.call_lean(CMD_INJECT_CMD53_STALL, &[], &mut []).0) {
                Some(Call::Done(ST_OK, ..)) => "armed: the bus server's next CMD53 read stalls",
                _ => return Err("bus server unavailable"),
            },
            // the server writes a register of its controller itself ("bus-write"), or asks for a DMA address ("bus-dma"): both end it
            "bus-write" | "bus-dma" => {
                let mut i = [0u8; 24];
                let (k, place) = if kind == "bus-write" { (1u64, 0x08u64) } else { (0, 0x58 | 4 << 16) };
                for (to, v) in i.chunks_mut(8).zip([k, place, 0]) {
                    to.copy_from_slice(&v.to_le_bytes());
                }
                match bus_srv().map(|s| s.call_lean(CMD_SELFTEST_DEV, &i, &mut []).0) {
                    Some(Call::Fault) => "refused: the bus server ended (restart pending)",
                    Some(Call::Done(..)) => return Err("NOT refused"),
                    _ => return Err("bus server unavailable"),
                }
            }
            "bus-fault" => match bus_srv().map(|s| s.call_lean(CMD_SELFTEST_FAULT, &[], &mut []).0) {
                Some(Call::Fault) => "the bus server faulted (restart pending)",
                _ => return Err("bus server unavailable"),
            },
            // 4: el0-wpa faults on this station's next EAPOL-Key (its M2) — contained to that station
            "wpa-station-m2" => {
                let s = sta.ok_or("sta required")?;
                let mut inp = [0u8; 10];
                inp[..6].copy_from_slice(&s);
                inp[6..].copy_from_slice(&CMD_KEY_EAPOL.to_le_bytes());
                match wpa_call(hal::wpasrvabi::CMD_SELFTEST_ARM_FAULT, &inp, &mut [], None) {
                    Some((Call::Done(ST_OK, ..), _)) => "armed: el0-wpa faults on this station's next M2",
                    _ => return Err("security server unavailable"),
                }
            }
            // 5: a fault outside any station call — not containable: full wipe
            "wpa-fault" => match wpa_call(hal::wpasrvabi::CMD_SELFTEST_FAULT, &[], &mut [], None) {
                Some((Call::Fault, _)) => "el0-wpa faulted outside a station call: full wipe",
                _ => return Err("security server unavailable"),
            },
            // R1: the bus server faults on the next register op of a firmware reload (arm, then cause a reload)
            "reload-bus-fault" => {
                unsafe { ARM_RELOAD_FAULT = true };
                "armed: the bus server faults on the next register op of a firmware reload"
            }
            // R7: the next authorize ioctl is reported never sent -> the authorize iovar must take over
            "drop-authorize" => {
                unsafe { arch_aarch64::cyw43::INJECT_DROP_AUTHORIZE = true };
                "armed: the next station authorize ioctl is reported never sent"
            }
            // the next "is it an access point?" has a read that ends early before its reply: the wait has to go on
            "early-read" => {
                unsafe { arch_aarch64::cyw43::INJECT_EARLY = true };
                "armed: the next access-point question has a read that ends early"
            }
            "auth-stats" => {
                let (t, a, st) = unsafe { arch_aarch64::cyw43::AUTH_IOVAR };
                let (rt, ra) = unsafe { arch_aarch64::cyw43::AUTH_RESEND };
                arch_aarch64::_print(format_args!(" [WIFI-INJECT] authorize: ioctl re-sent={} authorized={} | iovar fallback tried={} authorized={} last status={}\n", rt, ra, t, a, st));
                if rt > 0 && rt == ra && t == 0 { "authorize: the never-sent ioctl was re-sent and authorized (iovar not needed)" } else if rt == 0 { "authorize: no re-send happened" } else { "authorize: a re-send or the iovar FAILED" }
            }
            // H7: one bit of el0-wpa's saved state flipped, then a restart: its next call must refuse the state
            // (ST_STATE_BAD), the kernel full-wipes (never reuses it), every station re-keys, journaled kind probe / rung wipe
            "wpa-state-corrupt" => {
                let s = srv().ok_or("security server unavailable")?;
                if !s.corrupt_state() {
                    return Err("el0-wpa has saved no state yet");
                }
                s.restart_now();
                "flipped one bit of el0-wpa's saved state and restarted it: the next call must refuse it and wipe"
            }
            // customer claim "security isolation": the bus server tries to read el0-wpa's image and its state pages (the
            // PMKSA cache, SAE state, PMKs, group keys) — each must FAULT; the key-transfer page is readable (RO, by
            // design) and must hold nothing between installs
            "bus-read-wpa" => {
                #[cfg(feature = "cm5")]
                let base = hal::wpasrvabi::BASE_CM5;
                #[cfg(not(feature = "cm5"))]
                let base = hal::wpasrvabi::BASE_QEMU;
                let probe = |va: usize| -> &'static str {
                    let Some(s) = bus_srv() else { return "no bus server" };
                    // a previous probe's fault leaves a short backoff: wait it out (bench path)
                    let ms = |t: u64| t / (crate::clock::freq() / 1000).max(1);
                    let until = ms(crate::clock::ticks()) + s.backoff_left_ms().min(500) + 1;
                    while ms(crate::clock::ticks()) < until {}
                    let mut o = [0u8; 8];
                    match s.call_io(CMD_INJECT_READ_VA, &(va as u64).to_le_bytes(), &mut o) {
                        (Call::Fault, _) => "FAULT (not mapped)",
                        (Call::Done(ST_OK, ..), 8) if o == [0; 8] => "readable, zero",
                        (Call::Done(ST_OK, ..), 8) => "READABLE WITH DATA",
                        _ => "refused",
                    }
                };
                let (img, st) = (probe(base), probe(base + hal::wpasrvabi::STATE_OFF));
                let kx = probe(super::imp::BASE + KEYX_OFF);
                let wpa = srv().map_or((0, 0), |s| (s.restarts, s.faults));
                arch_aarch64::_print(format_args!(" [WIFI-ISOLATION] bus server reading el0-wpa: image {:#x} -> {}, state pages {:#x} -> {}, key-transfer page -> {} | el0-wpa restarts={} faults={}\n",
                    base, img, base + hal::wpasrvabi::STATE_OFF, st, kx, wpa.0, wpa.1));
                if img.starts_with("FAULT") && st.starts_with("FAULT") && kx == "readable, zero" {
                    "bus server: el0-wpa image + state pages FAULT, key-transfer page empty"
                } else {
                    "ISOLATION PROBE FAILED (see [WIFI-ISOLATION])"
                }
            }
            _ => return Err("unknown kind (cmd53-stall | bus-fault | wpa-station-m2 | wpa-fault | wpa-state-corrupt | bus-read-wpa | reload-bus-fault | drop-authorize | auth-stats)"),
        };
        arch_aarch64::_print(format_args!(" [WIFI-INJECT] {}: {}\n", kind, r));
        Ok(r)
    }

    /// D1 (abandoned endpoint): the functional probe of el0-wpa — the PMKSA count must come back as a plausible
    /// number. Through `wpa_call`, so a saved state that fails its check still takes the H7 path (wipe), and a fault
    /// takes the containment path. None = not asked (absent / backoff) or it faulted; Some(false) = a wrong answer
    /// without a fault -> journaled (kind probe) and the server reset (its state pages kept). `tamper`: self-test only.
    pub fn probe(tamper: bool) -> Option<bool> {
        let s = srv()?;
        if s.backoff_left_ms() > 0 {
            return None;
        }
        let good = match wpa_call(hal::wpasrvabi::CMD_PMKSA_COUNT, &[], &mut [], None)? {
            (Call::Done(ST_OK, n, _), _) => n <= 4096,
            (Call::Done(..), _) => false,
            _ => return None,
        };
        if good && !tamper {
            return Some(true);
        }
        let _ = crate::superv::server_probe_failed("el0-wpa");
        srv()?.probe_reset(!tamper);
        Some(false)
    }

    /// [P-probe-wpa] (QEMU): the probe answers; a simulated wrong answer is journaled kind probe and el0-wpa reset (a
    /// restart: no wipe, the PMKSA cache kept); the next probe answers; the entry closes Recovered.
    #[cfg(all(feature = "wpa3", not(feature = "cm5")))]
    pub(crate) fn probe_selftest() -> bool {
        let wait = || {
            let ms = |t: u64| t / (crate::clock::freq() / 1000).max(1);
            let t0 = ms(crate::clock::ticks());
            while ms(crate::clock::ticks()) < t0 + super::imp::BACKOFF_MS * 4 + 5 {}
        };
        let count = || match wpa_call(hal::wpasrvabi::CMD_PMKSA_COUNT, &[], &mut [], None) {
            Some((Call::Done(ST_OK, n, _), _)) => Some(n),
            _ => None,
        };
        let saved = crate::superv::swap(hal::superv::Journal::new());
        let (r0, w0) = srv().map_or((0, 0), |s| (s.restarts, s.wipes));
        let c0 = count();
        let good = probe(false) == Some(true);
        let wrong = probe(true) == Some(false);
        let reset = srv().is_some_and(|s| s.restarts == r0 + 1 && s.wipes == w0);
        wait();
        let again = probe(false) == Some(true) && count() == c0;
        let c = hal::superv::component_id("el0-wpa");
        let journaled = crate::superv::journal().newest_first().any(|e| e.component == c && e.kind == hal::superv::Kind::Probe && e.outcome == hal::superv::Outcome::Recovered);
        let _ = crate::superv::swap(saved);
        let pass = good && wrong && reset && again && journaled;
        arch_aarch64::_print(format_args!(
            " [P-probe-wpa] {} — D1 abandoned endpoint, the functional probe of el0-wpa: the PMKSA count answers={} a wrong answer (no fault) is caught={} reset as a restart, no wipe={} the next probe answers, the cache kept={} journaled kind probe, closed Recovered={}\n",
            if pass { "PASS" } else { "FAIL" }, good, wrong, reset, again, journaled
        ));
        pass
    }

    /// (state, restarts, faults, full wipes, ticks of the last fault or 0, PMKSA entries).
    pub type WpaHealth = (&'static str, u64, u64, u64, u64, Option<u32>);
    /// `/api/health` wifi_driver.security (S2): (state, restarts, faults, full wipes, ticks of the last fault or 0,
    /// PMKSA cache entries or None when it could not be read). State: "absent" = not loaded (keying in-kernel, D5),
    /// "backoff" = restarting after a fault, else "running". Only counters.
    pub fn wpa_health() -> Option<WpaHealth> {
        let Some(s) = srv() else { return Some(("absent", 0, 0, 0, 0, None)) };
        let st = if s.backoff_left_ms() > 0 { "backoff" } else { "running" };
        let (r, f, w, t) = (s.restarts, s.faults, s.wipes, s.last_fault_ticks);
        let n = match wpa_call(hal::wpasrvabi::CMD_PMKSA_COUNT, &[], &mut [], None) {
            Some((Call::Done(ST_OK, n, _), _)) => Some(n),
            _ => None,
        };
        Some((st, r, f, w, t, n))
    }

    /// (frame reads served by el0-wifi, replies the kernel refused).
    #[cfg(feature = "cm5")]
    pub fn rx_stats() -> (u64, u64, u64, u64, u64, u64) {
        unsafe { (RX_EL0, RX_REFUSED, TX_EL0, TX_LOST, CTL_EL0, CTL_LOST) }
    }

    /// `[P-el0srv-keyer]` (QEMU): a full 4-way through el0-wifi against a simulated station.
    // ---- H6f: el0-wpa in the fault-injection campaign (feature `swifi`, QEMU only) ----
    /// Load a WPA security server for the campaign (the product one is only wired on the CM5).
    #[cfg(feature = "swifi")]
    pub fn swifi_setup() -> bool {
        match super::imp::load_wpa() {
            Ok(mut s) => {
                let ok = matches!(s.call(hal::wpasrvabi::CMD_INIT), Call::Done(ST_OK, ..));
                unsafe { (*core::ptr::addr_of_mut!(WPA)).put(s) };
                ok
            }
            Err(_) => false,
        }
    }
    #[cfg(feature = "swifi")]
    pub fn swifi_teardown() {
        swifi_restore();
        unsafe { (*core::ptr::addr_of_mut!(WPA)).clear() };
    }
    #[cfg(feature = "swifi")]
    pub fn swifi_stats() -> (u64, u64) {
        srv().map_or((0, 0), |s| (s.faults, s.restarts))
    }
    #[cfg(feature = "swifi")]
    pub fn swifi_flip(r: u64) -> Option<u8> {
        srv().and_then(|s| s.swifi_flip(r))
    }
    /// A raw call with any command id and input, past the keyer's containment logic.
    #[cfg(feature = "swifi")]
    pub fn swifi_raw(cmd: u32, input: &[u8]) {
        if let Some(s) = srv() {
            let _ = s.call_io(cmd, input, &mut [0u8; 64]);
        }
    }
    /// A clean, empty server and no containment state left from the injection.
    #[cfg(feature = "swifi")]
    pub fn swifi_restore() {
        if let Some(s) = srv() {
            s.swifi_restore();
        }
        super::imp::keyx_zero();
        unsafe {
            WIPED = false;
            PENDING = None;
            FAULT_STA = None;
            CONSEC = 0;
        }
    }
    /// Known exchange `k` reduced to a digest; None = the server faulted during it. 0: a whole WPA2 4-way against a
    /// simulated station (M1, a verified M2 -> M3, a verified M4 -> keyed; the frames, and the key in the transfer
    /// slot, are part of the digest — the ANonce and GTK are the kernel's, so nothing in it is random). 1: an M2 with
    /// a wrong MIC (must not produce M3), then abort. 2: the PMKSA count and the persistent-state counter. 3: a
    /// handshake started and aborted (the station must be gone). Every exchange leaves the server without the station.
    #[cfg(feature = "swifi")]
    pub fn swifi_known(k: usize) -> Option<u64> {
        use hal::wpakeyer::{FRAME_MAX, KeyData};
        let f0 = swifi_stats().0;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |b: &[u8]| {
            for x in b {
                h = (h ^ *x as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
            h = (h ^ 0xff).wrapping_mul(0x0000_0100_0000_01b3);
        };
        let sta = [2, 0x5a, 0, 0, 0, 9];
        let aa = [2, 0xaa, 0, 0, 0, 1];
        let mut rsne = [0u8; 40];
        rsne[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let st = Start { sta, aa, pmk: [0x11; 32], akm8: false, pmkid: None, anonce: [0x22; 32],
            kd: KeyData { rsne, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let snonce = [0x55u8; 32];
        let ptk = hal::wpaauth::ptk(false, &st.pmk, &aa, &sta, &st.anonce, &snonce);
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let frame = |replay: u64, secure: bool, good: bool| {
            let mut f = [0u8; 99];
            f[0] = 2;
            f[1] = 3;
            f[2..4].copy_from_slice(&95u16.to_be_bytes());
            f[4] = 2;
            f[5..7].copy_from_slice(&((if secure { 0x0300u16 } else { 0x0100 }) | 0x000a).to_be_bytes());
            f[9..17].copy_from_slice(&replay.to_be_bytes());
            if !secure {
                f[17..49].copy_from_slice(&snonce);
            }
            let mut mic = hal::wpaauth::mic(&kck, &f, false);
            if !good {
                mic[0] ^= 0x80;
            }
            f[81..97].copy_from_slice(&mic);
            f
        };
        let mut fr = [0u8; FRAME_MAX];
        let mut out = |o: Option<Out>, fr: &[u8], mix: &mut dyn FnMut(&[u8])| match o {
            None => mix(&[0]),
            Some(Out::None) => mix(&[1]),
            Some(Out::Send(n)) => {
                mix(&[2]);
                mix(&fr[..n.min(fr.len())]);
            }
            Some(Out::Keyed { done, tk }) => {
                mix(&[3, done.auth.m4_mic_ok as u8]);
                mix(&tk);
            }
            Some(Out::Failed(_)) => mix(&[4]),
        };
        let exp = |mix: &mut dyn FnMut(&[u8])| match expect(&sta) {
            None => mix(&[9]),
            Some(None) => mix(&[8]),
            Some(Some((sec, n))) => mix(&[7, sec as u8, n as u8]),
        };
        match k {
            0 => {
                let o = start(&st, 0, &mut fr);
                out(o, &fr, &mut mix);
                exp(&mut mix);
                let o = eapol(&sta, &frame(1, false, true), 10, &mut fr);
                out(o, &fr, &mut mix);
                exp(&mut mix);
                let o = eapol(&sta, &frame(2, true, true), 20, &mut fr);
                out(o, &fr, &mut mix);
                if let Some(r) = super::imp::keyx_test_read(hal::wpasrvabi::keyx::SLOT_TK) {
                    mix(&r.ea);
                    mix(&r.key[..16]);
                    mix(&[(r.key[..16] == ptk[32..48]) as u8]);
                }
                super::imp::keyx_zero();
                exp(&mut mix);
            }
            1 => {
                let o = start(&st, 0, &mut fr);
                out(o, &fr, &mut mix);
                let o = eapol(&sta, &frame(1, false, false), 10, &mut fr);
                out(o, &fr, &mut mix);
                exp(&mut mix);
                let _ = wpa_call(CMD_KEY_ABORT, &sta, &mut [], Some(sta));
                exp(&mut mix);
            }
            2 => {
                for cmd in [hal::wpasrvabi::CMD_PMKSA_COUNT, hal::wpasrvabi::CMD_STATE_READ] {
                    match wpa_call(cmd, &[], &mut [], None) {
                        Some((Call::Done(stt, r0, _), _)) => mix(&[stt as u8, r0 as u8]),
                        _ => mix(&[0xee]),
                    }
                }
            }
            _ => {
                let o = start(&st, 0, &mut fr);
                out(o, &fr, &mut mix);
                let _ = wpa_call(CMD_KEY_ABORT, &sta, &mut [], Some(sta));
                exp(&mut mix);
            }
        }
        (swifi_stats().0 == f0).then_some(h)
    }

    pub fn selftest() -> bool {
        use hal::wpakeyer::{FRAME_MAX, KeyData};
        let mut s = match super::imp::load_wpa() {
            Ok(s) => s,
            Err(_) => return false,
        };
        let _ = s.call(hal::wpasrvabi::CMD_INIT);
        unsafe { (*core::ptr::addr_of_mut!(WPA)).put(s) };
        let sta = [2, 0x5a, 0, 0, 0, 9];
        let aa = [2, 0xaa, 0, 0, 0, 1];
        let mut rsne = [0u8; 40];
        rsne[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let st = Start { sta, aa, pmk: [0x11; 32], akm8: false, pmkid: None, anonce: [0x22; 32],
            kd: KeyData { rsne, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let mut fr = [0u8; FRAME_MAX];
        let m1 = matches!(start(&st, 0, &mut fr), Some(Out::Send(_))) && expect(&sta) == Some(Some((false, 1)));
        let clean1 = srv().is_some_and(|s| s.io_clean());
        // the station: PTK from our ANonce + its SNonce, M2 / M4 signed with the KCK
        let snonce = [0x55u8; 32];
        let ptk = hal::wpaauth::ptk(false, &st.pmk, &aa, &sta, &st.anonce, &snonce);
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let frame = |replay: u64, secure: bool| {
            let mut f = [0u8; 99];
            f[0] = 2;
            f[1] = 3;
            f[2..4].copy_from_slice(&95u16.to_be_bytes());
            f[4] = 2;
            f[5..7].copy_from_slice(&((if secure { 0x0300u16 } else { 0x0100 }) | 0x000a).to_be_bytes());
            f[9..17].copy_from_slice(&replay.to_be_bytes());
            if !secure {
                f[17..49].copy_from_slice(&snonce);
            }
            let mic = hal::wpaauth::mic(&kck, &f, false);
            f[81..97].copy_from_slice(&mic);
            f
        };
        let m3 = matches!(eapol(&sta, &frame(1, false), 10, &mut fr), Some(Out::Send(_))) && expect(&sta) == Some(Some((true, 2)));
        let keyed = match eapol(&sta, &frame(2, true), 20, &mut fr) {
            // S3c: the kernel's copy carries a ZERO TK; the key waits in key-transfer slot 0 for the bus server
            Some(Out::Keyed { done, tk }) => {
                let rec = super::imp::keyx_test_read(hal::wpasrvabi::keyx::SLOT_TK);
                let ok = tk == [0u8; 16] && done.auth.m4_mic_ok && rec.is_some_and(|r| r.ea == sta && r.index == 0 && r.key[..16] == ptk[32..48]);
                super::imp::keyx_zero();
                ok
            }
            _ => false,
        };
        let clean2 = srv().is_some_and(|s| s.io_clean());
        let gone = expect(&sta) == Some(None);
        // S2: a fault in a call about NO single station is not containable: a full wipe (the station re-associates);
        // the server is back after the backoff, empty
        let _ = start(&st, 30, &mut fr);
        // during the backoff a call about no station is refused; a call about a station (S4) waits the short backoff
        // out and is answered by the new, wiped incarnation — which has forgotten the station
        let faulted = matches!(wpa_call(CMD_SELFTEST_FAULT, &[], &mut [], None), Some((Call::Fault, _)))
            && matches!(wpa_call(hal::wpasrvabi::CMD_PMKSA_COUNT, &[], &mut [], None), Some((Call::Backoff, _)));
        let forgotten = expect(&sta) == Some(None);
        unsafe { (*core::ptr::addr_of_mut!(WPA)).clear() };
        let pass = m1 && clean1 && m3 && keyed && clean2 && gone && faulted && forgotten;
        arch_aarch64::_print(format_args!(
            " [P-el0srv-keyer] {} — ADR 0065 step 3b / 4g S2: the WPA 4-way in el0-wpa against a simulated station: M1 sent, M2 expected={} no key on the shared page after a call={} a verified M2 -> M3, M4 expected={} a verified M4 -> keyed: the kernel's copy has a zero TK, the station's TK is in key-transfer slot 0={} and no key left on the page={} the handshake ended={} a fault outside any station call -> full wipe, a non-station call refused during the backoff={} a station call waits it out and the new incarnation has forgotten the station={}\n",
            if pass { "PASS" } else { "FAIL" }, m1, clean1, m3, keyed, clean2, gone, faulted, forgotten
        ));
        pass
    }
}

/// `[P-el0srv-sae]` (QEMU): a WPA3 station does SAE + the 4-way against el0-wifi; the SAE PMK never enters the kernel.
#[cfg(all(feature = "mctls", feature = "wpa3"))]
pub fn sae_selftest() -> bool {
    use hal::rsnassoc::{AssocRsn, Keying, PMKIDS};
    use hal::wpakeyer::{KeyData, Out, Start, FRAME_MAX};
    use keyer::*;
    let mut s = match imp::load_wpa() {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = s.call(hal::wpasrvabi::CMD_INIT);
    // D-c (operator 2026-11-16): a fresh el0-wpa has an unseeded DRBG and must refuse to generate (fail closed) —
    // asked directly, bypassing the kernel's seed-and-retry; then seeding it makes the same call succeed
    let unseeded_refuses = matches!(s.call_io(hal::wpasrvabi::CMD_GROUP_NEW, &[0u8; 33], &mut []).0, Call::Done(st, ..) if st == hal::wpasrvabi::ST_NEED_SEED);
    unsafe { (*core::ptr::addr_of_mut!(WPA)).put(s) };
    let seeded_works = keyer::group_new(false, false);
    imp::keyx_zero();
    if !(unseeded_refuses && seeded_works) {
        arch_aarch64::_print(format_args!(" [P-el0srv-sae] D-c detail: unseeded refuses={} after the kernel seeds it works={}\n", unseeded_refuses, seeded_works));
    }
    // a cloud build on a hypervisor without random numbers (QEMU): refusing is right, and nothing below can be tried
    #[cfg(all(feature = "cloud", not(feature = "cm5")))]
    if unseeded_refuses && !seeded_works && arch_aarch64::vm_word_strict().is_none() {
        arch_aarch64::_print(format_args!(" [P-el0srv-sae] SKIP no random source on this machine: el0-wpa makes no keys, as it must ([P-el0wpa-contain], [P-el0wpa-k1] and [P-relogin] need keys too)\n"));
        let _ = keyer::state_selftest();
        let _ = keyer::probe_selftest();
        unsafe { (*core::ptr::addr_of_mut!(WPA)).clear() };
        return true;
    }
    let ap = [2, 0xaa, 0, 0, 0, 1];
    let sta = [2, 0x5a, 0, 0, 0, 9];
    let pw = b"correct horse battery";
    let setup = test::sae_setup(1, true, b"hq-test", pw);
    // the station (hunting-and-pecking; AP and station hold the same password)
    let mut st = match sae::Sae::new(pw, &sta, &ap, &[0x31; 32], &[0x32; 32]) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let mut commit = [0u8; 104];
    commit[0..2].copy_from_slice(&3u16.to_le_bytes());
    commit[2..4].copy_from_slice(&1u16.to_le_bytes());
    commit[6..8].copy_from_slice(&19u16.to_le_bytes());
    commit[8..40].copy_from_slice(&st.own_scalar);
    commit[40..104].copy_from_slice(&st.own_element);
    let r1 = test::sae_rx(&ap, &sta, 10, &commit);
    let committed = r1.as_ref().is_some_and(|r| r.ev == 2 && r.n >= 1 && r.lens[0] == 104);
    let mut ok_peer = false;
    if let Some(r) = r1.as_ref() {
        let mut sc = [0u8; 32];
        let mut el = [0u8; 64];
        sc.copy_from_slice(&r.frames[0][8..40]);
        el.copy_from_slice(&r.frames[0][40..104]);
        ok_peer = st.process_commit(&sc, &el).is_ok();
    }
    let (ssc, scf) = st.confirm();
    let mut conf = [0u8; 40];
    conf[0..2].copy_from_slice(&3u16.to_le_bytes());
    conf[2..4].copy_from_slice(&2u16.to_le_bytes());
    conf[6..8].copy_from_slice(&ssc.to_le_bytes());
    conf[8..40].copy_from_slice(&scf);
    let r2 = test::sae_rx(&ap, &sta, 20, &conf);
    let accepted = r2.as_ref().is_some_and(|r| {
        let mut c = [0u8; 32];
        c.copy_from_slice(&r.frames[0][8..40]);
        r.ev == 3 && r.pmkid == st.pmkid && st.check_confirm(u16::from_le_bytes([r.frames[0][6], r.frames[0][7]]), &c).is_ok()
    });
    let clean1 = srv_clean();
    // the keying decision runs in el0-wifi: AKM 8, no PMKID, a fresh SAE -> SaeFresh
    let rsn8 = AssocRsn { akm: 0x000f_ac08, n_akm: 1, n_pmkid: 0, pmkid: [[0; 16]; PMKIDS] };
    let fresh = test::sae_keying(&sta, 30, hal::rsnassoc::OFFER_SAE | hal::rsnassoc::OFFER_PSK, Some(&rsn8)).is_some_and(|(k, f, _)| k == Keying::SaeFresh && f);
    // the 4-way keyed from the server's own PMK: the kernel's Start carries none
    let mut rsne = [0u8; 40];
    rsne[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
    let start0 = Start { sta, aa: ap, pmk: [0; 32], akm8: true, pmkid: None, anonce: [0x22; 32],
        kd: KeyData { rsne, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
    let mut fr = [0u8; FRAME_MAX];
    let m1 = matches!(test::key_start_sae(&start0, 40, 1, &[0; 16], &mut fr), Some(Out::Send(_)));
    let snonce = [0x55u8; 32];
    let ptk = hal::wpaauth::ptk(true, &st.pmk, &ap, &sta, &start0.anonce, &snonce);
    let mut kck = [0u8; 16];
    kck.copy_from_slice(&ptk[..16]);
    let frame = |replay: u64, secure: bool| {
        let mut f = [0u8; 99];
        f[0] = 2;
        f[1] = 3;
        f[2..4].copy_from_slice(&95u16.to_be_bytes());
        f[4] = 2;
        f[5..7].copy_from_slice(&((if secure { 0x0300u16 } else { 0x0100 }) | 0x0008).to_be_bytes());
        f[9..17].copy_from_slice(&replay.to_be_bytes());
        if !secure {
            f[17..49].copy_from_slice(&snonce);
        }
        let mic = hal::wpaauth::mic(&kck, &f, true);
        f[81..97].copy_from_slice(&mic);
        f
    };
    let m3 = matches!(test::eapol(&sta, &frame(1, false), 50, &mut fr), Some(Out::Send(_)));
    // S3c: a zero TK in the kernel's copy; the station's SAE-derived TK in key-transfer slot 0
    let keyed = matches!(test::eapol(&sta, &frame(2, true), 60, &mut fr), Some(Out::Keyed { tk, .. }) if tk == [0u8; 16])
        && imp::keyx_test_read(hal::wpasrvabi::keyx::SLOT_TK).is_some_and(|r| r.ea == sta && r.key[..16] == ptk[32..48]);
    k1_needle(0, &st.pmk[..16]); // S3d K1: the SAE PMK and the station's TK must exist nowhere in kernel memory
    k1_needle(1, &ptk[32..48]);
    imp::keyx_zero();
    let clean2 = srv_clean();
    // the station leaves 5 s after Accepted (past the leave-predates-SAE window): the driver's forget (op 0) frees its
    // SAE state, while the PMKSA stays cached
    let fwd = test::sae_forget(&sta, 5_000, 0);
    // a later reconnect with PMKSA caching: its PMKID names the cached PMKSA -> SaeCached (a still-fresh SAE would
    // take precedence: decide prefers SaeFresh, so this is checked after the forget)
    let mut rsnc = rsn8;
    rsnc.n_pmkid = 1;
    rsnc.pmkid[0] = st.pmkid;
    let kc = test::sae_keying(&sta, 5_000, hal::rsnassoc::OFFER_SAE, Some(&rsnc));
    let cached = fwd == Some(true) && kc.is_some_and(|(k, _, _)| k == Keying::SaeCached(0));
    // no PMKID and no SAE state -> refused (the station must redo SAE)
    let kn = test::sae_keying(&sta, 5_000, hal::rsnassoc::OFFER_SAE, Some(&rsn8));
    let nosae = kn.is_some_and(|(k, _, _)| k == Keying::SaeNoSae);
    // S3a: a WPA2-PSK station keyed from el0-wpa's OWN PMK (source 3; derived from the passphrase at setup) — the
    // kernel passes a zero PMK; M2 verifies, and M3 comes back, only if the server derived the right one
    let psk_own = {
        let sta2 = [2, 0x5c, 0, 0, 0, 0x0c];
        let pmk = hal::wpa::wpa_pmk(pw, b"hq-test");
        let mut rsne2 = [0u8; 40];
        rsne2[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let st2 = Start { sta: sta2, aa: ap, pmk: [0; 32], akm8: false, pmkid: None, anonce: [0x44; 32],
            kd: KeyData { rsne: rsne2, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let mut fr = [0u8; FRAME_MAX];
        let m1 = matches!(test::key_start_sae(&st2, 6_000, 3, &[0; 16], &mut fr), Some(Out::Send(_)));
        let sn = [0x66u8; 32];
        let ptk = hal::wpaauth::ptk(false, &pmk, &ap, &sta2, &st2.anonce, &sn);
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let mut f = [0u8; 99];
        f[0] = 2;
        f[1] = 3;
        f[2..4].copy_from_slice(&95u16.to_be_bytes());
        f[4] = 2;
        f[5..7].copy_from_slice(&(0x0100u16 | 0x000a).to_be_bytes());
        f[9..17].copy_from_slice(&1u64.to_be_bytes());
        f[17..49].copy_from_slice(&sn);
        let mic = hal::wpaauth::mic(&kck, &f, false);
        f[81..97].copy_from_slice(&mic);
        let m3 = matches!(test::eapol(&sta2, &f, 6_010, &mut fr), Some(Out::Send(_)));
        k1_needle(2, &pmk[..16]); // K1: the WPA2-PSK PMK (el0-wpa derived it from the passphrase)
        m1 && m3
    };
    if !psk_own {
        arch_aarch64::_print(format_args!(" [P-el0srv-sae] S3a: the WPA2-PSK 4-way from el0-wpa's own PMK FAILED\n"));
    }
    // S3b: el0-wpa's own group keys — generated from the entropy, written to key-transfer slots 1-3, and the GTK a
    // station unwraps from M3 is el0-wpa's (the kernel's start record carried a different, dummy GTK)
    let group_own = {
        use hal::wpasrvabi::keyx;
        let made = keyer::group_new(true, false);
        // S3d: the keys are pool outputs — never the kernel's entropy bytes themselves
        let key16 = |r: &hal::wpasrvabi::keyx::Rec| {
            let mut k = [0u8; 16];
            k.copy_from_slice(&r.key[..16]);
            k
        };
        let gr = imp::keyx_test_read(keyx::SLOT_GTK);
        let gkey = gr.as_ref().map_or([0; 16], key16);
        let ir = imp::keyx_test_read(keyx::SLOT_IGTK);
        let ikey = ir.as_ref().map_or([0; 16], key16);
        let not_ent = |k: &[u8; 16]| *k != [0; 16]; // D-c: DRBG outputs (no kernel entropy crosses any more)
        let g = gr.is_some_and(|r| r.index == 1 && r.flags == hal::bcdc::WSEC_PRIMARY_KEY) && not_ent(&gkey);
        let i = ir.is_some_and(|r| r.index == 4 && r.algo == hal::bcdc::CRYPTO_ALGO_BIP) && not_ent(&ikey) && ikey != gkey
            && imp::keyx_test_read(keyx::SLOT_IGTK_CCM).is_some_and(|r| r.algo == hal::bcdc::CRYPTO_ALGO_AES_CCM && key16(&r) == ikey);
        imp::keyx_zero();
        k1_needle(3, &gkey); // K1: el0-wpa's GTK and IGTK
        k1_needle(4, &ikey);
        // a WPA2 station's 4-way: M3's key data, unwrapped with its KEK, carries the GTK 0x5a.., not the kernel's 0x33..
        let sta3 = [2, 0x5d, 0, 0, 0, 0x0d];
        let pmk = hal::wpa::wpa_pmk(pw, b"hq-test");
        let mut rsne3 = [0u8; 40];
        rsne3[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let st3 = Start { sta: sta3, aa: ap, pmk: [0; 32], akm8: false, pmkid: None, anonce: [0x45; 32],
            kd: KeyData { rsne: rsne3, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let mut fr = [0u8; FRAME_MAX];
        let m1 = matches!(test::key_start_sae(&st3, 7_000, 3, &[0; 16], &mut fr), Some(Out::Send(_)));
        let sn = [0x67u8; 32];
        let ptk = hal::wpaauth::ptk(false, &pmk, &ap, &sta3, &st3.anonce, &sn);
        let (mut kck, mut kek) = ([0u8; 16], [0u8; 16]);
        kck.copy_from_slice(&ptk[..16]);
        kek.copy_from_slice(&ptk[16..32]);
        let mut f = [0u8; 99];
        f[0] = 2;
        f[1] = 3;
        f[2..4].copy_from_slice(&95u16.to_be_bytes());
        f[4] = 2;
        f[5..7].copy_from_slice(&(0x0100u16 | 0x000a).to_be_bytes());
        f[9..17].copy_from_slice(&1u64.to_be_bytes());
        f[17..49].copy_from_slice(&sn);
        let mic = hal::wpaauth::mic(&kck, &f, false);
        f[81..97].copy_from_slice(&mic);
        let gtk_in_m3 = match test::eapol(&sta3, &f, 7_010, &mut fr) {
            Some(Out::Send(n)) if n > 99 => {
                // the keyer's frames are ethernet frames (the driver sends them as data): skip the 802.3 header
                let b = if fr[12..14] == [0x88, 0x8e] { 14 } else { 0 };
                let dl = u16::from_be_bytes([fr[b + 97], fr[b + 98]]) as usize;
                let mut plain = [0u8; 256];
                match fr.get(b + 99..b + 99 + dl).and_then(|w| hal::aes::aes_unwrap(&kek, w, &mut plain)) {
                    Some(pn) => plain[..pn].windows(16).any(|x| x == gkey) && !plain[..pn].windows(16).any(|x| x == [0x33; 16]),
                    None => false,
                }
            }
            _ => false,
        };
        // the pool ratchets: the SAME entropy again gives different group keys
        let same = keyer::group_new(true, true) && imp::keyx_test_read(keyx::SLOT_GTK).is_some_and(|r| key16(&r) == gkey);
        let again = same && keyer::group_new(true, false) && imp::keyx_test_read(keyx::SLOT_GTK).is_some_and(|r| key16(&r) != gkey && key16(&r) != [0; 16]);
        imp::keyx_zero();
        let ok = made && g && i && m1 && gtk_in_m3 && again;
        if !ok {
            arch_aarch64::_print(format_args!(" [P-el0srv-sae] S3b detail: made={} gtk rec={} igtk recs={} m1={} M3 carries el0-wpa's GTK={} ratchet={}\n", made, g, i, m1, gtk_in_m3, again));
        }
        ok
    };
    // S3d K1: after the joins, none of their keys is anywhere in the kernel's data / bss / heap
    let k1 = k1_scan();
    if !(cached && nosae) {
        let f = unsafe { (*core::ptr::addr_of!(keyer::WPA)).as_ref().map_or(0, |s| s.faults) };
        arch_aarch64::_print(format_args!(" [P-el0srv-sae] detail: forget -> {:?}, cached keying -> {:?}, no-PMKID keying -> {:?}, server faults {}\n",
            fwd, kc.map(|(k, _, d)| (k, d.0)), kn.map(|(k, _, d)| (k, d.0)), f));
    }
    // S2: the containment proof on this server (it holds a PMKSA entry for `sta` now)
    let _ = keyer::contain_selftest(&sta);
    #[cfg(not(feature = "cm5"))]
    let _ = keyer::state_selftest(); // autoheal harness H7: a corrupted saved state is wiped, never reused
    #[cfg(not(feature = "cm5"))]
    let _ = keyer::probe_selftest(); // D1: the functional probe of el0-wpa
    let _ = relogin_selftest(pw);
    unsafe { (*core::ptr::addr_of_mut!(WPA)).clear() };
    let pass = setup && committed && ok_peer && accepted && clean1 && fresh && m1 && m3 && keyed && clean2 && cached && nosae && psk_own && group_own && k1 && unseeded_refuses && seeded_works;
    arch_aarch64::_print(format_args!(
        " [P-el0srv-sae] {} — ADR 0065 steps 3c/3d + 4g S2: WPA3 in el0-wpa against a real SAE station: setup (PT derived in EL0)={} its commit answered with ours={} our commit verifies at the station={} confirm -> Accepted, PMKID = the station's, our confirm verifies={} no secret on the shared page={} keying decided in EL0 (SaeFresh)={} 4-way started from the server's own PMK (the kernel passed none)={} M2 -> M3={} M4 -> keyed with the station's SAE-derived TK={} page clean={} after the station left: PMKSA-caching reconnect -> SaeCached={} no PMKID -> SaeNoSae={} S3a: a WPA2-PSK station keyed from el0-wpa's own PMK (the kernel passed none)={} S3b: group keys generated in el0-wpa, its GTK the one in M3={} D-c: an unseeded DRBG refuses to generate={} seeded from the kernel TRNG it works={}\n",
        if pass { "PASS" } else { "FAIL" }, setup, committed, ok_peer, accepted, clean1, fresh, m1, m3, keyed, clean2, cached, nosae, psk_own, group_own, unseeded_refuses, seeded_works
    ));
    pass
}

/// `[P-relogin]` (QEMU): which saved logins the radio may be told about after its firmware is reloaded
/// (`cyw43::ap_pmksa_restore`), and what such a login is worth without its key. Two stations log in to el0-wpa with SAE and
/// leave. The same question the restore asks is answered yes for exactly (station, PMKID), and no for another PMKID,
/// another station, after `ap_pmksa_drop`'s removal and after the lifetime. A device that copies a known station's MAC and
/// PMKID (both are sent in the clear) but not its key gets M1 and nothing more: no M3, no keys.
#[cfg(all(feature = "mctls", feature = "wpa3"))]
fn relogin_selftest(pw: &[u8]) -> bool {
    use hal::rsnassoc::{AssocRsn, OFFER_SAE};
    use hal::wpakeyer::{KeyData, Out, Start, FRAME_MAX};
    use keyer::*;
    let ap = [2, 0xaa, 0, 0, 0, 1];
    let (a, b) = ([2, 0x5a, 0, 0, 0, 0x21], [2, 0x5a, 0, 0, 0, 0x22]);
    let setup = test::sae_setup(1, true, b"hq-test", pw);
    let join = |sta: &[u8; 6], t: u64| -> Option<sae::Sae> {
        let mut st = sae::Sae::new(pw, sta, &ap, &[0x41; 32], &[0x42; 32]).ok()?;
        let mut m = [0u8; 104];
        (m[0], m[2], m[6]) = (3, 1, 19);
        m[8..40].copy_from_slice(&st.own_scalar);
        m[40..].copy_from_slice(&st.own_element);
        let r = test::sae_rx(&ap, sta, t, &m).filter(|r| r.ev == 2 && r.n >= 1 && r.lens[0] == 104)?;
        st.process_commit(r.frames[0][8..40].try_into().ok()?, r.frames[0][40..104].try_into().ok()?).ok()?;
        let (sc, cf) = st.confirm();
        let mut m = [0u8; 40];
        (m[0], m[2]) = (3, 2);
        m[6..8].copy_from_slice(&sc.to_le_bytes());
        m[8..].copy_from_slice(&cf);
        let r = test::sae_rx(&ap, sta, t + 10, &m)?;
        // it leaves 5 s later: only the saved login stays
        (r.ev == 3 && r.pmkid == st.pmkid && test::sae_forget(sta, t + 5_000, 0) == Some(true)).then_some(st)
    };
    let held = |sta: &[u8; 6], id: &[u8; 16], t: u64| test::sae_keying(sta, t, OFFER_SAE, Some(&AssocRsn::saved_login(id))).is_some_and(|(k, ..)| k.holds_login());
    let (Some(sa), Some(sb)) = (join(&a, 100), join(&b, 200)) else {
        arch_aarch64::_print(format_args!(" [P-relogin] FAIL the test stations did not log in (setup={})\n", setup));
        return false;
    };
    let t = 6_000;
    let yes = held(&a, &sa.pmkid, t) && held(&b, &sb.pmkid, t);
    let other = !held(&a, &sb.pmkid, t) && !held(&b, &sa.pmkid, t) && !held(&a, &[0; 16], t) && !held(&[2, 0x5a, 0, 0, 0, 0x23], &sa.pmkid, t);
    // the 4-way from A's saved login, by a station that holds `pmk`: does its M2 bring M3?
    let m3 = |pmk: &[u8; 32], t: u64| {
        let mut rsne = [0u8; 40];
        rsne[..4].copy_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        let s = Start { sta: a, aa: ap, pmk: [0; 32], akm8: true, pmkid: Some(sa.pmkid), anonce: [0x27; 32],
            kd: KeyData { rsne, rsne_len: 4, gtk: [0x33; 16], gtk_keyid: 1, igtk_kde: None } };
        let mut fr = [0u8; FRAME_MAX];
        let m1 = matches!(test::key_start_sae(&s, t, 2, &sa.pmkid, &mut fr), Some(Out::Send(_)));
        let sn = [0x58u8; 32];
        let ptk = hal::wpaauth::ptk(true, pmk, &ap, &a, &s.anonce, &sn);
        let mut f = [0u8; 99];
        (f[0], f[1], f[3], f[4], f[5], f[6], f[16]) = (2, 3, 95, 2, 1, 8, 1);
        f[17..49].copy_from_slice(&sn);
        let mic = hal::wpaauth::mic(ptk[..16].try_into().unwrap(), &f, true);
        f[81..97].copy_from_slice(&mic);
        let r = test::eapol(&a, &f, t + 10, &mut fr);
        let _ = abort(&a);
        (m1, matches!(r, Some(Out::Send(_))), matches!(r, Some(Out::Keyed { .. })))
    };
    let copied = m3(&[0x77; 32], t) == (true, false, false) && m3(&sb.pmk, t + 100) == (true, false, false);
    let own = m3(&sa.pmk, t + 200) == (true, true, false);
    pmksa_remove(&a, false);
    let revoked = !held(&a, &sa.pmkid, t + 300) && held(&b, &sb.pmkid, t + 300);
    let expired = !held(&b, &sb.pmkid, 210 + sae::PMKSA_LIFETIME_MS + 1) && !held(&b, &sb.pmkid, t + 400);
    let pass = setup && yes && other && copied && own && revoked && expired;
    arch_aarch64::_print(format_args!(
        " [P-relogin] {} — the saved logins the radio is told about after a firmware reload are those el0-wpa still holds: held after the station left={} another PMKID or station is not={} a copied MAC + PMKID without the key gets no M3 and no keys={} (the real key does get M3={}) revoked is gone, the other stays={} expired is gone={}\n",
        if pass { "PASS" } else { "FAIL" }, yes, other, copied, own, revoked, expired));
    pass
}

/// S3d K1 (QEMU): the keys a selftest join produced (SAE PMK, TK, PSK PMK, GTK, IGTK — first 16 bytes). The only
/// place they may sit in kernel memory: this array, which the scan skips.
#[cfg(all(feature = "mctls", feature = "wpa3"))]
#[cfg_attr(feature = "cm5", allow(dead_code))] // the K1 scan is a QEMU selftest
static mut K1_CANARY: [u8; 16] = [0; 16];
#[cfg(all(feature = "mctls", feature = "wpa3"))]
#[cfg_attr(feature = "cm5", allow(dead_code))]
static mut K1N: [[u8; 16]; 5] = [[0; 16]; 5];
#[cfg(all(feature = "mctls", feature = "wpa3"))]
#[cfg_attr(feature = "cm5", allow(dead_code))] // the K1 scan is a QEMU selftest
fn k1_needle(i: usize, k: &[u8]) {
    unsafe { (*core::ptr::addr_of_mut!(K1N))[i].copy_from_slice(&k[..16]) };
}

/// `[P-el0wpa-k1]`: scan the kernel's whole RW image — .rodata / .data / .bss, the heap included (it is a .bss array) —
/// for each needle. The EL0 servers' frames (above the boot stack) and the stack itself are outside the range: the
/// test's own station-side copies live on the stack. PASS = every needle was set and none is found.
#[cfg(all(feature = "mctls", feature = "wpa3"))]
#[cfg_attr(feature = "cm5", allow(dead_code))] // the K1 scan is a QEMU selftest
fn k1_scan() -> bool {
    extern "C" {
        static __text_end: u8;
        static __bss_end: u8;
    }
    let lo = core::ptr::addr_of!(__text_end) as usize;
    let hi = core::ptr::addr_of!(__bss_end) as usize;
    let n = unsafe { *core::ptr::addr_of!(K1N) };
    let xlo = core::ptr::addr_of!(K1N) as usize;
    let xhi = xlo + core::mem::size_of::<[[u8; 16]; 5]>();
    let set = n.iter().all(|k| *k != [0; 16]);
    let heads: [u64; 5] = core::array::from_fn(|i| u64::from_le_bytes(n[i][..8].try_into().unwrap_or([0; 8])));
    let count = || {
        let mut hits = [0u32; 5];
        let mut a = lo;
        while a + 16 <= hi {
            if a + 16 > xlo && a < xhi {
                a = xhi;
                continue;
            }
            let w = unsafe { core::ptr::read_unaligned(a as *const u64) };
            for (i, h) in heads.iter().enumerate() {
                if w == *h && unsafe { core::slice::from_raw_parts(a as *const u8, 16) } == n[i] {
                    hits[i] += 1;
                }
            }
            a += 1;
        }
        hits
    };
    let hits = count();
    // positive control: the scanner finds a key planted in .bss (then the plant is wiped)
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(K1_CANARY), n[3]) };
    let found = count()[3] >= 1;
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(K1_CANARY), [0; 16]) };
    let clean = hits.iter().all(|&h| h == 0);
    let pass = set && clean && found;
    arch_aarch64::_print(format_args!(
        " [P-el0wpa-k1] {} — ADR 0065 4g S3d K1: after SAE + WPA2 joins and new group keys, kernel memory {:#x}..{:#x} ({} KiB: rodata, data, bss, heap) holds none of the keys: SAE PMK {} TK {} PSK PMK {} GTK {} IGTK {} hit(s) (needles set={}; positive control: a GTK copy planted in .bss is found={})\n",
        if pass { "PASS" } else { "FAIL" }, lo, hi, (hi - lo) / 1024, hits[0], hits[1], hits[2], hits[3], hits[4], set, found
    ));
    // the needles themselves go too
    unsafe { *core::ptr::addr_of_mut!(K1N) = [[0; 16]; 5] };
    pass
}

#[cfg(all(feature = "mctls", feature = "wpa3"))]
fn srv_clean() -> bool {
    unsafe { (*core::ptr::addr_of!(keyer::WPA)).as_ref().is_some_and(|s| s.io_clean()) }
}
