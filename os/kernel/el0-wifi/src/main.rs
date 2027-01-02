// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 — `el0-wifi`, the resident EL0 Wi-Fi driver server.
//!
//! Step 2: the substrate. The server is RESIDENT: the kernel maps its image, stack, control page, the device page it
//! was granted, and the two frame rings ONCE; each command re-enters `_start`, and the server's `.data` / `.bss`
//! persist between commands until a fault makes the kernel reset them. The device in this step is a fake (one RAM
//! page, `hal::wifisrvabi::FDEV_*`); step 4 puts the CYW43455's SDHCI registers there.
#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};
use hal::el0ring as ring;
use hal::wifisrvabi::rxmsg;
use hal::wifisrvabi::txmsg;
use hal::wifisrvabi::ctlmsg;
use hal::wifisrvabi::*;

#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
const CTRL: usize = BASE + CTRL_OFF;
const DEV: usize = BASE + DEV_OFF;
const SYS_EXIT_USER: u64 = 6;
const SYS_DEV_WRITE: u64 = 27; // abi::SYS_DEV_WRITE
const SYS_DEV_FILL: u64 = 28; // abi::SYS_DEV_FILL
const SYS_DEV_START: u64 = 29; // abi::SYS_DEV_START
const SYS_DEV_SHAPE: u64 = 30; // abi::SYS_DEV_SHAPE

fn rd32(off: usize) -> u32 {
    unsafe { read_volatile((CTRL + off) as *const u32) }
}
fn wr32(off: usize, v: u32) {
    unsafe { write_volatile((CTRL + off) as *mut u32, v) }
}
fn exit(status: u32, r0: u32) -> ! {
    wr32(H_STATUS, status);
    wr32(H_R0, r0);
    // nothing the kernel sent (a PMK, the key data) stays on the shared page once the command is done
    hal::wpaauth::wipe(io(IN_OFF, IN_MAX));
    leave()
}

/// The end of one command: back to the kernel (an excursion), or back to the stream loop (M3.5c).
fn leave() -> ! {
    if unsafe { STREAM } {
        // The answer is in place: publish it, then start the loop again on a fresh stack (a command is still one
        // bounded run, as an excursion is).
        hw(H_ACK).store(unsafe { CUR_REQ }, core::sync::atomic::Ordering::Release);
        unsafe {
            core::arch::asm!("mov sp, {top}", "b {f}", top = in(reg) BASE + STACK_OFF + STACK_SIZE, f = sym stream_loop, options(noreturn))
        }
    }
    unsafe { core::arch::asm!("svc #0", in("x8") SYS_EXIT_USER, options(noreturn)) }
}

/// M3.5c: this incarnation runs as a stream (set once, by the entry command; in .bss, so a reset clears it).
static mut STREAM: bool = false;
/// The H_REQ value of the command in hand.
static mut CUR_REQ: u32 = 0;

/// A control-page word the other core reads or writes while this one runs.
fn hw(off: usize) -> &'static core::sync::atomic::AtomicU32 {
    unsafe { core::sync::atomic::AtomicU32::from_ptr((CTRL + off) as *mut u32) }
}
/// Add to a counter word this server alone writes (never an atomic add: see the beat in `stream_loop`).
fn hw_add(off: usize, by: u32) {
    use core::sync::atomic::Ordering::Relaxed;
    if by != 0 {
        hw(off).store(hw(off).load(Relaxed).wrapping_add(by), Relaxed);
    }
}
fn raw_ring(off: usize) -> ring::RawRing {
    // SAFETY: the kernel maps RING_BYTES at each ring offset, page-aligned, for the server's whole life.
    unsafe { ring::RawRing::new((BASE + off) as *mut u8) }
}

/// M3.5d: the bus pass's state (in .bss: a reset starts it from nothing, without a lease).
static mut STREAM_BUS_STATE: hal::sdio::StreamBus = hal::sdio::StreamBus::new();

/// M3.5c: the stream. Each pass: one beat, a pending command if there is one (it comes back here through `leave`),
/// then one batch each way. Nothing moved and nothing asked: wait for an event (the kernel's `sev` after a push or
/// a request, or this core's event stream).
extern "C" fn stream_loop() -> ! {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    let (mut rx, mut tx) = (raw_ring(RX_OFF), raw_ring(TX_OFF));
    /// Passes that moved nothing before the loop waits for an event between passes.
    const QUIET_PASSES: u32 = 256;
    let mut quiet = 0u32;
    loop {
        // One writer: a plain load and store. (An atomic add is an exclusive pair on this core, and a store-exclusive
        // sets the event register: the `wfe` below would then return at once, every pass - metal 2026-12-05, the
        // idle loop ran 25 million passes a second.)
        hw(H_BEAT).store(hw(H_BEAT).load(Relaxed).wrapping_add(1), Relaxed);
        let req = hw(H_REQ).load(Acquire);
        if req != hw(H_ACK).load(Relaxed) {
            unsafe { CUR_REQ = req };
            dispatch()
        }
        let mode = rd32(H_STREAM);
        let moved = match mode & 0xff {
            STREAM_FAKE => {
                let (r, t) = poll_with(&mut rx, &mut tx);
                hw_add(H_STREAM_RX, r);
                hw_add(H_STREAM_TXPOP, t);
                hw_add(H_STREAM_TXSENT, t);
                r + t
            }
            STREAM_BUS => {
                // M3.5d: the pass itself is `hal::sdio::stream_pass` (host-tested): hold, lease, ring room, TX halt
                let flags = rd32(H_STREAM_FLAGS);
                let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
                let st = unsafe { &mut *core::ptr::addr_of_mut!(STREAM_BUS_STATE) };
                let (now, hz): (u64, u64);
                unsafe {
                    core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                    core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack));
                }
                let ms = (hz / 1000).max(1);
                let io = hal::sdio::StreamIo { sdb: rd32(H_STREAM_SDB), block_rx: flags & 1 != 0, cardint: flags & 2 != 0, cap: (flags >> 16) as u16, now, lease: 20 * ms, idle_gap: ms, int_gap: 2 * ms };
                let m = hal::sdio::stream_pass(bus, &mut rx, &mut tx, st, &io);
                hw_add(H_STREAM_RX, m.rx);
                hw_add(H_STREAM_TXPOP, m.popped);
                hw_add(H_STREAM_TXSENT, m.sent);
                m.rx + m.popped
            }
            _ => 0,
        };
        // Sleep only once the stream has been quiet for a while: between two frames of a busy stream the next poll
        // must not wait for the event stream (about 150 us on the CM5).
        if moved != 0 {
            quiet = 0;
        } else if quiet < QUIET_PASSES {
            quiet += 1;
            core::hint::spin_loop();
        } else {
            if mode & hal::wifisrvabi::STREAM_YIELD != 0 {
                // M3.5e: the core's worker runs a job meanwhile and comes back within a millisecond, or at once on
                // the kernel's doorbell. The number is `STREAM_YIELD_SVC`.
                unsafe { core::arch::asm!("svc #0x4c", options(nomem, nostack)) };
            } else {
                unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
            }
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(ST_PANIC, 0)
}

fn io(off: usize, n: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((CTRL + off) as *mut u8, n) }
}
fn input() -> &'static [u8] {
    let n = (rd32(H_IN_LEN) as usize).min(IN_MAX);
    &io(IN_OFF, IN_MAX)[..n]
}
fn reply(o: &[u8]) -> ! {
    let n = o.len().min(OUT_MAX);
    io(OUT_OFF, n).copy_from_slice(&o[..n]);
    wr32(H_OUT_LEN, n as u32);
    exit(ST_OK, 0)
}

// ADR 0065 step 4g (S2, operator decision 2026-11-15): the 4-way authenticator, the SAE engine and the PMKSA cache
// moved to el0-wpa, the separate WPA security server. This bus server holds no key material.

/// ADR 0065 step 4a: read the granted device page's identity registers (no read side effects; the kernel compares).
fn bus_probe() -> ! {
    let mut o = [0u8; PROBE_REGS.len() * 4];
    for (i, off) in PROBE_REGS.iter().enumerate() {
        let v = unsafe { read_volatile((DEV + off) as *const u32) };
        o[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    reply(&o)
}

/// ADR 0065 step 4b-2b: the SDHCI registers through this server's Device grant.
struct UMmio;
impl hal::sdio::Mmio for UMmio {
    fn r8(&self, o: usize) -> u8 {
        unsafe { read_volatile((DEV + o) as *const u8) }
    }
    fn r16(&self, o: usize) -> u16 {
        unsafe { read_volatile((DEV + o) as *const u16) }
    }
    fn r32(&self, o: usize) -> u32 {
        unsafe { read_volatile((DEV + o) as *const u32) }
    }
    fn w8(&self, o: usize, v: u8) {
        dev_write(o, 1, v as u64)
    }
    fn w16(&self, o: usize, v: u16) {
        dev_write(o, 2, v as u64)
    }
    fn w32(&self, o: usize, v: u32) {
        dev_write(o, 4, v as u64)
    }
    fn start(&self, arg: u32, cmd: u16) {
        if unsafe { STREAM } {
            dev_write(hal::sdio::INT_STATUS, 4, 0xFFFF_FFFF);
            dev_write(hal::sdio::ARG1, 4, arg as u64);
            return dev_write(hal::sdio::CMD_XFER + 2, 2, cmd as u64);
        }
        unsafe { core::arch::asm!("svc #0", in("x8") SYS_DEV_START, inlateout("x0") arg as u64 | (cmd as u64) << 32 => _, options(nostack)) };
    }
    fn shape(&self, block: u16, count: u16, mode: u16) {
        if unsafe { STREAM } {
            dev_write(hal::sdio::BLK_SIZE_CNT, 2, block as u64);
            dev_write(hal::sdio::BLK_SIZE_CNT + 2, 2, count as u64);
            return dev_write(hal::sdio::CMD_XFER, 2, mode as u64);
        }
        unsafe { core::arch::asm!("svc #0", in("x8") SYS_DEV_SHAPE, inlateout("x0") block as u64 | (count as u64) << 16 | (mode as u64) << 32 => _, options(nostack)) };
    }
    fn fill(&self, data: &[u8]) {
        if unsafe { STREAM } {
            for w in data.chunks(4) {
                let mut b = [0u8; 4];
                b[..w.len()].copy_from_slice(w);
                self.w32(hal::sdio::BUF_DATA, u32::from_le_bytes(b));
            }
            return;
        }
        for part in data.chunks(512) {
            unsafe { core::arch::asm!("svc #0", in("x8") SYS_DEV_FILL, inlateout("x0") part.as_ptr() => _, in("x1") part.len(), options(nostack)) };
        }
    }
}
/// The register page is read-only here. A write is a call of the kernel, which checks it; a refused one ends this server. Only
/// the stream on a worker core (bench) has the page for itself.
fn dev_write(o: usize, width: usize, v: u64) {
    unsafe {
        if STREAM {
            return match width {
                1 => write_volatile((DEV + o) as *mut u8, v as u8),
                2 => write_volatile((DEV + o) as *mut u16, v as u16),
                _ => write_volatile((DEV + o) as *mut u32, v as u32),
            };
        }
        core::arch::asm!("svc #0", in("x8") SYS_DEV_WRITE, inlateout("x0") (o | width << 16) as u64 => _, in("x1") v, options(nostack));
    }
}
static mut BUS: hal::sdio::Bus<UMmio> = hal::sdio::Bus::new(UMmio);

/// Read ONE SDPCM frame off F2 (the same `Bus::read_frame` the kernel ran in-line): one poll. The mailbox interrupt
/// is the kernel's (`HostInt`); a dry budget is the kernel's loop.
fn rx_read() -> ! {
    let Some((sdb, max_dry, skip, block, cap)) = rxmsg::decode_in(input()) else { exit(ST_BAD_CMD, 0) };
    let mut buf = [0u8; 2048];
    let cap = cap.clamp(hal::sdio::FIRSTREAD, buf.len());
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    bus.cardint = rxmsg::cardint(input()); // M3.2
    // ONE poll, never a wait: EL0 has no counter access on the CM5 (CNTKCTL_EL1.EL0PCTEN is not granted; metal
    // 2026-11-15, k4d: the 1 ms delay read CNTFRQ/CNTPCT here and every wait trapped, EC 0x18). The kernel loops and
    // delays between polls.
    let _ = max_dry;
    let r = bus.read_frame(sdb, &mut buf[..cap], 0, skip, block, None, &mut || {});
    let mut o = [0u8; OUT_MAX];
    let n = rxmsg::encode_out(&r, &buf[..cap], bus.blk_diag, &mut o);
    io(OUT_OFF, n).copy_from_slice(&o[..n]);
    wr32(H_OUT_LEN, n as u32);
    exit_lean(0)
}

/// ADR 0067 E1: read up to N SDPCM frames off F2 in ONE call, each pushed whole to the RX ring (the kernel pops them
/// and re-checks every header itself). The batch loop is `hal::sdio::read_frames` (host-tested). The reply is a
/// 12-byte summary; the frames never touch the control page.
fn rx_readv() -> ! {
    let Some(i) = rxvmsg::decode_in(input()) else { exit(ST_BAD_CMD, 0) };
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let r = hal::sdio::read_frames(bus, ring_at(RX_OFF), &i);
    let mut o = [0u8; rxvmsg::OUT_LEN];
    rxvmsg::encode_out(&r, &mut o);
    io(OUT_OFF, o.len()).copy_from_slice(&o);
    wr32(H_OUT_LEN, o.len() as u32);
    exit_lean(0)
}

/// ADR 0067 E1: write up to N data frames from the TX ring in ONE call (`hal::sdio::write_frames`, host-tested). Each
/// ring slot carries the sequence the kernel assigned; the reply is an 8-byte summary.
fn tx_datav() -> ! {
    let Some(n) = txvmsg::decode_in(input()) else { exit(ST_BAD_CMD, 0) };
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let r = hal::sdio::write_frames(bus, ring_at(TX_OFF), n);
    let mut o = [0u8; txvmsg::OUT_LEN];
    txvmsg::encode_out(&r, &mut o);
    io(OUT_OFF, o.len()).copy_from_slice(&o);
    wr32(H_OUT_LEN, o.len() as u32);
    exit_lean(0)
}

/// The hot-path exit: no key material crosses on the frame commands, so only the input bytes used are cleared (not
/// the 2 KiB IN scrub of `exit`, which the keying commands need).
fn exit_lean(r0: u32) -> ! {
    let n = (rd32(H_IN_LEN) as usize).min(IN_MAX);
    io(IN_OFF, n).fill(0);
    wr32(H_STATUS, ST_OK);
    wr32(H_R0, r0);
    leave()
}

/// Step 4c: build ONE SDPCM data frame with the sequence the kernel assigned and write it to F2 (the kernel keeps
/// the credit window and the flow-control mask, and advances the sequence only on `Sent`).
fn tx_data() -> ! {
    let Some((seq, ifidx, big, eth)) = txmsg::decode_in(input()) else { exit(ST_BAD_CMD, 0) };
    let mut f = [0u8; hal::sdio::DATA_TX_BUF];
    let n = hal::sdio::data_frame(seq, ifidx, eth, &mut f);
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let w = bus.write_frame(&f, n, big);
    exit_lean(txmsg::encode_r0(w))
}

/// Commands served by this incarnation (in .bss: survives between calls, reset by the kernel after a fault).
static mut SERVED: u32 = 0;

fn ring_at(off: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((BASE + off) as *mut u8, ring::RING_BYTES) }
}
fn dev16(off: usize) -> u16 {
    unsafe { read_volatile((DEV + off) as *const u16) }
}
fn set_dev16(off: usize, v: u16) {
    unsafe { write_volatile((DEV + off) as *mut u16, v) }
}
fn dev(off: usize, n: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((DEV + off) as *mut u8, n) }
}

/// One poll of the fake device: its received frame (if any) into the RX ring; one TX-ring frame (if any) out to it.
fn poll() -> u32 {
    let (r, t) = poll_with(ring_at(RX_OFF), ring_at(TX_OFF));
    r + t
}
/// The same over any view of the rings: (frames into the RX ring, frames out of the TX ring). In a stream the fake
/// device holds one frame each way, so a frame goes out only once the last one was taken (`FDEV_TX_LEN` back to 0).
fn poll_with<R: ring::RingMem + ?Sized>(rx: &mut R, tx: &mut R) -> (u32, u32) {
    let (mut r, mut t) = (0u32, 0u32);
    let n = dev16(FDEV_RX_LEN) as usize;
    if n > 0 && n <= FDEV_FRAME_MAX && ring::push(rx, &dev(FDEV_RX_DATA, n)[..]) {
        set_dev16(FDEV_RX_LEN, 0);
        r = 1;
    }
    if unsafe { STREAM } && dev16(FDEV_TX_LEN) != 0 {
        return (r, t);
    }
    let mut buf = [0u8; FDEV_FRAME_MAX];
    if let ring::Pop::Frame(k) = ring::pop(tx, &mut buf) {
        dev(FDEV_TX_DATA, k).copy_from_slice(&buf[..k]);
        set_dev16(FDEV_TX_LEN, k as u16);
        t = 1;
    }
    (r, t)
}

/// Step 4d: build ONE control request with the kernel's sequence and request id and write it to F2 — one byte-mode
/// CMD53, exactly as the driver's control path does (the kernel matches the reply).
fn tx_ctl() -> ! {
    let Some((seq, ifidx, cmd, flags, reqid, reply_len, payload)) = ctlmsg::decode_in(input()) else { exit(ST_BAD_CMD, 0) };
    let mut f = [0u8; hal::bcdc::FRAME_MAX];
    let n = hal::bcdc::request(seq, cmd, flags, reqid, ifidx, payload, reply_len, &mut f);
    let padded = (n + 3) & !3;
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let ok = bus.cmd53_write(2, hal::sdio::F2_ADDR, &f[..padded]);
    exit_lean(if ok { 1 } else { 4 })
}

/// Step 4e: one slice of the firmware / NVRAM download, written through the F1 window.
fn bp_write() -> ! {
    let i = input();
    if i.len() < 5 || i.len() - 4 > BP_WRITE_MAX {
        exit(ST_BAD_CMD, 0)
    }
    let addr = u32::from_le_bytes([i[0], i[1], i[2], i[3]]);
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    exit_lean(if bus.backplane_write(addr, &i[4..], 64) { 1 } else { 4 })
}

/// Step 4e-2: one register operation of a firmware reload (chip probe, EROM walk, core reset, clocks) over this
/// server's grant. The bus holds no window cache, so the kernel's and this server's operations interleave safely.
fn bp_reg() -> ! {
    use hal::sdio::Mmio as _;
    let Some((op, f, addr, val)) = bp_reg_decode(input()) else { exit(ST_BAD_CMD, 0) };
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let (ok, v) = match op {
        REG_CMD52_R => bus.cmd52(false, f as u32, addr, 0).map_or((false, 0), |b| (true, b as u32)),
        REG_CMD52_W => bus.cmd52(true, f as u32, addr, val as u8).map_or((false, 0), |b| (true, b as u32)),
        REG_BP_R32 => (true, bus.bp_r32(addr)),
        REG_BP_W32 => (bus.bp_w32(addr, val), 0),
        REG_CMD => bus.cmd((val & 0xffff) as u16, addr, (val >> 16) as u16, f & 1 != 0, f & 2 != 0).map_or((false, 0), |r| (true, r)),
        _ => (bus.set_backplane_window(addr), 0),
    };
    let mut o = [0u8; 8];
    o[0] = ok as u8;
    o[4..8].copy_from_slice(&v.to_le_bytes());
    reply(&o)
}

/// S3c: install a key from the key-transfer page (read-only here; el0-wpa wrote it) as a WLC_SET_KEY control
/// request — the only way a key reaches the chip. The record must be the one the kernel asked for (station + key
/// index), else nothing is sent. Every local copy is wiped before exit; the kernel zeroes the page.
fn key_install() -> ! {
    use hal::wpasrvabi::keyx;
    let Some((seq, ifidx, reqid, slot, ea, index)) = keyx::decode_install(input()) else { exit(ST_BAD_CMD, 0) };
    let mut raw = [0u8; keyx::SLOT_SIZE];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = unsafe { read_volatile((BASE + KEYX_OFF + slot as usize * keyx::SLOT_SIZE + i) as *const u8) };
    }
    let rec = keyx::decode(&raw);
    hal::wpaauth::wipe(&mut raw);
    let Some(mut rec) = rec.filter(|r| r.ea == ea && r.index == index) else { exit_lean(5) };
    let mut payload = hal::bcdc::wsec_key(rec.index, &rec.key[..rec.klen as usize], rec.algo, rec.flags, &rec.ea);
    hal::wpaauth::wipe(&mut rec.key);
    let mut f = [0u8; hal::bcdc::FRAME_MAX];
    let n = hal::bcdc::request(seq, hal::bcdc::WLC_SET_KEY, hal::bcdc::SET, reqid, ifidx, &payload, 0, &mut f);
    hal::wpaauth::wipe(&mut payload);
    let bus = unsafe { &mut *core::ptr::addr_of_mut!(BUS) };
    let ok = bus.cmd53_write(2, hal::sdio::F2_ADDR, &f[..(n + 3) & !3]);
    hal::wpaauth::wipe(&mut f);
    exit_lean(if ok { 1 } else { 4 })
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    if rd32(H_MAGIC) != MAGIC {
        exit(ST_BAD_CMD, 0);
    }
    // M3.5c: the entry command of a stream. The loop owns the core from here.
    if rd32(H_CMD) == CMD_STREAM {
        unsafe { STREAM = true };
        stream_loop()
    }
    dispatch()
}

/// One command (an excursion's whole run, or one request of a stream).
fn dispatch() -> ! {
    let served = unsafe {
        SERVED += 1;
        SERVED
    };
    wr32(H_SERVED, served);
    match rd32(H_CMD) {
        CMD_INIT => exit(ST_OK, 0),
        CMD_POLL => exit(ST_OK, poll()),
        CMD_BUS_PROBE => bus_probe(),
        CMD_RX_READ => rx_read(),
        CMD_RX_READV => rx_readv(),
        // E1b: the bus counters (the kernel prints them per heartbeat next to this server's CPU time)
        CMD_BUS_STATS => {
            let mut o = [0u8; hal::sdio::BusStats::LEN];
            unsafe { (*core::ptr::addr_of!(BUS)).stats.encode(&mut o) };
            reply(&o)
        }
        // S1: the key-transfer page el0-wpa writes is readable here (S3: a key record on its way to the chip)
        CMD_KEYX_PEEK => {
            let mut o = [0u8; 16];
            for (i, b) in o.iter_mut().enumerate() {
                *b = unsafe { read_volatile((BASE + KEYX_OFF + i) as *const u8) };
            }
            reply(&o)
        }
        CMD_TX_DATA => tx_data(),
        CMD_TX_DATAV => tx_datav(),
        CMD_TX_CTL => tx_ctl(),
        CMD_BP_WRITE => bp_write(),
        CMD_BP_REG => bp_reg(),
        hal::wpasrvabi::CMD_KEY_INSTALL => key_install(),
        CMD_SELFTEST_BAD_RING => {
            // a hostile driver: claim 1000 frames pending in the RX ring
            let r = ring_at(RX_OFF);
            r[0..4].copy_from_slice(&1000u32.to_le_bytes());
            exit(ST_OK, 0)
        }
        // it is mapped read-only here: this write must fault (the kernel counts it and resets this server only)
        CMD_SELFTEST_KEYX_WRITE => unsafe {
            write_volatile((BASE + KEYX_OFF) as *mut u8, 0xEE);
            exit(ST_OK, 0)
        },
        // S4 bench isolation probe: read 8 bytes at a VA (another server's pages must fault here)
        CMD_INJECT_READ_VA => {
            let b = input();
            if b.len() < 8 {
                exit(ST_BAD_CMD, 0)
            }
            let va = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize;
            let v = unsafe { read_volatile(va as *const u64) };
            reply(&v.to_le_bytes())
        }
        // S4 bench injection: arm a stuck CMD53 (one shot — this incarnation dies of it)
        CMD_INJECT_CMD53_STALL => unsafe {
            (*core::ptr::addr_of_mut!(BUS)).stall_next_cmd53 = true;
            exit(ST_OK, 0)
        },
        // one write to the device page: 0 = through the kernel, 1 = directly (must fault), 2 = bytes into the data port,
        // 3 = the same bytes from this server's own memory, 4 = start a command, 5 = what a data command moves
        CMD_SELFTEST_DEV => unsafe {
            let b = input();
            if b.len() != 24 {
                exit(ST_BAD_CMD, 0)
            }
            let w = |i: usize| u64::from_le_bytes(core::array::from_fn(|k| b[i * 8 + k]));
            match w(0) {
                1 => write_volatile((DEV + w(1) as usize) as *mut u32, w(2) as u32),
                3 => hal::sdio::Mmio::fill(&UMmio, &b[16..16 + (w(1) as usize).min(8)]),
                k => core::arch::asm!("svc #0", in("x8") match k { 0 => SYS_DEV_WRITE, 2 => SYS_DEV_FILL, 4 => SYS_DEV_START, _ => SYS_DEV_SHAPE }, inlateout("x0") w(1) => _, in("x1") w(2), options(nostack)),
            }
            exit(ST_OK, 0)
        },
        CMD_SELFTEST_SPIN => loop {
            core::hint::spin_loop();
        },
        CMD_SELFTEST_FAULT => unsafe {
            write_volatile(0x8 as *mut u32, 1);
            exit(ST_OK, 0)
        },
        _ => exit(ST_BAD_CMD, 0),
    }
}
