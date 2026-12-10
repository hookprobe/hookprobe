// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench HTTP lens (feature `httplens`, never shipped; Neuro's web rules v5, observe-only): the kernel side.
//!
//! - `tap` (the IDS entry points, the de-NATed IPv4 inbound frame): v5's frame parser (`hal::httplens::agg::
//!   parse_frame`, plain header arithmetic) and two prefix checks decide whether a TCP payload is a request or a
//!   response. A request's payload is COPIED into a small queue (rate-capped); a response is queued as its class.
//!   Nothing else runs on the forwarding path.
//! - `drain` (the AP loop): each queued request goes to `el0-httplens` in one bounded excursion; the server runs the
//!   v5 patterns (`hal::httplens`) and returns a fixed record of hashes (`hal::httplensabi`). The kernel feeds the
//!   record, and each response class, to v5's windows (`hal::httplens::agg`). The kernel never runs a pattern over a
//!   request, and keeps no request bytes once the excursion returns.
//! - A server fault or timeout resets the server; the request counts as unanalysed. Forwarding never waits on it.
//!
//! What the device shows (`/api/health` "httplens"): requests, responses, sources, device-days, and the lens's own
//! health. v5's alert and incident counts stay out of every API until Neuro's criterion-2 pre-registration is merged
//! and the operator says go (operator 2026-12-09); the self-test checks them on synthetic traffic only.
//!
//! Time: windows run on the kernel's monotonic clock (ms since boot); "device-days" count distinct (source, 24-hour
//! period since boot) pairs — the same number for criterion 2, without needing the wall clock on this path.

use hal::httplens::agg::{Addr, Agg};
use hal::httplensabi::*;

/// Requests analysed per second at most (a token bucket). One excursion costs ~0.2 ms on the CM5 (metal 2026-12-10).
const RATE: u32 = 64;
/// Excursions per AP-loop pass at most.
const PER_PASS: usize = 4;
const QN: usize = 16;

#[derive(Clone, Copy)]
struct Ent {
    /// 0 free, 1 request, 2 response.
    kind: u8,
    src: Addr,
    dst: Addr,
    port: u16,
    ms: u64,
    /// v5's minute and day for this frame (live: the monotonic minute and the UTC day; replay: the capture's).
    m: i64,
    day: i64,
    class: u8,
    len: u16,
    data: [u8; IN_MAX],
}
const E0: Ent = Ent { kind: 0, src: Addr { b: [0; 16], v6: false }, dst: Addr { b: [0; 16], v6: false }, port: 0, ms: 0, m: 0, day: 0, class: 0, len: 0, data: [0; IN_MAX] };

/// The lens's own counters (shown).
#[derive(Clone, Copy, Default)]
pub struct Health {
    pub queued: u64,
    pub analysed: u64,
    /// Over the rate cap, or the queue was full (the request is not analysed; its response finds no request).
    pub skipped_rate: u64,
    pub skipped_full: u64,
    /// The server faulted / timed out / answered malformed (reset; the request is not analysed).
    pub faults: u64,
    pub restarts: u64,
    pub unanalysed: u64,
    /// The server could not be loaded (the lens is off).
    pub load_failed: bool,
    /// Excursion time (µs, monotonic clock around the whole call): the first call after a (re)load also compiles the v5 patterns,
    /// so it is kept apart; `us_sum`/`us_n`/`us_max` cover every later analysed request.
    pub us_first: u64,
    pub us_sum: u64,
    pub us_n: u64,
    pub us_max: u64,
}

struct St {
    q: [Ent; QN],
    head: usize,
    n: usize,
    tokens: u32,
    tok_ms: u64,
    h: Health,
}
// SAFETY (all statics): core 0 only — the AP loop, its packet path and the HTTP server all run there.
static mut ST: St = St { q: [E0; QN], head: 0, n: 0, tokens: RATE, tok_ms: 0, h: Health { queued: 0, analysed: 0, skipped_rate: 0, skipped_full: 0, faults: 0, restarts: 0, unanalysed: 0, load_failed: false, us_first: 0, us_sum: 0, us_n: 0, us_max: 0 } };
static mut AGG: Agg = Agg::new();

fn st() -> &'static mut St {
    unsafe { &mut *core::ptr::addr_of_mut!(ST) }
}
fn agg() -> &'static mut Agg {
    unsafe { &mut *core::ptr::addr_of_mut!(AGG) }
}
fn now_ms() -> u64 {
    crate::clock::ticks().saturating_mul(1000) / crate::clock::freq().max(1)
}
fn now_us() -> u64 {
    crate::clock::ticks().saturating_mul(1_000_000) / crate::clock::freq().max(1)
}

/// The UTC day (days since 1970) once the wall clock is set; else the 24-hour period since boot.
fn day_of(ms: u64) -> i64 {
    match crate::ioc::now_unix() {
        0 => (ms / 86_400_000) as i64,
        t => (t / 86_400) as i64,
    }
}

/// One frame seen by the IDS (Ethernet). Cheap: header arithmetic, two prefix checks, and a copy for a request.
pub fn tap(frame: &[u8]) {
    let ms = now_ms();
    tap_at(frame, ms, (ms / 60_000) as i64, day_of(ms));
}

/// `tap` with the clock given: `ms` drives the rate cap, `m`/`day` are v5's minute and day (the replay passes the
/// capture's own).
fn tap_at(frame: &[u8], ms: u64, m: i64, day: i64) {
    let Some(seg) = hal::httplens::agg::parse_frame(frame) else { return };
    if seg.pl.is_empty() {
        return;
    }
    let req = hal::httplens::is_request(seg.pl);
    let class = if req { None } else { hal::httplens::response_class(seg.pl) };
    if !req && class.is_none() {
        return;
    }
    let s = st();
    if req {
        // token bucket: RATE per second, refilled by elapsed time
        let el = ms.saturating_sub(s.tok_ms);
        if el > 0 {
            s.tokens = (s.tokens as u64 + el * RATE as u64 / 1000).min(RATE as u64) as u32;
            if el * RATE as u64 / 1000 > 0 {
                s.tok_ms = ms;
            }
        }
        if s.tokens == 0 {
            s.h.skipped_rate += 1;
            return;
        }
    }
    if s.n == QN {
        if req {
            s.h.skipped_full += 1;
        }
        return;
    }
    if req {
        s.tokens -= 1;
    }
    let e = &mut s.q[(s.head + s.n) % QN];
    e.kind = if req { 1 } else { 2 };
    e.src = seg.src;
    e.dst = seg.dst;
    e.port = if req { seg.sp } else { seg.dp };
    e.ms = ms;
    e.m = m;
    e.day = day;
    e.class = class.unwrap_or(0);
    let n = if req { seg.pl.len().min(IN_MAX) } else { 0 };
    e.data[..n].copy_from_slice(&seg.pl[..n]);
    e.len = n as u16;
    s.n += 1;
    if req {
        s.h.queued += 1;
    }
}

/// The AP loop: analyse up to `PER_PASS` queued requests (in order with the queued responses).
pub fn drain(_now_ms: u64) {
    let mut done = 0;
    while done < PER_PASS {
        let s = st();
        if s.n == 0 {
            return;
        }
        let idx = s.head;
        let e = s.q[idx];
        s.q[idx].kind = 0;
        s.head = (s.head + 1) % QN;
        s.n -= 1;
        let m = e.m;
        match e.kind {
            1 => {
                done += 1;
                let day = e.day;
                let t0 = now_us();
                let res = el0::analyse(&e.data[..e.len as usize]);
                let us = now_us().saturating_sub(t0);
                match res {
                    Some(r) => {
                        let h = &mut st().h;
                        if h.analysed == 0 {
                            h.us_first = us;
                        } else {
                            h.us_sum += us;
                            h.us_n += 1;
                            h.us_max = h.us_max.max(us);
                        }
                        h.analysed += 1;
                        agg().request(e.src, e.dst, e.port, m, day, &r);
                    }
                    None => st().h.unanalysed += 1,
                }
                // scrub the copy: no request bytes stay in the kernel after the excursion
                st().q[idx].data[..e.len as usize].fill(0);
            }
            2 => agg().response(e.src, e.dst, e.port, m, e.class),
            _ => {}
        }
    }
}

/// `/api/health` "httplens": what the bench may show (no alert or incident counts; see the module comment).
pub fn render_health(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write as _;
    let (s, h) = (agg().stats, st().h);
    let _ = write!(w, ",\"httplens\":{{\"rules\":\"v5\",\"loaded\":{},\"requests\":{},\"responses\":{},\"sources\":{},\"private_sources\":{},\"device_days\":{},\"analysed\":{},\"unanalysed\":{},\"skipped_rate\":{},\"skipped_full\":{},\"el0_faults\":{},\"el0_restarts\":{},\"dropped\":{},\"el0_us\":{{\"first\":{},\"mean\":{},\"max\":{}}},\"alerts\":\"withheld until the pre-registration and the operator's go\"}}",
        !h.load_failed && el0::loaded(), s.requests, s.responses, s.sources, s.private_sources, s.device_days, h.analysed, h.unanalysed, h.skipped_rate, h.skipped_full, h.faults, h.restarts, s.dropped, h.us_first, h.us_sum / h.us_n.max(1), h.us_max);
}

mod el0 {
    use hal::httplensabi::*;

    crate::packed::packed_elf!(fn httplens_elf = "el0_httplens.elf");

    #[cfg(feature = "cm5")]
    const BASE: usize = BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    const BASE: usize = BASE_QEMU;
    const IO_PAGES: usize = IO_SIZE / 0x1000;
    const STACK_PAGES: usize = STACK_SIZE / 0x1000;
    const RW_MAX: usize = 32;
    /// One request: the first call also compiles the v5 patterns. QEMU runs much slower than the CM5.
    #[cfg(feature = "cm5")]
    const BUDGET_US: u64 = 50_000;
    #[cfg(not(feature = "cm5"))]
    const BUDGET_US: u64 = 4_000_000;

    struct Server {
        entry: usize,
        aspace: crate::el0as::El0As,
        sp_top: usize,
        io: [usize; IO_PAGES],
        rw: [(usize, usize, usize); RW_MAX],
        nrw: usize,
    }
    static mut SRV: Option<Server> = None;
    static mut TRIED: bool = false;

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

    fn server() -> Option<&'static mut Server> {
        unsafe {
            if !TRIED {
                TRIED = true;
                match load() {
                    Ok(s) => {
                        SRV = Some(s);
                        arch_aarch64::_print(format_args!(" [HTTPLENS] EL0 HTTP lens server loaded at {:#x} (bench, Neuro web rules v5, observe-only)\n", BASE));
                    }
                    Err(why) => {
                        super::st().h.load_failed = true;
                        arch_aarch64::_print(format_args!(" [HTTPLENS] EL0 server FAILED to load ({}): the lens is off\n", why));
                    }
                }
            }
            (*core::ptr::addr_of_mut!(SRV)).as_mut()
        }
    }

    pub fn loaded() -> bool {
        unsafe { (*core::ptr::addr_of!(SRV)).is_some() }
    }

    fn load() -> Result<Server, &'static str> {
        use crate::el0as::Map;
        let img = httplens_elf();
        let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
        let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
        let mut s = Server { entry: parsed.entry, aspace, sp_top: BASE + STACK_OFF + STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0 };
        for g in parsed.segs[..parsed.nsegs].iter() {
            if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
                return Err("segment outside the window");
            }
            for p in 0..(g.memsz + 0xFFF) >> 12 {
                let f = alloc();
                if f == 0 {
                    return Err("out of frames (image)");
                }
                let voff = p * 0x1000;
                let n = g.filesz.saturating_sub(voff).min(0x1000);
                unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
                if n > 0 {
                    unsafe { if let Some(src) = img.get(g.offset + voff..g.offset + voff + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) } };
                }
                let kind = if g.executable() {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                    Map::Code
                } else if g.writable() {
                    if s.nrw == RW_MAX {
                        return Err("too many RW pages");
                    }
                    s.rw[s.nrw] = (f, g.offset + voff, n);
                    s.nrw += 1;
                    Map::Data
                } else {
                    Map::DataRo
                };
                if !aspace.map(g.vaddr + voff, f, kind) {
                    return Err("map image page refused");
                }
            }
        }
        for p in 0..STACK_PAGES {
            let f = alloc();
            if f == 0 || !aspace.map(BASE + STACK_OFF + p * 0x1000, f, Map::Data) {
                return Err("map stack refused");
            }
        }
        for p in 0..IO_PAGES {
            let f = alloc();
            if f == 0 || !aspace.map(BASE + IO_OFF + p * 0x1000, f, Map::Data) {
                return Err("map IO refused");
            }
            s.io[p] = f;
        }
        crate::el0as::register("el0-httplens", s.entry, s.aspace);
        Ok(s)
    }

    impl Server {
        fn io_ptr(&self, off: usize) -> *mut u8 {
            (self.io[off / 0x1000] + off % 0x1000) as *mut u8
        }
        fn w32(&self, off: usize, v: u32) {
            unsafe { core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), self.io_ptr(off), 4) };
        }
        fn r32(&self, off: usize) -> u32 {
            let mut b = [0u8; 4];
            unsafe { core::ptr::copy_nonoverlapping(self.io_ptr(off), b.as_mut_ptr(), 4) };
            u32::from_le_bytes(b)
        }
        /// One call: `Some((status, output))` (output copied out), None = fault / timeout / malformed (reset).
        fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8], budget_us: u64) -> Option<(u32, usize)> {
            const _: () = assert!(IO_SIZE == 0x1000);
            let n = input.len().min(IN_MAX);
            unsafe { core::ptr::write_bytes(self.io[0] as *mut u8, 0, IO_SIZE) };
            self.w32(H_MAGIC, MAGIC);
            self.w32(H_CMD, cmd);
            self.w32(H_IN_LEN, n as u32);
            self.w32(H_STATUS, ST_PANIC);
            unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), self.io_ptr(IN_OFF), n) };
            let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, budget_us);
            let st = if how == crate::Excursion::Exited { self.r32(H_STATUS) } else { ST_PANIC };
            let len = self.r32(H_OUT_LEN) as usize;
            if st == ST_PANIC || len > OUT_MAX || len > out.len() {
                self.reset();
                return None;
            }
            unsafe { core::ptr::copy_nonoverlapping(self.io_ptr(OUT_OFF), out.as_mut_ptr(), len) };
            // the request's bytes leave the shared page too
            unsafe { core::ptr::write_bytes(self.io[0] as *mut u8, 0, IO_SIZE) };
            Some((st, len))
        }
        /// Restore the writable pages from the signed image (the compiled patterns go with them).
        fn reset(&mut self) {
            let h = &mut super::st().h;
            h.faults += 1;
            h.restarts += 1;
            let img = httplens_elf();
            for i in 0..self.nrw {
                let (f, off, n) = self.rw[i];
                unsafe {
                    core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                    if n > 0 {
                        if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                    }
                }
            }
            unsafe { core::ptr::write_bytes(self.io[0] as *mut u8, 0, IO_SIZE) };
        }
    }

    /// One request payload -> its record (None: the server is off, refused it, or faulted).
    pub fn analyse(pl: &[u8]) -> Option<hal::httplens::agg::Req> {
        let s = server()?;
        let mut out = [0u8; REC_LEN];
        match s.call(CMD_REQUEST, pl, &mut out, BUDGET_US)? {
            (ST_OK, REC_LEN) => decode(&out),
            _ => None,
        }
    }

    /// The functional probe: the server echoes a fixed pattern.
    pub fn echo_ok() -> bool {
        const P: [u8; 24] = *b"heqk httplens probe 0123";
        let Some(s) = server() else { return false };
        let mut out = [0u8; 24];
        matches!(s.call(CMD_NOP_COPY, &P, &mut out, BUDGET_US), Some((ST_OK, 24))) && out == P
    }

    /// Self-test only: a request given 1 µs (the floor) cannot finish, so the watchdog stops it and the server is
    /// reset — the containment path a hostile request that runs long would take.
    pub fn force_timeout(pl: &[u8]) -> bool {
        let Some(s) = server() else { return false };
        let mut out = [0u8; REC_LEN];
        s.call(CMD_REQUEST, pl, &mut out, 1).is_none()
    }
}

// --- [P-httplens] ----------------------------------------------------------------------------------------------

fn eth4(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, pl: &[u8], out: &mut [u8; 1600]) -> usize {
    let n = 14 + 20 + 20 + pl.len();
    out[..n].fill(0);
    out[12] = 0x08;
    out[14] = 0x45;
    out[14 + 2..14 + 4].copy_from_slice(&((20 + 20 + pl.len()) as u16).to_be_bytes());
    out[14 + 8] = 64;
    out[14 + 9] = 6;
    out[14 + 12..14 + 16].copy_from_slice(&src);
    out[14 + 16..14 + 20].copy_from_slice(&dst);
    out[34..36].copy_from_slice(&sp.to_be_bytes());
    out[36..38].copy_from_slice(&dp.to_be_bytes());
    out[34 + 12] = 5 << 4;
    out[54..n].copy_from_slice(pl);
    n.max(60)
}

/// `[P-httplens]` (bench `httplens`): the EL0 server's records equal the expected v5 facts for known requests; a
/// fault resets the server and the next request is analysed; v5's windows over synthetic traffic give H1 + H4 + H6
/// incidents (checked here only); `/api/health` carries no alert counts; then the live aggregator is cleared.
pub fn selftest() -> bool {
    // start empty: on QEMU the detection benchmark's frames went through the tap with nothing draining the queue
    {
        let s = st();
        for e in s.q.iter_mut() {
            *e = E0;
        }
        s.head = 0;
        s.n = 0;
        s.tokens = RATE;
    }
    agg().reset();
    let mut f = [0u8; 1600];
    // 1. per-request records
    let cases: [(&[u8], u8, bool, bool, usize); 4] = [
        (b"GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: h\r\n\r\n", 1 << 2, false, false, 0),
        (b"GET /.git/config HTTP/1.1\r\nHost: h\r\nUser-Agent: sqlmap/1.7\r\n\r\n", 0, true, true, 0),
        (b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=hunter2", 0, false, false, 1),
        (b"GET /index.html HTTP/1.1\r\nHost: h\r\n\r\n", 0, false, false, 0),
    ];
    let mut rec_ok = true;
    for (pl, sigs, ua, sens, nc) in cases {
        match el0::analyse(pl) {
            Some(r) => rec_ok &= r.sigs == sigs && r.tool_ua == ua && r.sensitive.is_some() == sens && r.ncreds == nc,
            None => rec_ok = false,
        }
    }
    let not_req = el0::analyse(b"HTTP/1.1 200 OK\r\n\r\n").is_none();
    // 2. fault containment
    let restarts0 = st().h.restarts;
    let fault = el0::force_timeout(cases[2].0) && st().h.restarts == restarts0 + 1;
    let after = el0::analyse(cases[0].0).is_some_and(|r| r.sigs == 1 << 2) && el0::echo_ok();
    // 3. v5's windows through the tap / drain path: H4 (3 sensitive paths), H1, H6 (10 passwords) from one source
    let (src, dst) = ([192, 168, 1, 10], [93, 184, 216, 34]);
    let mut paths: [[u8; 160]; 16] = [[0; 160]; 16];
    let mut lens = [0usize; 16];
    let mut k = 0;
    for p in [&b"/.git/config"[..], b"/.env", b"/wp-login.php"] {
        let mut w = crate::mcstate::JsonBuf::new(&mut paths[k][..]);
        w.raw("GET ");
        w.raw(core::str::from_utf8(p).unwrap_or("/"));
        w.raw(" HTTP/1.1\r\nHost: h\r\n\r\n");
        lens[k] = w.len;
        k += 1;
    }
    for i in 0..10u8 {
        let mut w = crate::mcstate::JsonBuf::new(&mut paths[k][..]);
        w.raw("GET /login?user=a&password=v");
        let d = [b'0' + i];
        w.raw(core::str::from_utf8(&d).unwrap_or("0"));
        w.raw(" HTTP/1.1\r\nHost: h\r\n\r\n");
        lens[k] = w.len;
        k += 1;
    }
    let a0 = agg().stats;
    for i in 0..k {
        let n = eth4(src, dst, 40000 + i as u16, 80, &paths[i][..lens[i]], &mut f);
        tap(&f[..n]);
        let n = eth4(dst, src, 80, 40000 + i as u16, b"HTTP/1.1 404 Not Found\r\n\r\n", &mut f);
        tap(&f[..n]);
        st().tokens = RATE; // the self-test is not rate-limited
        drain(0);
    }
    let n = eth4(src, dst, 41000, 80, cases[0].0, &mut f);
    tap(&f[..n]);
    drain(0);
    agg().flush();
    let (s1, al) = (agg().stats, agg().alerts());
    let windows = s1.requests == a0.requests + k as u64 + 1 && s1.responses >= a0.responses + k as u64 && al.incidents_by_rule[0] >= 1 && al.incidents_by_rule[3] >= 1 && al.incidents_by_rule[5] >= 1 && s1.dropped == 0;
    // 4. what the API shows
    let mut hb = [0u8; 640];
    let mut w = crate::mcstate::JsonBuf::new(&mut hb[..]);
    render_health(&mut w);
    let hl = w.len;
    let hj = core::str::from_utf8(&hb[..hl]).unwrap_or("");
    let api = hj.contains("\"requests\":") && hj.contains("\"device_days\":") && !hj.contains("incident") && !hj.contains("\"H1\"") && !hj.contains("sig_hits");
    // 5. scrubbed queue, cleared aggregator
    let scrubbed = st().q.iter().all(|e| e.data.iter().all(|&b| b == 0));
    agg().reset();
    st().h = Health { load_failed: st().h.load_failed, ..Health::default() };
    let pass = rec_ok && not_req && fault && after && windows && api && scrubbed;
    arch_aarch64::_print(format_args!(
        " [P-httplens] {} — bench HTTP lens (Neuro web rules v5, observe-only): the EL0 server's records equal the v5 facts (xss / sensitive + sqlmap UA / form password / plain)={} a response is not a request={} | a forced timeout resets the server={} the next request + probe answer={} | tap -> queue -> EL0 -> v5 windows: requests {} responses {} incidents H1 {} H4 {} H6 {} (synthetic, self-test only) nothing dropped={} | /api/health shows counts, no alerts={} | no request bytes left in the queue={}\n",
        if pass { "PASS" } else { "FAIL" }, rec_ok, not_req, fault, after, s1.requests - a0.requests, s1.responses - a0.responses, al.incidents_by_rule[0], al.incidents_by_rule[3], al.incidents_by_rule[5], s1.dropped == 0, api, scrubbed
    ));
    pass
}

/// Doc 100 §3.2: the doc 64 lab captures through the bench lens's REAL path (feature `httplens-replay`, QEMU only).
/// Each group's frames (exported by `httplens-parity --export-frames`: v5's minute and day, a millisecond clock, the
/// Ethernet frame) go through `tap_at` -> the queue -> `el0-httplens` -> v5's windows, exactly as live traffic, and
/// the group's line is printed in `httplens-parity --bounded`'s format. What can differ from §3.1, by design: the
/// 64/s cap (on the capture's clock), the request copy's `IN_MAX` cut, and the device's table bounds; each is
/// counted on the `[HTTPLENS-REPLAY]` line after the group's JSON line.
#[cfg(feature = "httplens-replay")]
pub fn replay() {
    use arch_aarch64::semihosting::file;
    let p = |a: core::fmt::Arguments| arch_aarch64::_print(a);
    let mut list = [0u8; 8192];
    let Some(h) = file::open(b"httplens-replay.lst") else {
        p(format_args!(" [HTTPLENS-REPLAY] no httplens-replay.lst in QEMU's working directory\n"));
        return;
    };
    let n = file::read(h, &mut list).unwrap_or(0);
    file::close(h);
    struct Buf([u8; 1 << 20]);
    static mut RB: Buf = Buf([0; 1 << 20]);
    let rb = unsafe { &mut (*core::ptr::addr_of_mut!(RB)).0 };
    let mut groups = 0;
    for line in list[..n].split(|&b| b == b'\n') {
        let mut it = line.split(|&b| b == b' ').filter(|x| !x.is_empty());
        let (Some(label), Some(files), Some(path)) = (it.next(), it.next(), it.next()) else { continue };
        let (label, files) = (core::str::from_utf8(label).unwrap_or("?"), core::str::from_utf8(files).unwrap_or("0"));
        // a clean lens per group, as the parity tool starts each run fresh
        {
            let s = st();
            for e in s.q.iter_mut() {
                *e = E0;
            }
            s.head = 0;
            s.n = 0;
            s.tokens = RATE;
            s.tok_ms = 0;
            s.h = Health { load_failed: s.h.load_failed, ..Health::default() };
        }
        agg().reset();
        let Some(fh) = file::open(path) else {
            p(format_args!(" [HTTPLENS-REPLAY] {} cannot open its frames file\n", label));
            continue;
        };
        let (mut fill, mut pos, mut frames, mut bad) = (0usize, 0usize, 0u64, false);
        loop {
            if fill - pos < 28 + 65_536 {
                rb.copy_within(pos..fill, 0);
                fill -= pos;
                pos = 0;
                match file::read(fh, &mut rb[fill..]) {
                    Some(k) => fill += k,
                    None => {
                        bad = true;
                        break;
                    }
                }
            }
            if fill - pos < 28 {
                bad |= fill != pos;
                break;
            }
            let rd8 = |o: usize| u64::from_le_bytes(rb[o..o + 8].try_into().unwrap_or([0; 8]));
            let (m, day, ms) = (rd8(pos) as i64, rd8(pos + 8) as i64, rd8(pos + 16));
            let len = u32::from_le_bytes(rb[pos + 24..pos + 28].try_into().unwrap_or([0; 4])) as usize;
            if len > 65_536 || fill - pos < 28 + len {
                bad = true;
                break;
            }
            tap_at(&rb[pos + 28..pos + 28 + len], ms, m, day);
            while st().n > 0 {
                drain(0);
            }
            frames += 1;
            pos += 28 + len;
        }
        file::close(fh);
        let g = agg();
        g.flush();
        let (s, a, h) = (g.stats, g.alerts(), st().h);
        const R: [&str; 6] = ["H1", "H2", "H3", "H4", "H5", "H6"];
        p(format_args!("{{\"label\": \"{}\", \"files\": {}, \"before_day\": null", label, files));
        for (k, v) in [("cred_requests", s.cred_requests), ("requests", s.requests), ("responses", s.responses)] {
            if v > 0 {
                p(format_args!(", \"{}\": {}", k, v));
            }
        }
        p(format_args!(", \"request_sources\": {}, \"private_request_sources\": {}, \"incidents_private_src\": {}, \"pairs10\": {}", s.sources, s.private_sources, a.incidents_private_src, s.pairs10));
        p(format_args!(", \"alert_windows\": {{"));
        for (i, r) in R.iter().enumerate() {
            p(format_args!("{}\"{}\": {}", if i > 0 { ", " } else { "" }, r, a.windows[i]));
        }
        p(format_args!("}}, \"incidents\": {}, \"incidents_by_rule\": {{", a.incidents));
        for (i, r) in R.iter().enumerate() {
            p(format_args!("{}\"{}\": {}", if i > 0 { ", " } else { "" }, r, a.incidents_by_rule[i]));
        }
        p(format_args!("}}, \"sig_hits\": {{"));
        let mut first = true;
        for (i, nm) in hal::httplens::SIG_NAMES.iter().enumerate() {
            if a.sig_hits[i] > 0 {
                p(format_args!("{}\"{}\": {}", if first { "" } else { ", " }, nm, a.sig_hits[i]));
                first = false;
            }
        }
        p(format_args!("}}}}\n"));
        p(format_args!(" [HTTPLENS-REPLAY] {} frames={} analysed={} cap_dropped={} queue_full={} unanalysed={} el0_faults={} el0_restarts={} table_dropped={} read_error={}\n",
            label, frames, h.analysed, h.skipped_rate, h.skipped_full, h.unanalysed, h.faults, h.restarts, s.dropped, bad));
        groups += 1;
    }
    agg().reset();
    p(format_args!(" [HTTPLENS-REPLAY] DONE groups={}\n", groups));
}
