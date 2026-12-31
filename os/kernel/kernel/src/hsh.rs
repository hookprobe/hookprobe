// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Kernel side of `hsh`, the native management shell (ADR 0059 step 4a; docs/design/hsh-native-management-shell.md).
//! The shell is an EL0 excursion server (`el0-hsh`); each command line runs in two bounded excursions:
//!   1. the line goes in; the shell returns text, or ONE management request (a `hal::mgmtabi` message id);
//!   2. the kernel serves the request through `mgmtabi::dispatch` with the SESSION's role (the shell never decides
//!      authority) and re-enters the shell with the fixed reply record; the shell formats it.
//!      A shell fault costs that command only (the server resets, ADR 0050 D5); forwarding never notices.
//!      Transport (R6 = D, operator 2026-11-12): the carrier carries no authority. The web carrier (`POST /api/hsh`,
//!      feature `hsh`) runs lines at the VIEW role on Mission Control's authenticated owner session; a privileged command
//!      (config confirm / rollback / stage) runs only with an HQMGMT1 envelope signed off-device by the owner key, which
//!      the carrier hands to `mgmtabi::dispatch` (EL1) — the same verifier every client uses. No UART carrier is built.

#[cfg(feature = "mctls")]
mod el0 {
    use hal::hshabi::*;

    crate::packed::packed_elf!(fn hsh_elf = "el0_hsh.elf");

    #[cfg(feature = "cm5")]
    pub const BASE: usize = BASE_CM5;
    #[cfg(not(feature = "cm5"))]
    pub const BASE: usize = BASE_QEMU;
    const IO_PAGES: usize = IO_SIZE / 0x1000;
    const STACK_PAGES: usize = STACK_SIZE / 0x1000;
    const RW_MAX: usize = 8;
    #[cfg(feature = "cm5")]
    const BUDGET_US: u64 = 50_000;
    #[cfg(not(feature = "cm5"))]
    const BUDGET_US: u64 = 2_000_000;

    /// H6 (swifi campaign only): every image page of the server (frame, file offset, file bytes, class 0 = text,
    /// 1 = read-only data, 2 = writable data) — the campaign flips bits in any of them and puts them all back.
    #[cfg(feature = "swifi")]
    static mut SWIFI_IMG: ([(usize, usize, usize, u8); 160], usize) = ([(0, 0, 0, 0); 160], 0);
    #[cfg(feature = "swifi")]
    fn swifi_note(f: usize, off: usize, n: usize, class: u8) {
        let t = unsafe { &mut *core::ptr::addr_of_mut!(SWIFI_IMG) };
        if t.1 < t.0.len() {
            t.0[t.1] = (f, off, n, class);
            t.1 += 1;
        }
    }
    #[cfg(feature = "swifi")]
    fn swifi_flip_image(r: u64) -> Option<u8> {
        let t = unsafe { &*core::ptr::addr_of!(SWIFI_IMG) };
        if t.1 == 0 {
            return None;
        }
        let (f, _, n, class) = t.0[(r as usize) % t.1];
        let span = if n > 0 { n } else { 0x1000 };
        let bit = ((r >> 16) as usize) % (span * 8);
        unsafe { *((f + bit / 8) as *mut u8) ^= 1 << (bit % 8) };
        if class == 0 {
            arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
        }
        Some(class)
    }
    #[cfg(feature = "swifi")]
    fn swifi_restore_image() {
        let img = hsh_elf();
        let t = unsafe { &*core::ptr::addr_of!(SWIFI_IMG) };
        for &(f, off, n, class) in &t.0[..t.1] {
            unsafe {
                core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                if n > 0 {
                    if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                }
            }
            if class == 0 {
                arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
            }
        }
    }

    /// The campaign's known lines (H6d): reads, help, the parser's refusals. A line that answers ST_REQUEST gets a
    /// fixed synthetic reply, so the formatter runs too.
    #[cfg(feature = "swifi")]
    pub const KNOWN: [&[u8]; 16] = [
        b"help", b"info", b"version", b"status", b"", b"    ", b"rm -rf", b"a b c d e f g h i j k l m", b"info | cat", b"info; reboot",
        b"$(id)", b"'q'", b"config history", b"reboot", b"info\x1b[2J", b"help version",
    ];

    pub struct Server {
        entry: usize,
        aspace: crate::el0as::El0As,
        sp_top: usize,
        io: [usize; IO_PAGES],
        rw: [(usize, usize, usize); RW_MAX],
        nrw: usize,
        pub calls: u64,
        pub faults: u64,
        /// H4c: replies refused for breaking the call protocol.
        pub complaints: u64,
        pub restarts: u64,
        /// H2: the restart state under the supervisor table's policy (a server faulting on every call is held off).
        sup: hal::superv::Sup,
        pub role: u8,
        /// D1 (abandoned endpoint): the digest of this boot's first `help` answer (taken twice), the probe's reference.
        probe_gold: Option<u64>,
    }
    pub static mut SRV: Option<Server> = None;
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
    /// Map one page into THIS server's own address space (ADR 0065 S0).
    fn map(a: &crate::el0as::El0As, va: usize, pa: usize, exec: bool, write: bool) -> bool {
        use crate::el0as::Map;
        a.map(va, pa, if exec { Map::Code } else if write { Map::Data } else { Map::DataRo })
    }

    /// The server, loaded on first use (once; a failed load is reported and the kernel parses in-kernel).
    pub fn server() -> Option<&'static mut Server> {
        unsafe {
            if !TRIED {
                TRIED = true;
                match load() {
                    Ok(s) => {
                        SRV = Some(s);
                        arch_aarch64::_print(format_args!(" [HSH] EL0 management shell loaded at {:#x} (ADR 0059 step 4a: untrusted command lines are parsed in EL0)\n", BASE));
                    }
                    Err(why) => arch_aarch64::_print(format_args!(" [HSH] EL0 shell FAILED to load ({}) — the shell is unavailable\n", why)),
                }
            }
            (*core::ptr::addr_of_mut!(SRV)).as_mut()
        }
    }

    fn load() -> Result<Server, &'static str> {
        let img = hsh_elf();
        let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
        let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
        let mut s = Server { entry: parsed.entry, aspace, sp_top: BASE + STACK_OFF + STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0, calls: 0, faults: 0, complaints: 0, restarts: 0, sup: hal::superv::Sup::new(hal::superv::entry("el0-hsh").unwrap_or(&hal::superv::TABLE[0])), role: 0, probe_gold: None };
        for g in parsed.segs[..parsed.nsegs].iter() {
            if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
                return Err("segment outside the window"); // the image must stay inside its own window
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
                #[cfg(feature = "swifi")]
                swifi_note(f, g.offset + voff, n, if g.executable() { 0 } else if g.writable() { 2 } else { 1 });
                if g.executable() {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                } else if g.writable() {
                    if s.nrw == RW_MAX {
                        return Err("too many RW pages");
                    }
                    s.rw[s.nrw] = (f, g.offset + voff, n);
                    s.nrw += 1;
                }
                if !map(&aspace, g.vaddr + voff, f, g.executable(), g.writable()) {
                    return Err("map image page refused");
                }
            }
        }
        for p in 0..STACK_PAGES {
            let f = alloc();
            if f == 0 || !map(&aspace, BASE + STACK_OFF + p * 0x1000, f, false, true) {
                return Err("map stack refused");
            }
        }
        for p in 0..IO_PAGES {
            let f = alloc();
            if f == 0 || !map(&aspace, BASE + IO_OFF + p * 0x1000, f, false, true) {
                return Err("map IO refused");
            }
            s.io[p] = f;
        }
        crate::el0as::register("el0-hsh", s.entry, s.aspace);
        Ok(s)
    }

    impl Server {
        fn write(&mut self, mut off: usize, mut src: &[u8]) {
            while !src.is_empty() && off < IO_SIZE {
                let (pg, po) = (off / 0x1000, off % 0x1000);
                let n = src.len().min(0x1000 - po);
                unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.io[pg] + po) as *mut u8, n) };
                off += n;
                src = &src[n..];
            }
        }
        pub fn read(&self, mut off: usize, mut out: &mut [u8]) {
            while !out.is_empty() && off < IO_SIZE {
                let (pg, po) = (off / 0x1000, off % 0x1000);
                let n = out.len().min(0x1000 - po);
                unsafe { core::ptr::copy_nonoverlapping((self.io[pg] + po) as *const u8, out.as_mut_ptr(), n) };
                off += n;
                out = &mut out[n..];
            }
        }
        fn r32(&self, off: usize) -> u32 {
            let mut b = [0u8; 4];
            self.read(off, &mut b);
            u32::from_le_bytes(b)
        }
        /// One command; `(status, out_len)`. A fault / timeout resets the server and reports ST_PANIC.
        pub fn call(&mut self, cmd: u32, input: &[u8]) -> (u32, usize) {
            // H2: inside the restart hold-off (consecutive faults) the call is refused like a fault — fail closed
            // H5: ...or with its CPU budget for this window used up
            if !self.sup.ready(crate::superv::now_ms()) || !crate::superv::cpu_admit(hal::superv::C_HSH) {
                return (ST_PANIC, 0);
            }
            let n = input.len().min(IN_MAX);
            self.write(H_MAGIC, &MAGIC.to_le_bytes());
            self.write(H_ROLE, &(self.role as u32).to_le_bytes());
            self.write(H_CMD, &cmd.to_le_bytes());
            self.write(H_IN_LEN, &(n as u32).to_le_bytes());
            self.write(H_STATUS, &ST_PANIC.to_le_bytes());
            self.write(IN_OFF, &input[..n]);
            self.calls += 1;
            let t0 = crate::clock::ticks();
            let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, BUDGET_US);
            crate::superv::cpu_charge(hal::superv::C_HSH, t0); // H5
            let st = if how == crate::Excursion::Exited { self.r32(H_STATUS) } else { ST_PANIC };
            if st == ST_PANIC {
                self.faults += 1;
                let _ = crate::superv::server_fault("el0-hsh", how == crate::Excursion::Timeout); // H1
                if crate::superv::fault_counts() {
                    let _ = self.sup.fault(crate::superv::now_ms());
                } else {
                    self.sup.fault_uncounted();
                }
                self.reset();
                return (ST_PANIC, 0);
            }
            // H4c: el0-hsh answers ST_TEXT, ST_BAD_CMD or ST_REQUEST (always one REQ_LEN record) — anything else, or a
            // length past the output region, is a broken reply: refused, journaled, the server reset
            let injected = crate::superv::take_injected(hal::superv::C_HSH);
            let n = if injected { OUT_MAX + 1 } else { self.r32(H_OUT_LEN) as usize };
            let why = if n > OUT_MAX || (st == ST_REQUEST && n != REQ_LEN) {
                Some(crate::superv::WHY_BAD_LENGTH)
            } else if !matches!(st, ST_TEXT | ST_BAD_CMD | ST_REQUEST) {
                Some(crate::superv::WHY_BAD_STATUS)
            } else {
                None
            };
            if let Some(why) = why {
                self.complaints += 1;
                let _ = crate::superv::server_complaint("el0-hsh", why);
                if injected || !crate::superv::fault_counts() {
                    self.sup.fault_uncounted();
                } else {
                    let _ = self.sup.fault(crate::superv::now_ms());
                }
                self.reset();
                return (ST_PANIC, 0);
            }
            if self.sup.ok() {
                crate::superv::server_ok("el0-hsh");
            }
            (st, n)
        }
        /// D1 (abandoned endpoint: a server that stops answering its protocol without faulting): the functional probe
        /// of the management shell. `help` at the view role must answer text whose digest equals this boot's first
        /// answer (the text is static). None = not asked (hold-off) or it FAULTED (the fault path handled that);
        /// Some(false) = a wrong answer without a fault -> journaled (kind probe) and reset. `tamper` (self-test only):
        /// treat a right answer as wrong, kept out of the restart policy. Never journaled as a shell command.
        pub fn probe(&mut self, tamper: bool) -> Option<bool> {
            if !self.sup.ready(crate::superv::now_ms()) {
                return None;
            }
            let role = core::mem::replace(&mut self.role, 0);
            let d = self.help_digest();
            let good = match d? {
                0 => false,
                d => match self.probe_gold {
                    Some(g) => d == g,
                    None => match self.help_digest() {
                        Some(d2) if d2 == d => {
                            self.probe_gold = Some(d);
                            true
                        }
                        Some(_) => false,
                        None => return None,
                    },
                },
            };
            self.role = role;
            if good && !tamper {
                return Some(true);
            }
            let _ = crate::superv::server_probe_failed("el0-hsh");
            if tamper {
                self.sup.fault_uncounted();
            } else {
                let _ = self.sup.fault(crate::superv::now_ms());
            }
            self.reset();
            Some(false)
        }
        /// `help` reduced to a digest of (status, length, text); Some(0) = not a text answer; None = it faulted.
        fn help_digest(&mut self) -> Option<u64> {
            let (st, n) = self.call(CMD_LINE, b"help");
            if st == ST_PANIC {
                return None;
            }
            if st != ST_TEXT || n == 0 {
                return Some(0);
            }
            let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ n as u64;
            let mut buf = [0u8; 256];
            let mut off = 0;
            while off < n {
                let c = (n - off).min(buf.len());
                self.read(OUT_OFF + off, &mut buf[..c]);
                for b in &buf[..c] {
                    h = (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01b3);
                }
                off += c;
            }
            Some(h.max(1))
        }
        /// H6 (swifi campaign only): flip one bit in a random page of the server's image. Returns the class hit.
        #[cfg(feature = "swifi")]
        pub fn swifi_flip(&mut self, r: u64) -> Option<u8> {
            swifi_flip_image(r)
        }
        /// H6: a raw call with any command id and input.
        #[cfg(feature = "swifi")]
        pub fn swifi_raw(&mut self, cmd: u32, input: &[u8]) -> u32 {
            self.call(cmd, input).0
        }
        /// H6: put the image back between injections (not counted as a restart).
        #[cfg(feature = "swifi")]
        pub fn swifi_restore(&mut self) {
            swifi_restore_image();
            self.reset();
            self.restarts -= 1;
            self.sup = hal::superv::Sup::new(self.sup.entry);
        }
        /// H6d: known line `k` at the view role, reduced to a digest of (status, length, text) — and of the formatted
        /// answer to a fixed synthetic reply when the line asks the kernel for something. None = it faulted.
        #[cfg(feature = "swifi")]
        pub fn known_call(&mut self, k: usize) -> Option<u64> {
            self.role = 0;
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            let (st, n) = self.call(CMD_LINE, KNOWN[k % KNOWN.len()]);
            if st == ST_PANIC {
                return None;
            }
            let mut fold = |srv: &Server, st: u32, n: usize| {
                h = (h ^ ((st as u64) << 32 | n as u64)).wrapping_mul(0x0000_0100_0000_01b3);
                let mut buf = [0u8; 256];
                let mut off = 0;
                while off < n {
                    let c = (n - off).min(buf.len());
                    srv.read(OUT_OFF + off, &mut buf[..c]);
                    for b in &buf[..c] {
                        h = (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    off += c;
                }
            };
            fold(self, st, n);
            if st == ST_REQUEST && n == REQ_LEN {
                let mut rq = [0u8; 4];
                self.read(OUT_OFF, &mut rq);
                // [msg u16][result u8 = 0][cmd0 u8] + 24 patterned payload bytes
                let mut rep = [0u8; 28];
                rep[..2].copy_from_slice(&rq[..2]);
                rep[3] = rq[2];
                for (i, b) in rep[4..].iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(29).wrapping_add(3);
                }
                let (st2, n2) = self.call(CMD_REPLY, &rep);
                if st2 == ST_PANIC {
                    return None;
                }
                fold(self, st2, n2);
            }
            Some(h)
        }
        /// Fail closed and recover: restore the image's data/bss pages and zero the IO region.
        fn reset(&mut self) {
            self.restarts += 1;
            let img = hsh_elf();
            for i in 0..self.nrw {
                let (f, off, n) = self.rw[i];
                unsafe {
                    core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                    if n > 0 {
                        if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                    }
                }
            }
            for f in self.io.iter() {
                unsafe { core::ptr::write_bytes(*f as *mut u8, 0, 0x1000) };
            }
        }
    }
}


/// Run one command line for a caller holding `role` (view, from the carrier's session); `env` = the carrier's HQMGMT1
/// envelope for a privileged command (empty = none). The envelope goes from the carrier straight to the EL1 verifier
/// in `mgmtabi::dispatch` — the EL0 parser never sees it. The text answer goes into `out`; returns its length.
#[cfg(feature = "mctls")]
pub fn run_line(line: &[u8], role: u8, tag: [u8; 4], now_ms: u64, env: &[u8], out: &mut [u8]) -> usize {
    use hal::hshabi::*;
    let msg_unavail = b"ERROR: Management service unavailable.\n";
    let Some(s) = el0::server() else {
        let n = msg_unavail.len().min(out.len());
        out[..n].copy_from_slice(&msg_unavail[..n]);
        return n;
    };
    s.role = role; // what `help` lists; the kernel decides every request
    let (st, n) = s.call(CMD_LINE, &line[..line.len().min(IN_MAX)]);
    let n = match st {
        ST_TEXT => n,
        ST_REQUEST if n == REQ_LEN => {
            let mut rq = [0u8; REQ_LEN];
            s.read(OUT_OFF, &mut rq);
            let msg = u16::from_le_bytes([rq[0], rq[1]]);
            let arg = u64::from_le_bytes(rq[4..12].try_into().unwrap());
            // phase 2: the kernel authorises (the session's role for view; the envelope for anything above) + serves;
            // the shell formats
            let mut rep = [0u8; IN_MAX];
            rep[..2].copy_from_slice(&msg.to_le_bytes());
            rep[3] = rq[2];
            let (res, len) = crate::mgmtabi::dispatch(msg, role, tag, now_ms, arg, env, &mut rep[4..]);
            rep[2] = res;
            let (st2, n2) = s.call(CMD_REPLY, &rep[..4 + len]);
            if st2 == ST_TEXT { n2 } else { 0 }
        }
        _ => 0,
    };
    if n == 0 && st != ST_TEXT {
        let k = msg_unavail.len().min(out.len());
        out[..k].copy_from_slice(&msg_unavail[..k]);
        return k;
    }
    let k = n.min(out.len()).min(OUT_MAX);
    s.read(OUT_OFF, &mut out[..k]);
    k
}

/// The web carrier (`POST /api/hsh`; the guards — owner session, Origin, CSRF — are the caller's): journal the command
/// words, then run the line at the VIEW role. The carrier carries no authority (R6 = D): a privileged command runs
/// only with `env`, an envelope signed by the owner key, which `mgmtabi::dispatch` verifies.
#[cfg(feature = "hsh")]
pub fn web(line: &[u8], env: &[u8], tag: [u8; 4], now_ms: u64, out: &mut [u8]) -> usize {
    let mut why = [0u8; 64];
    let k = journal_words(line, &mut why);
    let _ = crate::ownerapi::audit_artifact("hsh", 1, &why[..k], tag, now_ms);
    #[cfg(feature = "wifiheal-bench")]
    if let Some(n) = heal_test(line, env, tag, now_ms, out) {
        return n;
    }
    #[cfg(feature = "artstore-bench")]
    if let Some(n) = artstore_test(line, env, tag, now_ms, out) {
        return n;
    }
    #[cfg(feature = "wifi-diag")]
    if let Some(n) = wifi_diag(line, env, tag, now_ms, out) {
        return n;
    }
    run_line(line, hal::mgmtabi::ROLE_VIEW, tag, now_ms, env, out)
}

/// BENCH ONLY (feature `wifi-diag`, never shipped): `wifi diag …`, the ARI capability audit (wifidiag). Reads queue an
/// allow-listed GET; a change needs an owner-signed HQMGMT1 envelope (WIFI_DIAG, arg = wifidiag::arg_for) verified by
/// the same mgmtenv as every privileged operation, and is journaled. The AP loop runs the request; `wifi diag last`
/// returns its result. None = not this command.
#[cfg(feature = "wifi-diag")]
fn wifi_diag(line: &[u8], env: &[u8], tag: [u8; 4], now_ms: u64, out: &mut [u8]) -> Option<usize> {
    use crate::wifidiag as d;
    use core::fmt::Write;
    let rest = line.strip_prefix(b"wifi diag")?;
    if !rest.is_empty() && rest[0] != b' ' {
        return None;
    }
    let mut words: [&[u8]; 6] = [b""; 6];
    let mut n = 0;
    for x in rest.split(|&c| c == b' ').filter(|x| !x.is_empty()) {
        if n == words.len() {
            n += 1;
            break;
        }
        words[n] = x;
        n += 1;
    }
    let mut w = crate::mcstate::JsonBuf::new(out);
    let (q, done) = d::ids();
    match words[0] {
        b"" | b"status" => {
            let _ = write!(w, "wifi diag (BENCH build): queued id {} done id {}\n{}", q, done, d::USAGE);
            return Some(w.len);
        }
        b"last" => {
            let page = core::str::from_utf8(words[1]).ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let _ = write!(w, "wifi diag last: done id {} page {}\n", done, page);
            let k = w.len;
            return Some(k + d::last(page, &mut out[k..]));
        }
        _ => {}
    }
    let Ok(r) = (if n > words.len() { Err(()) } else { d::parse(&words[..n]) }) else {
        let _ = write!(w, "{}", d::USAGE);
        return Some(w.len);
    };
    if let Some(arg) = d::arg_for(&r) {
        let m = hal::mgmtabi::WIFI_DIAG;
        if let Err(why) = crate::mgmtenv::authorise(m, arg, 0, &[0; 32], env, tag, now_ms) {
            let _ = write!(w, "wifi diag {}: {}\n", core::str::from_utf8(words[0]).unwrap_or("?"), why);
            return Some(w.len);
        }
        let queued = d::queue(r);
        crate::mgmtenv::journal(m, queued.is_some(), 0, if queued.is_some() { "accepted" } else { "busy" }, tag, now_ms);
        match queued {
            Some(id) => { let _ = write!(w, "wifi diag {}: accepted, queued id {} (BENCH build) — `wifi diag last` once done id reaches it\n", core::str::from_utf8(words[0]).unwrap_or("?"), id); }
            None => { let _ = write!(w, "wifi diag: busy — request id {} is still waiting for the AP loop\n", q); }
        }
        return Some(w.len);
    }
    match d::queue(r) {
        Some(id) => { let _ = write!(w, "wifi diag {}: queued id {}\n", core::str::from_utf8(words[0]).unwrap_or("?"), id); }
        None => { let _ = write!(w, "wifi diag: busy — request id {} is still waiting for the AP loop\n", q); }
    }
    Some(w.len)
}

/// BENCH ONLY (feature `artstore-bench`, never shipped): `artstore tamper-test <type>`, the ADR 0059 Phase 0.4 metal
/// trigger (upload::tamper_test). Fixed words only (the type name, exact compare). Needs an owner-signed HQMGMT1
/// envelope (ARTSTORE_TAMPER_TEST, arg = the type code) verified by the same mgmtenv as every privileged operation;
/// journaled. Never reboots. None = not this command.
#[cfg(feature = "artstore-bench")]
fn artstore_test(line: &[u8], env: &[u8], tag: [u8; 4], now_ms: u64, out: &mut [u8]) -> Option<usize> {
    use core::fmt::Write;
    let rest = line.strip_prefix(b"artstore tamper-test")?;
    if !rest.is_empty() && rest[0] != b' ' {
        return None;
    }
    let word = rest.trim_ascii();
    let mut w = crate::mcstate::JsonBuf::new(out);
    let ty = core::str::from_utf8(word).ok().and_then(crate::artstore::Ty::from_name).filter(|t| *t != crate::artstore::Ty::Config);
    match ty {
        None => {
            let _ = write!(w, "usage: artstore tamper-test shield_block|shield_allow|ioc|rules|oui|devices|wan|wifi|policy   (BENCH build)\n");
        }
        Some(t) => match crate::upload::tamper_test(t, env, tag, now_ms) {
            Err(why) => {
                let _ = write!(w, "artstore tamper-test {}: {}\n", t.info().name, why);
            }
            Ok(x) => {
                let _ = write!(w, "artstore tamper-test {}: accepted (BENCH build) — tampered active half {} (gen {}) lba {}; the other half holds gen {} — reboot to see the fallback\n",
                    t.info().name, crate::artstore::bench::half_name(x.half), x.gen, x.lba, x.other_gen);
            }
        },
    }
    Some(w.len)
}

/// BENCH ONLY (feature `wifiheal-bench`, never shipped): `wifi heal-test [status|freeze|freeze-once|freeze-dead|busfaults|fwhalt|clear|panic]`,
/// the Wi-Fi self-heal metal trigger (wifiheal::bench). Fixed words only (exact compare, nothing else is parsed in
/// EL1). `status` answers on the session; every change needs an owner-signed HQMGMT1 envelope (WIFI_HEAL_TEST, arg =
/// the op code) verified by the same mgmtenv as every privileged operation, and is journaled. None = not this command.
#[cfg(feature = "wifiheal-bench")]
fn heal_test(line: &[u8], env: &[u8], tag: [u8; 4], now_ms: u64, out: &mut [u8]) -> Option<usize> {
    use crate::wifiheal::bench;
    use core::fmt::Write;
    let rest = line.strip_prefix(b"wifi heal-test")?;
    if !rest.is_empty() && rest[0] != b' ' {
        return None;
    }
    let word = rest.trim_ascii();
    let mut w = crate::mcstate::JsonBuf::new(out);
    let op = if word.is_empty() || word == b"status" { Some(0) } else { bench::op_code(word) };
    match op {
        None => {
            let _ = write!(w, "usage: wifi heal-test [status|freeze|freeze-once|freeze-dead|busfaults|fwhalt|clear|panic]   (BENCH build)\n");
        }
        Some(0) => {}
        Some(code) => {
            let m = hal::mgmtabi::WIFI_HEAL_TEST;
            match crate::mgmtenv::authorise(m, code, 0, &[0; 32], env, tag, now_ms) {
                Err(why) => {
                    let _ = write!(w, "wifi heal-test {}: {}\n", core::str::from_utf8(word).unwrap_or("?"), why);
                }
                Ok(()) => {
                    let ok = bench::set(code);
                    crate::mgmtenv::journal(m, ok, 0, if ok { "accepted" } else { "refused" }, tag, now_ms);
                    let _ = write!(w, "wifi heal-test {}: accepted (BENCH build) — the AP loop applies it on its next tick ([WIFI-HEAL] lines on the console)\n",
                        core::str::from_utf8(word).unwrap_or("?"));
                }
            }
        }
    }
    let (hs, hc, hk, hb, hr, hpr) = crate::wifiheal::status();
    let _ = write!(w, "wifi heal-test: injection mode={} injected_fwhalts={} | self-heal state={} last_class={} kicks={} bounces={} reloads={} after_wifi_reboot={}\n",
        bench::mode_name(), bench::halts(), hs, hc, hk, hb, hr, hpr);
    Some(w.len)
}

/// What the journal keeps of a command line: the first two words (printable ASCII, 24 bytes each), never the
/// arguments (and never the envelope, which is not part of the line).
#[cfg(feature = "hsh")]
pub fn journal_words(line: &[u8], why: &mut [u8; 64]) -> usize {
    let mut k = 0;
    for (i, w) in line.split(|&b| b == b' ').filter(|w| !w.is_empty()).take(2).enumerate() {
        if i > 0 && k < why.len() {
            why[k] = b' ';
            k += 1;
        }
        for &c in w.iter().take(24) {
            if k < why.len() && (0x21..0x7f).contains(&c) {
                why[k] = c;
                k += 1;
            }
        }
    }
    k
}

/// D1: the functional probe of el0-hsh, only when it is loaded (the probe never loads it). None = not loaded.
#[cfg(feature = "mctls")]
pub fn probe(tamper: bool) -> Option<bool> {
    unsafe { (*core::ptr::addr_of_mut!(el0::SRV)).as_mut() }?.probe(tamper)
}

/// [P-probe-hsh] (QEMU): the probe answers; a simulated wrong answer is journaled kind probe and the shell reset (a
/// restart, the restart policy untouched); the next probe answers; the entry closes Recovered.
#[cfg(all(feature = "hsh", feature = "mctls", not(feature = "cm5")))]
pub fn probe_selftest() -> bool {
    let Some(r0) = el0::server().map(|s| s.restarts) else {
        arch_aarch64::_print(format_args!(" [P-probe-hsh] FAIL — the EL0 shell is not loaded\n"));
        return false;
    };
    let saved = crate::superv::swap(hal::superv::Journal::new());
    let good = probe(false) == Some(true);
    let wrong = probe(true) == Some(false);
    let counted = el0::server().is_some_and(|s| s.restarts == r0 + 1);
    let again = probe(false) == Some(true);
    let j = crate::superv::journal();
    let c = hal::superv::component_id("el0-hsh");
    let journaled = j.newest_first().any(|e| e.component == c && e.kind == hal::superv::Kind::Probe && e.outcome == hal::superv::Outcome::Recovered);
    let _ = crate::superv::swap(saved);
    let pass = good && wrong && counted && again && journaled;
    arch_aarch64::_print(format_args!(
        " [P-probe-hsh] {} — D1 abandoned endpoint, the functional probe of el0-hsh: help answers its recorded text={} a wrong answer (no fault) is caught={} reset as a restart={} the next probe answers={} journaled kind probe, closed Recovered={}\n",
        if pass { "PASS" } else { "FAIL" }, good, wrong, counted, again, journaled
    ));
    pass
}

/// H4c drill (QEMU): a broken reply is refused (ST_PANIC), the server reset as a restart (not a fault, the restart policy
/// untouched) and the next `help` line answers text again. None = no EL0 shell.
#[cfg(all(feature = "hsh", feature = "mctls", not(feature = "cm5")))]
pub fn complain_drill() -> Option<bool> {
    use hal::hshabi::{CMD_LINE, ST_PANIC, ST_TEXT};
    let s = el0::server()?;
    s.role = 0;
    let (r0, f0, c0) = (s.restarts, s.faults, s.complaints);
    crate::superv::inject_bad_reply(hal::superv::C_HSH);
    let refused = s.call(CMD_LINE, b"help").0 == ST_PANIC;
    let counted = s.restarts == r0 + 1 && s.faults == f0 && s.complaints == c0 + 1;
    let (st, n) = s.call(CMD_LINE, b"help");
    Some(refused && counted && st == ST_TEXT && n > 0)
}

/// A test envelope signed with `k` (QEMU self-tests only; the device never holds the real K_own).
#[cfg(all(feature = "hsh", not(feature = "cm5")))]
fn test_envelope(k: &ed25519_compact::KeyPair, e: &hal::mgmtabi::Envelope) -> [u8; hal::mgmtabi::ENV_LEN] {
    let body = e.body();
    let sig = k.sk.sign(&hal::mgmtabi::envelope_msg(&body)[..], Some(ed25519_compact::Noise::from_slice(&[7u8; 16]).unwrap()));
    let mut o = [0u8; hal::mgmtabi::ENV_LEN];
    o[..hal::mgmtabi::ENV_BODY].copy_from_slice(&body);
    o[hal::mgmtabi::ENV_BODY..].copy_from_slice(&sig[..]);
    o
}

/// [P-hsh-web] (QEMU / mc-e2e): R6 = D on the web carrier, end to end through the EL0 shell. View commands answer on
/// the session alone; confirm / rollback without an envelope are refused; a valid owner-signed envelope bound to the
/// bundle in force is accepted; a wrong key, another device, another boot, a replayed sequence, a confirm for
/// generation N while N+1 is on trial, an envelope for another operation and a tampered byte are refused; every
/// configuration request is journaled with its outcome; the journal keeps command words only.
#[cfg(all(feature = "hsh", not(feature = "cm5")))]
pub fn selftest_web(now_ms: u64) -> bool {
    use hal::mgmtabi as m;
    crate::cfgd::set_selftest(true); // an accepted confirm reaches cfgd, which then changes nothing
    let saved = (crate::anchor::owner(), crate::anchor::owner_gen());
    crate::mgmtabi::test_reset();
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([0x6b; 32])); // test K_own (this test only)
    let other = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([0x6c; 32]));
    crate::anchor::install_owner(Some(*kp.pk), 1);
    let dig_n = [0x4e; 32];
    let dig_n1 = [0x4f; 32];
    let posed = crate::cfgd::test_pose(8, dig_n1, true); // generation 8 (digest N+1) is on trial
    let t = [0x3e, 0xb0, 0, 1];
    let mut b = [0u8; 2048];
    let mut run = |l: &[u8], env: &[u8]| -> ([u8; 2048], usize) {
        let n = web(l, env, t, now_ms, &mut b);
        (b, n)
    };
    let has = |r: &([u8; 2048], usize), s: &[u8]| r.0[..r.1].windows(s.len()).any(|w| w == s);
    let c = crate::mgmtabi::challenge();
    let mk = |seq: u64, msg: u16, gen: u64, dig: [u8; 32]| m::Envelope { msg, device_id: c.device_id, epoch: c.epoch, seq, arg: 0, generation: gen, digest: dig };
    let j0 = crate::mgmtenv::journaled().0;
    let view = has(&run(b"info", &[]), b"HEQK Management Environment") && has(&run(b"config status", &[]), b"config:")
        && has(&run(b"owner challenge", &[]), b"HQMGMT1") && c.owner_enrolled && c.on_trial && c.generation == 8 && c.digest == dig_n1;
    let session_only = has(&run(b"config confirm", &[]), b"needs an owner-signed envelope")
        && has(&run(b"config rollback", &[]), b"needs an owner-signed envelope")
        && has(&run(b"config stage 00000000000000aa", &[]), b"needs an owner-signed envelope");
    let wrong_key = has(&run(b"config confirm", &test_envelope(&other, &mk(1, m::CFG_CONFIRM, 8, dig_n1))), b"not the owner key");
    let mut e = mk(2, m::CFG_CONFIRM, 8, dig_n1);
    e.device_id[0] ^= 1;
    let wrong_dev = has(&run(b"config confirm", &test_envelope(&kp, &e)), b"another device");
    let mut e = mk(3, m::CFG_CONFIRM, 8, dig_n1);
    e.epoch[0] ^= 1;
    let wrong_boot = has(&run(b"config confirm", &test_envelope(&kp, &e)), b"another boot");
    let stale_n = has(&run(b"config confirm", &test_envelope(&kp, &mk(4, m::CFG_CONFIRM, 7, dig_n))), b"something else is on trial");
    let other_op = has(&run(b"config confirm", &test_envelope(&kp, &mk(5, m::CFG_ROLLBACK, 8, dig_n1))), b"another operation");
    let mut tampered = test_envelope(&kp, &mk(6, m::CFG_CONFIRM, 8, dig_n1));
    tampered[40] ^= 0x01; // one byte of the sequence, after signing
    let tamper = has(&run(b"config confirm", &tampered), b"not the owner key");
    let malformed = has(&run(b"config confirm", &[0u8; 10]), b"malformed envelope");
    // the valid one: reaches cfgd (which, in self-test mode, changes nothing)
    let good_env = test_envelope(&kp, &mk(7, m::CFG_CONFIRM, 8, dig_n1));
    let good = has(&run(b"config confirm", &good_env), b"self-test: no state change");
    let replay = has(&run(b"config confirm", &good_env), b"replayed or stale");
    let older = has(&run(b"config confirm", &test_envelope(&kp, &mk(6, m::CFG_CONFIRM, 8, dig_n1))), b"replayed or stale");
    let (j1, last_msg, last_ok) = crate::mgmtenv::journaled();
    // 13 configuration requests above (3 session-only + 7 refused envelopes + valid + replay + older)
    let jn = j1 - j0;
    let journaled = jn == 13 && last_msg == m::CFG_CONFIRM && !last_ok;
    let mut w = [0u8; 64];
    let jw = journal_words(b"  config\x01 \x1bstage 00000000000000aa", &mut w);
    let words = &w[..jw] == b"config stage";
    // the owner-side tool and this verifier agree byte for byte: an envelope made by `policy-sign.py mgmt-sign` with
    // the test key (device 00..0f, epoch 0102..08, seq 42, confirm, generation 9, digest 5a..) parses to those fields,
    // re-encodes to the same body and verifies under the test public key
    const KAT: &[u8; 312] = b"48514d474d54310001001400000102030405060708090a0b0c0d0e0f01020304050607082a00000000000000000000000000000009000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5adfc7bdb7a85f4a16d96169c3d59a2637e34e004846b55873df5462fe705386a8214d8586401693da20cf3c71ee015f959484845e59d366148730d8ec761d020e";
    let mut kat = [0u8; m::ENV_LEN];
    let tool = crate::mgmtenv::unhex(KAT, &mut kat)
        && m::Envelope::parse(&kat).is_some_and(|(e, sig)| {
            let want = m::Envelope { msg: m::CFG_CONFIRM, device_id: core::array::from_fn(|i| i as u8), epoch: [1, 2, 3, 4, 5, 6, 7, 8], seq: 42, arg: 0, generation: 9, digest: [0x5a; 32] };
            e == want && e.body()[..] == kat[..m::ENV_BODY]
                && ed25519_compact::Signature::from_slice(&sig).is_ok_and(|s| kp.pk.verify(&m::envelope_msg(&e.body())[..], &s).is_ok())
        });
    // the same verifier for Mission Control's owner endpoints (factory reset, owner-key rotation, upload activate /
    // rollback): each binds its own target; a mismatch is refused, the exact binding accepted, refusals journaled
    let cur_fp = crate::mgmtenv::fp8(&kp.pk);
    let new_pk = [0x77u8; 32];
    let new_dg = boot_abi::sha256::digest(&new_pk);
    let s0 = crate::mgmtenv::next_seq();
    let env = |seq: u64, msg: u16, arg: u64, gen: u64, dg: [u8; 32]| test_envelope(&kp, &m::Envelope { msg, device_id: c.device_id, epoch: c.epoch, seq, arg, generation: gen, digest: dg });
    let auth = |e: &[u8], msg: u16, arg: u64, gen: u64, dg: &[u8; 32]| crate::mgmtenv::authorise(msg, arg, gen, dg, e, t, now_ms);
    let j2 = crate::mgmtenv::journaled().0;
    let ep_reset = auth(&env(s0, m::OWNER_FACTORY_RESET, 0, 0, [0; 32]), m::OWNER_FACTORY_RESET, 0, 0, &[0; 32]).is_ok()
        && auth(&env(s0 + 1, m::OWNER_FACTORY_RESET, 1, 0, [0; 32]), m::OWNER_FACTORY_RESET, 0, 0, &[0; 32]) == Err(crate::mgmtenv::REASONS[8]);
    let ep_rotate = auth(&env(s0 + 2, m::ANCHOR_ROTATE, cur_fp, 2, [0x11; 32]), m::ANCHOR_ROTATE, cur_fp, 2, &new_dg) == Err(crate::mgmtenv::OTHER_TARGET)
        && auth(&env(s0 + 3, m::ANCHOR_ROTATE, cur_fp ^ 1, 2, new_dg), m::ANCHOR_ROTATE, cur_fp, 2, &new_dg) == Err(crate::mgmtenv::REASONS[8])
        && auth(&env(s0 + 4, m::ANCHOR_ROTATE, cur_fp, 2, new_dg), m::ANCHOR_ROTATE, cur_fp, 2, &new_dg).is_ok();
    let ep_activate = auth(&env(s0 + 5, m::UPLOAD_ACTIVATE, 5, 3, [0x33; 32]), m::UPLOAD_ACTIVATE, 5, 4, &[0x33; 32]) == Err(crate::mgmtenv::OTHER_TARGET)
        && auth(&env(s0 + 6, m::UPLOAD_ACTIVATE, 5, 3, [0x33; 32]), m::UPLOAD_ACTIVATE, 9, 3, &[0x33; 32]) == Err(crate::mgmtenv::REASONS[8])
        && auth(&env(s0 + 7, m::UPLOAD_ACTIVATE, 5, 3, [0x33; 32]), m::UPLOAD_ACTIVATE, 5, 3, &[0x33; 32]).is_ok();
    let ep_replay = auth(&env(s0 + 7, m::UPLOAD_ACTIVATE, 5, 3, [0x33; 32]), m::UPLOAD_ACTIVATE, 5, 3, &[0x33; 32]) == Err(crate::mgmtenv::REASONS[7]);
    // six refusals above (reset other-op; rotate other-target + other-op; activate other-target + other-op; replay) —
    // the accepted ones are journaled by their own handlers, not by the verifier
    let ep_jn = crate::mgmtenv::journaled().0 - j2;
    let ep_journal = ep_jn == 6;
    let endpoints = ep_reset && ep_rotate && ep_activate && ep_replay && ep_journal;
    // BENCH ONLY: the Wi-Fi self-heal trigger — status on the session; a change only with an envelope bound to its op
    #[cfg(feature = "wifiheal-bench")]
    let heal = {
        use crate::wifiheal::bench as hb;
        let saved = hb::selftest_enter();
        let st = has(&run(b"wifi heal-test", &[]), b"injection mode=off") && has(&run(b"wifi heal-test status", &[]), b"self-heal state=");
        let bare = has(&run(b"wifi heal-test freeze", &[]), b"needs an owner-signed envelope") && !hb::frozen();
        let s1 = crate::mgmtenv::next_seq();
        let other = has(&run(b"wifi heal-test freeze", &test_envelope(&kp, &mk(s1, m::WIFI_HEAL_TEST, 0, [0; 32]))), b"another operation") && !hb::frozen();
        let mut e = mk(s1 + 1, m::WIFI_HEAL_TEST, 0, [0; 32]);
        e.arg = hb::OP_FREEZE;
        let on = has(&run(b"wifi heal-test freeze", &test_envelope(&kp, &e)), b"accepted") && hb::frozen();
        let mut e = mk(s1 + 2, m::WIFI_HEAL_TEST, 0, [0; 32]);
        e.arg = hb::OP_CLEAR;
        let off = has(&run(b"wifi heal-test clear", &test_envelope(&kp, &e)), b"injection mode=off") && !hb::frozen();
        let usage = has(&run(b"wifi heal-test reboot", &[]), b"usage: wifi heal-test");
        hb::selftest_leave(saved);
        let pass = st && bare && other && on && off && usage;
        arch_aarch64::_print(format_args!(" [P-hsh-heal-bench] {} — BENCH ONLY wifi heal-test on the web carrier: status on the session={} change without an envelope refused={} envelope for another op refused={} signed freeze accepted + applied={} signed clear={} unknown word = usage={}\n",
            if pass { "PASS" } else { "FAIL" }, st, bare, other, on, off, usage));
        pass
    };
    #[cfg(not(feature = "wifiheal-bench"))]
    let heal = true;
    // BENCH ONLY: the artifact-store tamper trigger — a change only with an envelope bound to its type; without the
    // feature the shell does not know the command and a validly signed msg-41 envelope is never consumed
    #[cfg(feature = "artstore-bench")]
    let art = {
        let s1 = crate::mgmtenv::next_seq();
        let bare = has(&run(b"artstore tamper-test devices", &[]), b"needs an owner-signed envelope");
        let mut e = mk(s1, m::ARTSTORE_TAMPER_TEST, 0, [0; 32]);
        e.arg = crate::artstore::Ty::Ioc as u64;
        let other = has(&run(b"artstore tamper-test devices", &test_envelope(&kp, &e)), b"another operation");
        let mut e = mk(s1 + 1, m::ARTSTORE_TAMPER_TEST, 0, [0; 32]);
        e.arg = crate::artstore::Ty::Devices as u64;
        // no store on this QEMU carrier: the envelope verifies, the handler refuses
        let reached = has(&run(b"artstore tamper-test devices", &test_envelope(&kp, &e)), b"artstore tamper-test devices: refused: no artifact store");
        let usage = has(&run(b"artstore tamper-test config", &[]), b"usage: artstore tamper-test") && has(&run(b"artstore tamper-test", &[]), b"usage:");
        let pass = bare && other && reached && usage;
        arch_aarch64::_print(format_args!(" [P-hsh-artstore-bench] {} — BENCH ONLY artstore tamper-test on the web carrier: no envelope refused={} envelope for another type refused={} signed envelope reaches the handler={} config / no type = usage={}\n",
            if pass { "PASS" } else { "FAIL" }, bare, other, reached, usage));
        pass
    };
    #[cfg(not(feature = "artstore-bench"))]
    let art = {
        let s1 = crate::mgmtenv::next_seq();
        let mut e = mk(s1, m::ARTSTORE_TAMPER_TEST, 0, [0; 32]);
        e.arg = 5; // devices
        has(&run(b"artstore tamper-test devices", &test_envelope(&kp, &e)), b"Unknown command") && crate::mgmtenv::next_seq() == s1
    };
    // no owner key enrolled: nothing is privileged-capable
    crate::anchor::install_owner(None, 0);
    let no_owner = has(&run(b"config confirm", &test_envelope(&kp, &mk(8, m::CFG_CONFIRM, 8, dig_n1))), b"no owner key enrolled");
    crate::cfgd::test_pose(posed.0, posed.1, posed.2);
    crate::mgmtabi::test_reset();
    crate::anchor::install_owner(saved.0, saved.1);
    crate::cfgd::set_selftest(false);
    let pass = view && session_only && wrong_key && wrong_dev && wrong_boot && stale_n && other_op && tamper && malformed && good && replay && older && journaled && words && no_owner && tool && endpoints && heal && art;
    arch_aarch64::_print(format_args!(
        " [P-hsh-web] {} — R6 = D (owner-signed HQMGMT1 envelopes; the carrier carries no authority) on the web carrier POST /api/hsh: view commands on the session alone={} confirm / rollback / stage on the session alone refused={} wrong key={} another device={} another boot={} confirm for gen N while N+1 on trial={} another operation={} tampered byte={} malformed={} all refused; a valid envelope accepted={} replay / older sequence refused={} every request journaled with its outcome={} ({} of 13) journal keeps command words only={} no owner key = nothing privileged={} policy-sign.py mgmt-sign vector verifies byte for byte={} owner endpoints — factory reset (exact accepted, other operation refused)={} rotate bound to current + new key (other target / other current key refused, exact accepted)={} upload activate bound to type + generation + digest (other generation / other type refused, exact accepted)={} replay refused={} refusals journaled={} ({} of 6) msg 41 artstore tamper-test (BENCH: envelope-only; default build: Unknown command, envelope not consumed)={}\n",
        if pass { "PASS" } else { "FAIL" }, view, session_only, wrong_key, wrong_dev, wrong_boot, stale_n, other_op, tamper, malformed, good, replay && older, journaled, jn, words, no_owner, tool, ep_reset, ep_rotate, ep_activate, ep_replay, ep_journal, ep_jn, art
    ));
    pass
}

/// (loaded, commands, faults, restarts)
/// Load the EL0 shell now if it is not loaded yet (it otherwise loads on first use); true when it is loaded. The CM5
/// AP beat uses it for the S0 isolation report over every resident server.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn ensure_loaded() -> bool {
    #[cfg(feature = "mctls")]
    return el0::server().is_some();
    #[cfg(not(feature = "mctls"))]
    false
}

/// H6 campaign access to the EL0 shell server.
#[cfg(all(feature = "swifi", feature = "mctls"))]
pub fn swifi() -> Option<&'static mut el0::Server> {
    el0::server()
}

pub fn stats() -> (bool, u64, u64, u64) {
    #[cfg(feature = "mctls")]
    if let Some(s) = unsafe { (*core::ptr::addr_of!(el0::SRV)).as_ref() } {
        return (true, s.calls, s.faults, s.restarts);
    }
    (false, 0, 0, 0)
}

/// [P-hsh] + [P-mgmtabi] (QEMU and metal): the parser's limits (§9, §15), every read command through the two-phase
/// path, role enforcement in the kernel, unknown messages, and EL0 fault containment.
#[cfg(feature = "mctls")]
pub fn selftest(now_ms: u64) -> bool {
    crate::cfgd::set_selftest(true);
    let r = selftest_inner(now_ms);
    crate::cfgd::set_selftest(false);
    r
}

#[cfg(feature = "mctls")]
fn selftest_inner(now_ms: u64) -> bool {
    use hal::mgmtabi as m;
    let mut o = [0u8; 2048];
    let run = |l: &[u8], role: u8| -> ([u8; 2048], usize) {
        let mut b = [0u8; 2048];
        let n = run_line(l, role, [0x5e, 0x1f, 0, 0], now_ms, &[], &mut b);
        (b, n)
    };
    let has = |r: &([u8; 2048], usize), s: &[u8]| r.0[..r.1].windows(s.len()).any(|w| w == s);
    let v = m::ROLE_VIEW;
    // parser (§9 / §15)
    let empty = run(b"", v).1 == 0 && run(b"    ", v).1 == 0;
    let long = [b'a'; 256];
    let at_max = {
        let mut l = [b' '; 255];
        l[..4].copy_from_slice(b"help");
        has(&run(&l, v), b"version")
    };
    let over = has(&run(&long, v), b"longer than 255");
    let toks = has(&run(b"a b c d e f g h i j k l m", v), b"more than 12 tokens");
    let big = {
        let mut l = [b'x'; 70];
        l[0] = b'h';
        has(&run(&l, v), b"longer than 64")
    };
    let nonascii = has(&run("info \u{e9}".as_bytes(), v), b"printable ASCII") && has(&run(b"info\0", v), b"printable ASCII")
        && has(&run(b"info\x1b[2J", v), b"printable ASCII");
    let ops = [&b"info | cat"[..], b"info; reboot", b"info && x", b"info > f", b"$(id)", b"`id`", b"info*", b"'q'"]
        .iter()
        .all(|l| has(&run(l, v), b"not supported") || has(&run(l, v), b"Invalid argument"));
    let unknown = has(&run(b"rm -rf", v), b"Unknown command");
    let later = has(&run(b"config history", v), b"not supported") && has(&run(b"reboot", v), b"not supported");
    let parser = empty && at_max && over && toks && big && nonascii && ops && unknown && later;
    // every read command, formatted from the ABI reply (never printed before it)
    let reads = has(&run(b"info", v), b"HEQK Management Environment") && has(&run(b"version", v), b"HEQK ")
        && has(&run(b"uptime", v), b"up ") && has(&run(b"wan status", v), b"wan:") && has(&run(b"interface show wan", v), b"wan:")
        && has(&run(b"qsecbit status", v), b"qsecbit:") && has(&run(b"config status", v), b"config:")
        && has(&run(b"owner status", v), b"vendor key:") && has(&run(b"security posture", v), b"LAN/WAN parsers:")
        && has(&run(b"help", v), b"config status");
    // role enforcement is the KERNEL's: a session without a role is denied; help shows only what the role allows
    let denied = has(&run(b"info", 0), b"Permission denied") && !has(&run(b"help", 0), b"config status");
    // the ABI directly: every read message replies with exactly its record; an unknown id is refused
    let mut rec = [0u8; 256];
    let abi = [m::GET_INFO, m::GET_WAN, m::GET_QSECBIT, m::GET_CONFIG, m::GET_ANCHOR, m::GET_PARSERS]
        .iter()
        .all(|&id| crate::mgmtabi::dispatch(id, v, [0; 4], now_ms, 0, &[], &mut rec) == (m::R_OK, m::reply_len(id).unwrap()))
        && crate::mgmtabi::dispatch(999, m::ROLE_OWNER, [0; 4], now_ms, 0, &[], &mut rec).0 == m::R_UNKNOWN
        && crate::mgmtabi::dispatch(m::GET_INFO, 0, [0; 4], now_ms, 0, &[], &mut rec).0 == m::R_DENIED;
    // step 4b + R6 = D: configuration operations — refused on any session role without an owner-signed envelope
    // (the full envelope matrix is [P-hsh-web]); the challenge reports what an envelope must bind
    let refused = |msg: u16, role: u8| -> bool {
        let mut r = [0u8; 256];
        match crate::mgmtabi::dispatch(msg, role, [0; 4], now_ms, 0, &[], &mut r) {
            (m::R_OK, n) if n == m::ACT_LEN => {
                let a = m::Act::decode(r[..m::ACT_LEN].try_into().unwrap());
                !a.ok && a.reason_str().contains("envelope")
            }
            _ => false,
        }
    };
    let cfg_refused = has(&run(b"config confirm", v), b"envelope") && has(&run(b"config rollback", v), b"envelope")
        && has(&run(b"config stage 00000000000000aa", v), b"envelope")
        && [m::CFG_CONFIRM, m::CFG_ROLLBACK, m::CFG_STAGE].iter().all(|&msg| refused(msg, m::ROLE_OWNER) && refused(msg, v));
    let chal = {
        let mut r = [0u8; 256];
        crate::mgmtabi::dispatch(m::OWNER_CHALLENGE, v, [0; 4], now_ms, 0, &[], &mut r) == (m::R_OK, m::CHAL_LEN)
            && m::Challenge::decode(r[..m::CHAL_LEN].try_into().unwrap()).device_id == crate::config_device_id()
    };
    let retired = has(&run(b"owner elevate 00 11", v), b"not supported");
    let abi = abi && cfg_refused && chal && retired;
    // fault containment: a deliberate EL0 fault resets the shell, counted; the next command answers
    let (_, _, f0, r0) = stats();
    let faulted = el0::server().is_some_and(|s| crate::superv::deliberate(|| s.call(hal::hshabi::CMD_SELFTEST_FAULT, &[]).0) == hal::hshabi::ST_PANIC);
    let (_, _, f1, r1) = stats();
    let contained = faulted && f1 == f0 + 1 && r1 == r0 + 1 && has(&run(b"version", v), b"HEQK ");
    // H2 (the supervisor table's policy on a real server): two faults in a row -> the shell is held off — the next call
    // is refused WITHOUT an excursion (no new fault, no restart) — and answers again once the 50 ms hold-off is over
    let held = {
        let fault = |s: &mut el0::Server| crate::superv::drill(|| s.call(hal::hshabi::CMD_SELFTEST_FAULT, &[]).0) == hal::hshabi::ST_PANIC;
        let two = el0::server().is_some_and(|s| fault(s) && fault(s));
        let (_, _, f2, r2) = stats();
        // The next call must come within the hold-off. On a busy build host an emulated 50 ms can pass before it does; then
        // it runs, which is right, and its fault doubles the hold-off. So: a call is refused at the latest when the
        // hold-off is 1.6 s. Without any hold-off none ever is, and this fails.
        let refused = (0..6).any(|_| {
            let (_, _, f, r) = stats();
            let st = el0::server().map(|s| crate::superv::drill(|| s.call(hal::hshabi::CMD_SELFTEST_FAULT, &[]).0));
            let (_, _, f3, r3) = stats();
            st == Some(hal::hshabi::ST_PANIC) && (f3, r3) == (f, r)
        });
        let t0 = crate::superv::now_ms();
        let again = loop {
            let left = crate::superv::now_ms() < t0 + 2_000;
            if has(&run(b"version", v), b"HEQK ") || !left {
                break left;
            }
        };
        two && f2 == f1 + 2 && r2 == r1 + 2 && refused && again
    };
    let _ = &mut o;
    let pass = parser && reads && denied && abi && contained && held;
    arch_aarch64::_print(format_args!(
        " [P-hsh] {} — ADR 0059 step 4a hsh (EL0 excursion shell, two-phase line -> mgmtabi -> text): parser limits (empty, 255 B at/over, 12 tokens, 64-B token, non-ASCII / NUL / control, shell operators, unknown, 4b/4c not supported)={} every read command formatted from its ABI reply={} the kernel enforces the role (no role -> denied, help hides)={} a deliberate EL0 fault is contained and the next command answers={} H2: two faults in a row hold the shell off (refused with no excursion), it answers again after the hold-off={}\n",
        if pass { "PASS" } else { "FAIL" }, parser, reads, denied, contained, held
    ));
    arch_aarch64::_print(format_args!(
        " [P-mgmtabi] {} — ADR 0059 D9 management ABI: every read message answers with exactly its fixed record from the /api producers, an unknown id is refused, a caller without the role is denied; config confirm / rollback / stage refused on every session role without an owner-signed HQMGMT1 envelope, the challenge reports what to bind, session elevation retired (R6 = D)={}\n",
        if abi { "PASS" } else { "FAIL" }, abi
    ));
    pass && abi
}
