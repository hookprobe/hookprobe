// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Kernel side of the EL0 TLS server (ADR 0050 D2 / ADR 0051): load `el0-tlshost` into EL0, then drive it
//! one command per BOUNDED excursion (`crate::excursion_bounded`, ADR 0050 D5). The kernel keeps TCP and
//! only ever passes ciphertext in / gets ciphertext + plaintext back. A timeout or fault fails the HTTPS
//! service closed (all TLS sessions dropped, the server image reset and re-initialised) — forwarding, the
//! IPS and plain-HTTP Mission Control are unaffected.

use hal::tlsabi::*;

macro_rules! kprint {
    ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) };
} #[cfg(not(feature = "visitors"))] macro_rules! side { ($h:expr) => { 0 } } #[cfg(feature = "visitors")] macro_rules! side { ($h:expr) => { $h.key } } #[cfg(all(feature = "cloud", not(feature = "cm5")))] #[path = "vmcert.rs"] pub mod vmcert;

// The server's ELF is stored in the image as one LZ4 block (image budget under HBoot's 5 MiB limit) and unpacked
// at every load, reset and restore (kernel/src/packed.rs): a reset restores from what the boot signature covers.
crate::packed::packed_elf!(fn tlshost_elf = "el0_tlshost.elf");

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;

const IO_PAGES: usize = IO_SIZE / 0x1000;
const HEAP_PAGES: usize = HEAP_SIZE / 0x1000;
const STACK_PAGES: usize = STACK_SIZE / 0x1000;
/// RW image pages (data + bss) the reset path re-copies / zeroes.
const RW_MAX: usize = 16;

/// Per-command time budget. The handshake (ECDSA sign + X25519) is the slowest command; QEMU's TCG is
/// ~two orders of magnitude slower than the A76.
#[cfg(feature = "cm5")]
const BUDGET_US: u64 = 250_000;
#[cfg(not(feature = "cm5"))]
const BUDGET_US: u64 = 5_000_000;

pub struct Reply {
    pub status: u32,
    pub tls_len: usize,
    pub plain_len: usize,
    pub flags: u32,
}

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
/// One flipped bit in a random image page (in its file-backed bytes; anywhere in a bss page). Returns the class hit.
#[cfg(feature = "swifi")]
pub fn swifi_flip_image(r: u64) -> Option<u8> {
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
/// Put every image page back from the signed ELF (text and read-only data too — a normal reset restores only the
/// writable pages, because nothing in EL0 can write the others).
#[cfg(feature = "swifi")]
pub fn swifi_restore_image() {
    let t = unsafe { &*core::ptr::addr_of!(SWIFI_IMG) };
    let img = tlshost_elf();
    for &(f, off, n, class) in &t.0[..t.1] {
        unsafe {
            core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
            if let Some(src) = img.get(off..off + n) {
                core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n);
            }
        }
        if class == 0 {
            arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
        }
    }
}


/// The requests the functional probe and the H6 campaign workload replay through the HTTP parser.
pub const KNOWN: [&[u8]; 8] = [
    b"GET / HTTP/1.1\r\nHost: heqk.local\r\n\r\n",
    b"GET /api/health?x=1&y=two HTTP/1.1\r\nHost: 10.99.0.1\r\nCookie: s=abcdef0123456789\r\nAccept: */*\r\n\r\n",
    b"POST /api/login HTTP/1.1\r\nHost: heqk.local\r\nContent-Length: 11\r\nContent-Type: application/x-www-form-urlencoded\r\nOrigin: https://heqk.local\r\n\r\ntoken=abcde",
    b"POST /api/owner-rules HTTP/1.1\r\nHost: heqk.local\r\nX-HQ-CSRF: 0011223344556677\r\nContent-Length: 0\r\n\r\n",
    b"HEAD /index.html HTTP/1.0\r\n\r\n",
    b"GET /a/very/long/path/that/goes/on/and/on/and/on/and/on/and/on/and/on/and/on/and/on/and/on/and/on/and/on HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: heqk.local\r\n", // incomplete
    b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 not http at all", // a TLS record on the plain port
];
pub struct TlsHost {
    entry: usize,
    aspace: crate::el0as::El0As,
    sp_top: usize,
    io: [usize; IO_PAGES],
    heap: [usize; HEAP_PAGES],
    rw: [(usize, usize, usize); RW_MAX], // (frame, file offset, file bytes in this page)
    nrw: usize,
    init_blob: [u8; 4096],
    init_len: usize,
    /// TLS can serve (a certificate is installed and INIT succeeded).
    pub ready: bool,
    /// The device's TLS public key (SEC1 uncompressed) — what provisioning certifies (ADR 0051 D3).
    pub pubkey: [u8; 65],
    pub calls: u32,
    pub timeouts: u32,
    pub faults: u32,
    /// H4c: replies refused for breaking the call protocol.
    pub complaints: u32,
    pub restarts: u32,
    /// H2: the restart state under the supervisor table's policy.
    sup: hal::superv::Sup,
    /// A reset left the server un-initialised: the next permitted call re-INITs it first. (The reset used to re-INIT
    /// through `call` itself — an INIT that faulted reset again and recursed without bound.)
    need_init: bool,
    /// H6c: the known-answer digests the functional probe recorded this boot (None = not recorded yet).
    probe_gold: [Option<u64>; KNOWN.len()],
    pub tls_errors: u32, #[cfg(feature = "visitors")] key: u8, // 0 = Mission Control's, else `WEBSITE`
}

static mut HOST: crate::slot::Slot<TlsHost> = crate::slot::Slot::empty();

/// The loaded server, if any.
#[allow(static_mut_refs)]
pub fn host() -> Option<&'static mut TlsHost> {
    unsafe { HOST.as_mut() }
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

/// Map one page into the host's own address space (ADR 0065 S0).
fn map(a: &crate::el0as::El0As, va: usize, pa: usize, exec: bool, write: bool) -> bool {
    use crate::el0as::Map;
    a.map(va, pa, if exec { Map::Code } else if write { Map::Data } else { Map::DataRo })
}

impl TlsHost {
    /// Load the image, map heap/stack/IO, and initialise it with the device key `scalar` and an optional
    /// DER certificate chain. Returns the host even without a certificate (it publishes the public key);
    /// `None` only when loading fails (TLS then simply stays off).
    pub fn load(scalar: &[u8; 32], chain: &[&[u8]]) -> Option<&'static mut TlsHost> {
        let img = tlshost_elf();
        let parsed = crate::elf::parse(img).ok()?;
        let aspace = crate::el0as::El0As::new()?;
        let mut h = TlsHost {
            entry: parsed.entry,
            aspace,
            sp_top: BASE + STACK_OFF + STACK_SIZE,
            io: [0; IO_PAGES],
            heap: [0; HEAP_PAGES],
            rw: [(0, 0, 0); RW_MAX],
            nrw: 0,
            init_blob: [0; 4096],
            init_len: 0,
            ready: false,
            pubkey: [0; 65],
            calls: 0,
            timeouts: 0,
            faults: 0,
            complaints: 0,
            restarts: 0,
            sup: hal::superv::Sup::new(hal::superv::entry("el0-tlshost").unwrap_or(&hal::superv::TABLE[0])),
            need_init: false,
            probe_gold: [None; KNOWN.len()],
            tls_errors: 0, #[cfg(feature = "visitors")] key: unsafe { LOADS },
        };
        for s in parsed.segs[..parsed.nsegs].iter() {
            if s.vaddr < BASE || s.vaddr + s.memsz > BASE + IMAGE_MAX {
                return None; // the image must stay inside its own window
            }
            let npages = (s.memsz + 0xFFF) >> 12;
            for p in 0..npages {
                let f = alloc();
                if f == 0 {
                    return None;
                }
                let voff = p * 0x1000;
                let n = s.filesz.saturating_sub(voff).min(0x1000);
                if n > 0 {
                    let src = img.get(s.offset + voff..s.offset + voff + n)?;
                    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                }
                #[cfg(feature = "swifi")]
                swifi_note(f, s.offset + voff, n, if s.executable() { 0 } else if s.writable() { 2 } else { 1 });
                if s.executable() {
                    arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                } else if s.writable() {
                    if h.nrw == RW_MAX {
                        return None;
                    }
                    h.rw[h.nrw] = (f, s.offset + voff, n);
                    h.nrw += 1;
                }
                if !map(&aspace, s.vaddr + voff, f, s.executable(), s.writable()) {
                    return None;
                }
            }
        }
        for p in 0..HEAP_PAGES {
            let f = alloc();
            if f == 0 || !map(&aspace, BASE + HEAP_OFF + p * 0x1000, f, false, true) {
                return None;
            }
            h.heap[p] = f;
        }
        for p in 0..STACK_PAGES {
            let f = alloc();
            if f == 0 || !map(&aspace, BASE + STACK_OFF + p * 0x1000, f, false, true) {
                return None;
            }
        }
        for p in 0..IO_PAGES {
            let f = alloc();
            if f == 0 || !map(&aspace, BASE + IO_OFF + p * 0x1000, f, false, true) {
                return None;
            }
            h.io[p] = f;
        }
        // INIT blob: [scalar 32][u16 n]{[u16 len][der]}* — stored WITHOUT the scalar (ADR 0051 D3, audit
        // §2.1 #6): `init` re-derives it from the SRK for each INIT (first start and every restart) and
        // zeroises its copies, so the key lives only in the EL0 server's memory.
        let _ = scalar;
        let mut b = [0u8; 4096];
        let mut p = 34;
        let mut n = 0u16;
        for c in chain.iter().take(4) {
            if p + 2 + c.len() > b.len() {
                break;
            }
            b[p..p + 2].copy_from_slice(&(c.len() as u16).to_le_bytes());
            b[p + 2..p + 2 + c.len()].copy_from_slice(c);
            p += 2 + c.len();
            n += 1;
        }
        b[32..34].copy_from_slice(&n.to_le_bytes());
        h.init_blob = b;
        h.init_len = p;
        crate::el0as::register("el0-tlshost", h.entry, h.aspace);
        unsafe { (*core::ptr::addr_of_mut!(HOST)).put(h) };
        let h = host()?;
        h.init();
        Some(h)
    }

    fn init(&mut self) {
        self.need_init = false; // a fault inside this INIT sets it again (reset) — never a nested INIT
        let mut blob = self.init_blob;
        let Some(mut k) = device_tls_scalar(side!(self)) else {
            self.ready = false;
            return;
        };
        blob[..32].copy_from_slice(&k);
        let r = self.call(CMD_INIT, 0, &blob[..self.init_len], 0);
        // zeroise every EL1 copy of the scalar: the local blob, the derived key, the INIT input in the IO page
        for x in blob[..32].iter_mut().chain(k.iter_mut()) {
            unsafe { core::ptr::write_volatile(x, 0) };
        }
        self.write(IN_OFF, &[0u8; 32]);
        if r.status == ST_OK && r.tls_len == 65 {
            let mut k = [0u8; 65];
            self.read(OUT_TLS_OFF, &mut k);
            self.pubkey = k;
            self.ready = r.flags & F_HANDSHAKE_DONE != 0;
        } else if !self.need_init {
            // INIT answered and refused: no HTTPS. (An INIT that FAULTED leaves `ready` as it was: the server is restarting
            // under the supervisor's hold-off, the next permitted call re-INITs it, and plain :80 keeps redirecting.)
            self.ready = false;
        }
    }

    // ---- IO region access through its (not necessarily contiguous) frames
    fn write(&mut self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() && off < IO_SIZE {
            let (pg, po) = (off / 0x1000, off % 0x1000);
            let n = src.len().min(0x1000 - po);
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.io[pg] + po) as *mut u8, n) };
            off += n;
            src = &src[n..];
        }
    }
    /// Copy `out.len()` bytes from the IO region at `off`.
    pub fn read(&self, mut off: usize, mut out: &mut [u8]) {
        while !out.is_empty() && off < IO_SIZE {
            let (pg, po) = (off / 0x1000, off % 0x1000);
            let n = out.len().min(0x1000 - po);
            unsafe { core::ptr::copy_nonoverlapping((self.io[pg] + po) as *const u8, out.as_mut_ptr(), n) };
            off += n;
            out = &mut out[n..];
        }
    }
    fn w32(&mut self, off: usize, v: u32) {
        self.write(off, &v.to_le_bytes());
    }
    fn r32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        self.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    /// Run one command in a bounded excursion. On timeout / fault the server is reset (every TLS
    /// session is lost, which the caller sees as `ST_PANIC`) and re-initialised.
    pub fn call(&mut self, cmd: u32, conn: usize, input: &[u8], unix_secs: u64) -> Reply {
        // H2: inside the restart hold-off (consecutive faults) the call is refused like a fault — fail closed
        // H5: ...or with its CPU budget for this window used up
        if !self.sup.ready(crate::superv::now_ms()) || !crate::superv::cpu_admit(hal::superv::C_TLSHOST) {
            return Reply { status: ST_PANIC, tls_len: 0, plain_len: 0, flags: F_CLOSED };
        }
        // a reset deferred its re-INIT to here; if that INIT faults too the server stays down until the next hold-off ends
        if self.need_init && cmd != CMD_INIT {
            self.init();
            if self.need_init {
                return Reply { status: ST_PANIC, tls_len: 0, plain_len: 0, flags: F_CLOSED };
            }
        }
        let n = input.len().min(IN_MAX);
        self.w32(H_MAGIC, MAGIC);
        self.w32(H_CMD, cmd);
        self.w32(H_CONN, conn as u32);
        self.w32(H_IN_LEN, n as u32);
        self.w32(H_STATUS, ST_PANIC); // overwritten by a clean exit
        self.write(H_UNIX_SECS, &unix_secs.to_le_bytes());
        let mut ent = [0u8; ENT_MAX];
        let elen = if cmd == CMD_RECV { fill_entropy(&mut ent[..128]) } else { 0 };
        self.write(H_ENT, &ent[..elen]);
        self.w32(H_ENT_LEN, elen as u32);
        self.write(IN_OFF, &input[..n]);
        self.calls += 1;
        let t0 = crate::clock::ticks();
        let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, BUDGET_US);
        crate::superv::cpu_charge(hal::superv::C_TLSHOST, t0); // H5
        if how != crate::Excursion::Exited {
            match how {
                crate::Excursion::Timeout => self.timeouts += 1,
                _ => self.faults += 1,
            }
            let _ = crate::superv::server_fault("el0-tlshost", how == crate::Excursion::Timeout); // H1
            if crate::superv::fault_counts() {
                let _ = self.sup.fault(crate::superv::now_ms());
            } else {
                self.sup.fault_uncounted();
            }
            self.reset();
            return Reply { status: ST_PANIC, tls_len: 0, plain_len: 0, flags: F_CLOSED };
        }
        let status = self.r32(H_STATUS);
        if status == ST_PANIC {
            kprint!(" [MC-TLS] EL0 server panicked (cmd {} slot {}): reset, every session lost\n", cmd, conn);
            let _ = crate::superv::server_fault("el0-tlshost", false); // H1
            if crate::superv::fault_counts() {
                let _ = self.sup.fault(crate::superv::now_ms());
            } else {
                self.sup.fault_uncounted();
            }
            self.reset();
            return Reply { status, tls_len: 0, plain_len: 0, flags: F_CLOSED };
        }
        // H4c: a reported length past its output region is a broken reply (until now clamped and used): refused,
        // journaled kind complaint, the server reset like a fault (every session drops)
        let injected = crate::superv::take_injected(hal::superv::C_TLSHOST);
        let tls_len = if injected { OUT_TLS_MAX + 1 } else { self.r32(H_OUT_TLS) as usize };
        let plain_len = self.r32(H_OUT_PLAIN) as usize;
        if tls_len > OUT_TLS_MAX || plain_len > OUT_PLAIN_MAX {
            self.complaints += 1;
            let _ = crate::superv::server_complaint("el0-tlshost", crate::superv::WHY_BAD_LENGTH);
            if injected || !crate::superv::fault_counts() {
                self.sup.fault_uncounted();
            } else {
                let _ = self.sup.fault(crate::superv::now_ms());
            }
            self.reset();
            return Reply { status: ST_PANIC, tls_len: 0, plain_len: 0, flags: F_CLOSED };
        }
        if self.sup.ok() {
            crate::superv::server_ok("el0-tlshost");
        }
        if status == ST_TLS_ERROR {
            self.tls_errors += 1;
        }
        Reply { status, tls_len, plain_len, flags: self.r32(H_FLAGS) }
    }

    /// H4b functional probe: the server parses one well-formed request (must be accepted, with a full record) and one
    /// malformed request (must be refused) — a server stuck answering "ok" or "bad" to everything fails it. None = not
    /// asked (hold-off) or it FAULTED (the fault path already handled that); Some(false) = it answered wrongly without
    /// faulting -> journaled (kind probe) and reset (every TLS session drops, as on a fault). `tamper` (self-test
    /// only): treat correct answers as wrong, and keep it out of the restart policy.
    pub fn probe(&mut self, tamper: bool) -> Option<bool> {
        const GOOD: &[u8] = b"GET /probe HTTP/1.1\r\nHost: heqk\r\n\r\n";
        const BAD: &[u8] = b"\x00\x01 not http\r\n\r\n";
        if !self.sup.ready(crate::superv::now_ms()) {
            return None;
        }
        let g = self.call(CMD_HTTP_PARSE, 0, GOOD, 0);
        if g.status == ST_PANIC {
            return None;
        }
        let b = self.call(CMD_HTTP_PARSE, 0, BAD, 0);
        if b.status == ST_PANIC {
            return None;
        }
        let mut good = g.status == ST_OK && g.plain_len == HTTP_REC_LEN && b.status != ST_OK;
        // H6c known answers: the parsed RECORD of each KNOWN request must equal what this server answered the first time this
        // boot (taken twice then) — a parser that still accepts requests but fills the record wrongly fails here.
        for (k, req) in KNOWN.into_iter().enumerate() {
            if !good {
                break;
            }
            let d = self.digest_call(req)?;
            match self.probe_gold[k] {
                Some(x) => good = d == x,
                None => match self.digest_call(req)? {
                    d2 if d2 == d => self.probe_gold[k] = Some(d),
                    _ => good = false,
                },
            }
        }
        if good && !tamper {
            return Some(true);
        }
        let _ = crate::superv::server_probe_failed("el0-tlshost");
        if tamper {
            self.sup.fault_uncounted();
        } else {
            let _ = self.sup.fault(crate::superv::now_ms());
        }
        self.reset();
        Some(false)
    }

    /// H6 (swifi campaign only): flip one bit in a random page of the server's image. Returns the class hit.
    #[cfg(feature = "swifi")]
    pub fn swifi_flip(&mut self, r: u64) -> Option<u8> {
        swifi_flip_image(r)
    }
    /// H6: a raw call with any command id, slot and input.
    #[cfg(feature = "swifi")]
    pub fn swifi_raw(&mut self, cmd: u32, conn: usize, input: &[u8]) -> u32 {
        self.call(cmd, conn, input, 0).status
    }
    /// H6e (swifi campaign only): open a TLS session and feed it a ClientHello — the server's key exchange, its
    /// certificate signature and its record encryption all run. Four variants: 0 a TLS 1.3 hello this server accepts
    /// (X25519, CHACHA20_POLY1305, ECDSA-P256); 1 the same hello offering only a cipher suite the server does not
    /// have (it must answer with an alert); 2 the hello cut in half (nothing to answer yet); 3 the accepted hello
    /// followed by a record that cannot be decrypted (alert). The server's random and its ephemeral key differ on
    /// every run, so the answer is reduced to what must NOT differ: each step's status and flags, and the sequence of
    /// TLS record types with the length of the first record. None = a step faulted, or the server has no certificate.
    /// `shape` (the campaign's report) receives the record types of the answer to the hello.
    #[cfg(any(feature = "swifi", feature = "svcdeps"))]
    pub fn swifi_handshake(&mut self, variant: usize, mut shape: Option<&mut ([u8; 8], usize)>) -> Option<u64> {
        if !self.ready {
            return None;
        }
        const SLOT: usize = SLOTS - 1;
        let mut hello = [0u8; 160];
        let mut n = 0;
        let mut put = |b: &[u8], n: &mut usize| {
            hello[*n..*n + b.len()].copy_from_slice(b);
            *n += b.len();
        };
        put(&[0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0, 0x03, 0x03], &mut n); // record + handshake headers (lengths below)
        let mut rnd = [0u8; 32];
        for (i, b) in rnd.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        put(&rnd, &mut n);
        put(&[0x00], &mut n); // no legacy session id
        put(&[0x00, 0x02, 0x13, if variant == 1 { 0x05 } else { 0x03 }], &mut n); // TLS_CHACHA20_POLY1305_SHA256, or AES_128_CCM_8
        put(&[0x01, 0x00], &mut n); // null compression
        let ext_len_at = n;
        put(&[0, 0], &mut n);
        put(&[0x00, 0x00, 0x00, 0x0f, 0x00, 0x0d, 0x00, 0x00, 0x0a], &mut n); // server_name
        put(b"heqk.local", &mut n);
        put(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d], &mut n); // supported_groups: x25519
        put(&[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03], &mut n); // signature_algorithms: ecdsa_secp256r1_sha256
        put(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04], &mut n); // supported_versions: TLS 1.3
        put(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x09], &mut n); // key_share: x25519, the base point
        put(&[0u8; 31], &mut n);
        let ext = (n - ext_len_at - 2) as u16;
        hello[ext_len_at..ext_len_at + 2].copy_from_slice(&ext.to_be_bytes());
        let (rec, hs) = ((n - 5) as u16, (n - 9) as u32);
        hello[3..5].copy_from_slice(&rec.to_be_bytes());
        hello[6..9].copy_from_slice(&hs.to_be_bytes()[1..]);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut seen = ([0u8; 8], 0usize);
        let mut step = |me: &mut Self, cmd: u32, input: &[u8]| -> Option<()> {
            let r = me.call(cmd, SLOT, input, 0);
            if r.status == ST_PANIC {
                return None;
            }
            let mut mix = |v: u64| h = (h ^ v).wrapping_mul(0x0000_0100_0000_01b3);
            mix((r.status as u64) << 32 | r.flags as u64);
            mix(r.plain_len as u64);
            // the TLS records the server wants sent: their types, and the first one's length
            let mut out = [0u8; 5];
            let (mut off, mut first) = (0usize, true);
            while off + 5 <= r.tls_len {
                me.read(OUT_TLS_OFF + off, &mut out);
                let len = u16::from_be_bytes([out[3], out[4]]) as usize;
                mix(out[0] as u64);
                if cmd == CMD_RECV && seen.1 < 8 {
                    seen.0[seen.1] = out[0];
                    seen.1 += 1;
                }
                if first {
                    mix(len as u64);
                    first = false;
                }
                off += 5 + len;
            }
            mix((off == r.tls_len) as u64); // the records fill the output exactly
            Some(())
        };
        step(self, CMD_OPEN, &[])?;
        let cut = if variant == 2 { n / 2 } else { n };
        step(self, CMD_RECV, &hello[..cut])?;
        if variant == 3 {
            // an "application data" record before any key exists for it
            step(self, CMD_RECV, &[0x17, 0x03, 0x03, 0x00, 0x18, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24])?;
        }
        step(self, CMD_CLOSE, &[])?;
        if let Some(sh) = shape.as_mut() {
            **sh = seen;
        }
        Some(h)
    }
    /// H6b campaign name of [`TlsHost::digest_call`].
    #[cfg(feature = "swifi")]
    pub fn swifi_work(&mut self, input: &[u8]) -> Option<u64> {
        self.digest_call(input)
    }
    /// One HTTP-parser call reduced to a digest of (status, record length, record bytes). None = it faulted / was
    /// refused.
    pub fn digest_call(&mut self, input: &[u8]) -> Option<u64> {
        let r = self.call(CMD_HTTP_PARSE, 0, input, 0);
        if r.status == ST_PANIC {
            return None;
        }
        let n = r.plain_len.min(256);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ ((r.status as u64) << 32 | n as u64);
        let mut buf = [0u8; 256];
        self.read(OUT_PLAIN_OFF, &mut buf[..n]);
        for b in &buf[..n] {
            h = (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(h)
    }
    /// H6: put the image back between injections (not counted) so each injection starts clean; the re-INIT runs at
    /// the next call, as after a fault.
    #[cfg(feature = "swifi")]
    pub fn swifi_restore(&mut self) {
        swifi_restore_image();
        self.reset();
        self.restarts -= 1;
        self.sup = hal::superv::Sup::new(self.sup.entry);
    }

    /// Fail closed and recover: restore the image's data/bss pages, zero the heap and IO region; the re-INIT runs at the
    /// next permitted call (H2: after the supervisor's hold-off, and never nested inside the faulted call).
    fn reset(&mut self) {
        self.restarts += 1; #[cfg(feature = "visitors")] if self.key != 0 { kprint!(" [SITE] a TLS server for visitors begins anew after a fault: its visitors are gone, nobody else is\n"); }
        let img = tlshost_elf();
        for i in 0..self.nrw {
            let (f, off, n) = self.rw[i];
            unsafe {
                core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                if let Some(src) = img.get(off..off + n) {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n);
                }
            }
        }
        for f in self.heap.iter().chain(self.io.iter()) {
            unsafe { core::ptr::write_bytes(*f as *mut u8, 0, 0x1000) };
        }
        self.need_init = true;
    }
}

/// Fresh entropy for one call. CM5: the RNG200 hardware TRNG, fail-closed (a missing/failed TRNG yields
/// 0 bytes, so the handshake fails). QEMU: a test source — compiled out of every CM5 build.
fn fill_entropy(out: &mut [u8]) -> usize {
    #[cfg(feature = "cm5")]
    {
        let mut i = 0;
        while i < out.len() {
            let Some(w) = arch_aarch64::rng200::next_word_strict() else { return 0 };
            let b = w.to_le_bytes();
            let n = (out.len() - i).min(8);
            out[i..i + n].copy_from_slice(&b[..n]);
            i += n;
        }
        out.len()
    }
    // QEMU integration-test profile: virtio-rng, fail closed (no counter/timer source in this profile)
    #[cfg(all(any(feature = "cloud", feature = "qemu-itest"), not(any(feature = "cm5", feature = "vmgate"))))]
    {
        let mut i = 0;
        while i < out.len() {
            let Some(w) = arch_aarch64::vm_word_strict() else { return 0 };
            let b = w.to_le_bytes();
            let n = (out.len() - i).min(8);
            out[i..i + n].copy_from_slice(&b[..n]);
            i += n;
        }
        out.len()
    }
    #[cfg(any(feature = "vmgate", not(any(feature = "cm5", feature = "cloud", feature = "qemu-itest"))))]
    {
        // QEMU ONLY (no TRNG in the virt machine): SHA-256 over a counter + the cycle counter. Fine for the
        // QEMU HTTPS proof; never present in a CM5 image.
        use core::sync::atomic::{AtomicU64, Ordering};
        static CTR: AtomicU64 = AtomicU64::new(0x51A7_E5ED);
        let mut i = 0;
        while i < out.len() {
            let c = CTR.fetch_add(1, Ordering::Relaxed);
            let t: u64;
            unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) t) };
            let mut m = [0u8; 16];
            m[..8].copy_from_slice(&c.to_le_bytes());
            m[8..].copy_from_slice(&t.to_le_bytes());
            let d = boot_abi::sha256::digest(&m);
            let n = (out.len() - i).min(32);
            out[i..i + n].copy_from_slice(&d[..n]);
            i += n;
        }
        out.len()
    }
}

/// The device's TLS key scalar. CM5: HKDF(SRK, label) — derived, never stored (ADR 0051 D3); no SRK => no
/// TLS. QEMU: a fixed test seed. `attempt` re-derives if a candidate is not a valid P-256 scalar.
pub fn device_tls_scalar(attempt: u8) -> Option<[u8; 32]> {
    #[cfg(feature = "cm5")]
    let ikm = crate::seal_srk()?;
    #[cfg(all(feature = "cloud", not(feature = "cm5")))] let ikm: [u8; 32] = crate::clouddisk::root_secret()?; /* ADR 0097: a software key on its own disk */ #[cfg(not(any(feature = "cm5", feature = "cloud")))]
    let ikm = [0x7Eu8; 32]; // QEMU test key: public, so never in a CM5 or a cloud build
    let mut label = *b"HEQK-MC-TLS-p256-v1-0";
    label[20] = b'0' + attempt; #[cfg(all(feature = "cloud", not(feature = "cm5")))] label[5..7].copy_from_slice(b"VM"); // no key of a cloud machine can equal one of a device
    Some(boot_abi::kdf::hkdf_expand32(&ikm, &label))
}

/// `MCTLS.CRT` on the boot partition (FAT 8.3) — the provisioned certificate chain (public data only; the
/// key never leaves the device). Fixed 4 KiB so the flasher patches it in place, like OWNER.TXT.
pub const CERT_8_3: &[u8; 11] = b"MCTLS   CRT";
pub const CERT_FILE_LEN: usize = 4096;
const CERT_MAGIC: &[u8; 8] = b"HQCRT1\0\0";

/// The served leaf certificate's names, addresses and expiry (None = no certificate / unreadable).
static mut CERT_FACTS: Option<hal::x509lite::Facts> = None;

/// L-02: the certificate facts (`/api/health` `tls`).
pub fn cert_facts() -> Option<hal::x509lite::Facts> {
    unsafe { CERT_FACTS }
}

/// What is in `MCTLS.CRT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertFile {
    /// Absent, or all zeros (as the image ships it): this device was never given a certificate.
    None,
    /// There, but it does not read, is not whole, or is no certificate file. Not the same as never given one.
    Bad,
    Loaded,
}

/// Read `MCTLS.CRT` into `out` (zeroed unless `Loaded`).
pub fn load_cert_file<D: hal::BlockDev>(dev: &D, out: &mut [u8; CERT_FILE_LEN]) -> CertFile {
    let mut sec = [0u8; 512];
    out.fill(0);
    if dev.read_block(0, &mut sec).is_err() {
        return CertFile::Bad;
    }
    let p1 = crate::store::parse_mbr(&sec)[0].start; #[cfg(all(feature = "cloud", not(feature = "cm5")))] let p1 = crate::clouddisk::boot_start(dev, p1);
    if p1 == 0 {
        return CertFile::None;
    }
    let Some(file) = crate::fat::parse(dev, p1).and_then(|fs| crate::fat::find_file(dev, &fs, CERT_8_3)) else { return CertFile::None };
    let whole = file.contiguous().filter(|&(_, n)| n as usize * 512 >= CERT_FILE_LEN).is_some_and(|(lba, _)| {
        out.chunks_exact_mut(512).enumerate().all(|(i, c)| dev.read_block(lba + i as u64, &mut sec).is_ok() && { c.copy_from_slice(&sec); true })
    });
    let r = cert_state(whole, out);
    if r != CertFile::Loaded {
        out.fill(0);
    }
    r
}

/// The state of a certificate file that exists: `whole` = every byte of it was read into `file`.
fn cert_state(whole: bool, file: &[u8; CERT_FILE_LEN]) -> CertFile {
    match (whole, &file[..8] == CERT_MAGIC) {
        (true, true) => CertFile::Loaded,
        (true, false) if file.iter().all(|&b| b == 0) => CertFile::None,
        _ => CertFile::Bad,
    }
}

/// Empty, whole, damaged and half-read files are told apart (part of `[P-mc]`).
#[cfg(not(feature = "cm5"))]
pub fn cert_state_selftest() -> bool {
    let mut f = [0u8; CERT_FILE_LEN];
    let empty = cert_state(true, &f) == CertFile::None && cert_state(false, &f) == CertFile::Bad;
    f[..8].copy_from_slice(CERT_MAGIC);
    let good = cert_state(true, &f) == CertFile::Loaded && cert_state(false, &f) == CertFile::Bad;
    f[0] ^= 1;
    empty && good && cert_state(true, &f) == CertFile::Bad
}

/// Split a loaded `MCTLS.CRT` into its DER certificates (leaf first). Bounded; malformed = empty.
pub fn cert_chain(file: &[u8; CERT_FILE_LEN]) -> ([&[u8]; 4], usize) {
    let mut v: [&[u8]; 4] = [&[]; 4];
    if &file[..8] != CERT_MAGIC {
        return (v, 0);
    }
    let n = u16::from_le_bytes([file[8], file[9]]) as usize;
    let mut p = 10;
    let mut k = 0;
    while k < n.min(4) {
        if p + 2 > file.len() {
            return (v, 0);
        }
        let l = u16::from_le_bytes([file[p], file[p + 1]]) as usize;
        if l == 0 || p + 2 + l > file.len() {
            return (v, 0);
        }
        v[k] = &file[p + 2..p + 2 + l];
        p += 2 + l;
        k += 1;
    }
    (v, k)
}

/// Bring the HTTPS service up (ADR 0051): derive the device key, read `MCTLS.CRT` from `dev` (the boot
/// disk / eMMC p1), load + INIT the EL0 server, and print the public key provisioning certifies. Without a
/// certificate the server still publishes the key and HTTPS stays off (Mission Control keeps plain HTTP).
/// ADR 0050 D4 step 1: parse a Mission Control request in the EL0 server. `None` = no EL0 server on this device
/// (it failed to load — reported at boot; the caller falls back to the in-kernel parser). An EL0 fault or timeout
/// fails THIS request closed (`Bad` → 400) and resets the server (every TLS session drops — D5). The kernel only
/// bounds-checks the record against its own copy of the bytes and checks UTF-8: no HTTP parsing in EL1. A lying
/// record can only describe a request the client could have sent itself (the handlers' threat model already).
/// H4b: the functional probe of the EL0 TLS server (see `TlsHost::probe`). None = no EL0 server.
pub fn probe(tamper: bool) -> Option<bool> {
    host()?.probe(tamper)
}

/// H4c drill (QEMU): a broken reply is refused (ST_PANIC), the server reset as a restart (not a fault), the deferred
/// re-INIT runs at the next call and the probe answers again. None = no EL0 TLS server.
#[cfg(not(feature = "cm5"))]
pub fn complain_drill() -> Option<bool> {
    let h = host()?;
    let (r0, f0, t0, c0) = (h.restarts, h.faults, h.timeouts, h.complaints);
    crate::superv::inject_bad_reply(hal::superv::C_TLSHOST);
    let refused = h.call(CMD_HTTP_PARSE, 0, b"GET / HTTP/1.1\r\n\r\n", 0).status == ST_PANIC;
    let counted = h.restarts == r0 + 1 && h.faults == f0 && h.timeouts == t0 && h.complaints == c0 + 1;
    let again = probe(false) == Some(true);
    Some(refused && counted && again)
}

/// [P-tlshost-probe] (QEMU, after `bring_up`): the probe answers; a simulated wrong answer is journaled kind probe,
/// the server is reset (a restart, not a fault), `ready` is kept, the deferred re-INIT runs at the next call and the
/// next probe answers; the journal entry closes Recovered.
#[cfg(not(feature = "cm5"))]
pub fn probe_selftest() -> bool {
    let Some((r0, f0, t0, ready0)) = host().map(|h| (h.restarts, h.faults, h.timeouts, h.ready)) else {
        arch_aarch64::_print(format_args!(" [P-tlshost-probe] {} — the EL0 TLS server is not loaded\n", if cfg!(feature = "cloud") { "NOT RUN" } else { "FAIL" }));
        return cfg!(feature = "cloud"); // a cloud machine has no device root key yet: no TLS server, nothing to probe
    };
    let saved = crate::superv::swap(hal::superv::Journal::new());
    let good = probe(false) == Some(true);
    let wrong = probe(true) == Some(false);
    let counted = host().is_some_and(|h| h.restarts == r0 + 1 && h.faults == f0 && h.timeouts == t0 && h.ready == ready0);
    let j = crate::superv::journal();
    let journaled = j.total() == 1 && j.get(1).is_some_and(|e| e.kind == hal::superv::Kind::Probe && e.rung == hal::superv::Rung::Restart);
    let again = probe(false) == Some(true) && host().is_some_and(|h| h.restarts == r0 + 1 && h.ready == ready0);
    let closed = crate::superv::journal().get(1).is_some_and(|e| e.outcome == hal::superv::Outcome::Recovered);
    let _ = crate::superv::swap(saved);
    let pass = good && wrong && counted && journaled && again && closed;
    arch_aarch64::_print(format_args!(
        " [P-tlshost-probe] {} — autoheal harness H4b, the functional probe of el0-tlshost: a well-formed request accepted + a malformed one refused={} a wrong answer (no fault) is caught={} counted as a restart, not a fault; HTTPS readiness kept={} journaled kind probe={} the deferred re-INIT runs and the next probe answers={} the entry closes Recovered={}\n",
        if pass { "PASS" } else { "FAIL" }, good, wrong, counted, journaled, again, closed
    ));
    pass
}

pub fn http_parse(buf: &[u8]) -> Option<Result<crate::httpreq::Req<'_>, crate::httpreq::ParseErr>> {
    use crate::httpreq::{ParseErr, Req};
    let h = host()?;
    if buf.len() > IN_MAX {
        return Some(Err(ParseErr::Bad));
    }
    let r = h.call(CMD_HTTP_PARSE, 0, buf, 0);
    unsafe { HTTP_EL0 += 1 };
    match r.status {
        ST_OK if r.plain_len == HTTP_REC_LEN => {}
        ST_HTTP_INCOMPLETE => return Some(Err(ParseErr::Incomplete)),
        _ => {
            if r.status == ST_PANIC {
                unsafe { HTTP_EL0_FAULTS += 1 };
            }
            return Some(Err(ParseErr::Bad));
        }
    }
    let mut rec = [0u8; HTTP_REC_LEN];
    h.read(OUT_PLAIN_OFF, &mut rec);
    let w = |i: usize| u32::from_le_bytes([rec[i * 4], rec[i * 4 + 1], rec[i * 4 + 2], rec[i * 4 + 3]]) as usize;
    let field = |i: usize| -> Option<&[u8]> {
        let (o, l) = (w(2 + 2 * i), w(3 + 2 * i));
        if l == 0 {
            return Some(&buf[0..0]);
        }
        buf.get(o..o.checked_add(l)?)
    };
    let s = |i: usize| -> Option<&str> { core::str::from_utf8(field(i)?).ok() };
    let flags = w(0) as u32;
    let consumed = w(1);
    let built = (|| {
        if consumed == 0 || consumed > buf.len() {
            return None;
        }
        Some(Req {
            get: flags & HF_GET != 0,
            post: flags & HF_POST != 0,
            path: s(0)?,
            query: s(1)?,
            session: if flags & HF_SESSION != 0 { Some(s(2)?) } else { None },
            body: field(3)?,
            host: s(4)?,
            keep_alive: flags & HF_KEEP_ALIVE != 0,
            consumed,
            origin: s(5)?,
            peer: [0; 4],
            csrf: s(6)?,
        })
    })();
    Some(built.ok_or(ParseErr::Bad))
}

static mut HTTP_EL0: u64 = 0;
static mut HTTP_EL0_FAULTS: u64 = 0;
/// (requests parsed in the EL0 server, of which the server faulted / timed out)
pub fn http_el0_stats() -> (u64, u64) {
    unsafe { (HTTP_EL0, HTTP_EL0_FAULTS) }
}

/// This device was given a certificate (`MCTLS.CRT`), whether or not HTTPS then started. Port 80 then never serves
/// Mission Control (`http::plain_rule`).
pub fn provisioned() -> bool {
    unsafe { PROVISIONED }
}
static mut PROVISIONED: bool = false;

#[optimize(size)]
pub fn bring_up<D: hal::BlockDev>(dev: Option<&D>) {
    let mut file = [0u8; CERT_FILE_LEN];
    let have = dev.map_or(CertFile::None, |d| load_cert_file(d, &mut file)) != CertFile::None;
    unsafe { PROVISIONED = have };
    let Some(scalar) = device_tls_scalar(0) else {
        kprint!(" [MC-TLS] OFF — no device root key (SRK): refusing a guessable TLS key\n");
        #[cfg(all(feature = "cloud", not(feature = "cm5")))] crate::clouddisk::offer(); return;
    };
    let (chain, n) = cert_chain(&file);
    // L-02: what the certificate covers (names, addresses, expiry), for Mission Control's certificate facts
    if n > 0 {
        unsafe { CERT_FACTS = hal::x509lite::facts(chain[0]) };
    }
    let mut scalar = scalar;
    let loaded = TlsHost::load(&scalar, &chain[..n]);
    for x in scalar.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    let Some(h) = loaded else {
        kprint!(" [MC-TLS] OFF — EL0 TLS server failed to load\n");
        return;
    };
    // one kprint (the factory station parses this line; several calls could be split by an interleaved print)
    let mut hex = [0u8; 130];
    for (i, b) in h.pubkey.iter().enumerate() {
        const H: &[u8; 16] = b"0123456789abcdef";
        hex[2 * i] = H[(b >> 4) as usize];
        hex[2 * i + 1] = H[(b & 15) as usize];
    }
    #[cfg(all(feature = "cloud", not(feature = "cm5")))] kprint!(" [MC-TLS] this machine's TLS key (P-256, a software key from the secret on its disk) pub={}\n", core::str::from_utf8(&hex).unwrap_or("?")); #[cfg(all(feature = "cloud", not(feature = "cm5")))] if vmcert::at_start(h) { return; } #[cfg(not(all(feature = "cloud", not(feature = "cm5"))))] kprint!(" [MC-TLS] device TLS key (P-256, SRK-derived) pub={}\n", core::str::from_utf8(&hex).unwrap_or("?"));
    if h.ready {
        kprint!(" [MC-TLS] HTTPS ready on :443 — certificate chain of {} from MCTLS.CRT, TLS1.3 CHACHA20_POLY1305 / X25519 / ECDSA-P256, EL0 server (ADR 0051)\n", n);
    } else if have {
        kprint!(" [MC-TLS] HTTPS OFF — MCTLS.CRT present but rejected by the server (wrong key / malformed / not readable): Mission Control is NOT served on plain HTTP either. Renew the certificate for the key above\n");
    } else {
        kprint!(" [MC-TLS] HTTPS OFF — no certificate provisioned (MCTLS.CRT empty); certify the key above with the factory CA (mctls-provision.py). Until then nobody can sign in: Mission Control is not served without encryption\n");
    }
}

/// Which key the visitors' side has: the last letter of the label it is made with (`device_tls_scalar`).
#[cfg(feature = "visitors")]
const WEBSITE: u8 = b'w' - b'0';
/// Whose server [`TlsHost::load`] starts: Mission Control's, but for the moment in which [`website`] calls it.
#[cfg(feature = "visitors")]
static mut LOADS: u8 = 0;
/// The visitors' servers, each with [`SLOTS`] places.
#[cfg(feature = "visitors")]
pub const HOUSES: usize = 8;
/// The visitors' servers that have begun anew, a bit for each: every session of such a one is gone.
#[cfg(feature = "visitors")]
static mut ANEW: u32 = 0;

/// A TLS server of the visitors' (ADR 0097 A1, feature `visitors`): another process from the same image, with a heap and places of its own, so that
/// nothing visitors do takes a place, a handshake or a restart from Mission Control. **It has a key and a certificate of its own:** whoever
/// breaks into it has the website's name and not Mission Control's. The first one is there also without a certificate; then it only makes the
/// request for one. The others start when all places before them are taken, and are never given back: what one visitor does to a server,
/// seven others notice and not everybody.
#[cfg(feature = "visitors")]
fn house(n: usize) -> Option<&'static mut TlsHost> {
    static mut FAILED: u32 = 0;
    let slot = place(n)?;
    if slot.as_ref().is_none() {
        // without a certificate for the first one there are no places, and another server would have none to offer either
        let first = n == 0 || place(0).and_then(|s| s.as_ref()).is_some_and(|h| h.ready);
        // SAFETY: core 0
        if !first || unsafe { FAILED } >> n & 1 == 1 {
            return None;
        }
        // `load` puts what it starts where the owner's server is, so the two change places for as long as it runs.
        // SAFETY: core 0, and nobody holds a reference to either
        unsafe {
            LOADS = WEBSITE;
            core::ptr::swap(core::ptr::addr_of_mut!(HOST), slot);
        }
        // it makes its key itself (`init`). Not enough memory: trying again each time would take the rest of it
        let failed = TlsHost::load(&[0; 32], &[]).is_none();
        // SAFETY: the same
        unsafe {
            FAILED |= (failed as u32) << n;
            core::ptr::swap(core::ptr::addr_of_mut!(HOST), slot);
            LOADS = 0;
        }
        let h = slot.as_mut()?;
        if n == 0 {
            vmcert::website_at_start(h);
        } else {
            vmcert::as_the_first(h, n);
        }
    }
    slot.as_mut()
}

/// How many of them answer visitors now.
#[cfg(feature = "visitors")]
pub fn running() -> usize {
    (0..HOUSES).filter(|&n| place(n).and_then(|s| s.as_ref()).is_some_and(|h| h.ready)).count()
}

/// Where server `n` is, started or not.
#[cfg(feature = "visitors")]
fn place(n: usize) -> Option<&'static mut crate::slot::Slot<TlsHost>> {
    static mut ALL: [crate::slot::Slot<TlsHost>; HOUSES] = [const { crate::slot::Slot::empty() }; HOUSES];
    // SAFETY: core 0, as `host`; only this one is borrowed, so that the first can be read while another starts
    (n < HOUSES).then(|| unsafe { &mut *core::ptr::addr_of_mut!(ALL).cast::<crate::slot::Slot<TlsHost>>().add(n) })
}

/// For `cert-gate.sh`: this server jumps to where nothing is.
#[cfg(feature = "sitegate")]
impl TlsHost {
    pub fn fault_once(&mut self) {
        let entry = core::mem::replace(&mut self.entry, 0x10);
        let _ = self.call(CMD_RECV, 0, &[], 0);
        self.entry = entry;
    }
}

/// The first of them: who asks for a certificate and is given one.
#[cfg(feature = "visitors")]
pub fn website() -> Option<&'static mut TlsHost> {
    house(0)
}

/// The one that has place `g`, once it has its certificate. Without one the website is not shown, and never with Mission Control's.
#[cfg(feature = "visitors")]
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn guests(g: usize) -> Option<&'static mut TlsHost> {
    house(g / SLOTS).filter(|h| h.ready)
}

/// Those that have begun anew since the last call, with another certificate: a bit for each.
#[cfg(feature = "visitors")]
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn guests_anew() -> u32 {
    // SAFETY: core 0
    unsafe { core::ptr::replace(core::ptr::addr_of_mut!(ANEW), 0) }
}
