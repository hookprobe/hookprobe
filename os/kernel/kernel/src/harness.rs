// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! #161 (ADR 0071 D3): the Conductor harness as a resident EL0 excursion server — the kernel side.
//!
//! `os/conductor/el0-harness` is built by the nested build into this window (`hal::conductorabi`) and driven one
//! command per excursion through the IO page (`conductor_core::abi`): `CMD_LOAD` (env ‖ job) and `CMD_EVENT`
//! (one event in, the harness's actions out). The host's halves of the codecs are the Conductor's own
//! (`encode_env`, `encode_event`, `decode_output`), so the wire format has one definition.
//!
//! What the host guarantees, whatever the server does:
//! - **Budget.** One excursion has a hard time budget; over it, or any fault, is `ST_PANIC`: the server is reset from
//!   its signed ELF (the job is forgotten, its lease ends) and the supervisor's hold-off applies (`el0-harness`,
//!   component id 8, Degrade: the device never waits on it).
//! - **The reply is untrusted.** `H_OUT_LEN` is clamped to `OUT_MAX`; an output `decode_output` refuses is a protocol
//!   complaint (journaled, server reset). Nothing from EL0 is used without passing the decoder.
//! - **Proposals are staged, never applied.** `Propose` actions land in a small staging ring for the owner (ADR 0053);
//!   no code path here turns one into a change.
//!
//! Not built here (said plainly): the transport to a P1 node (OpenSession / Send / leases), the signer (Sign), and
//! the tools (RunTool). `drive` reports those actions to its caller; until they exist the caller answers with
//! `SessionFailed` / `ToolFailed`, and the harness ends the job with its own outcome.

use conductor_core::abi::{self, HostAction, HostCall, HostOutput, CMD_EVENT, CMD_LOAD, CMD_LOAD2, ENV2_LEN, ENV_LEN, IN_MAX, IN_OFF, IO_SIZE, MAGIC, OUT_MAX, OUT_OFF, ST_BAD_INPUT, ST_OK, ST_PANIC};
use conductor_core::harness::Event;
use hal::conductorabi::{IMAGE_MAX, IO_OFF_WIN, IO_PAGES, STACK_OFF, STACK_SIZE};

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

#[cfg(feature = "smpboot")]
static HARNESS_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/el0_harness.elf"));
/// Bench `apjoin` (an AP image): no built-in; the only el0-harness is the store's (ADR 0074 kind 1).
#[cfg(not(feature = "smpboot"))]
static HARNESS_ELF: &[u8] = &[];
const NAME: &str = "el0-harness";
const C: u8 = hal::superv::C_HARNESS;

#[cfg(feature = "cm5")]
pub const BASE: usize = hal::conductorabi::BASE_CM5;
#[cfg(not(feature = "cm5"))]
pub const BASE: usize = hal::conductorabi::BASE_QEMU;
const STACK_PAGES: usize = STACK_SIZE / 0x1000;
/// The harness state is ~71 KiB of .bss (18 pages) plus .data.
const RW_MAX: usize = 32;
/// Per excursion. A model-call step verifies an Ed25519 blob (~1 ms on the A76); the CM5 budget leaves 20x.
#[cfg(feature = "cm5")]
const BUDGET_US: u64 = 20_000;
#[cfg(not(feature = "cm5"))]
const BUDGET_US: u64 = 2_000_000;
// ADR 0074 (KR-2 PR-3): the admission caps a manifest's budget at this host's constant.
#[cfg(feature = "kr2")]
const _: () = assert!(crate::wlboot::HARNESS_BUDGET_CAP_US as u64 == BUDGET_US);

pub struct Server {
    /// The signed ELF this server was loaded from (the built-in, or a store copy admitted at boot): resets re-copy
    /// from it.
    img: &'static [u8],
    budget_us: u64,
    entry: usize,
    aspace: crate::el0as::El0As,
    sp_top: usize,
    io: [usize; IO_PAGES],
    rw: [(usize, usize, usize); RW_MAX],
    nrw: usize,
    pub calls: u64,
    pub faults: u64,
    pub complaints: u64,
    pub restarts: u64,
    /// Events larger than the IO page, replaced by `SessionFailed`.
    pub too_large: u64,
    sup: hal::superv::Sup,
    /// A job is loaded (a reset forgets it).
    pub loaded: bool,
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

fn map(a: &crate::el0as::El0As, va: usize, pa: usize, exec: bool, write: bool) -> bool {
    use crate::el0as::Map;
    a.map(va, pa, if exec { Map::Code } else if write { Map::Data } else { Map::DataRo })
}

/// Load the built-in signed ELF (covered by the boot signature).
#[cfg_attr(feature = "kr2", allow(dead_code))]
pub fn load() -> Result<Server, &'static str> {
    load_from(HARNESS_ELF, BUDGET_US)
}

/// ADR 0074 D3 (kind 1): the image admitted at boot — a verified store copy replaces the built-in at load; with no
/// usable store copy, the built-in; with neither, nothing is loaded (Degrade, reported by `wlboot`).
#[cfg(feature = "kr2")]
pub fn load_admitted() -> Result<Server, &'static str> {
    match crate::wlboot::harness_image(HARNESS_ELF, BUDGET_US) {
        Some((img, budget)) => load_from(img, budget),
        None => Err("not loaded (Degrade): no admitted image, see [WL]"),
    }
}

/// Load a signed ELF into its window: every segment inside `[BASE, BASE + IMAGE_MAX)`, no W+X, then the stack and
/// the IO pages (`hal::conductorabi`'s layout, checked against the server crate by its drift test). A fresh address
/// space, registered with the supervisor under the existing entry. `img` must stay (resets re-copy from it).
pub fn load_from(img: &'static [u8], budget_us: u64) -> Result<Server, &'static str> {
    let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
    let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
    let entry = hal::superv::entry(NAME).ok_or("no supervisor entry")?;
    let mut s = Server { img, budget_us: budget_us.min(BUDGET_US), entry: parsed.entry, aspace, sp_top: BASE + STACK_OFF + STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0, calls: 0, faults: 0, complaints: 0, restarts: 0, too_large: 0, sup: hal::superv::Sup::new(entry), loaded: false };
    for g in parsed.segs[..parsed.nsegs].iter() {
        if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
            return Err("segment outside the window");
        }
        if g.executable() && g.writable() {
            return Err("a W+X segment");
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
                unsafe { core::ptr::copy_nonoverlapping(img.as_ptr().add(g.offset + voff), f as *mut u8, n) };
            }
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
        if f == 0 || !map(&aspace, BASE + IO_OFF_WIN + p * 0x1000, f, false, true) {
            return Err("map IO refused");
        }
        s.io[p] = f;
    }
    crate::el0as::register(NAME, s.entry, s.aspace);
    Ok(s)
}

/// A call's validated result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// ST_OK with `n` output bytes at OUT_OFF (n <= OUT_MAX).
    Ok(usize),
    /// The server refused the input (ST_BAD_INPUT, no output).
    Refused,
    /// Not run (held off / over its CPU budget), or it faulted / broke the protocol (journaled, server reset).
    Failed,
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
    fn read(&self, mut off: usize, mut out: &mut [u8]) {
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

    /// One command. `input` longer than `IN_MAX` is refused here (never truncated: a cut job or event would decode as
    /// something else).
    pub fn call(&mut self, cmd: u32, input: &[u8]) -> Reply {
        if input.len() > IN_MAX {
            return Reply::Refused;
        }
        if !self.sup.ready(crate::superv::now_ms()) || !crate::superv::cpu_admit(C) {
            return Reply::Failed;
        }
        self.write(abi::H_MAGIC, &MAGIC.to_le_bytes());
        self.write(abi::H_CMD, &cmd.to_le_bytes());
        self.write(abi::H_IN_LEN, &(input.len() as u32).to_le_bytes());
        self.write(abi::H_STATUS, &ST_PANIC.to_le_bytes());
        self.write(abi::H_OUT_LEN, &0u32.to_le_bytes());
        self.write(IN_OFF, input);
        self.calls += 1;
        let t0 = crate::clock::ticks();
        let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, self.budget_us);
        crate::superv::cpu_charge(C, t0);
        let st = if how == crate::Excursion::Exited { self.r32(abi::H_STATUS) } else { ST_PANIC };
        if st == ST_PANIC {
            self.faults += 1;
            let _ = crate::superv::server_fault(NAME, how == crate::Excursion::Timeout);
            if crate::superv::fault_counts() {
                let _ = self.sup.fault(crate::superv::now_ms());
            } else {
                self.sup.fault_uncounted();
            }
            self.reset();
            return Reply::Failed;
        }
        let injected = crate::superv::take_injected(C);
        // the length is EL0's word: clamp before any use
        let len = if injected { OUT_MAX + 1 } else { self.r32(abi::H_OUT_LEN) as usize };
        let why = match st {
            ST_OK if len > OUT_MAX || ((cmd == CMD_LOAD || cmd == CMD_LOAD2) && len != 0) => Some(crate::superv::WHY_BAD_LENGTH),
            ST_OK => None,
            ST_BAD_INPUT if len == 0 => None,
            ST_BAD_INPUT => Some(crate::superv::WHY_BAD_LENGTH),
            _ => Some(crate::superv::WHY_BAD_STATUS),
        };
        if let Some(why) = why {
            self.complain(why, injected);
            return Reply::Failed;
        }
        if self.sup.ok() {
            crate::superv::server_ok(NAME);
        }
        if st == ST_OK { Reply::Ok(len) } else { Reply::Refused }
    }

    /// The reply broke the protocol: refused, journaled, the server reset.
    fn complain(&mut self, why: u8, injected: bool) {
        self.complaints += 1;
        let _ = crate::superv::server_complaint(NAME, why);
        if injected || !crate::superv::fault_counts() {
            self.sup.fault_uncounted();
        } else {
            let _ = self.sup.fault(crate::superv::now_ms());
        }
        self.reset();
    }

    /// Back to the signed ELF: writable pages re-copied, .bss zeroed — the job is gone (its lease ends with it).
    fn reset(&mut self) {
        self.restarts += 1;
        self.loaded = false;
        for i in 0..self.nrw {
            let (f, off, n) = self.rw[i];
            unsafe {
                core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                if n > 0 {
                    core::ptr::copy_nonoverlapping(self.img.as_ptr().add(off), f as *mut u8, n);
                }
            }
        }
        for f in self.io.iter() {
            unsafe { core::ptr::write_bytes(*f as *mut u8, 0, 0x1000) };
        }
    }

    /// `CMD_LOAD`: env ‖ job. False = refused or failed (nothing loaded).
    pub fn load_job(&mut self, env: &conductor_core::place::Env, job: &[u8]) -> bool {
        let mut buf = [0u8; IN_MAX];
        let mut e = [0u8; ENV_LEN];
        if abi::encode_env(env, &mut e).is_none() || ENV_LEN + job.len() > IN_MAX {
            return false;
        }
        buf[..ENV_LEN].copy_from_slice(&e);
        buf[ENV_LEN..ENV_LEN + job.len()].copy_from_slice(job);
        self.loaded = self.call(CMD_LOAD, &buf[..ENV_LEN + job.len()]) == Reply::Ok(0);
        self.loaded
    }

    /// `CMD_LOAD2` (KR-11): env2 ‖ job, the environment that also states this device's own worker core
    /// (`env.workers[0]`, `Tier::P0`). False = refused or failed (nothing loaded).
    pub fn load_job2(&mut self, env: &conductor_core::place::Env, job: &[u8]) -> bool {
        let mut buf = [0u8; IN_MAX];
        let mut e = [0u8; ENV2_LEN];
        if abi::encode_env2(env, &mut e).is_none() || ENV2_LEN + job.len() > IN_MAX {
            return false;
        }
        buf[..ENV2_LEN].copy_from_slice(&e);
        buf[ENV2_LEN..ENV2_LEN + job.len()].copy_from_slice(job);
        self.loaded = self.call(CMD_LOAD2, &buf[..ENV2_LEN + job.len()]) == Reply::Ok(0);
        self.loaded
    }

    /// `CMD_EVENT`: one event; on success the output is copied into `out` and decoded (every field checked by the
    /// Conductor's decoder), then checked here for what `decode_output` leaves to the host (Conductor's review of
    /// #1759, 2026-11-30): a session's tier is 1..=3 or 6 (this device, KR-11), a lease's tier is 1..=3, and one output never carries both a Sign and a Send (its single
    /// payload would be ambiguous). A failed check is a protocol complaint (server reset). An event too large for the
    /// IO page is never cut: the host delivers `SessionFailed` in its place (counted in `too_large`).
    pub fn event<'o>(&mut self, now_ms: u64, ev: &Event, out: &'o mut [u8; OUT_MAX]) -> Option<HostOutput<'o>> {
        let mut inb = [0u8; IN_MAX];
        let n = match abi::encode_event(now_ms, ev, &mut inb) {
            Some(n) => n,
            None => {
                self.too_large += 1;
                abi::encode_event(now_ms, &Event::SessionFailed, &mut inb)?
            }
        };
        let Reply::Ok(len) = self.call(CMD_EVENT, &inb[..n]) else { return None };
        self.read(OUT_OFF, &mut out[..len]);
        let ok = match abi::decode_output(&out[..len]) {
            Some(o) => host_checks(&o),
            None => false,
        };
        if !ok {
            self.complain(crate::superv::WHY_BAD_LENGTH, false);
            return None;
        }
        abi::decode_output(&out[..len])
    }
}

/// The checks `decode_output` leaves to the host: tiers in range, never Sign and Send in one output.
pub fn host_checks(o: &HostOutput) -> bool {
    // KR-11 step 3 (2026-12-07): tier 6 is this device's own worker core (`Tier::P0`). A session with it may be
    // opened and closed; it has no network lease, so a lease for it is a protocol error like any other bad tier.
    let remote_ok = |t: u8| (1..=3).contains(&t);
    let session_ok = |t: u8| remote_ok(t) || t == conductor_core::class::Tier::P0 as u8;
    let (mut sign, mut send) = (false, false);
    for a in o.actions[..o.n].iter() {
        match a {
            Some(HostAction::OpenSession { tier } | HostAction::CloseSession { tier }) if !session_ok(*tier) => return false,
            Some(HostAction::StartLease { tier, .. } | HostAction::EndLease { tier }) if !remote_ok(*tier) => return false,
            Some(HostAction::Sign) => sign = true,
            Some(HostAction::Send) => send = true,
            None => return false,
            _ => {}
        }
    }
    !(sign && send)
}

// ---- proposals: staged for the owner, never applied (ADR 0053) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Staged {
    pub at_ms: u64,
    /// 1 = evidence get, 2 = flow count, 3 = investigate (the HostCall tag).
    pub kind: u8,
    pub ev: u16,
    pub tool: u8,
    pub minutes: u16,
}
const STAGE_N: usize = 16;
static mut STAGED: [Option<Staged>; STAGE_N] = [None; STAGE_N];
static mut STAGE_HEAD: usize = 0;

/// Record a proposal for the owner's review. Bounded (the oldest is dropped); there is no `apply`.
pub fn stage(now_ms: u64, c: &HostCall) {
    let s = match *c {
        HostCall::EvidenceGet { ev } => Staged { at_ms: now_ms, kind: 1, ev, tool: 0, minutes: 0 },
        HostCall::FlowCount { ev, .. } => Staged { at_ms: now_ms, kind: 2, ev, tool: 0, minutes: 0 },
        HostCall::Investigate { tool, minutes, .. } => Staged { at_ms: now_ms, kind: 3, ev: 0, tool, minutes },
    };
    unsafe {
        let h = *core::ptr::addr_of!(STAGE_HEAD);
        (*core::ptr::addr_of_mut!(STAGED))[h % STAGE_N] = Some(s);
        *core::ptr::addr_of_mut!(STAGE_HEAD) = h.wrapping_add(1);
    }
}

pub fn staged_count() -> usize {
    unsafe { (*core::ptr::addr_of!(STAGED)).iter().filter(|s| s.is_some()).count() }
}

/// What one step asked of the host, summarised (the payload stays in the caller's output buffer).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub open_session: Option<u8>,
    pub sign: bool,
    pub send: bool,
    pub run_tool: bool,
    pub proposals: u8,
    pub ledger: u8,
    /// `Finished { kind, code }`.
    pub finished: Option<(u8, u16)>,
}

/// Walk one output: proposals are staged (never applied), everything else is summarised for the caller.
pub fn absorb(now_ms: u64, o: &HostOutput) -> Step {
    let mut s = Step::default();
    for a in o.actions[..o.n].iter().flatten() {
        match a {
            HostAction::OpenSession { tier } => s.open_session = Some(*tier),
            HostAction::Sign => s.sign = true,
            HostAction::Send => s.send = true,
            HostAction::RunTool(_) => s.run_tool = true,
            HostAction::Propose(c) => {
                stage(now_ms, c);
                s.proposals += 1;
            }
            HostAction::Ledger(_) => s.ledger += 1,
            HostAction::Finished { kind, code, .. } => s.finished = Some((*kind, *code)),
            HostAction::CloseSession { .. } | HostAction::StartLease { .. } | HostAction::EndLease { .. } => {}
        }
    }
    s
}

/// `[P-harness]` (QEMU): the real el0-harness ELF in its EL0 window, driven through the IO page with the Conductor's
/// host codecs, fed by the kernel's own job issuer.
#[cfg(feature = "smpboot")]
pub fn selftest() -> bool {
    use conductor_core::class::OwnerPolicy;
    use conductor_core::place::{Env, WorkerInfo};
    #[cfg(feature = "kr2")]
    let admitted = load_admitted();
    #[cfg(not(feature = "kr2"))]
    let admitted = load();
    let mut s = match admitted {
        Ok(s) => s,
        Err(e) => {
            kprint!(" [P-harness] FAIL — el0-harness did not load: {}\n", e);
            #[cfg(feature = "kr2")]
            crate::wlboot::note_harness_gate(false);
            return false;
        }
    };
    let Some(job) = crate::jobissue::sample_job() else {
        kprint!(" [P-harness] FAIL — the job issuer gave no job\n");
        return false;
    };
    let w = WorkerInfo { present: true, public_key: [0x51; 32], egress_policy_id: [0x0e; 16], available: true, idle: true };
    let none = WorkerInfo { present: false, public_key: [0; 32], egress_policy_id: [0; 16], available: false, idle: false };
    let env = Env { device_pk: [0x44; 32], policy: OwnerPolicy { remote_enabled: true, tiers: 1 << 1, fingerprints_p1: true, addresses_p1: true }, workers: [none, w, none, none] };
    let mut out = [0u8; OUT_MAX];

    // 1. a job from the issuer loads; Start asks for a session to the paired P1 node
    let loaded = s.load_job(&env, job);
    let start = s.event(1_000, &Event::Start, &mut out).map(|o| absorb(1_000, &o));
    let opens = start.is_some_and(|st| st.open_session == Some(1) && st.finished.is_none());
    // 2. no transport yet: the session fails, the harness ends the job itself (a Finished action, no hang)
    let failed = s.event(1_100, &Event::SessionFailed, &mut out).map(|o| absorb(1_100, &o));
    let ends = failed.is_some_and(|st| st.finished.is_some());
    // 3. untrusted input: a bad magic / garbage load is refused without a fault; an oversize input never reaches EL0
    let faults0 = s.faults;
    let refused = s.call(CMD_LOAD, &[0xAB; 40]) == Reply::Refused && s.faults == faults0;
    let too_big = s.call(CMD_EVENT, &[0u8; IN_MAX + 1]) == Reply::Refused;
    // 4. an output length past OUT_MAX (injected) is a complaint: journaled, the server reset, the job forgotten
    let (c0, r0) = (s.complaints, s.restarts);
    let reload = s.load_job(&env, job);
    crate::superv::inject_bad_reply(C);
    let r_inj = crate::superv::deliberate(|| s.call(CMD_EVENT, &[9, 0, 0, 0, 0, 0, 0, 0, 0]));
    let clamped = r_inj == Reply::Failed && s.complaints == c0 + 1 && s.restarts == r0 + 1 && !s.loaded;
    // 5. after the reset the server answers again (a fresh load works) — the device never waited on it
    let back = s.load_job(&env, job) && s.event(2_000, &Event::Start, &mut out).is_some();
    // 6. a proposal is staged, never applied
    let before = staged_count();
    let _ = absorb(3_000, &HostOutput { actions: { let mut a = [None; conductor_core::harness::MAX_ACTIONS]; a[0] = Some(HostAction::Propose(HostCall::FlowCount { ev: 1, hours: 2 })); a }, n: 1, payload: &[] });
    let staged = staged_count() == before + 1;

    // 7. the host's own checks on a decoded output: a bad tier (sessions 1..=3 or 6, leases 1..=3), or Sign and Send together, is refused
    let mk = |a: HostAction<'static>, b: Option<HostAction<'static>>| {
        let mut x = [None; conductor_core::harness::MAX_ACTIONS];
        x[0] = Some(a);
        x[1] = b;
        HostOutput { actions: x, n: if b.is_some() { 2 } else { 1 }, payload: &[] }
    };
    let checks = host_checks(&mk(HostAction::OpenSession { tier: 1 }, None))
        && !host_checks(&mk(HostAction::OpenSession { tier: 0 }, None))
        && !host_checks(&mk(HostAction::StartLease { tier: 4, until_ms: 1, egress_policy_id: [0; 16] }, None))
        && host_checks(&mk(HostAction::OpenSession { tier: 6 }, Some(HostAction::CloseSession { tier: 6 })))
        && !host_checks(&mk(HostAction::OpenSession { tier: 5 }, None))
        && !host_checks(&mk(HostAction::OpenSession { tier: 7 }, None))
        && !host_checks(&mk(HostAction::StartLease { tier: 6, until_ms: 1, egress_policy_id: [0; 16] }, None))
        && !host_checks(&mk(HostAction::EndLease { tier: 6 }, None))
        && !host_checks(&mk(HostAction::Sign, Some(HostAction::Send)))
        && host_checks(&mk(HostAction::Sign, None));
    // 8. an event larger than the IO page is never cut: SessionFailed goes in its place and the job ends cleanly
    let big = [0u8; IN_MAX];
    let tl0 = s.too_large;
    let swapped = s.event(2_100, &Event::Frame(&big), &mut out).map(|o| absorb(2_100, &o)).is_some_and(|st| st.finished.is_some()) && s.too_large == tl0 + 1;

    let pass = loaded && opens && ends && refused && too_big && reload && clamped && back && staged && checks && swapped;
    kprint!(
        " [P-harness] {} — #161 el0-harness (Conductor harness) as an EL0 excursion server at {:#x}: a job from the kernel's job issuer loads (env ‖ job via encode_env)={} Start -> OpenSession(P1)={} SessionFailed -> the harness ends the job itself={} | garbage load refused without a fault={} oversize input never reaches EL0={} OUT_LEN past OUT_MAX -> complaint + reset, job forgotten={} answers again after the reset={} | a proposal is staged, never applied={} | host checks (tier 1..=3, never Sign+Send)={} oversize event -> SessionFailed in its place={} ({} calls, {} faults, {} complaints)\n",
        if pass { "PASS" } else { "FAIL" }, BASE, loaded, opens, ends, refused, too_big, clamped, back, staged, checks, swapped, s.calls, s.faults, s.complaints
    );
    #[cfg(feature = "kr2")]
    crate::wlboot::note_harness_gate(pass);
    pass
}
