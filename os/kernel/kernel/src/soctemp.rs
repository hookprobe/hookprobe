// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M2.4: the SoC temperature budget, kept on core 0.
//!
//! One reading per second at most, from whoever asks: the AP status block, and the engine job start (which runs
//! before the AP loop in the bench rows, so it cannot rely on the status block). `engine_cores` is what an engine
//! job may use. It never goes below one: the lead core runs the job, the budget only takes helpers away. Below
//! that the SoC's own throttle (85 C) is the limit.
//!
//! `soctemp-fake` (bench): the reading is the build-time `HEQK_SOCTEMP_FAKE_RAW` status word, to walk the shed path
//! on a board nobody heated.

use hal::thermal::{avs_millic, Budget};

/// Worker cores on this board (cores 1..=3).
const WORKERS: u8 = 3;
const PERIOD_MS: u64 = 1000;

struct State {
    budget: Budget,
    last_ms: u64,
    raw: u32,
    stepped: bool,
}

static mut STATE: State = State { budget: Budget::new(WORKERS), last_ms: 0, raw: 0, stepped: false };

#[cfg(not(feature = "soctemp-fake"))]
fn read() -> u32 {
    arch_aarch64::soctemp::raw()
}

/// A decimal or 0x-prefixed word in the build environment; 0 (no valid reading) when absent or malformed.
#[cfg(feature = "soctemp-fake")]
const FAKE_RAW: u32 = {
    match option_env!("HEQK_SOCTEMP_FAKE_RAW") {
        Some(s) => {
            let b = s.as_bytes();
            let (mut i, radix) = if b.len() > 2 && b[0] == b'0' && b[1] == b'x' { (2, 16) } else { (0, 10) };
            let mut v: u32 = 0;
            while i < b.len() {
                let d = match b[i] {
                    c @ b'0'..=b'9' => (c - b'0') as u32,
                    c @ b'a'..=b'f' if radix == 16 => (c - b'a') as u32 + 10,
                    _ => panic!("HEQK_SOCTEMP_FAKE_RAW: not a number"),
                };
                v = v * radix + d;
                i += 1;
            }
            v
        }
        None => 0,
    }
};

/// Bench: a reading set at run time (`fake_set`) stands in for the build-time word, so a row can heat and cool the
/// board in the middle of a job.
#[cfg(feature = "soctemp-fake")]
static mut FAKE_NOW: Option<u32> = None;

#[cfg(feature = "soctemp-fake")]
fn read() -> u32 {
    // SAFETY: core 0 only, as `STATE`.
    unsafe { FAKE_NOW }.unwrap_or(FAKE_RAW)
}

/// Bench: from now on the reading is `millic` (rounded to the sensor's step), or the build-time word again (`None`).
#[cfg(feature = "soctemp-fake")]
pub fn fake_set(millic: Option<i32>) {
    let word = millic.map(|t| {
        let code = ((hal::thermal::AVS_OFFSET - t) / -hal::thermal::AVS_SLOPE).clamp(0, hal::thermal::AVS_CODE_MASK as i32);
        hal::thermal::AVS_VALID | code as u32
    });
    // SAFETY: core 0 only, as `STATE`.
    unsafe { FAKE_NOW = word };
}

/// Take a reading if the last one is a second old (or there is none); returns (millidegrees C, raw word, budget).
pub fn tick() -> (Option<i32>, u32, Budget) {
    // SAFETY: core 0 only (the AP loop and the bench rows before it); no other borrow lives across this call.
    let s = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
    let now = crate::superv::now_ms();
    if !s.stepped || now.wrapping_sub(s.last_ms) >= PERIOD_MS {
        s.raw = read();
        s.budget.step(avs_millic(s.raw));
        s.last_ms = now;
        s.stepped = true;
    }
    (avs_millic(s.raw), s.raw, s.budget)
}

/// Cores an engine job may use now (lead + helpers): 1..=3.
pub fn engine_cores() -> u8 {
    tick().2.allowed().max(1)
}

/// The `[THERMAL]` line of the AP status block.
pub fn report() {
    let (t, raw, b) = tick();
    let fake = if cfg!(feature = "soctemp-fake") { " FAKE READING (bench)" } else { "" };
    match t {
        Some(mc) => arch_aarch64::_print(format_args!(
            "   [THERMAL] soc={}.{} C (raw {:#x}){} peak={}.{} C | worker cores allowed={} of {} (shed at {} C, back at {} C; an engine job takes its helpers from this, never fewer than its lead core) sheds={} bad readings={}\n",
            mc / 1000, (mc % 1000).abs() / 100, raw, fake, b.peak / 1000, (b.peak % 1000).abs() / 100, b.allowed(), WORKERS,
            hal::thermal::HIGH_MC / 1000, hal::thermal::LOW_MC / 1000, b.sheds, b.bad
        )),
        None => arch_aarch64::_print(format_args!("   [THERMAL] no valid reading (raw {:#x}){} | worker cores allowed={} of {} sheds={} bad readings={}\n", raw, fake, b.allowed(), WORKERS, b.sheds, b.bad)),
    }
    // bench `thermlog` (REL-06, the 24 h run in the enclosure): the firmware's throttle word beside each reading.
    // Bits 0..3 = now, 16..19 = at any time since boot: under-voltage, ARM frequency capped, throttled, soft
    // temperature limit. `refused` = HBoot's mailbox proxy does not pass the query (a boot manager before 2026-12-17).
    #[cfg(feature = "thermlog")]
    match arch_aarch64::mailbox::get_throttled() {
        Some(v) => arch_aarch64::_print(format_args!(
            "   [THERMAL-THR] throttled={:#07x} now: undervolt={} freq-cap={} throttled={} soft-limit={} | since boot: undervolt={} freq-cap={} throttled={} soft-limit={}\n",
            v, v & 1, (v >> 1) & 1, (v >> 2) & 1, (v >> 3) & 1, (v >> 16) & 1, (v >> 17) & 1, (v >> 18) & 1, (v >> 19) & 1
        )),
        None => arch_aarch64::_print(format_args!("   [THERMAL-THR] throttled=refused\n")),
    }
    // The radio's own temperature as the firmware reports it (REL-08a: every stall of the REL-06 runs of 2026-12-24/25
    // followed a failed receive calibration in the firmware's console; metal 2026-12-25: 51 C idle, 62 to 71 C while
    // the AP transmits at full rate, with the SoC at 49 C), with the probes held back and the control requests that
    // could not be written at a window of 0. Read on every sixth line (about 30 s): the read is a waited control
    // request, and under load some of them get no reply within their budget (`None`).
    #[cfg(all(feature = "thermlog", feature = "cm5"))]
    {
        use arch_aarch64::cyw43 as c;
        static N: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if N.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % 6 == 0 {
            arch_aarch64::_print(format_args!(
                "   [THERMAL-RADIO] phy_tempsense={:?} | probes held={} control not sent={}\n",
                c::fw_iovar_i32(b"phy_tempsense"), unsafe { c::CREDIT_PROBE_HELD }, unsafe { c::CTL_NOT_SENT }
            ));
        }
    }
}
