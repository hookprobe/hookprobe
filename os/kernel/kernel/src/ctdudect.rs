// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PS-31 (bench feature `ctdudect`, never shipped): a dudect-style timing test of the SAE P-256 code on the CM5's
//! Cortex-A76, the empirical half of the constant-time review (the source review and the host ctgrind run found no
//! secret-dependent branch or address; what is left is the compiler and the microarchitecture).
//!
//! Method (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?", DATE 2017): every measurement draws its
//! class at random — class 0 a FIXED secret, class 1 a fresh RANDOM secret — and times one operation with IRQs masked
//! (CNTPCT, 54 MHz on the CM5). Welch's t over the two classes, on all samples and on the samples below the 50/75/90/
//! 95/99th percentile of the pooled set; |t| > 4.5 on any of them = a timing difference between the classes.
//!
//! Tests (SAE is reachable pre-authentication from anyone in radio range):
//! * `pwe_hnp` — hunting-and-pecking PWE, class = the password (same length);
//! * `derive_pt` — H2E password element (SSWU), class = the password;
//! * `commit` — our commit (`Sae::new_h2e`: commit scalar rand + mask, element -(mask x PWE)), class = rand / mask;
//! * `control` — a deliberately leaky early-exit compare, class = equal vs random buffer: it MUST show |t| > 4.5,
//!   or the run proves nothing (the method or the timer would be blind).
//!
//! Driven from the AP loop in slices of ~20 ms (the runtime watchdog keeps being petted), starting 180 s into the
//! loop; one report when all tests are done.

#![cfg(all(feature = "ctdudect", feature = "wpa3"))]

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

const N: usize = 4000;
const TESTS: usize = 4;
const NAMES: [&str; TESTS] = ["pwe_hnp", "derive_pt", "commit", "control"];
const THRESH_X100: i64 = 450;
const PW_FIXED: &[u8; 28] = b"correct horse battery staple";
const SSID: &[u8] = b"heqk-dudect";
const OWN: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x10];

struct St {
    start: u64,
    test: usize,
    k: usize,
    cls: [u8; N],
    t: [u32; N],
    rng: u64,
    result_x100: [i64; TESTS],
    n: [[usize; 2]; TESTS],
    done: bool,
    pt: Option<sae::PT>,
    ctl_a: [u8; 4096],
    ctl_b: [u8; 4096],
}

static mut ST: St = St {
    start: 0,
    test: 0,
    k: 0,
    cls: [0; N],
    t: [0; N],
    rng: 0,
    result_x100: [0; TESTS],
    n: [[0; 2]; TESTS],
    done: false,
    pt: None,
    ctl_a: [0; 4096],
    ctl_b: [0; 4096],
};

fn next(r: &mut u64) -> u64 {
    *r ^= *r << 13;
    *r ^= *r >> 7;
    *r ^= *r << 17;
    *r
}

#[inline(always)]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Early-exit compare (the leaky control): returns at the first difference.
#[inline(never)]
fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() {
        if unsafe { core::ptr::read_volatile(&a[i]) } != unsafe { core::ptr::read_volatile(&b[i]) } {
            return false;
        }
    }
    true
}

/// One measurement of test `t` in class `c`. Inputs are prepared before the timer starts.
fn measure(s: &mut St, t: usize, c: u8) -> u32 {
    let mut pw = *PW_FIXED;
    let mut rand = [0x11u8; 32];
    let mut mask = [0x22u8; 32];
    rand[0] = 0x31;
    mask[0] = 0x42;
    if c == 1 {
        for b in pw.iter_mut() {
            *b = b' ' + (next(&mut s.rng) % 94) as u8; // printable, same length
        }
        for i in 0..32 {
            rand[i] = next(&mut s.rng) as u8;
            mask[i] = next(&mut s.rng) as u8;
        }
        rand[0] &= 0x7f; // below the group order, so the reduction never wraps differently by class
        mask[0] &= 0x7f;
    }
    if t == 3 {
        if c == 1 {
            let i = (next(&mut s.rng) % 4096) as usize;
            s.ctl_b[i] ^= 0x80;
            let d: u64;
            unsafe { core::arch::asm!("mrs {}, daif", "msr daifset, #2", out(reg) d, options(nomem, nostack)) };
            let t0 = cntpct();
            let r = leaky_eq(&s.ctl_a, &s.ctl_b);
            let t1 = cntpct();
            unsafe { core::arch::asm!("msr daif, {}", in(reg) d, options(nomem, nostack)) };
            core::hint::black_box(r);
            s.ctl_b[i] ^= 0x80;
            return t1.wrapping_sub(t0) as u32;
        }
    }
    let pt = s.pt;
    let d: u64;
    unsafe { core::arch::asm!("mrs {}, daif", "msr daifset, #2", out(reg) d, options(nomem, nostack)) };
    let t0 = cntpct();
    match t {
        0 => {
            core::hint::black_box(sae::pwe_hnp(&pw, &OWN, &PEER));
        }
        1 => {
            core::hint::black_box(sae::derive_pt(SSID, &pw, None));
        }
        2 => {
            if let Some(p) = pt.as_ref() {
                core::hint::black_box(sae::Sae::new_h2e(p, &OWN, &PEER, &rand, &mask).is_ok());
            }
        }
        _ => {
            core::hint::black_box(leaky_eq(&s.ctl_a, &s.ctl_b));
        }
    }
    let t1 = cntpct();
    unsafe { core::arch::asm!("msr daif, {}", in(reg) d, options(nomem, nostack)) };
    t1.wrapping_sub(t0) as u32
}

/// Welch's t x 100 over the samples with time < `cap` (all when cap = u32::MAX).
fn welch_x100(s: &St, cap: u32, n_out: &mut [usize; 2]) -> i64 {
    let (mut n, mut sum, mut sq) = ([0f64; 2], [0f64; 2], [0f64; 2]);
    for i in 0..N {
        if s.t[i] < cap {
            let c = s.cls[i] as usize;
            let x = s.t[i] as f64;
            n[c] += 1.0;
            sum[c] += x;
            sq[c] += x * x;
        }
    }
    n_out[0] = n[0] as usize;
    n_out[1] = n[1] as usize;
    if n[0] < 2.0 || n[1] < 2.0 {
        return 0;
    }
    let m = [sum[0] / n[0], sum[1] / n[1]];
    let v = [(sq[0] - n[0] * m[0] * m[0]) / (n[0] - 1.0), (sq[1] - n[1] * m[1] * m[1]) / (n[1] - 1.0)];
    let den = v[0] / n[0] + v[1] / n[1];
    if den <= 0.0 {
        return if m[0] == m[1] { 0 } else { i64::MAX / 2 };
    }
    // sqrt by Newton (softfloat kernel: no libm)
    let mut r = if den > 1.0 { den } else { 1.0 };
    for _ in 0..64 {
        r = 0.5 * (r + den / r);
    }
    ((m[0] - m[1]) / r * 100.0) as i64
}

/// The worst |t| over all samples and the percentile crops.
fn analyse(s: &mut St, t: usize) {
    static mut SORTED: [u32; N] = [0; N];
    let sorted = unsafe { &mut *core::ptr::addr_of_mut!(SORTED) };
    *sorted = s.t;
    sorted.sort_unstable();
    let mut worst = 0i64;
    let mut n = [0usize; 2];
    for cap in [u32::MAX, sorted[N * 50 / 100], sorted[N * 75 / 100], sorted[N * 90 / 100], sorted[N * 95 / 100], sorted[N * 99 / 100]] {
        let mut nn = [0usize; 2];
        let x = welch_x100(s, cap, &mut nn).abs();
        if cap == u32::MAX {
            n = nn;
        }
        worst = worst.max(x);
    }
    s.result_x100[t] = worst;
    s.n[t] = n;
    let med = sorted[N / 2];
    kprint!("   [P-ct-sae] {} max|t|={}.{:02} (class 0 / 1: {} / {} samples, median {} ticks)\n",
        NAMES[t], worst / 100, worst % 100, n[0], n[1], med);
}

/// Called every AP-loop iteration (after the watchdog pet). Runs ~20 ms of measurements per call.
pub fn step(now: u64, freq: u64) {
    let s = unsafe { &mut *core::ptr::addr_of_mut!(ST) };
    if s.done {
        return;
    }
    if s.start == 0 {
        s.start = now + 180 * freq;
        s.rng = now | 1;
        for i in 0..4096 {
            s.ctl_a[i] = (i as u8).wrapping_mul(31);
            s.ctl_b[i] = s.ctl_a[i];
        }
        return;
    }
    if now < s.start {
        return;
    }
    if s.pt.is_none() {
        s.pt = sae::derive_pt(SSID, PW_FIXED, None);
        kprint!(" [P-ct-sae] start — PS-31 dudect on the CM5: {} tests x {} measurements, classes fixed vs random secret\n", TESTS, N);
    }
    let budget = freq / 50;
    let t_end = now + budget;
    while s.k < N {
        let c = (next(&mut s.rng) & 1) as u8;
        let t = s.test;
        let v = measure(s, t, c);
        let k = s.k;
        s.cls[k] = c;
        s.t[k] = v;
        s.k += 1;
        if cntpct() > t_end {
            return;
        }
    }
    let t = s.test;
    analyse(s, t);
    s.k = 0;
    s.test += 1;
    if s.test == TESTS {
        s.done = true;
        let sae_ok = s.result_x100[..3].iter().all(|&x| x < THRESH_X100);
        let control_seen = s.result_x100[3] >= THRESH_X100;
        kprint!(" [P-ct-sae] {} — PS-31: pwe_hnp {}.{:02} | derive_pt {}.{:02} | commit {}.{:02} (all must stay < 4.50) | leaky control {}.{:02} (must exceed 4.50: the method sees a real leak={})\n",
            if sae_ok && control_seen { "PASS" } else { "FAIL" },
            s.result_x100[0] / 100, s.result_x100[0] % 100, s.result_x100[1] / 100, s.result_x100[1] % 100,
            s.result_x100[2] / 100, s.result_x100[2] % 100, s.result_x100[3].min(99_999) / 100, s.result_x100[3].min(99_999) % 100, control_seen);
    }
}
