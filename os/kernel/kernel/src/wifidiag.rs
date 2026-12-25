// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY (feature `wifi-diag`, never shipped; tools/ci/shipping_guard.py forbids it): the ARI capability audit
//! (ADR 0073 Phase 1, checks A–J) on the web console.
//!
//! `wifi diag …` (POST /api/hsh, owner session) queues ONE request; the AP loop runs it on its next iteration (never
//! concurrently with the serve path), prints `[WIFI-DIAG]` lines on the console and keeps the result for
//! `wifi diag last [page]`.
//!
//! - Reads need no envelope, and only allow-listed names run: GET iovars from `GETS` (an optional hex parameter
//!   that the host builds) and the GET ioctls in `IOCTLS`.
//! - Every change needs an owner-signed HQMGMT1 envelope. It carries msg WIFI_DIAG = 42 and an `arg` that packs
//!   the op and its operands (`arg_for`; policy-sign.py `wifi_diag_arg` computes the same value). The same
//!   mgmtenv verifies it as for every privileged operation, and the change is journaled. The changes are
//!   csa, country (probe, then restore RO rev 0), bounce (AP restart), monitor and a passive scan.
//!
//! Nothing here is reachable in a product image.

use core::sync::atomic::{AtomicU32, Ordering::{Acquire, Relaxed, Release}};

/// Allow-listed GET iovars: (name, the reply length read).
pub const GETS: &[(&str, usize)] = &[
    ("ver", 256), ("clmver", 512), ("cap", 512), ("chanim_stats", 1024), ("chanim_enab", 4), ("chanim_mode", 4),
    ("bw_cap", 4), ("chanspecs", 1536), ("counters", 1536), ("sta_info", 512), ("country", 12), ("chanspec", 4),
    ("dfs_status", 16), ("mimo_bw_cap", 4), ("obss_coex", 4), ("cur_etheraddr", 6),
];
/// Allow-listed GET ioctls (wlioctl_defs.h $Id 677667): 107 GET_MONITOR, 141 GET_BAND, 242 GET_RADAR, 245 GET_SPECT.
pub const IOCTLS: &[u32] = &[107, 141, 242, 245];
/// Country probe codes (index = the arg operand); the bench country RO rev 0 is restored after every probe.
pub const COUNTRIES: &[[u8; 2]] = &[*b"DE", *b"GB", *b"US"];

pub const OP_CSA: u64 = 1;
pub const OP_COUNTRY: u64 = 2;
pub const OP_BOUNCE: u64 = 3;
pub const OP_MONITOR: u64 = 4;
pub const OP_SCAN: u64 = 5;
/// ADR 0073 ARI (builds with `ari` too): queue an operator request for the next driver tick (aridrv `request`).
pub const OP_ARI: u64 = 6;
/// ARI bench rows M9 / M6 (ARI session, #1777): an operator move to one chanspec (same guard + verify/rollback; DFS
/// refused) and a readback-fault window that forces the rollback without touching the radio.
pub const OP_ARI_TO: u64 = 7;
pub const OP_ARI_FAIL: u64 = 8;
/// ARI bench row M10 (#1786): run the scheduled window now, with exactly a due window's gates (idle, scan, DFS margin,
/// CAC); the record's trigger is `scheduled`.
pub const OP_ARI_WINDOW: u64 = 9;
/// ARI bench rows on a G59 image: clear the 24 h count, the rollback cooldowns and the fail-safe between rows (never a
/// DFS non-occupancy bar, never the history; refused while a move is in flight).
pub const OP_ARI_RESET: u64 = 10;
/// DFS bench rows (G64): the firmware acts as if radar was detected on the operating channel (`wl radar 2`,
/// Infineon case IFX-261119-2379752, 2026-12-07). The firmware then moves the AP by itself (event 80).
pub const OP_RADAR: u64 = 11;

/// One queued request.
#[derive(Clone, Copy)]
pub enum Req {
    Get { idx: u8, param: [u8; 16], plen: u8 },
    Ioctl(u32),
    /// mode, count, chanspec
    Csa(u8, u8, u16),
    Country(u8),
    /// chanspec (0 = the current one)
    Bounce(u16),
    Monitor(u32),
    /// chanspec, dwell ms
    Scan(u16, u16),
    /// ARI: an operator request (change), or the calibration log (read)
    AriRequest,
    AriLog,
    /// ARI: an operator move to this chanspec
    AriTo(u16),
    /// ARI: the next N seconds (1..=600) of readbacks of the move in flight read wrong
    /// (seconds, minimum width in MHz: 0 = every target; 40 / 80 = only targets at least that wide, G61)
    AriFail(u16, u8),
    /// ARI: run the scheduled window at the next idle tick
    AriWindow,
    /// ARI: the bench reset between metal rows
    AriReset,
    /// DFS: simulate a radar detection now
    Radar,
}

/// What the AP loop must do after a request ran.
pub enum After {
    Nothing,
    /// Restart the BSS on this chanspec (the AP loop's MetalHeal path), timing the restart.
    Restart(u16),
}

static mut REQ: Option<Req> = None;
static mut LAST: [u8; 3600] = [0; 3600];
static mut LAST_N: usize = 0;
/// A non-blocking scan started by `Req::Scan` is still running (its result is appended by `tick`).
static mut SCANNING: bool = false;
/// requests queued / requests finished (the id `wifi diag last` reports)
static QUEUED: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);

/// The envelope `arg` for a change (policy-sign.py `wifi_diag_arg` mirrors it).
pub fn arg_for(r: &Req) -> Option<u64> {
    Some(match *r {
        Req::Csa(mode, count, cs) => OP_CSA << 28 | (mode as u64 & 0xf) << 24 | (count as u64) << 16 | cs as u64,
        Req::Country(i) => OP_COUNTRY << 28 | i as u64,
        Req::Bounce(cs) => OP_BOUNCE << 28 | cs as u64,
        Req::Monitor(v) => OP_MONITOR << 28 | (v as u64 & 1),
        Req::Scan(cs, dwell) => OP_SCAN << 28 | (dwell as u64 & 0xfff) << 16 | cs as u64,
        Req::AriRequest => OP_ARI << 28,
        Req::AriTo(cs) => OP_ARI_TO << 28 | cs as u64,
        Req::AriFail(secs, mhz) => OP_ARI_FAIL << 28 | (mhz as u64) << 16 | secs as u64,
        Req::AriWindow => OP_ARI_WINDOW << 28,
        Req::AriReset => OP_ARI_RESET << 28,
        Req::Radar => OP_RADAR << 28,
        Req::Get { .. } | Req::Ioctl(_) | Req::AriLog => return None,
    })
}

fn hexval(w: &[u8]) -> Option<u32> {
    let w = w.strip_prefix(b"0x").unwrap_or(w);
    if w.is_empty() || w.len() > 8 {
        return None;
    }
    let mut v = 0u32;
    for &c in w {
        v = v << 4 | (c as char).to_digit(16)?;
    }
    Some(v)
}
fn decval(w: &[u8]) -> Option<u32> {
    if w.is_empty() || w.len() > 6 {
        return None;
    }
    let mut v = 0u32;
    for &c in w {
        v = v * 10 + (c as char).to_digit(10)?;
    }
    Some(v)
}

/// Parse the words after `wifi diag`. Err = the usage text.
pub fn parse(words: &[&[u8]]) -> Result<Req, ()> {
    let a = |i: usize| words.get(i).copied().unwrap_or(b"");
    Ok(match a(0) {
        b"get" => {
            let idx = GETS.iter().position(|(n, _)| n.as_bytes() == a(1)).ok_or(())?;
            let h = a(2);
            if h.len() % 2 != 0 || h.len() > 32 || words.len() > 3 {
                return Err(());
            }
            let mut param = [0u8; 16];
            for (i, pair) in h.chunks(2).enumerate() {
                param[i] = hexval(pair).ok_or(())? as u8;
            }
            Req::Get { idx: idx as u8, param, plen: (h.len() / 2) as u8 }
        }
        b"ioctl" => {
            let c = decval(a(1)).filter(|c| IOCTLS.contains(c)).ok_or(())?;
            Req::Ioctl(c)
        }
        b"csa" => {
            let cs = hexval(a(1)).filter(|&c| c <= 0xffff && c != 0).ok_or(())? as u16;
            let count = decval(a(2)).filter(|&c| c <= 255).ok_or(())? as u8;
            let mode = if a(3).is_empty() { 0 } else { decval(a(3)).filter(|&m| m <= 1).ok_or(())? as u8 };
            Req::Csa(mode, count, cs)
        }
        b"country" => Req::Country(COUNTRIES.iter().position(|c| c[..] == *a(1)).ok_or(())? as u8),
        b"bounce" => Req::Bounce(hexval(a(1)).filter(|&c| c <= 0xffff).ok_or(())? as u16),
        b"monitor" => Req::Monitor(decval(a(1)).filter(|&v| v <= 1).ok_or(())?),
        b"ari" if words.len() == 1 => Req::AriRequest,
        b"arilog" if words.len() == 1 => Req::AriLog,
        b"ari-to" => Req::AriTo(hexval(a(1)).filter(|&c| c <= 0xffff && c != 0).ok_or(())? as u16),
        b"ari-window" if words.len() == 1 => Req::AriWindow,
        b"ari-reset" if words.len() == 1 => Req::AriReset,
        b"radar" if words.len() == 1 => Req::Radar,
        b"ari-fail" => {
            let secs = decval(a(1)).filter(|&v| (1..=600).contains(&v)).ok_or(())? as u16;
            let mhz = if words.len() > 2 { decval(a(2)).filter(|&m| m == 40 || m == 80).ok_or(())? as u8 } else { 0 };
            Req::AriFail(secs, mhz)
        }
        b"scan" => {
            let cs = hexval(a(1)).filter(|&c| c <= 0xffff && c != 0).ok_or(())? as u16;
            let dwell = decval(a(2)).filter(|&d| (20..=1000).contains(&d)).ok_or(())? as u16;
            Req::Scan(cs, dwell)
        }
        _ => return Err(()),
    })
}

pub const USAGE: &str = "usage (BENCH build): wifi diag get <iovar> [hexparam] | ioctl <107|141|242|245> | last [page] | status\n  \
    changes (owner envelope, msg wifi-diag): csa <chanspec-hex> <count> [mode 0|1] | country DE|GB|US | bounce <chanspec-hex|0> | monitor 0|1 | scan <chanspec-hex> <dwell-ms 20..1000> | ari (operator request; builds with `ari`) | ari-to <chanspec-hex> | ari-fail <secs 1..600> | ari-window | radar (DFS: simulate a detection now) | ari-reset (ARI bench rows M9/M6/M10; ari-reset between rows)\n  reads also: arilog (the ARI calibration log as JSON; builds with `ari`)\n";

/// Queue a request. false = one is already waiting.
pub fn queue(r: Req) -> Option<u32> {
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(REQ);
        if slot.is_some() {
            return None;
        }
        *slot = Some(r);
    }
    Some(QUEUED.fetch_add(1, Release) + 1)
}

/// (queued, done) ids.
pub fn ids() -> (u32, u32) {
    (QUEUED.load(Relaxed), DONE.load(Acquire))
}

/// One page (1700 bytes) of the last result.
pub fn last(page: usize, out: &mut [u8]) -> usize {
    let n = unsafe { LAST_N };
    let from = (page * 1700).min(n);
    let k = (n - from).min(1700).min(out.len());
    let src: &[u8; 3600] = unsafe { &*core::ptr::addr_of!(LAST) };
    out[..k].copy_from_slice(&src[from..from + k]);
    k
}

/// A writer into LAST (and the console line by line).
struct Res {
    n: usize,
}
impl core::fmt::Write for Res {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = unsafe { &mut *core::ptr::addr_of_mut!(LAST) };
        let k = s.len().min(b.len() - self.n);
        b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

#[cfg(feature = "cm5")]
fn hexdump(w: &mut Res, b: &[u8]) {
    use core::fmt::Write;
    for (i, c) in b.chunks(32).enumerate() {
        let _ = write!(w, "hex {:04x}:", i * 32);
        for x in c {
            let _ = write!(w, "{:02x}", x);
        }
        let _ = writeln!(w);
    }
}

/// Run the queued request, if any (the AP loop, once per iteration). `cur_cs` = the AP's chosen chanspec.
#[cfg(feature = "cm5")]
pub fn run(cur_cs: u16, now_ms: u64) -> After {
    use arch_aarch64::cyw43::{self, diag};
    use core::fmt::Write;
    let Some(r) = (unsafe { (*core::ptr::addr_of_mut!(REQ)).take() }) else { return After::Nothing };
    let id = DONE.load(Relaxed) + 1;
    let mut w = Res { n: 0 };
    let mut after = After::Nothing;
    let _ = write!(w, "id={} t_ms={} ", id, now_ms);
    match r {
        Req::Get { idx, param, plen } => {
            let (name, len) = GETS[idx as usize];
            let mut out = [0u8; 1536];
            let (ok, st) = diag::get_iovar(name.as_bytes(), &param[..plen as usize], &mut out[..len]);
            let _ = writeln!(w, "get {} param_len={} ok={} bcdc_status={:#x} ({}) len={}", name, plen, ok, st, st as i32, len);
            if ok {
                hexdump(&mut w, &out[..len]);
            }
        }
        Req::Ioctl(c) => {
            let (ok, st, v) = diag::ioctl_get_u32(c);
            let _ = writeln!(w, "ioctl {} ok={} bcdc_status={:#x} ({}) value={}", c, ok, st, st as i32, v);
        }
        Req::Csa(mode, count, cs) => {
            // wl_chan_switch_t {uint8 mode; uint8 count; chanspec_t chspec; uint8 reg; uint8 frame_type} (wlioctl.h)
            let before = cyw43::current_chanspec();
            let (ok, st) = if mode == 0 {
                cyw43::ap_csa(cs, count)
            } else {
                let c = cs.to_le_bytes();
                diag::set_iovar(b"csa", &[mode, count, c[0], c[1], 0, 0])
            };
            let _ = writeln!(w, "csa mode={} count={} to={:#06x} from={:?} set ok={} bcdc_status={:#x} ({})", mode, count, cs, before, ok, st, st as i32);
            // read back after the beacons counted down (~102 ms each) plus margin, polling each 100 ms for 5 s
            let mut seen = None;
            let start = diag::now_ms();
            while diag::now_ms().saturating_sub(start) < 5000 {
                let c = cyw43::current_chanspec();
                if c == Some(cs) {
                    seen = Some(diag::now_ms().saturating_sub(start));
                    break;
                }
                let s = diag::now_ms();
                while diag::now_ms().saturating_sub(s) < 100 {}
            }
            let _ = writeln!(w, "csa readback chanspec={:?} reached_target_after_ms={:?}", cyw43::current_chanspec(), seen);
        }
        Req::Country(i) => {
            // the product primitive (ARI G50): set while down, read back, refresh the allowed list; then RO again
            let iso = COUNTRIES[i as usize];
            let t0 = diag::now_ms();
            let r = cyw43::set_country_down(&iso);
            let allowed = cyw43::allowed_chanspecs();
            let _ = writeln!(w, "country probe {} via set_country_down: {:?} | in force {} | allowed list {} entries (first {:04x?})",
                core::str::from_utf8(&iso).unwrap_or("?"), r, core::str::from_utf8(&cyw43::country_in_force()).unwrap_or("?"),
                allowed.len(), &allowed[..allowed.len().min(4)]);
            let k = allowed.len().min(100);
            let _ = write!(w, "chanspecs:");
            for c in &allowed[..k] {
                let _ = write!(w, " {:04x}", c);
            }
            let _ = writeln!(w);
            let r2 = cyw43::set_country_down(b"RO");
            let _ = writeln!(w, "country restore RO via set_country_down: {:?} | in force {} | allowed {} | probe {} ms; AP restart follows",
                r2, core::str::from_utf8(&cyw43::country_in_force()).unwrap_or("?"), cyw43::allowed_chanspecs().len(), diag::now_ms().saturating_sub(t0));
            after = After::Restart(cur_cs);
        }
        Req::Bounce(cs) => {
            let cs = if cs == 0 { cur_cs } else { cs };
            let _ = writeln!(w, "bounce to {:#06x} (from {:#06x}); AP restart follows", cs, cur_cs);
            after = After::Restart(cs);
        }
        Req::Monitor(v) => {
            let b = diag::ioctl_get_u32(107);
            let s = diag::ioctl_set_u32(108, v);
            let a = diag::ioctl_get_u32(107);
            let _ = writeln!(w, "monitor set {}: before ok={} value={} | set ok={} bcdc_status={:#x} ({}) | after ok={} value={} | chanspec={:?}",
                v, b.0, b.2, s.0, s.1, s.1 as i32, a.0, a.2, cyw43::current_chanspec());
        }
        Req::Radar => {
            // wlioctl GET_RADAR 242 / SET_RADAR 243 (never from memory: cyw43.rs ap_start uses the same pair)
            let b = diag::ioctl_get_u32(242);
            let s = diag::ioctl_set_u32(243, 2);
            let a = diag::ioctl_get_u32(242);
            let _ = writeln!(w, "radar 2 (simulated detection) on chanspec {:#06x}: before ok={} value={} | set ok={} bcdc_status={:#x} ({}) | after ok={} value={} | chanspec now={:?} (the firmware moves by itself: event 80 and [ARI] / [DFS] lines on the console)",
                cur_cs, b.0, b.2, s.0, s.1, s.1 as i32, a.0, a.2, cyw43::current_chanspec());
        }
        Req::AriRequest => {
            #[cfg(feature = "ari")]
            {
                let up = crate::aridrv::drv().map(|d| d.request()).is_some();
                let _ = writeln!(w, "ari request: {} (the driver acts on its next 1 Hz tick; [ARI] lines on the console)",
                    if up { "queued" } else { "refused, the ARI driver is not running yet" });
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "ari request: refused, this image is built without the `ari` feature");
        }
        Req::AriTo(cs) => {
            #[cfg(feature = "ari")]
            {
                let up = crate::aridrv::bench_request_to(cs);
                let _ = writeln!(w, "ari-to {:#06x}: {} (guard + verify/rollback as any change; DFS refused; [ARI] lines on the console)",
                    cs, if up { "queued" } else { "refused, the ARI driver is not running yet" });
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "ari-to {:#06x}: refused, this image is built without the `ari` feature", cs);
        }
        Req::AriFail(secs, mhz) => {
            #[cfg(feature = "ari")]
            {
                let up = crate::aridrv::bench_readback_fail(secs as u32, mhz as u16);
                let _ = writeln!(w, "ari-fail {} s (targets >= {} MHz): {} (the move in flight reads back wrong for that long: ARI steps down or rolls back)",
                    secs, mhz, if up { "armed" } else { "refused, the ARI driver is not running yet" });
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "ari-fail {} s ({} MHz): refused, this image is built without the `ari` feature", secs, mhz);
        }
        Req::AriWindow => {
            #[cfg(feature = "ari")]
            {
                let up = crate::aridrv::bench_scheduled_now();
                let _ = writeln!(w, "ari-window: {} (a due window's gates: idle, scan, DFS margin, CAC; [ARI] lines on the console)",
                    if up { "queued for the next idle tick" } else { "refused, the ARI driver is not running yet" });
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "ari-window: refused, this image is built without the `ari` feature");
        }
        Req::AriReset => {
            #[cfg(feature = "ari")]
            {
                let _ = match crate::aridrv::bench_ari_reset(now_ms / 1000) {
                    Some(Some((chg, cool, held, bars))) => writeln!(w, "ari-reset: done — cleared {} change(s) in 24 h, {} rollback cooldown(s), fail-safe {}; kept {} DFS non-occupancy bar(s) and the history",
                        chg, cool, if held { "on -> off" } else { "off" }, bars),
                    Some(None) => writeln!(w, "ari-reset: refused, a scan, move or CAC is in flight (try again when it ends)"),
                    None => writeln!(w, "ari-reset: refused, the ARI driver is not running yet"),
                };
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "ari-reset: refused, this image is built without the `ari` feature");
        }
        Req::AriLog => {
            #[cfg(feature = "ari")]
            match crate::aridrv::drv() {
                Some(d) => {
                    let _ = write!(w, "arilog: ");
                    let _ = d.log.write_json(&mut w, 12);
                    let _ = writeln!(w);
                }
                None => {
                    let _ = writeln!(w, "arilog: the ARI driver is not running yet");
                }
            }
            #[cfg(not(feature = "ari"))]
            let _ = writeln!(w, "arilog: this image is built without the `ari` feature");
        }
        Req::Scan(cs, dwell) => {
            // non-blocking (ARI G54): started here, finished by `tick` on later iterations; refused when unlisted
            cyw43::escan_ie_reset(cyw43::current_chanspec().unwrap_or(0), unsafe { cyw43::DEVICE_MAC }.unwrap_or([0; 6]));
            match cyw43::escan_start(&[cs], dwell as u32, cyw43::allowed_chanspecs(), diag::now_ms()) {
                Ok(()) => {
                    let _ = writeln!(w, "passive scan {:#06x} dwell {} ms: started (non-blocking; the result follows on this id)", cs, dwell);
                    unsafe { SCANNING = true };
                }
                Err(why) => {
                    let _ = writeln!(w, "passive scan {:#06x} dwell {} ms: refused {:?}", cs, dwell, why);
                }
            }
        }
    }
    unsafe { LAST_N = w.n };
    // the console copy, line by line
    let all: &[u8; 3600] = unsafe { &*core::ptr::addr_of!(LAST) };
    let b = &all[..w.n];
    for line in b.split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
        arch_aarch64::_print(format_args!(" [WIFI-DIAG] {}\n", core::str::from_utf8(line).unwrap_or("?")));
    }
    DONE.store(id, Release);
    after
}

/// Once per AP-loop iteration: finish a non-blocking scan started by `Req::Scan` (append its outcome to the result).
#[cfg(feature = "cm5")]
pub fn tick(now_ms: u64) {
    use arch_aarch64::cyw43::{self, EscanState};
    use core::fmt::Write;
    if !unsafe { SCANNING } {
        return;
    }
    let st = cyw43::escan_poll(now_ms);
    if st == EscanState::Running {
        return;
    }
    unsafe { SCANNING = false };
    let mut w = Res { n: unsafe { LAST_N } };
    let _ = writeln!(w, "scan result: {:?} | chanspec after={:?}", st, cyw43::current_chanspec());
    let (c, own_cs) = unsafe { cyw43::ESCAN_IE };
    let _ = writeln!(w, "scan elements (counts only): results={} with elements={} with RSNE={} on our control channel={} our own BSSID={} (reported chanspec {:#06x})", c[0], c[1], c[2], c[3], c[4], own_cs);
    for b in cyw43::escan_results().iter().take(16) {
        let _ = writeln!(w, "bss {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} chanspec {:#06x} rssi {}",
            b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4], b.bssid[5], b.chanspec, b.rssi);
    }
    let from = unsafe { LAST_N };
    unsafe { LAST_N = w.n };
    let all: &[u8; 3600] = unsafe { &*core::ptr::addr_of!(LAST) };
    for line in all[from..w.n].split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
        arch_aarch64::_print(format_args!(" [WIFI-DIAG] {}\n", core::str::from_utf8(line).unwrap_or("?")));
    }
}

/// Append the restart outcome to the last result (the AP loop, after its MetalHeal restart).
#[cfg(feature = "cm5")]
pub fn restarted(cs: u16, ok: bool, ms: u64, readback: Option<u16>) {
    use core::fmt::Write;
    let mut w = Res { n: unsafe { LAST_N } };
    let _ = writeln!(w, "restart on {:#06x}: serve-ready={} restart_ms={} readback={:?}", cs, ok, ms, readback);
    unsafe { LAST_N = w.n };
    arch_aarch64::_print(format_args!(" [WIFI-DIAG] restart on {:#06x}: serve-ready={} restart_ms={} readback={:?}\n", cs, ok, ms, readback));
}

/// [P-wifi-diag] (QEMU): the parser takes only allow-listed words, the change args match policy-sign.py's.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let w = |s: &'static [u8]| -> heapless_words::Words { heapless_words::split(s) };
    let get = parse(w(b"get chanim_stats 0004000002000000ff000000").as_slice()).is_ok();
    let bad_name = parse(w(b"get nvram").as_slice()).is_err();
    let bad_ioctl = parse(w(b"ioctl 108").as_slice()).is_err();
    let csa = parse(w(b"csa 0xd02c 5").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x1005_d02c);
    let ctry = parse(w(b"country US").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x2000_0002);
    let bounce = parse(w(b"bounce d826").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x3000_d826);
    let mon = parse(w(b"monitor 1").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x4000_0001);
    let scan = parse(w(b"scan 0xd034 110").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x506e_d034);
    let bad_scan = parse(w(b"scan 0xd034 5000").as_slice()).is_err();
    let ari = parse(w(b"ari").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x6000_0000)
        && parse(w(b"arilog").as_slice()).ok().is_some_and(|r| arg_for(&r).is_none())
        && parse(w(b"ari now").as_slice()).is_err()
        && parse(w(b"ari-to e02a").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x7000_e02a)
        && parse(w(b"ari-to 0").as_slice()).is_err()
        && parse(w(b"ari-fail 120").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x8000_0078)
        && parse(w(b"ari-fail 601").as_slice()).is_err()
        && parse(w(b"ari-fail 0").as_slice()).is_err()
        && parse(w(b"ari-window").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0x9000_0000)
        && parse(w(b"ari-window now").as_slice()).is_err()
        && parse(w(b"ari-reset").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0xA000_0000)
        && parse(w(b"ari-reset all").as_slice()).is_err()
        && parse(w(b"radar").as_slice()).ok().and_then(|r| arg_for(&r)) == Some(0xB000_0000)
        && parse(w(b"radar 2").as_slice()).is_err();
    let pass = get && bad_name && bad_ioctl && csa && ctry && bounce && mon && scan && bad_scan && ari;
    arch_aarch64::_print(format_args!(
        " [P-wifi-diag] {} — BENCH ARI audit parser: allow-listed get={} unknown iovar refused={} ioctl 108 refused as a read={} csa arg={} country arg={} bounce arg={} monitor arg={} scan arg={} over-long dwell refused={} ari request arg / arilog read / radar arg={}\n",
        if pass { "PASS" } else { "FAIL" }, get, bad_name, bad_ioctl, csa, ctry, bounce, mon, scan, bad_scan, ari
    ));
    pass
}

#[cfg(not(feature = "cm5"))]
mod heapless_words {
    pub struct Words {
        w: [&'static [u8]; 6],
        n: usize,
    }
    impl Words {
        pub fn as_slice(&self) -> &[&'static [u8]] {
            &self.w[..self.n]
        }
    }
    pub fn split(s: &'static [u8]) -> Words {
        let mut r = Words { w: [b""; 6], n: 0 };
        for x in s.split(|&c| c == b' ').filter(|x| !x.is_empty()) {
            if r.n < 6 {
                r.w[r.n] = x;
                r.n += 1;
            }
        }
        r
    }
}
