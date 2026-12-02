// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M2 Gate-R separation-matrix attribution on metal — the ONE implementation shared by the prod sensor's
//! `sepdiag` and the Wi-Fi AP's `apsepdiag` (PS-13, operator 2026-12-01: the 33-row matrix runs on the AP image,
//! never by switching the bench to the prod image). Both are bench-only (tools/ci/shipping_guard.py) and this
//! module is compiled only with one of them, so neither shipping flavour carries a byte of it.
//!
//! * [`print_event`] — the `[SEPDIAG] rule=N verdict=PASS|DROP src=0x.. sev=N class=N` line for one SOAR-ring
//!   event (SG-1). Byte-identical to the line the prod heartbeat drain has always printed, so
//!   `tools/gate-r-run.py` parses a prod and an AP capture alike.
//! * The `[SEPDIAG-*] … => PASS|FAIL` on-silicon self-tests for the matrix rows a frame generator cannot drive are
//!   `sepdiag_boot_selftests` in main.rs (kept there, right after cm5_prod_service, so the shipping build's line
//!   numbers — and so its bytes — do not move). The SG-2 truncated-frame attribution is in `packet.rs`, same features.

use crate::events::Event;

macro_rules! kprint {
    ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) };
}

/// One event as gate-r-run.py's `RULE_LINE` reads it (`rule=(\d+) verdict=([A-Z]+) src=(0x…)`).
pub struct Line<'a>(pub &'a Event);

impl core::fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let e = self.0;
        write!(f, "rule={} verdict={} src={:#010x} sev={} class={}",
            e.rule_id, if e.verdict == 2 { "DROP" } else { "PASS" }, e.src, e.severity, e.class)
    }
}

/// SG-1: print one drained SOAR-ring event (the caller is the flavour's ONE drain point — a second drainer would
/// silently steal events from the evidence path).
pub fn print_event(e: &Event) {
    kprint!("   [SEPDIAG] {}\n", Line(e));
}
