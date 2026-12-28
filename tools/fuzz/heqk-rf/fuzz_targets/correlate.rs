#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Firings, broadcast frames and spans from four receivers through the stage that forms hypotheses (os/rf/rf-correlate):
// in any order, at any times, each with whatever bound its caller states. rf_fuzz::correlate_under says how bytes are
// read as steps; what must hold is stated on rf_fuzz::correlate.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::correlate(data));
