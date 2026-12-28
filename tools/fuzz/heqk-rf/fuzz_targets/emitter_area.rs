#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Stations, a searched area and bursts through the arithmetic that says which arrivals can be one burst and in what
// area its emitter lies (os/rf/emitter-position). The arrivals are worked out in the check from a place it knows, so
// the crate's two promises can be held to. rf_fuzz::area_under says how bytes are read; what must hold is stated on
// rf_fuzz::emitter_area.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::emitter_area(data));
