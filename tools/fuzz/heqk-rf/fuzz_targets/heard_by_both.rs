#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What two nodes measured on the same frequencies at the same time (os/rf/node-exchange, module together), on made-up
// air of which every tick is known. rf_fuzz::both_under says how bytes are read; what must hold is stated on
// rf_fuzz::heard_by_both.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::heard_by_both(data));
