#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A list of bursts before the sorter and the two detectors of hoppers behind it (os/rf/burst-sorter, hop-detector,
// elrs-detector): whatever times and frequencies a band holds. rf_fuzz::bursts_of says how bytes are read as bursts;
// what must hold is stated on rf_fuzz::burst_list.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::burst_list(data));
