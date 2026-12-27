#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The reader of the lines a receiver of ships' position broadcasts hands over (os/rf/ais-decoder), the two position
// reports in them, and the check on two places in a row. What must hold is stated on rf_fuzz::ais_line.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::ais_line(data));
