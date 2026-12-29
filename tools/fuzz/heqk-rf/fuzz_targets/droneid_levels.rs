#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Levels through os/rf/dji-droneid-signal's `code`, any at all or those of a frame the check codes itself, some of them
// taken away or turned over. rf_fuzz::droneid_levels_run says how bytes are
// read; what must hold is stated on rf_fuzz::droneid_levels.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::droneid_levels(data));
