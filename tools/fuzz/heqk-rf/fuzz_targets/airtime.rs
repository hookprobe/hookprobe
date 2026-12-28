#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// One life of a receiver's slices through the tally of time on air within an hour (os/rf/slice-airtime), in a world
// the check keeps and the tally is never told. rf_fuzz::airtime_under says how bytes are read; what must hold is
// stated on rf_fuzz::airtime.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::airtime(data));
