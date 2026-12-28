#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// One life of a sensor's clock through the estimate of common time that evidence is stamped with (os/rf/evidence-time),
// in a world the check keeps and the clock is never told. rf_fuzz::clock_under says how bytes are read; what must hold
// is stated on rf_fuzz::clock_life.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::clock_life(data));
