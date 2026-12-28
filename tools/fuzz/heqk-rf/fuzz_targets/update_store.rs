#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The life of one sensor unit through the rules for which image it starts and the store of two copies their state is
// kept in (os/rf/sensor-update): images offered, staged, kept, given up and damaged, the unit started again and again,
// writes to the store cut short at any byte. rf_fuzz::update_under says how bytes are read; what must hold is stated
// on rf_fuzz::update_store.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::update_store(data));
