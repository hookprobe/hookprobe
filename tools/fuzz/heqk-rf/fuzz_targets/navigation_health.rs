#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The serial line of a navigation module through os/rf/navigation-health, beside a second account of its frames and of what is
// said of them. rf_fuzz::navigation_under says how bytes are read; what must hold is stated on rf_fuzz::navigation_health.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::navigation_health(data));
