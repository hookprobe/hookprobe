#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The count of what the scans see (os/rf/radio-environment; backlog R0-4): Bluetooth reports and Wi-Fi scan results
// in scan passes that end, are given up, or end before they began. rf_fuzz::Events says how bytes are read as
// events; what must hold is stated on rf_fuzz::radio_environment.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::radio_environment(data));
