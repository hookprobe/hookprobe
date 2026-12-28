#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// One life of the meter that counts from spectra how long something was on air in a slice (os/rf/slice-airtime), over
// spectra the check makes. rf_fuzz::meter_under says how bytes are read; what must hold is stated on
// rf_fuzz::airtime_meter.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::airtime_meter(data));
