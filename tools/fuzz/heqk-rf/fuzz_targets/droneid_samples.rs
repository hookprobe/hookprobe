#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Samples through os/rf/dji-droneid-signal's `burst`, any at all or a burst the check puts on air itself. rf_fuzz::droneid_samples_run says how bytes are
// read; what must hold is stated on rf_fuzz::droneid_samples.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::droneid_samples(data));
