#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Samples of one ship channel through os/rf/ais-decoder's `signal`, beside an account that makes every average anew: any
// samples, or messages the check puts on air. rf_fuzz::ship_samples_run says how bytes are read; what must hold is stated
// on rf_fuzz::ship_samples.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::ship_samples(data));
