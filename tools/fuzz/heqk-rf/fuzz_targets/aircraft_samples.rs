#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Samples at 1090 MHz through os/rf/adsb-decoder's `pulses`, beside an account that makes every sum anew: any samples, or
// frames the check puts on air. rf_fuzz::aircraft_samples_run says how bytes are read; what must hold is stated on
// rf_fuzz::aircraft_samples.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::aircraft_samples(data));
