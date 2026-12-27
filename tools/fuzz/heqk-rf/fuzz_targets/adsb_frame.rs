#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The reader of the frames aircraft broadcast on 1090 MHz (os/rf/adsb-decoder): the parity, the position and the
// velocity report, and the position decoding. What must hold is stated on rf_fuzz::adsb_frame.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::adsb_frame(data));
