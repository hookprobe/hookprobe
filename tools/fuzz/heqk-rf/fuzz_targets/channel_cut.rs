#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Samples of a band through os/rf/iq-spectrum's `channel`, which cuts one channel out of it, beside an account that makes
// every average anew. rf_fuzz::channel_cut_run says how bytes are read; what must hold is stated on rf_fuzz::channel_cut.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::channel_cut(data));
