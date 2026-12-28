#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Spans of any centre and width looked up in the band plan (os/rf/band-plan). rf_fuzz::spans_under says how bytes are
// read; what must hold is stated on rf_fuzz::band_lookup.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::band_lookup(data));
