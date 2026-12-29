#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Position reports of up to sixteen senders through os/rf/track-check's `several`, which pairs each sender's reports and
// counts how many had an implausible step within a set time, beside a second account. rf_fuzz::several_under says how bytes
// are read; what must hold is stated on rf_fuzz::tracks_several.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::tracks_several(data));
