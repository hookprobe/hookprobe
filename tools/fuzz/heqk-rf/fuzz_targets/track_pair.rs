#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Two position reports of one sender through the check that says how far apart they are at least and whether joining
// them needs a speed no sender makes (os/rf/track-check). rf_fuzz::track_under says how bytes are read; what must
// hold is stated on rf_fuzz::track_pair.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::track_pair(data));
