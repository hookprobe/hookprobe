#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Backlog R0-2: the Remote ID message decoder (os/rf/remoteid-decoder) on bytes a sender chose: single messages,
// message packs, and authentication pages joined into a set. What must hold is stated on rf_fuzz::rid_message.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::rid_message(data));
