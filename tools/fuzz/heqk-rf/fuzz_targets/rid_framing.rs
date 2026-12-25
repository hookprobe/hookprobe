#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The readers that lift a Remote ID payload out of what a radio hands up (os/rf/remoteid-decoder, os/rf/rid-ingest):
// Bluetooth advertising data and HCI report events, Wi-Fi beacon elements and scan results, NAN frames. Every
// reader runs on the same bytes. What must hold is stated on rf_fuzz::rid_framing.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::rid_framing(data));
