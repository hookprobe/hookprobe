#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A node of os/rf/node-exchange with its store (module station) and three peers whose records share the places of that
// store, while places change hands and the power goes in any write. rf_fuzz::peers_under says how bytes are read; what
// must hold is stated on rf_fuzz::station_peers.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::station_peers(data));
