#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The life of two nodes that tell each other what they measured (os/rf/node-exchange), over a link that loses, repeats
// and reorders, beside a peer that lies. rf_fuzz::exchange_under says how bytes are read; what must hold is stated on
// rf_fuzz::node_exchange.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::node_exchange(data));
