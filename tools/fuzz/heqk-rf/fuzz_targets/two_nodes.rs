#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Two whole nodes of os/rf/node-exchange (module node) on made-up air, with clocks that drift, over a link that loses,
// repeats and reorders, beside a peer that lies. rf_fuzz::pair_under says how bytes are read; what must hold is stated on
// rf_fuzz::two_nodes.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::two_nodes(data));
