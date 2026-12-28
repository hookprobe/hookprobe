#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// How a peer's steady clock is measured over the channel and its records placed on this node's (os/rf/node-exchange,
// module clocks), on two oscillators that drift and a link that delays, loses and repeats. rf_fuzz::link_under says how
// bytes are read; what must hold is stated on rf_fuzz::peer_clock.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::peer_clock(data));
