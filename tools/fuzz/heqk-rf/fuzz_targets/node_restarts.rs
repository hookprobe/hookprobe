#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A node of os/rf/node-exchange with what it keeps across a restart (module kept), whose power goes at any moment and in
// any write, beside a node that stays. rf_fuzz::restart_under says how bytes are read; what must hold is stated on
// rf_fuzz::node_restarts.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::node_restarts(data));
