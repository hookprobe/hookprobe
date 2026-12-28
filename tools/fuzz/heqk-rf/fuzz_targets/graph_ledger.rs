#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// One life of the model of the evidence graph's tables (os/rf/rf-graph-cost): records turned into graph writes and stored
// under quotas. rf_fuzz::ledger_under says how bytes are read; what must hold is stated on rf_fuzz::graph_ledger.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::graph_ledger(data));
