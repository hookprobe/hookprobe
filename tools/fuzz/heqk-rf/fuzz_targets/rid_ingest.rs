#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The Remote ID ingest path with its state (os/rf/rid-ingest): a sequence of driver events at times that may jump
// or go back, through the fragment joiner and the table of transmitters. rf_fuzz::Events says how bytes are read
// as events; what must hold is stated on rf_fuzz::rid_ingest.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::rid_ingest(data));
