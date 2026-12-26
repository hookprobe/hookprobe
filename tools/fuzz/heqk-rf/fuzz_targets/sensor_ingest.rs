#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Records from a sensor unit (os/rf/sensor-ingest; backlog I-1): the reader of one record's bytes and the table that
// takes it or refuses it as malformed, replayed, out of quota or naming another sensor, on records through two
// sensors' channels with time that passes, jumps or goes back. rf_fuzz::Events says how bytes are read as events;
// what must hold is stated on rf_fuzz::sensor_ingest.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::sensor_ingest(data));
