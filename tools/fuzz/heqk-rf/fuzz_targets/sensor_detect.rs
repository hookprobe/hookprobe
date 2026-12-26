#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// From a sensor unit's records to events (os/rf/sensor-detect, behind os/rf/sensor-ingest's table): bursts into
// windows and the hopping detectors, broadcast messages into the Remote ID and DroneID decoders, each result with
// the time the unit stated, on whatever times, offsets, frequencies and message bytes a unit sends.
// rf_fuzz::Events says how bytes are read as events; what must hold is stated on rf_fuzz::sensor_detect.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::sensor_detect(data));
