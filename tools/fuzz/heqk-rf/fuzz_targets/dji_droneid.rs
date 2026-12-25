#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The DJI DroneID frame decoder (os/rf/dji-droneid-decoder) and the record made from a frame. What must hold is
// stated on rf_fuzz::dji_droneid.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::dji_droneid(data));
