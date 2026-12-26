#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Commands from a node to a sensor unit (os/rf/sensor-command, and os/rf/sensor-unit's on_command): the unit's
// reader of one command's bytes and the checks before it hands anything to its firmware, on datagrams that
// arrive with or without a channel, across restarts, with time that passes, jumps or goes back. rf_fuzz::Events
// says how bytes are read as events; what must hold is stated on rf_fuzz::sensor_command.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::sensor_command(data));
