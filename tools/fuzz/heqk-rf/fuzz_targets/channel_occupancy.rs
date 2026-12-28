#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Energy readings of the sixteen 802.15.4 channels at 2.4 GHz through os/rf/channel-occupancy, beside a second account of
// each window worked out from the readings. rf_fuzz::channels_under says how bytes are read; what must hold is stated on
// rf_fuzz::channel_occupancy.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::channel_occupancy(data));
