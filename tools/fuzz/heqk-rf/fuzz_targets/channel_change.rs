#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The shares of the sixteen 802.15.4 channels at 2.4 GHz, window after window, through os/rf/channel-occupancy's `change`,
// beside a second account read back from the list of shares. rf_fuzz::changes_under says how bytes are read; what must hold
// is stated on rf_fuzz::channel_change.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::channel_change(data));
