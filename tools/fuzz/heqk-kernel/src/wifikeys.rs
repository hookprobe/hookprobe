// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Stand-in for the kernel's `wifikeys` (it needs the radio): the journal target of a device taken off the Wi-Fi.
pub fn target(mac: &[u8; 6]) -> [u8; 7] {
    let mut t = [1; 7];
    t[..6].copy_from_slice(mac);
    t
}
