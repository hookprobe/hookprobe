// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! G64 (b): the kernel's ONE DFS non-occupancy list (`hal::nop::NopList`, pure and host-tested).
//!
//! The firmware keeps its own NOP across `wl down/up` but loses it on a firmware reload or a reboot (Infineon case 13),
//! and those are exactly what the Wi-Fi self-heal does. This list is kernel RAM that `fw_reload` never touches, rebuilt
//! after a reboot from the sealed AriLog radar records (the G59 restore). Every (re)start path reads it:
//! - `ap_move!`: refuses a barred target;
//! - the self-heal bounce / reload: restarts on the non-DFS fallback instead;
//! - boot ACS: never chooses a barred chanspec.
//!
//! There is no clear: an entry leaves only when its NOP expires. Clock = the AP loop's monotonic seconds since boot.

use hal::nop::NopList;

/// The AP loop is the only writer and the only reader: one core, never preempted by another user of this list.
static mut NOP: NopList = NopList::new();

fn list() -> &'static mut NopList {
    unsafe { &mut *core::ptr::addr_of_mut!(NOP) }
}

/// A radar on `cs` (the firmware's own CSA away from it, or the DFS watch's fallback): bar it for the full NOP.
pub fn radar(cs: u16, now_s: u64) -> bool {
    list().radar(cs, now_s)
}

/// Rebuild one persisted radar record `age_s` old: only the REMAINING non-occupancy is barred.
pub fn restore(cs: u16, now_s: u64, age_s: u64) -> bool {
    list().bar_until(cs, now_s, now_s.saturating_add(hal::nop::NOP_S.saturating_sub(age_s)))
}

/// When `cs` comes free (None = usable now).
pub fn until(cs: u16, now_s: u64) -> Option<u64> {
    list().until(cs, now_s)
}

pub fn blocked(cs: u16, now_s: u64) -> bool {
    list().blocked(cs, now_s)
}

pub fn active(now_s: u64) -> usize {
    list().active(now_s)
}
