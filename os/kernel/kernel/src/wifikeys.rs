// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Devices the owner removed from the Wi-Fi, and the change of the group keys that goes with it (`hal::groupkey`).
//!
//! A removed device is refused before its handshake, so it gets neither its own key nor the group key. The rule is a
//! `device_policy` record with a seven-byte target (the address and a mark). An older image does not match it with any
//! device, so the same action also writes an ordinary `quarantine` rule: after a step back the device can connect, and
//! reaches nothing.
//!
//! Limit: an address can be changed. This stops a device, not a person who knows the password; that takes a new one.

use hal::groupkey::{GroupKey, Quiet};

/// After the address: "removed from the Wi-Fi".
pub const MARK: u8 = 1;

pub fn target(mac: &[u8; 6]) -> [u8; 7] {
    let mut t = [MARK; 7];
    t[..6].copy_from_slice(mac);
    t
}

const QUEUE: usize = 8;

pub struct State {
    pub key: GroupKey,
    pub quiet: Quiet,
    /// Removed now and still to be disconnected.
    out: [Option<[u8; 6]>; QUEUE],
    /// Refused joins since power-on, and the last device a line was printed for.
    pub refused: u32,
    said: ([u8; 6], u64),
}

static mut STATE: State = State { key: GroupKey::new(), quiet: Quiet::new(), out: [None; QUEUE], refused: 0, said: ([0; 6], 0) };

pub fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

impl State {
    /// The owner's action was written down. The time is taken here, on the clock the keys' own time is on: Mission
    /// Control counts from its own start, and with that time every key looked newer than the removal (CM5, 2026-12-30).
    pub fn removed(&mut self, mac: [u8; 6]) {
        // a full queue loses nothing: the change of the group keys disconnects everybody, and the rule refuses the device
        if let Some(q) = self.out.iter_mut().find(|q| q.is_none()) {
            *q = Some(mac);
        }
        self.key.removed(crate::superv::now_ms());
    }

    pub fn next_out(&mut self) -> Option<[u8; 6]> {
        self.out.iter_mut().find_map(Option::take)
    }

    /// A join of `mac`: Some(print a line) = refuse it.
    pub fn refuse(&mut self, mac: &[u8; 6], now_ms: u64) -> Option<bool> {
        if !crate::ownerjournal::wifi_removed(mac) {
            return None;
        }
        self.refused = self.refused.saturating_add(1);
        let say = self.said.0 != *mac || now_ms.saturating_sub(self.said.1) >= 60_000;
        if say {
            self.said = (*mac, now_ms);
        }
        Some(say)
    }
}

/// Minutes after local midnight: `None` until the clock is set, and without the signed `utc_offset=`.
#[allow(dead_code)]
pub fn local_min(utc_offset_min: Option<i16>) -> Option<u16> {
    let (t, o) = (i64::from(crate::ioc::now_unix()), i64::from(utc_offset_min?));
    (t != 0).then(|| (t / 60 + o).rem_euclid(1440) as u16)
}

/// `[P-wifi-removed]`: the owner's action, the refusal, and what an older image makes of it.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use crate::devpolicy::{policy_of, Pol};
    use crate::ownerjournal as oj;
    oj::clear();
    let (a, b) = ([0x02, 0, 0, 0, 0x52, 1], [0x02, 0, 0, 0, 0x52, 2]);
    let mut s = State { key: GroupKey::new(), quiet: Quiet::new(), out: [None; QUEUE], refused: 0, said: ([0; 6], 0) };
    let before = s.refuse(&a, 0).is_none();
    oj::test_rule(oj::Kind::DevicePolicy, &a, Some(Pol::Quarantine as u8));
    oj::test_rule(oj::Kind::DevicePolicy, &target(&a), Some(Pol::Quarantine as u8));
    let refused = s.refuse(&a, 1000) == Some(true) && s.refuse(&a, 2000) == Some(false) && s.refuse(&a, 61_000) == Some(true) && s.refuse(&b, 1000).is_none() && s.refused == 3;
    // without the mark's rule (what an older image sees) the device is in quarantine
    let older = policy_of(&a) == Pol::Quarantine && policy_of(&b) == Pol::Full;
    oj::test_rule(oj::Kind::DevicePolicy, &target(&a), None);
    let back = s.refuse(&a, 99_000).is_none();
    oj::clear();
    for i in 0..QUEUE as u8 + 2 {
        s.removed([i; 6]);
    }
    // keys made just before the removal are changed for it; keys made after it are not
    let t = crate::superv::now_ms();
    let (mut old, mut new) = (s.key, s.key);
    let clock = old.tick(t + hal::groupkey::COLLECT_MS, Some(t.saturating_sub(1_000)), None, false) == Some(hal::groupkey::Cause::Removed)
        && new.tick(t + hal::groupkey::COLLECT_MS, Some(t + 1), None, false).is_none();
    let queue = (0..QUEUE as u8).all(|i| s.next_out() == Some([i; 6])) && s.next_out().is_none() && s.key.status().0.is_some();
    let pass = before && refused && older && back && queue && clock;
    arch_aarch64::_print(format_args!(
        " [P-wifi-removed] {} — a device the owner removed from the Wi-Fi: free before={} refused before its handshake, counted, one line a minute={} an older image has it in quarantine={} taken back={} the group keys are asked for once for many={} and by the clock their own age is on={}\n",
        if pass { "PASS" } else { "FAIL" }, before, refused, older, back, queue, clock));
    pass
}
