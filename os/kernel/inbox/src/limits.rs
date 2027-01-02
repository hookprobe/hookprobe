// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! How many messages. Only stored ones count: whoever mistypes the address may try again.

use crate::{Why, DAY};
use alloc::vec::Vec;
use core::net::IpAddr;

/// So many messages an hour from one sender.
pub const SENDER_HOUR: usize = 5;
/// And a day. Without it one sender alone could take all places of the day.
pub const SENDER_DAY: usize = 10;
/// From all together, an hour and a day. So a flood from many addresses needs weeks to fill a store for 2,000 messages.
pub const ALL_HOUR: usize = 30;
pub const ALL_DAY: usize = 100;

const HOUR: u64 = 3600;

/// Who sent a message during the last day, and when. Lives in memory only, and is empty after a restart.
pub(crate) struct Limits(Vec<(u128, u64)>);

impl Default for Limits {
    fn default() -> Self {
        Self(Vec::with_capacity(ALL_DAY)) // and never more: `ask` comes before `count`
    }
}

impl Limits {
    pub(crate) fn forget(&mut self, up: u64) {
        self.0.retain(|(_, at)| up.saturating_sub(*at) < DAY);
    }

    /// `from`: nobody knows who it is. Then only the limit for all together counts.
    pub(crate) fn ask(&mut self, from: Option<IpAddr>, up: u64) -> Result<(), Why> {
        self.forget(up);
        let from = sender(from);
        let hour = |at: u64| up.saturating_sub(at) < HOUR;
        let theirs = || self.0.iter().filter(|(who, _)| *who == from);
        if from != NOBODY && (theirs().count() >= SENDER_DAY || theirs().filter(|(_, at)| hour(*at)).count() >= SENDER_HOUR) {
            return Err(Why::Sender);
        }
        if self.0.len() >= ALL_DAY || self.0.iter().filter(|(_, at)| hour(*at)).count() >= ALL_HOUR {
            return Err(Why::Everybody);
        }
        Ok(())
    }

    pub(crate) fn count(&mut self, from: Option<IpAddr>, up: u64) {
        if self.0.len() < ALL_DAY {
            self.0.push((sender(from), up));
        }
    }
}

/// `::1`, which comes from no other machine.
pub(crate) const NOBODY: u128 = 1;

/// One household has one IPv4 address, or 2^64 of IPv6.
pub(crate) fn sender(from: Option<IpAddr>) -> u128 {
    match from.map(|a| a.to_canonical()) {
        None => NOBODY,
        Some(IpAddr::V4(a)) => a.to_ipv6_mapped().to_bits(),
        Some(IpAddr::V6(a)) => a.to_bits() >> 64 << 64,
    }
}
