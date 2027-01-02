// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Limits for strangers. A table that anybody can fill is made room in where the crowd is, so that nobody is kept out by
//! somebody else's many.

/// An address as `hal::iamabi::Ask` has it: IPv4 as `::ffff:a.b.c.d`.
pub type Address = [u8; 16];

fn is_v4(a: &Address) -> bool {
    a.starts_with(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255])
}

/// The first `bits` of it.
fn network(a: &Address, bits: u32) -> u128 {
    u128::from_be_bytes(*a) & u128::MAX.checked_shl(128u32.saturating_sub(bits)).unwrap_or(0)
}

/// From the largest network to the address itself: how many bits for IPv4, and for IPv6.
const STEPS: [(u32, u32); 5] = [(8, 24), (12, 32), (16, 48), (24, 56), (32, 64)];

fn of(a: &Address, step: (u32, u32)) -> u128 {
    if is_v4(a) { network(a, step.0.saturating_add(96)) } else { network(a, step.1) }
}

/// Whose place is taken when all are: in the largest network with the most of them the next smaller one with the most, and so on, and there
/// the oldest. `all` gives the number of the place, the address, and how old it is as a number that only goes up.
pub fn who_goes(all: impl Iterator<Item = (usize, Address, u64)> + Clone) -> Option<usize> {
    let mut from: Option<(Address, (u32, u32))> = None;
    for step in STEPS {
        let inside = |a: &Address| from.is_none_or(|(net, s)| of(a, s) == of(&net, s));
        let count = |net: u128| all.clone().filter(|(_, a, _)| inside(a) && of(a, step) == net).count();
        let most = all.clone().filter(|(_, a, _)| inside(a)).max_by_key(|(_, a, age)| (count(of(a, step)), core::cmp::Reverse(*age)))?;
        from = Some((most.1, step));
    }
    let (net, step) = from?;
    all.filter(|(_, a, _)| of(a, step) == of(&net, step)).min_by_key(|(.., age)| *age).map(|(i, ..)| i)
}

/// Who makes room for somebody from `here`, when there are only a few places. First a network with more than one: its oldest, however new
/// that is, as long as it is not the network of `here`. Somebody whose own network has a place already gets one only from there, and only
/// one that is `old`. Else any that is old. So whoever fills all places from one network keeps nobody else out.
pub fn who_makes_room(all: impl Iterator<Item = (usize, Address, u64)> + Clone, here: &Address, old: impl Fn(u64) -> bool) -> Option<usize> {
    const NEAR: (u32, u32) = (24, 48);
    let near = |a: &Address, b: &Address| is_v4(a) == is_v4(b) && of(a, NEAR) == of(b, NEAR);
    let count = |a: &Address| all.clone().filter(|(_, b, _)| near(a, b)).count();
    let crowd = all.clone().filter(|(_, a, _)| !near(a, here) && count(a) > 1).max_by_key(|(_, a, born)| (count(a), core::cmp::Reverse(*born)));
    let own = count(here) > 0;
    let rest = || all.clone().filter(|(_, a, born)| old(*born) && (!own || near(a, here))).min_by_key(|(.., born)| *born);
    crowd.or_else(rest).map(|(i, ..)| i)
}

/// New accounts in a day, from everywhere together.
pub const NEW: usize = 256;
pub const DAY: u64 = 24 * 3600;
/// From one address, and from the networks around it. A whole provider may stand behind a few addresses.
const V4: [(u32, usize); 3] = [(32, 5), (24, 20), (16, 64)];
const V6: [(u32, usize); 4] = [(64, 5), (56, 10), (48, 20), (32, 64)];

/// Who has opened an account in the last day. After a restart the count begins anew.
pub struct Newcomers {
    /// The address, and when: seconds since the start. 0: free.
    all: [(Address, u64); NEW],
}

impl Newcomers {
    pub const fn new() -> Self {
        Newcomers { all: [([0; 16], 0); NEW] }
    }
    fn there(&self, up: u64) -> impl Iterator<Item = &Address> {
        self.all.iter().filter(move |(_, at)| *at != 0 && up.saturating_sub(*at) < DAY).map(|(a, _)| a)
    }
    /// Is there room for one more from here?
    pub fn may(&self, a: &Address, up: u64) -> bool {
        let (nets, more) = if is_v4(a) { (&V4[..], 96) } else { (&V6[..], 0) };
        let few = |(bits, most): &(u32, usize)| {
            let net = |a: &Address| network(a, bits.saturating_add(more));
            self.there(up).filter(|b| net(b) == net(a)).count() < *most
        };
        self.there(up).count() < NEW && nets.iter().all(few)
    }
    /// The same, and counts them.
    pub fn come(&mut self, a: &Address, up: u64) -> bool {
        if !self.may(a, up) {
            return false;
        }
        let free = self.all.iter_mut().find(|(_, at)| *at == 0 || up.saturating_sub(*at) >= DAY);
        free.map(|place| *place = (*a, up.max(1))).is_some()
    }
}

impl Default for Newcomers {
    fn default() -> Self {
        Self::new()
    }
}
