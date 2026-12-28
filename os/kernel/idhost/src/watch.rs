// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Attacks on signing in, as ADR 0092 D8 lists them. It observes and says what it saw; it never blocks (ADR 0023).
//!
//! | Seen | Said when | ATT&CK |
//! |---|---|---|
//! | [`Kind::Guessing`] | [`GUESSES`] refused answers from one address in [`SOON`] seconds | T1110 |
//! | [`Kind::Spread`] | refused answers from [`PLACES`] addresses in an hour | T1110.003 |
//! | [`Kind::AfterRefusals`] | somebody gets in from an address that was refused [`BEFORE`] times just before. It may be a colleague at the same address | T1078 |
//! | [`Kind::CopiedKey`] | always | T1078 |
//! | [`Kind::SessionElsewhere`] | always: a session came from a browser that did not open it | T1539 |
//! | [`Kind::KeyAfterRefusals`] | a passkey is added from an address that was refused [`SOME`] times in the hour before | T1098 |
//! | [`Kind::KeyFromNewPlace`] | a passkey is added from an address the person has used for less than a day, and they have older ones | T1098 |
//! | [`Kind::Probing`] | one person is refused in [`AREAS`] different areas in [`SOON`] seconds | T1078 |
//!
//! Refusals count against the address they came from, never against a person: anybody can send a wrong answer in somebody's
//! name. A thief who copies all cookies of a browser is not seen by this: a second address alone is no sign, phones have one
//! every few minutes.
//!
//! Each is said once an hour for the same address or person, however often it happens. What is counted lives in memory only and
//! starts again with the device. Not here: unusual times of the day. That needs weeks of a person's habits, and nobody has
//! decided that they may be kept.

pub const SOON: u64 = 600;
pub const HOUR: u64 = 3600;
pub const DAY: u64 = 24 * HOUR;
pub const GUESSES: usize = 10;
pub const BEFORE: usize = 5;
pub const PLACES: usize = 8;
pub const SOME: usize = 3;
pub const AREAS: usize = 3;
/// Addresses that are remembered at the same time, over all people.
const ADDRESSES: usize = 32;
/// Addresses that are remembered of one person.
const OWN: usize = 4;
/// At most this much is said at once.
pub const MOST: usize = 2;

/// Something that happened. Never a name, a key or a code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seen {
    /// An answer was refused.
    Refused,
    CopiedKey(u64),
    SignedIn(u64),
    /// A session's token came with another browser's number.
    SessionElsewhere(u64),
    KeyAdded(u64),
    /// A person's role does not allow what they asked for in this area (any numbering of the caller's).
    NotPermitted(u64, u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Guessing,
    Spread,
    AfterRefusals,
    CopiedKey,
    SessionElsewhere,
    KeyAfterRefusals,
    KeyFromNewPlace,
    Probing,
}

impl Kind {
    /// The technique of MITRE ATT&CK.
    pub const fn technique(self) -> &'static str {
        match self {
            Kind::Guessing => "T1110",
            Kind::Spread => "T1110.003",
            Kind::AfterRefusals | Kind::CopiedKey | Kind::Probing => "T1078",
            Kind::SessionElsewhere => "T1539",
            Kind::KeyAfterRefusals | Kind::KeyFromNewPlace => "T1098",
        }
    }
}

/// What to tell the owner, with the evidence that is there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Finding {
    pub kind: Kind,
    pub user: Option<u64>,
    pub address: [u8; 16],
    /// How many refusals, addresses or areas led to it.
    pub count: usize,
}

/// The last `N` times something happened.
#[derive(Clone, Copy)]
struct Times<const N: usize>([Option<u64>; N]);
impl<const N: usize> Times<N> {
    const NONE: Self = Times([None; N]);
    fn add(&mut self, now: u64) {
        self.0.rotate_right(1);
        if let Some(first) = self.0.first_mut() {
            *first = Some(now);
        }
    }
    fn within(&self, now: u64, secs: u64) -> usize {
        self.0.iter().flatten().filter(|t| recent(**t, now, secs)).count()
    }
}

fn recent(t: u64, now: u64, secs: u64) -> bool {
    now.saturating_sub(t) < secs
}

/// Say it now? Once an hour.
fn once(said: &mut Option<u64>, now: u64, say: bool) -> bool {
    let yes = say && said.is_none_or(|t| !recent(t, now, HOUR));
    if yes {
        *said = Some(now);
    }
    yes
}

#[derive(Clone, Copy)]
struct Address {
    address: [u8; 16],
    refused: Times<GUESSES>,
    last: u64,
    guessing: Option<u64>,
    /// When, and about whom.
    after: Option<(u64, u64)>,
}

#[derive(Clone, Copy)]
struct Person {
    user: u64,
    /// (area, when)
    areas: [Option<(u8, u64)>; AREAS],
    /// (address, first, last)
    places: [Option<([u8; 16], u64, u64)>; OWN],
    last: u64,
    copied: Option<u64>,
    elsewhere: Option<u64>,
    key: Option<u64>,
    probing: Option<u64>,
}

/// For one customer with up to `P` people. More people than that push out who was quiet for longest.
#[derive(Clone)]
pub struct Watch<const P: usize> {
    addresses: [Option<Address>; ADDRESSES],
    people: [Option<Person>; P],
    spread: Option<u64>,
}

impl<const P: usize> Default for Watch<P> {
    fn default() -> Self {
        Self::new()
    }
}

/// The entry that fits, or a new one in a free place or in place of the one that was quiet for longest.
fn entry<T: Copy, L: Ord>(table: &mut [Option<T>], fits: impl Fn(&T) -> bool, last: impl Fn(&T) -> L, new: T) -> Option<&mut T> {
    let at = match table.iter().position(|e| e.as_ref().is_some_and(&fits)) {
        Some(at) => at,
        None => {
            let (at, _) = table.iter().enumerate().min_by_key(|(_, e)| e.as_ref().map(&last))?;
            *table.get_mut(at)? = Some(new);
            at
        }
    };
    table.get_mut(at)?.as_mut()
}

impl<const P: usize> Watch<P> {
    pub const fn new() -> Self {
        Watch { addresses: [None; ADDRESSES], people: [const { None }; P], spread: None }
    }

    /// `address`: an IPv6 address counts as its /64. `now`: seconds since the start. `room`: is there room for [`MOST`]
    /// findings? If not, it is counted and said at the next occasion.
    pub fn see(&mut self, seen: Seen, address: [u8; 16], now: u64, room: bool) -> [Option<Finding>; MOST] {
        let say = |yes: bool, kind: Kind, user: Option<u64>, count: usize| yes.then_some(Finding { kind, user, address, count });
        match seen {
            Seen::Refused => {
                let Some(a) = self.address(address, now) else { return [None; MOST] };
                a.refused.add(now);
                let count = a.refused.within(now, SOON);
                let guessing = count >= GUESSES && once(&mut a.guessing, now, room);
                let places = self.addresses.iter().flatten().filter(|a| a.refused.within(now, HOUR) > 0).count();
                let spread = places >= PLACES && once(&mut self.spread, now, room);
                [say(guessing, Kind::Guessing, None, count), say(spread, Kind::Spread, None, places)]
            }
            Seen::SignedIn(user) => {
                if let Some(p) = self.person(user, now) {
                    // The newest go first, so that a thief at many addresses does not make the old ones forgotten.
                    if let Some(place) = entry(&mut p.places, |p| p.0 == address, |p| (!recent(p.1, now, DAY), p.2), (address, now, now)) {
                        place.2 = now;
                    }
                }
                // Whoever was only refused is in the table already. Looking must not make an entry.
                let Some(a) = self.addresses.iter_mut().flatten().find(|a| a.address == address) else { return [None; MOST] };
                let count = a.refused.within(now, SOON);
                let yes = room && count >= BEFORE && a.after.is_none_or(|(t, who)| who != user || !recent(t, now, HOUR));
                if yes {
                    a.after = Some((now, user));
                }
                [say(yes, Kind::AfterRefusals, Some(user), count), None]
            }
            Seen::CopiedKey(user) => {
                let yes = self.person(user, now).map_or(room, |p| once(&mut p.copied, now, room));
                [say(yes, Kind::CopiedKey, Some(user), 1), None]
            }
            Seen::SessionElsewhere(user) => {
                let yes = self.person(user, now).map_or(room, |p| once(&mut p.elsewhere, now, room));
                [say(yes, Kind::SessionElsewhere, Some(user), 1), None]
            }
            Seen::KeyAdded(user) => {
                let refused = self.addresses.iter().flatten().find(|a| a.address == address).map_or(0, |a| a.refused.within(now, HOUR));
                let Some(p) = self.person(user, now) else { return [None; MOST] };
                let old = |first: u64| !recent(first, now, DAY);
                let new_here = !p.places.iter().flatten().any(|(a, first, _)| *a == address && old(*first));
                let elsewhere = p.places.iter().flatten().filter(|(_, first, _)| old(*first)).count();
                let (kind, count) = if refused >= SOME { (Kind::KeyAfterRefusals, refused) } else { (Kind::KeyFromNewPlace, elsewhere) };
                let yes = refused >= SOME || new_here && elsewhere > 0;
                [say(yes && once(&mut p.key, now, room), kind, Some(user), count), None]
            }
            Seen::NotPermitted(user, area) => {
                let Some(p) = self.person(user, now) else { return [None; MOST] };
                if let Some(a) = entry(&mut p.areas, |a| a.0 == area, |a| a.1, (area, now)) {
                    a.1 = now;
                }
                let count = p.areas.iter().flatten().filter(|a| recent(a.1, now, SOON)).count();
                [say(count >= AREAS && once(&mut p.probing, now, room), Kind::Probing, Some(user), count), None]
            }
        }
    }

    fn address(&mut self, address: [u8; 16], now: u64) -> Option<&mut Address> {
        let new = Address { address, refused: Times::NONE, last: now, guessing: None, after: None };
        let a = entry(&mut self.addresses, |a| a.address == address, |a| a.last, new)?;
        a.last = now;
        Some(a)
    }

    fn person(&mut self, user: u64, now: u64) -> Option<&mut Person> {
        let new = Person { user, areas: [None; AREAS], places: [None; OWN], last: now, copied: None, elsewhere: None, key: None, probing: None };
        let p = entry(&mut self.people, |p| p.user == user, |p| p.last, new)?;
        p.last = now;
        Some(p)
    }
}
