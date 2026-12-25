// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # neuro-ownnet
//!
//! One question, for one network heard in a passive scan: is it ours, somebody else's, or a **copy of ours**?
//! The cases are the ones of `docs/research/neuro/109` §4:
//!
//! - R1 [`Case::AddressCopy`]: our address where, or saying what, our own radio is not;
//! - R2 [`Case::WeakerSecurity`]: our name from another address, with weaker security than ours;
//! - R3 [`Case::SameName`]: our name from another address, nothing weaker. No fixed rule can decide it: ask the owner.
//!
//! Everything read here is chosen by whoever sent the beacon, so:
//! - what cannot be read is never called weaker, and never called ours: it ends in `SameName` or `Unreadable`;
//! - a careful copy (our name, our security, another address) is `SameName`, exactly like the owner's second access
//!   point; a copy that also uses our address on our channel is `Own`. This crate cannot tell those apart.
//!
//! The result is an observation. It never blocks, and nothing here transmits. No address leaves this crate: a [`Case`]
//! holds none, and the caller is asked about known networks through a closure so that it can keep keyed hashes.
//!
//! **Not called by the kernel.** The live scan drops the network name and the elements today (doc 109 §2).

/// Ways to join a network, as a set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Security(pub u8);

impl Security {
    /// No key at all.
    pub const OPEN: Security = Security(1);
    /// WPA version 1, or TKIP / WEP still offered beside something newer.
    pub const WPA1: Security = Security(2);
    /// Encrypted without proving who runs the network (Enhanced Open).
    pub const OWE: Security = Security(4);
    /// WPA2 passphrase.
    pub const PSK: Security = Security(8);
    /// WPA3 passphrase.
    pub const SAE: Security = Security(16);
    /// Enterprise (802.1X).
    pub const EAP: Security = Security(32);
    /// A method this crate does not know.
    pub const OTHER: Security = Security(64);

    pub const fn with(self, o: Security) -> Security {
        Security(self.0 | o.0)
    }

    fn has(self, o: Security) -> bool {
        self.0 & o.0 != 0
    }

    /// The weakest and the strongest known method: 0 open, 1 WPA1 / OWE, 2 WPA2 passphrase, 3 WPA3 / enterprise.
    fn span(self) -> Option<(u8, u8)> {
        let ranks = [
            (Security::OPEN, 0),
            (Security::WPA1, 1),
            (Security::OWE, 1),
            (Security::PSK, 2),
            (Security::SAE, 3),
            (Security::EAP, 3),
        ];
        let mut r = None;
        for (s, k) in ranks {
            if self.has(s) {
                r = Some(match r {
                    None => (k, k),
                    Some((lo, hi)) => (if k < lo { k } else { lo }, if k > hi { k } else { hi }),
                });
            }
        }
        r
    }

    /// Weaker than `ours`: the weakest way in is weaker, or it is the same and the strongest is missing. An unknown
    /// method on either side leaves only the first test.
    pub fn weaker_than(self, ours: Security) -> bool {
        let (Some((lo, hi)), Some((olo, ohi))) = (self.span(), ours.span()) else {
            return false;
        };
        if ours.has(Security::OTHER) {
            return false; // our own weakest way in is not known
        }
        lo < olo || (lo == olo && hi < ohi && !self.has(Security::OTHER))
    }
}

/// One network of our own, as our radio is sending it now.
#[derive(Clone, Copy, Debug)]
pub struct Own<'a> {
    pub name: &'a [u8],
    pub bssid: [u8; 6],
    /// Firmware chanspec (d11ac encoding), from a verified read-back.
    pub chanspec: u16,
    pub security: Security,
}

/// One network heard in a scan. Pass only bytes that were received, and the whole element list.
#[derive(Clone, Copy, Debug)]
pub struct Heard<'a> {
    pub bssid: [u8; 6],
    pub chanspec: u16,
    /// The Privacy bit (0x0010) of the capability field: set by every network that needs a key.
    pub privacy: bool,
    pub ies: &'a [u8],
}

/// What about our address did not fit our own radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misfit {
    Channel,
    Name,
    Security,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// Nothing to do with our name or address. Count it, keep nothing.
    Other,
    /// Our address, and nothing that differs from what we send.
    Own,
    /// Our address, too soon after our own channel or settings change to say more.
    Settling,
    /// The owner already said this one is theirs, with this security.
    Known,
    /// The name is hidden: it cannot be compared.
    Hidden,
    /// No name could be read.
    Unreadable,
    /// R1.
    AddressCopy(Misfit),
    /// R2.
    WeakerSecurity(Security),
    /// R3. `None`: its security could not be read.
    SameName(Option<Security>),
}

/// Seconds after our own change during which our address proves nothing (a scan may still hold the old beacon).
pub const SETTLE_S: u32 = 30;

/// The primary 20 MHz channel of a d11ac chanspec: (is 5 GHz, channel). `None` for an encoding not known here.
pub fn primary(cs: u16) -> Option<(bool, u8)> {
    let five = match cs & 0xc000 {
        0xc000 => true,
        0 => false,
        _ => return None,
    };
    let (below, sides) = match cs & 0x3800 {
        0x1000 => (0, 1),
        0x1800 => (2, 2),
        0x2000 => (6, 4),
        0x2800 => (14, 8),
        _ => return None,
    };
    let (centre, side) = (cs & 0xff, (cs >> 8) & 7);
    if side >= sides {
        return None;
    }
    let ch = (centre + 4 * side).checked_sub(below)?;
    if ch == 0 || ch > 255 {
        return None;
    }
    Some((five, ch as u8))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Name<'a> {
    Absent,
    Hidden,
    Is(&'a [u8]),
}

fn le16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

/// RSN element body to the methods it offers. `None` when malformed.
fn rsn(b: &[u8]) -> Option<Security> {
    if le16(b, 0)? != 1 {
        return None;
    }
    if b.len() == 2 {
        return Some(Security::EAP); // the standard's default
    }
    let mut out = Security(0);
    let mut i = 6; // version, group cipher
    b.get(..i)?;
    for list in 0..2 {
        if b.len() == i {
            return Some(if list == 0 || out.0 & !Security::WPA1.0 == 0 { out.with(Security::EAP) } else { out });
        }
        let n = le16(b, i)?;
        i += 2;
        let suites = b.get(i..i.checked_add(n.checked_mul(4)?)?)?;
        i += n * 4;
        if n == 0 {
            return None;
        }
        for s in suites.as_chunks::<4>().0 {
            let ieee = s[..3] == [0x00, 0x0f, 0xac];
            out = out.with(match (list, ieee, s[3]) {
                (0, true, 1 | 2 | 5) => Security::WPA1, // WEP or TKIP still accepted
                (0, _, _) => Security(0),
                (_, true, 1 | 3 | 5 | 11..=17) => Security::EAP,
                (_, true, 2 | 4 | 6 | 19 | 20) => Security::PSK,
                (_, true, 8 | 9 | 24 | 25) => Security::SAE,
                (_, true, 18) => Security::OWE,
                _ => Security::OTHER,
            });
        }
    }
    Some(out)
}

/// The name and the security in an element list. The security is `None` when it cannot be known: a list cut inside an
/// element, a malformed or repeated RSN element, or a network that needs a key and does not say which kind.
fn read(ies: &[u8], privacy: bool) -> (Name<'_>, Option<Security>) {
    let mut name = Name::Absent;
    let (mut newer, mut wpa1, mut sure) = (None, false, true);
    let mut i = 0;
    while i < ies.len() {
        let Some(body) = ies.get(i + 1).and_then(|&l| ies.get(i + 2..i + 2 + l as usize)) else {
            sure = false;
            break;
        };
        match ies[i] {
            0 if name == Name::Absent && body.len() <= 32 => {
                name = if body.iter().all(|&c| c == 0) { Name::Hidden } else { Name::Is(body) };
            }
            0x30 => {
                let s = rsn(body);
                sure &= newer.is_none() && s.is_some();
                newer = newer.or(s);
            }
            0xdd if body.starts_with(&[0x00, 0x50, 0xf2, 0x01]) => wpa1 = true,
            _ => {}
        }
        i += 2 + body.len();
    }
    let sec = match (newer, wpa1) {
        (Some(s), false) => Some(s),
        (Some(s), true) => Some(s.with(Security::WPA1)),
        (None, true) => Some(Security::WPA1),
        (None, false) if privacy => None, // WEP, or the element that says so was lost
        (None, false) => Some(Security::OPEN),
    };
    (name, if sure { sec } else { None })
}

/// Decide one heard network.
///
/// `since_change_s`: seconds since our own radio last changed channel or settings; `None` = not known, treated as just
/// now. `known(address, security)`: did the owner say this one is theirs? The security belongs in the key, so that a
/// known network that turns weaker, or a copy of it that is, is not known any more.
pub fn decide(own: &[Own], since_change_s: Option<u32>, h: &Heard, mut known: impl FnMut(&[u8; 6], Option<Security>) -> bool) -> Case {
    let (name, sec) = read(h.ies, h.privacy);
    if let Some(o) = own.iter().find(|o| o.bssid == h.bssid) {
        if since_change_s.unwrap_or(0) < SETTLE_S {
            return Case::Settling;
        }
        if let (Some(a), Some(b)) = (primary(o.chanspec), primary(h.chanspec)) {
            if a != b {
                return Case::AddressCopy(Misfit::Channel);
            }
        }
        if matches!(name, Name::Is(n) if n != o.name) {
            return Case::AddressCopy(Misfit::Name);
        }
        if sec.is_some_and(|s| s.weaker_than(o.security)) {
            return Case::AddressCopy(Misfit::Security);
        }
        return Case::Own;
    }
    let n = match name {
        Name::Absent => return Case::Unreadable,
        Name::Hidden => return Case::Hidden,
        Name::Is(n) => n,
    };
    if !own.iter().any(|o| o.name == n) {
        return Case::Other;
    }
    if known(&h.bssid, sec) {
        return Case::Known;
    }
    match sec {
        // weaker than every network of ours with this name
        Some(s) if own.iter().filter(|o| o.name == n).all(|o| s.weaker_than(o.security)) => Case::WeakerSecurity(s),
        s => Case::SameName(s),
    }
}
