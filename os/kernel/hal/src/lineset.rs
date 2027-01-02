// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the owner enters for the one connection of an installed program (ADR 0095 A1): where it goes, who has to answer there, and with
//! which user and password the program signs in.
//!
//! | Bytes | What |
//! |---|---|
//! | 0 | 1, this form |
//! | 1..7 | the address and the port: for the kernel alone |
//! | 7..12 | lengths: name u8, user u8, password u8, authority u16 |
//! | 12.. | name, user, password, authority |
//!
//! Numbers little-endian. From byte 7 on it is what the program gets with [`OPENED`](crate::appline::OPENED): it is not told the address.
//!
//! **Whoever changes one thing enters everything again.** Somebody who has an open session and not the password could otherwise send the
//! stored password to an address and an authority of their own.
use crate::appline::{may_reach, MAX_SETTING};

/// The name in the certificate: a common name has at most 64 characters (X.520).
pub const MAX_NAME: usize = 64;
/// MySQL's user names have at most 32.
pub const MAX_USER: usize = 32;
pub const MAX_PASSWORD: usize = 128;
/// The authority's certificate.
pub const MAX_AUTHORITY: usize = 1600;
pub const MAX: usize = 7 + MAX_SETTING;
const FORM: u8 = 1;
/// In front of what the program gets.
const HEAD: usize = 5;
const _: () = assert!(HEAD + MAX_NAME + MAX_USER + MAX_PASSWORD + MAX_AUTHORITY <= MAX_SETTING);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setting<'a> {
    pub ip: [u8; 4],
    pub port: u16,
    pub given: Given<'a>,
}

/// What the program gets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Given<'a> {
    /// The common name that the other side's certificate has to carry. Not an address.
    pub name: &'a str,
    pub user: &'a str,
    pub password: &'a [u8],
    /// The one authority that counts, DER.
    pub authority: &'a [u8],
}

/// For people, in the order of the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    Address,
    Name,
    User,
    Password,
    Authority,
}
impl Wrong {
    pub fn why(self) -> &'static str {
        match self {
            Wrong::Address => "the address has to be a number such as 10.0.0.5:3306, and not this machine or its provider",
            Wrong::Name => "the name in the certificate has to be 1 to 64 letters, digits, spaces, or . - _ : / @",
            Wrong::User => "the user has to be 1 to 32 letters, digits, or . - _",
            Wrong::Password => "the password has to be 12 to 128 characters",
            Wrong::Authority => "the authority has to be one certificate of at most 1,600 bytes",
        }
    }
}

fn of(text: &str, max: usize, more: &[u8]) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
}

impl<'a> Given<'a> {
    fn right(&self) -> Result<(), Wrong> {
        let space = |t: &str| t.starts_with(' ') || t.ends_with(' ');
        if !of(self.name, MAX_NAME, b" .-_:/@") || space(self.name) {
            return Err(Wrong::Name);
        }
        if !of(self.user, MAX_USER, b".-_") {
            return Err(Wrong::User);
        }
        // the other side reads it up to a zero byte
        if !(12..=MAX_PASSWORD).contains(&self.password.len()) || self.password.iter().any(|b| *b < b' ' || *b == 0x7f) {
            return Err(Wrong::Password);
        }
        // one element of DER, and nothing behind it. Whether it is a certificate is the library's to say
        let whole = matches!(self.authority, [0x30, 0x82, hi, lo, rest @ ..] if rest.len() == usize::from(u16::from_be_bytes([*hi, *lo])));
        if !whole || self.authority.len() > MAX_AUTHORITY {
            return Err(Wrong::Authority);
        }
        Ok(())
    }

    /// What came with `OPENED`. `None`: nobody here wrote that.
    pub fn read(b: &'a [u8]) -> Option<Given<'a>> {
        let (head, mut rest) = b.split_at_checked(HEAD)?;
        let mut next = |n: usize| {
            let (part, more) = rest.split_at_checked(n)?;
            rest = more;
            Some(part)
        };
        let g = Given {
            name: core::str::from_utf8(next(head[0].into())?).ok()?,
            user: core::str::from_utf8(next(head[1].into())?).ok()?,
            password: next(head[2].into())?,
            authority: next(u16::from_le_bytes([head[3], head[4]]).into())?,
        };
        (rest.is_empty() && g.right().is_ok()).then_some(g)
    }
}

impl<'a> Setting<'a> {
    /// May it be kept? `own`: the addresses of this machine.
    pub fn right(&self, own: &[[u8; 4]]) -> Result<(), Wrong> {
        if !may_reach(self.ip, self.port, own) {
            return Err(Wrong::Address);
        }
        self.given.right()
    }

    /// How long it is in `out`. Only after [`Setting::right`].
    pub fn write(&self, out: &mut [u8; MAX]) -> usize {
        let g = &self.given;
        out[0] = FORM;
        out[1..5].copy_from_slice(&self.ip);
        out[5..7].copy_from_slice(&self.port.to_le_bytes());
        (out[7], out[8], out[9]) = (g.name.len() as u8, g.user.len() as u8, g.password.len() as u8);
        out[10..12].copy_from_slice(&(g.authority.len() as u16).to_le_bytes());
        let mut at = 7 + HEAD;
        for part in [g.name.as_bytes(), g.user.as_bytes(), g.password, g.authority] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        at
    }

    /// As it was kept. The address is looked at again: the machine may have another one today.
    pub fn read(b: &'a [u8], own: &[[u8; 4]]) -> Option<Setting<'a>> {
        let (head, given) = b.split_at_checked(7)?;
        let s = Setting { ip: head[1..5].try_into().ok()?, port: u16::from_le_bytes([head[5], head[6]]), given: Given::read(given)? };
        (head[0] == FORM && s.right(own).is_ok()).then_some(s)
    }
}

/// The part of a kept setting that the program gets.
pub fn for_program(kept: &[u8]) -> &[u8] {
    kept.get(7..).unwrap_or(&[])
}

/// `10.0.0.5:3306`. Each number has one way to be written: `010` is 8 for some readers and 10 for others.
pub fn address(text: &str) -> Option<([u8; 4], u16)> {
    let number = |t: &str, max: u32| {
        let n = t.parse::<u32>().ok().filter(|n| *n <= max)?;
        (t.bytes().all(|b| b.is_ascii_digit()) && (t.len() == 1 || !t.starts_with('0'))).then_some(n)
    };
    let (ip, port) = text.split_once(':')?;
    let mut parts = ip.split('.');
    let mut out = [0; 4];
    for o in &mut out {
        *o = number(parts.next()?, 255)? as u8;
    }
    (parts.next().is_none()).then_some((out, number(port, 65535)? as u16))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::appline::Told;
    use std::{string::String, vec, vec::Vec};

    fn der(n: usize) -> Vec<u8> {
        let mut d = vec![0x30, 0x82, (n >> 8) as u8, n as u8];
        d.resize(4 + n, 7);
        d
    }
    fn good(authority: &[u8]) -> Setting<'_> {
        Setting { ip: [10, 0, 0, 5], port: 3306, given: Given { name: "MySQL_Endpoint_Server", user: "connector", password: b"correct horse", authority } }
    }

    #[test]
    fn it_comes_back_and_the_program_gets_all_but_the_address() {
        for n in [256, 797, MAX_AUTHORITY - 4] {
            let d = der(n);
            let s = good(&d);
            let mut b = [0; MAX];
            s.right(&[]).unwrap();
            let n = s.write(&mut b);
            assert!(Setting::read(&b[..n], &[]) == Some(s));
            assert!(Given::read(for_program(&b[..n])) == Some(s.given));
            assert!(!for_program(&b[..n]).windows(4).any(|w| w == s.ip));
            // one byte less, one more, another form: nobody's setting
            assert!(Setting::read(&b[..n - 1], &[]).is_none() && Setting::read(&b[..n + 1], &[]).is_none());
            b[0] = 2;
            assert!(Setting::read(&b[..n], &[]).is_none());
        }
        assert!(Setting::read(&[], &[]).is_none() && Given::read(&[0; 5]).is_none() && for_program(&[1; 3]).is_empty());
    }

    #[test]
    fn the_longest_of_everything_fits_with_the_opening() {
        let (name, user, d) = ("n".repeat(MAX_NAME), "u".repeat(MAX_USER), der(MAX_AUTHORITY - 4));
        let s = Setting { ip: [10, 0, 0, 5], port: 1, given: Given { name: &name, user: &user, password: &[b'p'; MAX_PASSWORD], authority: &d } };
        let mut b = [0; MAX];
        s.right(&[]).unwrap();
        let n = s.write(&mut b);
        assert!(Setting::read(&b[..n], &[]) == Some(s));
        assert!(Told::Opened { random: &[1; 32], setting: for_program(&b[..n]) }.write(1, &mut [0; 1 + 8 + 32 + MAX_SETTING]).is_some());
    }

    #[test]
    fn what_is_wrong_is_named() {
        let d = der(800);
        let g = good(&d);
        let with = |f: fn(&mut Setting)| {
            let mut s = g;
            f(&mut s);
            s.right(&[[10, 0, 0, 9]]).err()
        };
        assert_eq!(with(|_| ()), None);
        for f in [(|s| s.port = 0) as fn(&mut Setting), |s| s.ip = [10, 0, 0, 9], |s| s.ip = [127, 0, 0, 1], |s| s.ip = [169, 254, 169, 254]] {
            assert_eq!(with(f), Some(Wrong::Address));
        }
        for f in [(|s| s.given.name = "") as fn(&mut Setting), |s| s.given.name = " a", |s| s.given.name = "a ", |s| s.given.name = "a\nb", |s| s.given.name = "a<b", |s| s.given.name = "ä"] {
            assert_eq!(with(f), Some(Wrong::Name));
        }
        for f in [(|s| s.given.user = "") as fn(&mut Setting), |s| s.given.user = "a b", |s| s.given.user = "a\0", |s| s.given.user = "a'b"] {
            assert_eq!(with(f), Some(Wrong::User));
        }
        for f in [(|s| s.given.password = b"eleven char") as fn(&mut Setting), |s| s.given.password = b"with a zero\0byte", |s| s.given.password = &[b'x'; MAX_PASSWORD + 1]] {
            assert_eq!(with(f), Some(Wrong::Password));
        }
        for f in [(|s| s.given.authority = b"") as fn(&mut Setting), |s| s.given.authority = &[0x30, 0x82, 0, 2, 1], |s| s.given.authority = &[0x30, 0x82, 0, 2, 1, 1, 1], |s| s.given.authority = b"-----BEGIN CERTIFICATE-----"] {
            assert_eq!(with(f), Some(Wrong::Authority));
        }
        let long = [&"n".repeat(MAX_NAME + 1)[..], &"u".repeat(MAX_USER + 1)].map(String::from);
        let d2 = der(MAX_AUTHORITY - 3);
        for (s, want) in [
            (Setting { given: Given { name: &long[0], ..g.given }, ..g }, Wrong::Name),
            (Setting { given: Given { user: &long[1], ..g.given }, ..g }, Wrong::User),
            (Setting { given: Given { authority: &d2, ..g.given }, ..g }, Wrong::Authority),
        ] {
            assert_eq!(s.right(&[]), Err(want));
            assert!(!want.why().is_empty());
        }
    }

    /// The machine got the address of the database: what was kept is not used.
    #[test]
    fn a_kept_setting_is_looked_at_again() {
        let d = der(800);
        let mut b = [0; MAX];
        let n = good(&d).write(&mut b);
        assert!(Setting::read(&b[..n], &[[10, 0, 0, 5]]).is_none());
    }

    #[test]
    fn addresses() {
        assert_eq!(address("10.0.0.5:3306"), Some(([10, 0, 0, 5], 3306)));
        assert_eq!(address("255.0.10.1:65535"), Some(([255, 0, 10, 1], 65535)));
        for t in ["", ":", "10.0.0.5", "10.0.0.5:", "10.0.0:3306", "10.0.0.5.6:3306", "10.0.0.256:1", "10.0.0.5:65536", "10.0.0.05:1", "10.0.0.5:0306", "+1.0.0.5:1", "10.0.0.5:+1", "10.0.0.5:1:2", " 10.0.0.5:1", "db.example:3306", "0x0a.0.0.5:1", "10.0.0.5:99999999999"] {
            assert_eq!(address(t), None, "{t}");
        }
    }
}
