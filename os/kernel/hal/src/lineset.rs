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
//!
//! **The password is in four places, and each is wiped:** the page's form (the caller's buffer), [`Kept`] (wipes itself), the copy on
//! the disk ([`store`] and [`remove`] overwrite the former one), and the program's memory (its own to wipe). No text here shows it: [`Wrong::why`] names a field and
//! never what was in it, and `Debug` of [`Setting`] and [`Given`] gives its length.
use crate::appline::{may_reach, MAX_SETTING};
use crate::iamabi::{R, W};
use crate::idnotes::{Got, Notes, Seal, COPY, LINE};
use crate::{BlockDev, BlockErr};
pub use crate::wpaauth::wipe;

/// The name in the certificate: a common name has at most 64 characters (X.520).
pub const MAX_NAME: usize = 64;
/// MySQL's user names have at most 32.
pub const MAX_USER: usize = 32;
pub const MIN_PASSWORD: usize = 12;
pub const MAX_PASSWORD: usize = 128;
/// The authority's certificate.
pub const MAX_AUTHORITY: usize = 1600;
pub const MAX: usize = FRONT + MAX_SETTING;
const FORM: u8 = 1;
/// The form and the address: in front of what the program gets, and for the kernel alone.
const FRONT: usize = 1 + 4 + 2;
/// The four lengths that what the program gets begins with.
const HEAD: usize = 5;
const _: () = assert!(HEAD + MAX_NAME + MAX_USER + MAX_PASSWORD + MAX_AUTHORITY <= MAX_SETTING);

/// Two of them are compared byte by byte, and that stops at the first difference: it is for tests, not for telling an entered
/// password from a kept one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setting<'a> {
    pub ip: [u8; 4],
    pub port: u16,
    pub given: Given<'a>,
}

/// What the owner typed, as the page sends it. It has no `Debug`: the password is in it.
#[derive(Clone, Copy)]
pub struct Form<'a> {
    /// `10.0.0.5:3306`
    pub address: &'a str,
    pub name: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    /// One certificate as text, with its two lines.
    pub authority: &'a str,
}

// Never derived: a derived one would print the password.
impl core::fmt::Debug for Given<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Given {{ name: {:?}, user: {:?}, password: {} bytes, authority: {} bytes }}", self.name, self.user, self.password.len(), self.authority.len())
    }
}
impl core::fmt::Debug for Setting<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Setting {{ ip: {:?}, port: {}, given: {:?} }}", self.ip, self.port, self.given)
    }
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
            Wrong::Password => "the password has to be 12 to 128 characters; a letter that is not English may count as two or more",
            Wrong::Authority => "the authority has to be one certificate with its BEGIN and END lines, of at most 1,600 bytes",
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
        // Text, as the page sends it, with nothing in it that a screen does not show. The other side reads it up to a zero byte.
        let text = core::str::from_utf8(self.password).is_ok_and(|t| !t.chars().any(char::is_control));
        if !text || !(MIN_PASSWORD..=MAX_PASSWORD).contains(&self.password.len()) {
            return Err(Wrong::Password);
        }
        // One element of DER with its length written the one way there is, and nothing behind it. Whether it is a certificate is the
        // library's to say.
        let whole = matches!(self.authority, [0x30, 0x82, hi, lo, rest @ ..] if *hi != 0 && rest.len() == usize::from(u16::from_be_bytes([*hi, *lo])));
        if !whole || self.authority.len() > MAX_AUTHORITY {
            return Err(Wrong::Authority);
        }
        Ok(())
    }

    /// What came with `OPENED`. `None`: nobody here wrote that.
    pub fn read(b: &'a [u8]) -> Option<Given<'a>> {
        let mut r = R(b);
        let (name, user, password, authority) = (r.u8()?, r.u8()?, r.u8()?, u16::from_le_bytes(r.arr()?));
        let g = Given {
            name: core::str::from_utf8(r.raw(name.into())?).ok()?,
            user: core::str::from_utf8(r.raw(user.into())?).ok()?,
            password: r.raw(password.into())?,
            authority: r.raw(authority.into())?,
        };
        (r.0.is_empty() && g.right().is_ok()).then_some(g)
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

    /// From the page. `der`: room for the authority. The first thing that is wrong is named, in the order of the page.
    pub fn entered(form: &Form<'a>, der: &'a mut [u8; MAX_AUTHORITY], own: &[[u8; 4]]) -> Result<Setting<'a>, Wrong> {
        let (ip, port) = address(form.address).ok_or(Wrong::Address)?;
        let n = authority(form.authority, der);
        let der: &'a [u8] = der;
        // an authority that could not be read is an empty one: it is named after everything in front of it
        let authority = n.and_then(|n| der.get(..n)).unwrap_or(&[]);
        let s = Setting { ip, port, given: Given { name: form.name, user: form.user, password: form.password.as_bytes(), authority } };
        s.right(own).map(|()| s)
    }

    /// How long it is in `out`. `None`: a part is longer than its length can say. Whether it may be kept is [`Setting::right`]'s to
    /// say, and [`Kept::keep`] asks it.
    pub fn write(&self, out: &mut [u8; MAX]) -> Option<usize> {
        let g = &self.given;
        let len = |part: &[u8]| u8::try_from(part.len()).ok();
        let mut w = W::new(out);
        w.u8(FORM).raw(&self.ip).raw(&self.port.to_le_bytes());
        w.u8(len(g.name.as_bytes())?).u8(len(g.user.as_bytes())?).u8(len(g.password)?).raw(&u16::try_from(g.authority.len()).ok()?.to_le_bytes());
        w.raw(g.name.as_bytes()).raw(g.user.as_bytes()).raw(g.password).raw(g.authority);
        w.len()
    }

    /// As it was kept. The address is looked at again: the machine may have another one today.
    pub fn read(b: &'a [u8], own: &[[u8; 4]]) -> Option<Setting<'a>> {
        let mut r = R(b);
        let (form, ip, port) = (r.u8()?, r.arr()?, u16::from_le_bytes(r.arr()?));
        let s = Setting { ip, port, given: Given::read(r.0)? };
        (form == FORM && s.right(own).is_ok()).then_some(s)
    }
}

/// The part of a kept setting that the program gets.
pub fn for_program(kept: &[u8]) -> &[u8] {
    kept.get(FRONT..).unwrap_or(&[])
}

/// A setting as it is kept, in memory that is wiped when it is given up. It stays where it is made: a copy of it would be a copy of
/// the password that nobody wipes, so it has no `Clone`, and nothing gives one out by value.
pub struct Kept {
    b: [u8; MAX],
    n: usize,
}

impl Default for Kept {
    fn default() -> Self {
        Self::new()
    }
}

impl Kept {
    pub const fn new() -> Self {
        Kept { b: [0; MAX], n: 0 }
    }

    /// Take in what the owner entered, in place of what was here. One that may not be kept changes nothing: the connection that
    /// works goes on while the owner corrects the page.
    pub fn keep(&mut self, s: &Setting, own: &[[u8; 4]]) -> Result<(), Wrong> {
        s.right(own)?;
        self.clear();
        match s.write(&mut self.b) {
            Some(n) => self.n = n,
            // After `right` every part fits. Should one not, half a setting is not left here, and the authority is the only part
            // long enough to be the reason.
            None => {
                self.clear();
                return Err(Wrong::Authority);
            }
        }
        Ok(())
    }

    /// Take in what the disk had. `false`: longer than a setting can be. Whether it is one, [`Kept::setting`] says.
    pub fn load(&mut self, from: &[u8]) -> bool {
        self.clear();
        let Some(to) = self.b.get_mut(..from.len()) else { return false };
        to.copy_from_slice(from);
        self.n = from.len();
        true
    }

    /// For the disk, to be sealed.
    pub fn bytes(&self) -> &[u8] {
        self.b.get(..self.n).unwrap_or(&[])
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
    /// For the kernel. The address is looked at again: the machine may have another one today.
    pub fn setting(&self, own: &[[u8; 4]]) -> Option<Setting<'_>> {
        Setting::read(self.bytes(), own)
    }
    /// For the program: all but the address.
    pub fn for_program(&self) -> &[u8] {
        for_program(self.bytes())
    }

    pub fn clear(&mut self) {
        wipe(&mut self.b);
        self.n = 0;
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.clear();
    }
}

/// What the disk has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Found {
    /// Nobody has entered anything, or it was removed.
    Nothing,
    /// It is in [`Kept`]. Whether its address may still be reached, [`Kept::setting`] says.
    Here,
    /// There was one. The owner has to enter it again.
    Damaged,
}

/// Onto the disk, in place of what was there. **Twice:** a note has two copies, and after one write the other would go on holding the
/// former password. `Ok(false)`: this one counts from now on, and the former one may still stand in the other copy. An error: what
/// stands there is the former one, this one, or damaged; the owner tries again. `page` is wiped.
pub fn store<D: BlockDev + ?Sized>(notes: &mut Notes, dev: &mut D, key: &impl Seal, kept: &Kept, page: &mut [u8; COPY]) -> Result<bool, BlockErr> {
    let once = notes.write(dev, key, &LINE, kept.bytes(), page);
    let twice = once.and_then(|()| Ok(notes.write(dev, key, &LINE, kept.bytes(), page).is_ok()));
    wipe(page);
    twice
}

/// At the start. An error is not [`Found::Nothing`]: the disk did not answer. `page` is wiped.
pub fn fetch<D: BlockDev + ?Sized>(notes: &Notes, dev: &D, key: &impl Seal, kept: &mut Kept, page: &mut [u8; COPY]) -> Result<Found, BlockErr> {
    kept.clear();
    let found = match notes.read(dev, key, &LINE, page) {
        Ok(Got::Note(n)) if page.get(..n).is_some_and(|b| kept.load(b)) && kept.setting(&[]).is_some() => Ok(Found::Here),
        Ok(Got::Nothing) => Ok(Found::Nothing),
        Ok(_) => Ok(Found::Damaged),
        Err(e) => Err(e),
    };
    if found != Ok(Found::Here) {
        kept.clear();
    }
    wipe(page);
    found
}

/// The owner takes it away. The memory first: whatever the disk says, nothing is sent with it any more.
pub fn remove<D: BlockDev + ?Sized>(notes: &mut Notes, dev: &mut D, kept: &mut Kept) -> Result<(), BlockErr> {
    kept.clear();
    notes.erase(dev, &LINE)
}

/// The authority as the owner pastes it: one certificate as text, between its two lines. How long it is in `out`, as DER. Spaces and
/// line ends around it and in it do not matter. Anything else does: a second certificate, a key, a letter that base64 does not have,
/// a last letter with bits that belong to nothing.
pub fn authority(text: &str, out: &mut [u8; MAX_AUTHORITY]) -> Option<usize> {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let inside = text.trim_matches(space).strip_prefix("-----BEGIN CERTIFICATE-----")?.strip_suffix("-----END CERTIFICATE-----")?;
    // a group is four letters for three bytes; `filled`: how many of its last places hold `=` and no letter
    let (mut group, mut letters, mut filled, mut n) = (0u32, 0u8, 0usize, 0usize);
    for b in inside.bytes().filter(|b| !space(char::from(*b))) {
        let value = match b {
            // only the last two places of a group can be filled up
            b'=' if letters >= 2 => {
                filled = filled.saturating_add(1);
                0
            }
            // after the first `=` there are no letters, and after that group there is nothing
            _ if filled > 0 => return None,
            _ => u32::try_from(LETTERS.iter().position(|l| *l == b)?).ok()?,
        };
        group = group << 6 | value;
        letters = letters.saturating_add(1);
        if letters == 4 {
            // with one place filled up the group has 16 bits, with two it has 8; what lies below them has to be zero
            let (bytes, below) = match filled {
                0 => (3, 0),
                1 => (2, 8),
                2 => (1, 16),
                _ => return None,
            };
            if group.trailing_zeros() < below {
                return None;
            }
            let be = group.to_be_bytes();
            let part = be.get(1..)?.get(..bytes)?;
            out.get_mut(n..)?.get_mut(..bytes)?.copy_from_slice(part);
            n = n.saturating_add(bytes);
            (group, letters) = (0, 0);
        }
    }
    (letters == 0 && n > 0).then_some(n)
}

/// `10.0.0.5:3306`. Each number has one way to be written: `010` is 8 for some readers and 10 for others.
pub fn address(text: &str) -> Option<([u8; 4], u16)> {
    fn number<T: core::str::FromStr>(t: &str) -> Option<T> {
        let one_way = t.bytes().all(|b| b.is_ascii_digit()) && (t.len() == 1 || !t.starts_with('0'));
        t.parse().ok().filter(|_| one_way)
    }
    let (ip, port) = text.split_once(':')?;
    let mut parts = ip.split('.');
    let mut out = [0; 4];
    for o in &mut out {
        *o = number(parts.next()?)?;
    }
    (parts.next().is_none()).then_some((out, number(port)?))
}

#[cfg(test)]
#[path = "lineset_tests.rs"]
mod tests;
