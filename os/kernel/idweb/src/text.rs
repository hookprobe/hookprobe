// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the page sends and gets: lines of `name=value`, the values in hex. Numbers are big-endian, as the page writes them.

/// The most lines of one request.
const MOST: usize = 12;

/// The lines of one request, with their values as bytes.
pub struct Fields<'a> {
    all: [(&'a [u8], &'a [u8]); MOST],
    n: usize,
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// In place: the bytes stand where the first half of the digits stood.
fn unhex(text: &mut [u8]) -> Option<&[u8]> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    for i in 0..text.len() / 2 {
        let at = i.checked_mul(2)?;
        let (high, low) = (digit(*text.get(at)?)?, digit(*text.get(at.checked_add(1)?)?)?);
        *text.get_mut(i)? = high << 4 | low;
    }
    text.get(..text.len() / 2)
}

impl<'a> Fields<'a> {
    /// `None`: it is not made of such lines, there are too many, or one name comes twice.
    pub fn read(mut body: &'a mut [u8]) -> Option<Fields<'a>> {
        let mut f = Fields { all: [(&[], &[]); MOST], n: 0 };
        while !body.is_empty() {
            let end = body.iter().position(|c| *c == b'\n').unwrap_or(body.len());
            let (line, rest) = core::mem::take(&mut body).split_at_mut_checked(end)?;
            body = rest.split_first_mut().map_or(&mut [], |(_, rest)| rest);
            let end = line.iter().rposition(|c| *c != b'\r').map_or(0, |i| i.saturating_add(1));
            let line = line.get_mut(..end)?;
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_at_mut_checked(line.iter().position(|c| *c == b'=')?)?;
            let (name, value) = (&*name, unhex(value.get_mut(1..)?)?);
            if f.all.iter().take(f.n).any(|a| a.0 == name) {
                return None;
            }
            *f.all.get_mut(f.n)? = (name, value);
            f.n = f.n.checked_add(1)?;
        }
        Some(f)
    }
    pub fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.all.iter().take(self.n).find(|a| a.0 == name.as_bytes()).map(|a| a.1)
    }
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
    pub fn array<const N: usize>(&self, name: &str) -> Option<[u8; N]> {
        self.get(name)?.try_into().ok()
    }
    pub fn number(&self, name: &str) -> Option<u64> {
        self.array(name).map(u64::from_be_bytes)
    }
    /// Everything that was sent, but for whether a person or the page asks: names and values, each behind its length.
    pub fn each(&self, mut f: impl FnMut(&[u8])) {
        for (name, value) in self.all.iter().take(self.n).filter(|a| a.0 != b"alone") {
            for part in [name, value] {
                f(&(part.len() as u64).to_be_bytes());
                f(part);
            }
        }
    }
}

/// An answer that is being written. What does not fit makes all of it void.
pub struct Text<'o> {
    out: &'o mut [u8],
    n: usize,
    full: bool,
}

impl<'o> Text<'o> {
    pub fn new(out: &'o mut [u8]) -> Self {
        Text { out, n: 0, full: false }
    }
    fn raw(&mut self, b: &[u8]) -> &mut Self {
        match self.n.checked_add(b.len()).and_then(|end| Some((end, self.out.get_mut(self.n..end)?))) {
            Some((end, to)) => {
                to.copy_from_slice(b);
                self.n = end;
            }
            None => self.full = true,
        }
        self
    }
    pub fn s(&mut self, s: &str) -> &mut Self {
        self.raw(s.as_bytes())
    }
    pub fn hex(&mut self, b: &[u8]) -> &mut Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for b in b {
            let of = |n: u8| DIGITS.get(usize::from(n)).copied().unwrap_or(b'0');
            self.raw(&[of(b >> 4), of(b & 15)]);
        }
        self
    }
    /// In decimal.
    pub fn num(&mut self, mut n: u64) -> &mut Self {
        let (mut digits, mut at) = ([0; 20], 20usize);
        loop {
            at = at.saturating_sub(1);
            if let Some(d) = digits.get_mut(at) {
                *d = b'0'.wrapping_add((n % 10) as u8);
            }
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let all = digits;
        self.raw(all.get(at..).unwrap_or_default())
    }
    /// From the start again.
    pub fn clear(&mut self) {
        (self.n, self.full) = (0, false);
    }
    pub fn len(&self) -> Option<usize> {
        (!self.full).then_some(self.n)
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}
