// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `clientDataJSON`: the four members that decide, and a strict reader that steps over the others. The standard lets
//! browsers add members, so an unknown one is not an error; a repeated or oddly written known one is.

/// How deep a member we do not know may nest.
const MAX_DEPTH: u8 = 4;

pub struct ClientData<'a> {
    pub kind: &'a str,
    pub challenge: &'a str,
    /// As it is written, with its escapes: compare with [`is_origin`].
    pub origin: &'a str,
    /// `crossOrigin` is true, or a `topOrigin` is named.
    pub cross_origin: bool,
}

/// Read the object. `None`: not UTF-8, not JSON, something after it, a known member missing, repeated, of the
/// wrong type or escaped (the origin is given as it is written), or any member name written with an escape (it could hide a known one).
pub fn client_data(raw: &[u8]) -> Option<ClientData<'_>> {
    let mut p = Json { rest: core::str::from_utf8(raw).ok()? };
    let (mut kind, mut challenge, mut origin, mut cross, mut top) = (None, None, None, None, None);
    p.token('{')?;
    loop {
        let name = p.plain()?;
        p.token(':')?;
        let again = match name {
            "type" => kind.replace(p.plain()?).is_some(),
            "challenge" => challenge.replace(p.plain()?).is_some(),
            "origin" => origin.replace(p.string()?.0).is_some(),
            "crossOrigin" => cross.replace(p.boolean()?).is_some(),
            "topOrigin" => top.replace(p.plain()?).is_some(),
            _ => {
                p.value(MAX_DEPTH)?;
                false
            }
        };
        if again {
            return None;
        }
        if p.token(',').is_none() {
            break;
        }
    }
    p.token('}')?;
    p.space();
    p.rest.is_empty().then_some(())?;
    Some(ClientData { kind: kind?, challenge: challenge?, origin: origin?, cross_origin: cross == Some(true) || top.is_some() })
}

/// The JSON text `raw` is exactly `origin`. One escape is taken, `\/` for `/`: Google Play services on Android 13 and older
/// write it that way, and Firefox there passes it on. Any other could hide something, and no origin needs one.
pub fn is_origin(raw: &str, origin: &str) -> bool {
    let (mut raw, mut origin) = (raw.chars(), origin.chars());
    loop {
        let c = match raw.next() {
            Some('\\') => match raw.next() {
                Some('/') => Some('/'),
                _ => return false,
            },
            c => c,
        };
        if c != origin.next() {
            return false;
        }
        if c.is_none() {
            return true;
        }
    }
}

/// `text` is exactly the unpadded base64url form of `raw`.
pub fn is_base64url(text: &[u8], raw: &[u8]) -> bool {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut left = text.iter();
    for group in raw.chunks(3) {
        let mut it = group.iter().copied();
        let (a, b, c) = (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0));
        let word = u32::from_be_bytes([0, a, b, c]);
        // n bytes make n + 1 characters
        for shift in [18u32, 12, 6, 0].into_iter().take(group.len().saturating_add(1)) {
            let six = (word >> shift) & 63;
            if left.next() != usize::try_from(six).ok().and_then(|i| SET.get(i)) {
                return false;
            }
        }
    }
    left.next().is_none()
}

struct Json<'a> {
    rest: &'a str,
}

impl<'a> Json<'a> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    fn token(&mut self, c: char) -> Option<()> {
        self.space();
        self.rest = self.rest.strip_prefix(c)?;
        Some(())
    }

    /// A string; the flag says that it holds an escape.
    fn string(&mut self) -> Option<(&'a str, bool)> {
        self.token('"')?;
        let (mut escaped, mut it) = (false, self.rest.char_indices());
        while let Some((i, c)) = it.next() {
            match c {
                '"' => {
                    let s = self.rest.get(..i)?;
                    self.rest = self.rest.get(i.checked_add(1)?..)?;
                    return Some((s, escaped));
                }
                '\\' => {
                    escaped = true;
                    match it.next()?.1 {
                        '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => {}
                        'u' => {
                            for _ in 0..4 {
                                it.next().filter(|(_, h)| h.is_ascii_hexdigit())?;
                            }
                        }
                        _ => return None,
                    }
                }
                '\0'..='\u{1f}' => return None,
                _ => {}
            }
        }
        None
    }

    /// A string without escapes.
    fn plain(&mut self) -> Option<&'a str> {
        self.string().filter(|(_, escaped)| !escaped).map(|(s, _)| s)
    }

    fn word(&mut self, w: &str) -> Option<()> {
        self.space();
        self.rest = self.rest.strip_prefix(w)?;
        Some(())
    }

    fn boolean(&mut self) -> Option<bool> {
        if self.word("true").is_some() {
            return Some(true);
        }
        self.word("false").map(|()| false)
    }

    /// Any value, read and dropped.
    fn value(&mut self, depth: u8) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        self.space();
        match self.rest.chars().next()? {
            '"' => self.string().map(|_| ()),
            't' | 'f' => self.boolean().map(|_| ()),
            'n' => self.word("null"),
            '[' => self.list('[', ']', depth, false),
            '{' => self.list('{', '}', depth, true),
            _ => self.number(),
        }
    }

    fn list(&mut self, open: char, close: char, depth: u8, named: bool) -> Option<()> {
        self.token(open)?;
        if self.token(close).is_some() {
            return Some(());
        }
        loop {
            if named {
                self.string()?;
                self.token(':')?;
            }
            self.value(depth)?;
            if self.token(',').is_none() {
                return self.token(close);
            }
        }
    }

    fn digits(&mut self) -> Option<&'a str> {
        let tail = self.rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let n = self.rest.len().checked_sub(tail.len()).filter(|n| *n > 0)?;
        let d = self.rest.get(..n)?;
        self.rest = tail;
        Some(d)
    }

    fn number(&mut self) -> Option<()> {
        let _ = self.word("-");
        let whole = self.digits()?;
        if whole.len() > 1 && whole.starts_with('0') {
            return None;
        }
        if let Some(t) = self.rest.strip_prefix('.') {
            self.rest = t;
            self.digits()?;
        }
        if let Some(t) = self.rest.strip_prefix(['e', 'E']) {
            self.rest = t.strip_prefix(['+', '-']).unwrap_or(t);
            self.digits()?;
        }
        Some(())
    }
}
