// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the owner types or pastes at the serial console of a cloud machine (ADR 0097 D5, A1). It knows four things and no more:
//! the line `certificate <name> [<name> ...]`, which asks for a request; `website certificate <name> [<name> ...]`, which asks for one with the key
//! of the visitors' side; a certificate as text; and the line `new identity <size>`, which gives the machine an empty data disk. All else is dropped.

/// Room for one certificate with its two marks; the largest that is kept has 5,500 letters.
pub const ROOM: usize = 8192;
const COMMAND: &str = "certificate ";
const WEBSITE: &str = "website certificate ";
const IDENTITY: &str = "new identity ";
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

#[derive(Debug, PartialEq, Eq)]
pub enum Got<'a> {
    Nothing,
    /// The names, with spaces between them; not checked.
    Names(&'a str),
    /// The same, for the website.
    Website(&'a str),
    /// The size of the disk, as it was typed; not checked.
    Identity(&'a str),
    /// The text with both marks; not checked.
    Certificate(&'a str),
    /// A certificate began and did not end in the room there is. It was dropped.
    TooLong,
}

pub struct Paste {
    text: [u8; ROOM],
    n: usize,
    /// Where the line being read begins.
    line: usize,
    inside: bool,
    /// What is in `text` was given out; the next letter begins anew.
    given: bool,
}

impl Paste {
    pub const fn new() -> Self {
        Paste { text: [0; ROOM], n: 0, line: 0, inside: false, given: false }
    }

    /// Something was begun and not ended.
    pub fn open(&self) -> bool {
        self.n > 0 && !self.given
    }

    /// Between the two marks of a certificate.
    pub fn inside(&self) -> bool {
        self.inside
    }

    pub fn clear(&mut self) {
        (self.n, self.line, self.inside, self.given) = (0, 0, false, false);
    }

    pub fn push(&mut self, letter: u8) -> Got<'_> {
        if self.given {
            self.clear();
        }
        match letter {
            b'\r' | b'\n' => return self.end_of_line(),
            8 | 0x7f => {
                self.n = self.n.saturating_sub(1).max(self.line);
                return Got::Nothing;
            }
            b' '..=b'~' => {}
            _ => return Got::Nothing,
        }
        // one place stays free for the end of the line
        if self.n + 1 >= ROOM {
            let was = self.inside;
            self.clear();
            return if was { Got::TooLong } else { Got::Nothing };
        }
        self.text[self.n] = letter;
        self.n += 1;
        Got::Nothing
    }

    fn end_of_line(&mut self) -> Got<'_> {
        let (from, to) = (self.line, self.n);
        let line = core::str::from_utf8(&self.text[from..to]).unwrap_or("").trim();
        if line == BEGIN {
            // also in the middle of another one: that one never ended
            self.text[..BEGIN.len()].copy_from_slice(BEGIN.as_bytes());
            self.text[BEGIN.len()] = b'\n';
            (self.n, self.inside) = (BEGIN.len() + 1, true);
            self.line = self.n;
            return Got::Nothing;
        }
        if self.inside {
            let last = line == END;
            self.text[to] = b'\n'; // `push` keeps this place free
            self.n = to + 1;
            self.line = self.n;
            if !last {
                return if self.n + 1 >= ROOM { self.too_long() } else { Got::Nothing };
            }
            (self.inside, self.given) = (false, true);
            return core::str::from_utf8(&self.text[..self.n]).map_or(Got::Nothing, Got::Certificate);
        }
        if ![COMMAND, WEBSITE, IDENTITY].iter().any(|c| line.starts_with(c)) {
            self.clear();
            return Got::Nothing;
        }
        self.given = true;
        let line = core::str::from_utf8(&self.text[from..to]).unwrap_or("").trim();
        let after = |command| line.strip_prefix(command).map(str::trim);
        match (after(IDENTITY), after(WEBSITE)) {
            (Some(size), _) => Got::Identity(size),
            (_, Some(names)) => Got::Website(names),
            _ => Got::Names(after(COMMAND).unwrap_or("")),
        }
    }

    fn too_long(&mut self) -> Got<'_> {
        self.clear();
        Got::TooLong
    }
}

impl Default for Paste {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything that `text` gives, in order.
    fn all(text: &[u8]) -> Vec<String> {
        let mut p = Paste::new();
        text.iter()
            .filter_map(|b| match p.push(*b) {
                Got::Nothing => None,
                Got::Names(n) => Some(format!("names {n}")),
                Got::Website(n) => Some(format!("website {n}")),
                Got::Identity(n) => Some(format!("identity {n}")),
                Got::Certificate(c) => Some(c.to_string()),
                Got::TooLong => Some("too long".into()),
            })
            .collect()
    }
    const ONE: &str = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n";

    #[test]
    fn names() {
        assert_eq!(all(b"certificate example.org *.example.org\r\n"), ["names example.org *.example.org"]);
        assert_eq!(all(b"  certificate   a.b  \n"), ["names a.b"]);
        assert_eq!(all(b"certifo\x7ficate a.bc\x08\n"), ["names a.b"]);
        assert_eq!(all(b"\x7f\x7fcertificate a.b\n"), ["names a.b"]);
        for other in ["certificate", "certificates a.b", "reboot", "", "Certificate a.b", "x certificate a.b"] {
            assert!(all(format!("{other}\n").as_bytes()).is_empty(), "{other}");
        }
    }

    #[test]
    fn names_of_the_website() {
        assert_eq!(all(b"website certificate example.org www.example.org\r\n"), ["website example.org www.example.org"]);
        assert_eq!(all(b"  website certificate   a.b  \n"), ["website a.b"]);
        for other in ["website certificate", "website  certificate a.b", "website a.b", "websitecertificate a.b", "my website certificate a.b"] {
            assert!(all(format!("{other}\n").as_bytes()).is_empty(), "{other}");
        }
    }

    #[test]
    fn a_new_identity_needs_its_whole_line() {
        assert_eq!(all(b"new identity 51200\r\n"), ["identity 51200"]);
        assert_eq!(all(b" new identity  51200 MiB \n"), ["identity 51200 MiB"]);
        for other in ["new identity", "new identity ", "new identit", "New identity 51200", "newidentity 51200", "yes new identity 51200"] {
            assert!(all(format!("{other}\n").as_bytes()).is_empty(), "{other}");
        }
        // inside a certificate it is a line of the certificate, and no command
        assert_eq!(all(ONE.replace("AAAA", "new identity 51200").as_bytes()).len(), 1);
    }

    #[test]
    fn a_certificate_with_any_line_ends_and_talk_around_it() {
        assert_eq!(all(ONE.as_bytes()), [ONE]);
        assert_eq!(all(format!("\n\nhere it is:\n{ONE}{ONE}bye\n").as_bytes()), [ONE, ONE]);
        assert_eq!(all(ONE.replace('\n', "\r").as_bytes()), [ONE]);
        // an empty line between the lines is only an empty line in the text
        assert_eq!(all(ONE.replace('\n', "\r\n").as_bytes())[0].replace("\n\n", "\n"), ONE);
        assert_eq!(all(format!("\x1b\x00\u{e9}{ONE}").as_bytes()), [ONE]);
    }

    #[test]
    fn begun_anew() {
        let half = &ONE[..34];
        assert_eq!(all(format!("{half}\n{ONE}").as_bytes()), [ONE]);
        let mut p = Paste::new();
        half.bytes().for_each(|b| assert_eq!(p.push(b), Got::Nothing));
        assert!(p.open() && p.inside());
        p.clear();
        assert!(!p.open());
    }

    #[test]
    fn too_long_is_said_once_and_what_follows_is_dropped() {
        for line in [1, 2, 63, 64, 65, 3 * ROOM] {
            let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
            while text.len() < 3 * ROOM {
                text += &"A".repeat(line);
                text.push('\n');
            }
            let got = all(format!("{text}-----END CERTIFICATE-----\n{ONE}").as_bytes());
            assert_eq!(got, ["too long", ONE], "{line}");
        }
        assert!(all(&[b'A'; 3 * ROOM]).is_empty());
    }

    #[test]
    fn a_private_key_is_dropped() {
        assert!(all(ONE.replace("CERTIFICATE", "PRIVATE KEY").as_bytes()).is_empty());
    }
}
