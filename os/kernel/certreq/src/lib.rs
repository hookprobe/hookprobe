// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The request with which a machine gets an HTTPS certificate (PKCS#10, RFC 2986) for its own ECDSA P-256 key.
//!
//! The owner of a public cloud machine gives this request to the authority that signs, for example Cloudflare's for the way
//! from Cloudflare to the machine, and pastes the certificate that comes back. The private key stays where it is: this crate
//! never sees it, it asks the caller for a signature. [`accept`] refuses a certificate that was made for another key. It
//! checks nothing else: the names are read by `hal::x509lite`, and trust is the client's job.
//!
//! No heap, no unsafe code, no dependency. Lengths are bounded, and anything unexpected gives `None`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod paste;

/// Room for a finished request, and for its text form.
pub const OUT: usize = 1536;
pub const PEM_OUT: usize = 2200;
/// The largest certificate: what `MCTLS.CRT` has room for (4096, less its head of 12).
pub const CERTIFICATE_MAX: usize = 4084;
pub const NAMES_MAX: usize = 8;
/// The first name is also the subject, which may hold 64 characters (RFC 5280).
pub const FIRST_MAX: usize = 64;

/// The algorithm of a P-256 key: `ecPublicKey` with `prime256v1`.
const KEY_KIND: [u8; 21] = [0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
/// `ecdsa-with-SHA256`
const SIGNED_WITH: [u8; 12] = [0x30, 0x0a, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const COMMON_NAME: [u8; 5] = [6, 3, 0x55, 4, 3];
const ALT_NAMES: [u8; 5] = [6, 3, 0x55, 0x1d, 0x11];
const EXTENSIONS: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 0x0e];
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const BITS: u8 = 3;

/// Writes DER from the end to the front, so that every length is known when it is written.
struct Back<'b> {
    buf: &'b mut [u8; OUT],
    at: usize,
}

impl Back<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        let at = self.at.checked_sub(b.len())?;
        self.buf.get_mut(at..self.at)?.copy_from_slice(b);
        self.at = at;
        Some(())
    }

    /// Puts a tag and the length before everything written since `end`.
    fn wrap(&mut self, tag: u8, end: usize) -> Option<()> {
        let n = end.checked_sub(self.at)?;
        match n {
            0..=0x7f => self.put(&[tag, n as u8]),
            0x80..=0xff => self.put(&[tag, 0x81, n as u8]),
            _ => self.put(&[tag, 0x82, (n >> 8) as u8, n as u8]), // OUT is far below 64 KiB
        }
    }

    /// A positive whole number of 32 bytes, in the shortest form.
    fn number(&mut self, n: &[u8]) -> Option<()> {
        let end = self.at;
        let zeros = n.iter().take_while(|b| **b == 0).count();
        let n = n.get(zeros..).filter(|n| !n.is_empty())?; // zero is not a valid half of a signature
        self.put(n)?;
        if n[0] >= 0x80 {
            self.put(&[0])?;
        }
        self.wrap(2, end)
    }
}

/// A host name as it stands in a certificate: small letters, digits and hyphens in at least two parts; `*.` may come first.
pub fn is_name(name: &str) -> bool {
    let host = name.strip_prefix("*.").unwrap_or(name);
    name.len() <= 253
        && host.contains('.')
        && host.split('.').all(|p| {
            (1..=63).contains(&p.len())
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The finished request (DER) for `names` and the key `public` (uncompressed: `04`, x, y). `sign` signs the bytes that it gets
/// with ECDSA P-256 and SHA-256, and gives back r and s. `None`: a name or the key is not usable, or nothing was signed.
pub fn request<'o>(names: &[&str], public: &[u8; 65], sign: impl FnOnce(&[u8]) -> Option<[u8; 64]>, out: &'o mut [u8; OUT]) -> Option<&'o [u8]> {
    let first = names.first().filter(|n| n.len() <= FIRST_MAX)?;
    if names.len() > NAMES_MAX || !names.iter().all(|n| is_name(n)) || public[0] != 4 {
        return None;
    }
    let mut inner = [0; OUT];
    let mut w = Back { buf: &mut inner, at: OUT };
    // The names as an extension that the request asks for.
    for name in names.iter().rev() {
        let end = w.at;
        w.put(name.as_bytes())?;
        w.wrap(0x82, end)?;
    }
    for tag in [SEQUENCE, 4] {
        w.wrap(tag, OUT)?;
    }
    w.put(&ALT_NAMES)?;
    for tag in [SEQUENCE, SEQUENCE, SET] {
        w.wrap(tag, OUT)?;
    }
    w.put(&EXTENSIONS)?;
    for tag in [SEQUENCE, 0xa0] {
        w.wrap(tag, OUT)?;
    }
    // The key.
    let end = w.at;
    w.put(public)?;
    w.put(&[0])?;
    w.wrap(BITS, end)?;
    w.put(&KEY_KIND)?;
    w.wrap(SEQUENCE, end)?;
    // The subject: the first name.
    let end = w.at;
    w.put(first.as_bytes())?;
    w.wrap(0x0c, end)?;
    w.put(&COMMON_NAME)?;
    for tag in [SEQUENCE, SET, SEQUENCE] {
        w.wrap(tag, end)?;
    }
    w.put(&[2, 1, 0])?; // version 1
    w.wrap(SEQUENCE, OUT)?;
    let at = w.at;
    let inner = &inner[at..];

    let signature = sign(inner)?;
    let mut w = Back { buf: out, at: OUT };
    w.number(&signature[32..])?;
    w.number(&signature[..32])?;
    w.wrap(SEQUENCE, OUT)?;
    w.put(&[0])?;
    w.wrap(BITS, OUT)?;
    w.put(&SIGNED_WITH)?;
    w.put(inner)?;
    w.wrap(SEQUENCE, OUT)?;
    let at = w.at;
    Some(&out[at..])
}

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The request as text, as it is pasted into the page of the authority.
pub fn pem<'o>(request: &[u8], out: &'o mut [u8; PEM_OUT]) -> Option<&'o str> {
    let mut n = 0;
    let mut put = |b: &[u8]| {
        out.get_mut(n..n + b.len())?.copy_from_slice(b);
        n += b.len();
        Some(())
    };
    put(b"-----BEGIN CERTIFICATE REQUEST-----\n")?;
    for line in request.chunks(48) {
        for three in line.chunks(3) {
            let v = three.iter().enumerate().fold(0u32, |v, (i, b)| v | u32::from(*b) << (16 - 8 * i));
            let mut four = [b'='; 4];
            for (i, c) in four.iter_mut().enumerate().take(three.len() + 1) {
                *c = LETTERS[(v >> (18 - 6 * i)) as usize & 63];
            }
            put(&four)?;
        }
        put(b"\n")?;
    }
    put(b"-----END CERTIFICATE REQUEST-----\n")?;
    core::str::from_utf8(&out[..n]).ok()
}

/// One element at the start of `b`: its tag, its content, and what follows it.
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (len, head) = match *b.get(1)? {
        n @ 0..=0x7f => (usize::from(n), 2),
        0x81 => (usize::from(*b.get(2)?), 3),
        0x82 => (usize::from(*b.get(2)?) << 8 | usize::from(*b.get(3)?), 4),
        _ => return None,
    };
    let rest = b.get(head..)?;
    Some((b[0], rest.get(..len)?, &rest[len..]))
}

/// The P-256 key that a certificate (DER) was made for. `None`: another kind of key, or not a certificate.
pub fn key_of(certificate: &[u8]) -> Option<&[u8; 65]> {
    let inside = |b| element(b).filter(|(tag, ..)| *tag == SEQUENCE);
    let (_, all, after) = inside(certificate)?;
    let (_, mut facts, _) = inside(all)?;
    if !after.is_empty() {
        return None;
    }
    if let (0xa0, _, rest) = element(facts)? {
        facts = rest; // the version
    }
    for tag in [2, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        // serial number, algorithm, issuer, validity, subject
        let (found, _, rest) = element(facts)?;
        if found != tag {
            return None;
        }
        facts = rest;
    }
    let (_, key, _) = inside(facts)?;
    let (tag, bits, rest) = element(key.strip_prefix(&KEY_KIND)?)?;
    let point: &[u8; 65] = bits.strip_prefix(&[0])?.try_into().ok()?;
    (tag == BITS && rest.is_empty() && point[0] == 4).then_some(point)
}

/// The certificate (DER) out of the text that the authority gives, if it was made for the key `public`. Only the first
/// certificate in the text is read; spaces and line ends in it do not matter, anything else does.
pub fn accept<'o>(text: &str, public: &[u8; 65], out: &'o mut [u8; CERTIFICATE_MAX]) -> Option<&'o [u8]> {
    let (_, rest) = text.split_once("-----BEGIN CERTIFICATE-----")?;
    let (inside, _) = rest.split_once("-----END CERTIFICATE-----")?;
    let (mut v, mut letters, mut pads, mut n) = (0u32, 0usize, 0usize, 0);
    for b in inside.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let value = match b {
            b'=' => {
                pads += 1;
                0
            }
            _ if pads > 0 => return None,
            _ => LETTERS.iter().position(|l| *l == b)?,
        };
        v = v << 6 | value as u32;
        letters += 1;
        if letters % 4 == 0 {
            let three = &v.to_be_bytes()[1..4 - pads.min(3)];
            out.get_mut(n..n + three.len())?.copy_from_slice(three);
            n += three.len();
        }
    }
    let certificate = &out[..n];
    (letters % 4 == 0 && pads < 3 && key_of(certificate)? == public).then_some(certificate)
}
