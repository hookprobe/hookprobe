// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HTP v2 pairing (`docs/design/htp-v2-spec.md`, section 8): one pairing for VPN and storage.
//!
//! 1. **The QR code.** The owner opens "Add a device" in Mission Control. The node opens a [`Window`] and shows a
//!    [`Invite`] as a QR code: SHA-256 of its static keys ([`NodeKeys::hash`]), a one-time code, and its addresses.
//! 2. **The keys.** The app sends a [`Kind::KeyRequest`] in the clear. While the window is open, the node answers
//!    with its static keys ([`Kind::KeyAnswer`]); the app keeps them only if they hash to the invite's value
//!    ([`accept_keys`]). A request must be as long as the answer, so the node can never be made to send more than
//!    it receives (QUIC's anti-amplification rule). With no window open the node does not answer at all.
//! 3. **Enrollment.** The app runs the handshake to the keys it now trusts. msg1's payload is an [`Enroll`]: the
//!    code, the device's signature suite and public key, and a name for the owner to confirm. The node redeems the
//!    code once ([`Window::redeem`]); five wrong codes close the window.
//!
//! What is not here: verifying the device's signature (the handshake, in the kernel), and choosing suite 2 (ADR
//! 0083, open question 1: the suite is named here so the enrollment format does not change when it is decided).
use crate::{Header, Kind, HEADER};
use hsp_wire::{Item, Limits, Reader, Writer};
use sha2::{Digest, Sha256};

/// The node's static X25519 public key.
pub const X25519_LEN: usize = 32;
/// The node's static ML-KEM-768 encapsulation key (FIPS 203).
pub const MLKEM_EK_LEN: usize = 1184;
/// A key answer (and so a key request): the header and both keys.
pub const KEY_DATAGRAM: usize = HEADER + X25519_LEN + MLKEM_EK_LEN;
/// The one-time code.
pub const CODE_LEN: usize = 16;
/// A window stays open this long.
pub const WINDOW_MS: i64 = 600_000;
/// Wrong codes before the window closes.
pub const MAX_ATTEMPTS: u32 = 5;
/// Addresses an invite carries.
pub const MAX_ADDRS: usize = 4;
/// Bytes of a device name.
pub const NAME_MAX: usize = 64;

const LIMITS: Limits = Limits { size: 1024, depth: 3, items: 64 };
const DOMAIN: &[u8] = b"HTP2-node-keys-v1";

/// Why pairing refused something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a message of this version, or a buffer too small.
    Invalid,
    /// No window is open, it has expired, or it closed after too many wrong codes.
    Closed,
    /// The code does not match.
    WrongCode,
    /// The keys do not hash to the invite's value.
    WrongKeys,
}

/// The node's static public keys.
#[derive(Clone, Copy)]
pub struct NodeKeys {
    pub x25519: [u8; X25519_LEN],
    pub mlkem_ek: [u8; MLKEM_EK_LEN],
}

impl NodeKeys {
    /// SHA-256 over a domain string and both keys: what the QR code carries.
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(self.x25519);
        h.update(self.mlkem_ek);
        h.finalize().into()
    }
}

fn eq_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// An address the app may reach the node at, with its UDP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// 4 bytes (IPv4) or 16 (IPv6); `len` says which.
    pub addr: [u8; 16],
    pub len: u8,
    pub port: u16,
}

/// What the QR code holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invite {
    pub keys_hash: [u8; 32],
    pub code: [u8; CODE_LEN],
    pub endpoints: [Option<Endpoint>; MAX_ADDRS],
}

impl Invite {
    /// `{0: 1, 1: keys hash, 2: code, 3: [[address, port], ...]}` in deterministic CBOR.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.endpoints.iter().flatten().count();
        if n == 0 {
            return Err(Error::Invalid);
        }
        let mut w = Writer::new(out);
        w.map(4);
        w.uint(0);
        w.uint(1);
        w.uint(1);
        w.bytes(&self.keys_hash);
        w.uint(2);
        w.bytes(&self.code);
        w.uint(3);
        w.array(n as u64);
        for e in self.endpoints.iter().flatten() {
            let a = e.addr.get(..usize::from(e.len)).filter(|_| e.len == 4 || e.len == 16).ok_or(Error::Invalid)?;
            w.array(2);
            w.bytes(a);
            w.uint(u64::from(e.port));
        }
        w.finish().map(<[u8]>::len).map_err(|_| Error::Invalid)
    }

    pub fn decode(b: &[u8]) -> Result<Invite, Error> {
        let mut r = Reader::new(b, &LIMITS).map_err(|_| Error::Invalid)?;
        let mut it = || r.next_item();
        if it() != Some(Item::Map(4)) || it() != Some(Item::Uint(0)) || it() != Some(Item::Uint(1)) || it() != Some(Item::Uint(1)) {
            return Err(Error::Invalid);
        }
        let mut v = Invite { keys_hash: [0; 32], code: [0; CODE_LEN], endpoints: [None; MAX_ADDRS] };
        v.keys_hash.copy_from_slice(fixed(it(), 32).ok_or(Error::Invalid)?);
        if it() != Some(Item::Uint(2)) {
            return Err(Error::Invalid);
        }
        v.code.copy_from_slice(fixed(it(), CODE_LEN).ok_or(Error::Invalid)?);
        if it() != Some(Item::Uint(3)) {
            return Err(Error::Invalid);
        }
        let Some(Item::Array(n)) = it() else { return Err(Error::Invalid) };
        if n == 0 || n as usize > MAX_ADDRS {
            return Err(Error::Invalid);
        }
        for slot in v.endpoints.iter_mut().take(n as usize) {
            if it() != Some(Item::Array(2)) {
                return Err(Error::Invalid);
            }
            let (Some(Item::Bytes(a)), Some(Item::Uint(p))) = (it(), it()) else { return Err(Error::Invalid) };
            if !(a.len() == 4 || a.len() == 16) {
                return Err(Error::Invalid);
            }
            let port = u16::try_from(p).ok().filter(|p| *p != 0).ok_or(Error::Invalid)?;
            let mut addr = [0u8; 16];
            addr[..a.len()].copy_from_slice(a);
            *slot = Some(Endpoint { addr, len: a.len() as u8, port });
        }
        Ok(v)
    }
}

/// A byte string of exactly `n` bytes.
fn fixed(x: Option<Item<'_>>, n: usize) -> Option<&[u8]> {
    match x {
        Some(Item::Bytes(b)) if b.len() == n => Some(b),
        _ => None,
    }
}

/// The app's key request: the header (index 0), then zeros up to the answer's size. The length written.
pub fn key_request(out: &mut [u8]) -> Result<usize, Error> {
    let d = out.get_mut(..KEY_DATAGRAM).ok_or(Error::Invalid)?;
    d.fill(0);
    let mut h = [0u8; HEADER];
    Header { kind: Kind::KeyRequest, index: 0 }.encode(&mut h);
    d[..HEADER].copy_from_slice(&h);
    Ok(KEY_DATAGRAM)
}

/// The app's acceptance of a key answer: the keys, only if they hash to the invite's value.
pub fn accept_keys(d: &[u8], invite: &Invite) -> Result<NodeKeys, Error> {
    if d.len() != KEY_DATAGRAM || Header::decode(d).map_err(|_| Error::Invalid)? != (Header { kind: Kind::KeyAnswer, index: 0 }) {
        return Err(Error::Invalid);
    }
    let mut k = NodeKeys { x25519: [0; X25519_LEN], mlkem_ek: [0; MLKEM_EK_LEN] };
    k.x25519.copy_from_slice(&d[HEADER..HEADER + X25519_LEN]);
    k.mlkem_ek.copy_from_slice(&d[HEADER + X25519_LEN..]);
    if eq_ct(&k.hash(), &invite.keys_hash) {
        Ok(k)
    } else {
        Err(Error::WrongKeys)
    }
}

/// A pairing window on the node: one code, ten minutes, one use, five wrong tries.
pub struct Window {
    code: [u8; CODE_LEN],
    opened_ms: i64,
    attempts: u32,
    used: bool,
}

impl Window {
    /// Open a window with a fresh random `code` (the caller's random source).
    pub fn open(code: [u8; CODE_LEN], now_ms: i64) -> Window {
        Window { code, opened_ms: now_ms, attempts: 0, used: false }
    }

    pub fn is_open(&self, now_ms: i64) -> bool {
        !self.used && self.attempts < MAX_ATTEMPTS && now_ms >= self.opened_ms && now_ms - self.opened_ms < WINDOW_MS
    }

    /// The node's answer to a key request, written at `out`: only while the window is open, and only to a request
    /// exactly as long as the answer. Otherwise nothing is sent.
    pub fn answer(&self, now_ms: i64, request: &[u8], keys: &NodeKeys, out: &mut [u8]) -> Result<usize, Error> {
        if !self.is_open(now_ms) {
            return Err(Error::Closed);
        }
        if request.len() != KEY_DATAGRAM || Header::decode(request).map_err(|_| Error::Invalid)? != (Header { kind: Kind::KeyRequest, index: 0 }) {
            return Err(Error::Invalid);
        }
        let d = out.get_mut(..KEY_DATAGRAM).ok_or(Error::Invalid)?;
        let mut h = [0u8; HEADER];
        Header { kind: Kind::KeyAnswer, index: 0 }.encode(&mut h);
        d[..HEADER].copy_from_slice(&h);
        d[HEADER..HEADER + X25519_LEN].copy_from_slice(&keys.x25519);
        d[HEADER + X25519_LEN..].copy_from_slice(&keys.mlkem_ek);
        Ok(KEY_DATAGRAM)
    }

    /// Redeem the code from an enrollment: once. A wrong code counts towards closing the window.
    pub fn redeem(&mut self, now_ms: i64, code: &[u8]) -> Result<(), Error> {
        if !self.is_open(now_ms) {
            return Err(Error::Closed);
        }
        if eq_ct(code, &self.code) {
            self.used = true;
            Ok(())
        } else {
            self.attempts += 1;
            Err(Error::WrongCode)
        }
    }
}

/// The device's signature suite (ADR 0083, open question 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// Ed25519: what the handshake verifies today (nodes).
    Ed25519 = 1,
    /// ECDSA P-256, for keys in the Secure Enclave, a TPM or StrongBox: proposed, not decided.
    P256 = 2,
}

impl Suite {
    fn key_len_ok(self, n: usize) -> bool {
        match self {
            Suite::Ed25519 => n == 32,
            // SEC 1 compressed or uncompressed.
            Suite::P256 => n == 33 || n == 65,
        }
    }
}

/// The enrollment request, in msg1's payload: `{0: code, 1: suite, 2: public key, 3: name}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enroll<'a> {
    pub code: &'a [u8],
    pub suite: Suite,
    pub key: &'a [u8],
    /// For the owner to confirm; UTF-8, at most [`NAME_MAX`] bytes.
    pub name: &'a str,
}

impl<'a> Enroll<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.code.len() != CODE_LEN || !self.suite.key_len_ok(self.key.len()) || self.name.is_empty() || self.name.len() > NAME_MAX {
            return Err(Error::Invalid);
        }
        let mut w = Writer::new(out);
        w.map(4);
        w.uint(0);
        w.bytes(self.code);
        w.uint(1);
        w.uint(self.suite as u64);
        w.uint(2);
        w.bytes(self.key);
        w.uint(3);
        w.text(self.name);
        w.finish().map(<[u8]>::len).map_err(|_| Error::Invalid)
    }

    pub fn decode(b: &'a [u8]) -> Result<Enroll<'a>, Error> {
        let mut r = Reader::new(b, &LIMITS).map_err(|_| Error::Invalid)?;
        let mut it = || r.next_item();
        let (Some(Item::Map(4)), Some(Item::Uint(0)), Some(Item::Bytes(code))) = (it(), it(), it()) else { return Err(Error::Invalid) };
        let (Some(Item::Uint(1)), Some(Item::Uint(s))) = (it(), it()) else { return Err(Error::Invalid) };
        let (Some(Item::Uint(2)), Some(Item::Bytes(key))) = (it(), it()) else { return Err(Error::Invalid) };
        let (Some(Item::Uint(3)), Some(Item::Text(name))) = (it(), it()) else { return Err(Error::Invalid) };
        let suite = match s {
            1 => Suite::Ed25519,
            2 => Suite::P256,
            _ => return Err(Error::Invalid),
        };
        let e = Enroll { code, suite, key, name };
        if code.len() != CODE_LEN || !suite.key_len_ok(key.len()) || name.is_empty() || name.len() > NAME_MAX || name.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        Ok(e)
    }
}
