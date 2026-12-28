// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HTP v2 control messages (`docs/design/htp-v2-spec.md`, section 6): the payload of an [`crate::Inner::Control`]
//! record, in deterministic CBOR through `hsp-wire`'s strict profile (the same encoding as HSP).
//!
//! A message is one map with small unsigned keys in ascending order. Key 0 is the type:
//!
//! | Type | Name | Keys |
//! |---|---|---|
//! | 1 | `CONFIG` (node to device) | 1 IPv6 address, 2 IPv4 address (each `[bytes, prefix]`); 3 DNS servers (array of bytes, at most 4); 4 routes (array of `[bytes, prefix]`, at most 32); 5 MTU; 6 full tunnel (bool) |
//! | 2 | `PATH` (device to node) | none: the address change already took effect on a verified record; this only lets the node log it |
//! | 3 | `CLOSE` (either side) | 1 reason |
//! | 4 | `WAIT` (node to device) | 1 what for |
//!
//! An address is 4 or 16 bytes. A key this version does not know is refused, not skipped: the protocol is not
//! frozen, and a peer that sends one is talking a newer version than this side.
use hsp_wire::{Item, Limits, Reader, Writer};

/// Most DNS servers a `CONFIG` carries.
pub const MAX_DNS: usize = 4;
/// Most routes a `CONFIG` carries.
pub const MAX_ROUTES: usize = 32;
/// The inner MTU's bounds: IPv6 needs 1,280; nothing above a jumbo frame.
pub const MTU_MIN: u16 = 1280;
pub const MTU_MAX: u16 = 9000;

const LIMITS: Limits = Limits { size: 4096, depth: 3, items: 256 };

/// Why a control message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not in the strict CBOR profile.
    Cbor(hsp_wire::Error),
    /// Well-formed CBOR, but not a message of this version: an unknown type or key, a missing or wrong value.
    Invalid,
    /// The output buffer is too small.
    Full,
}

/// An IPv4 or IPv6 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Addr {
    fn bytes(&self) -> &[u8] {
        match self {
            Addr::V4(a) => a,
            Addr::V6(a) => a,
        }
    }

    fn from_bytes(b: &[u8]) -> Option<Addr> {
        match b.len() {
            4 => b.try_into().ok().map(Addr::V4),
            16 => b.try_into().ok().map(Addr::V6),
            _ => None,
        }
    }

    fn max_prefix(&self) -> u8 {
        match self {
            Addr::V4(_) => 32,
            Addr::V6(_) => 128,
        }
    }
}

/// An address with its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: Addr,
    pub prefix: u8,
}

/// The device's tunnel settings, from the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub v6: Option<Net>,
    pub v4: Option<Net>,
    pub dns: [Option<Addr>; MAX_DNS],
    pub routes: [Option<Net>; MAX_ROUTES],
    pub mtu: u16,
    /// Every packet goes through the tunnel (false: only `routes`).
    pub full: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { v6: None, v4: None, dns: [None; MAX_DNS], routes: [None; MAX_ROUTES], mtu: 1380, full: true }
    }
}

/// A control message. `Config` is large (about 690 bytes) and the others small; without alloc it is not boxed, and
/// a message is decoded once into the caller's stack.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Config(Config),
    Path,
    Close(u64),
    /// The session is open, but the node does not serve the device yet ([`wait`]).
    Wait(u64),
}

/// What a device waits for (`WAIT` key 1).
pub mod wait {
    /// The owner has not confirmed this device in Mission Control yet. The node refuses its storage commands
    /// until then. If the owner declines, or does not answer in time, the node sends `CLOSE` with
    /// [`super::reason::REVOKED`].
    pub const OWNER: u64 = 0;
}

/// Why a session closed (`CLOSE` key 1).
pub mod reason {
    /// The owner or the user ended it.
    pub const NORMAL: u64 = 0;
    /// The device was revoked on the node.
    pub const REVOKED: u64 = 1;
    /// The node is shutting down or restarting.
    pub const SHUTDOWN: u64 = 2;
    /// The 24-hour limit: handshake again.
    pub const REHANDSHAKE: u64 = 3;
}

fn net(r: &mut Reader<'_>) -> Option<Net> {
    if r.next_item()? != Item::Array(2) {
        return None;
    }
    let Item::Bytes(b) = r.next_item()? else { return None };
    let Item::Uint(p) = r.next_item()? else { return None };
    let addr = Addr::from_bytes(b)?;
    let prefix = u8::try_from(p).ok().filter(|p| *p <= addr.max_prefix())?;
    Some(Net { addr, prefix })
}

fn decode_config(r: &mut Reader<'_>, mut left: u64) -> Option<Config> {
    let mut c = Config::default();
    let (mut mtu, mut full) = (false, false);
    while left > 0 {
        left -= 1;
        let Item::Uint(k) = r.next_item()? else { return None };
        match k {
            1 => c.v6 = Some(net(r).filter(|n| matches!(n.addr, Addr::V6(_)))?),
            2 => c.v4 = Some(net(r).filter(|n| matches!(n.addr, Addr::V4(_)))?),
            3 => {
                let Item::Array(n) = r.next_item()? else { return None };
                // An empty list is written by leaving the key out: one message has one encoding.
                if n == 0 || n as usize > MAX_DNS {
                    return None;
                }
                for slot in c.dns.iter_mut().take(n as usize) {
                    let Item::Bytes(b) = r.next_item()? else { return None };
                    *slot = Some(Addr::from_bytes(b)?);
                }
            }
            4 => {
                let Item::Array(n) = r.next_item()? else { return None };
                if n == 0 || n as usize > MAX_ROUTES {
                    return None;
                }
                for slot in c.routes.iter_mut().take(n as usize) {
                    *slot = Some(net(r)?);
                }
            }
            5 => {
                let Item::Uint(m) = r.next_item()? else { return None };
                c.mtu = u16::try_from(m).ok().filter(|m| (MTU_MIN..=MTU_MAX).contains(m))?;
                mtu = true;
            }
            6 => {
                let Item::Bool(f) = r.next_item()? else { return None };
                c.full = f;
                full = true;
            }
            _ => return None,
        }
    }
    // A device must be given an address, and the MTU and whether every packet goes through the tunnel must be
    // said, not assumed: a `CONFIG` without key 6 was read as a full tunnel until 2026-12-28.
    (mtu && full && (c.v6.is_some() || c.v4.is_some())).then_some(c)
}

impl Message {
    /// Read a control message (the bytes after the record's type byte).
    pub fn decode(msg: &[u8]) -> Result<Message, Error> {
        let mut r = Reader::new(msg, &LIMITS).map_err(Error::Cbor)?;
        let Some(Item::Map(n)) = r.next_item() else { return Err(Error::Invalid) };
        if n == 0 || r.next_item() != Some(Item::Uint(0)) {
            return Err(Error::Invalid);
        }
        let m = match r.next_item() {
            Some(Item::Uint(1)) => decode_config(&mut r, n - 1).map(Message::Config),
            Some(Item::Uint(2)) if n == 1 => Some(Message::Path),
            Some(Item::Uint(3)) if n == 2 => match (r.next_item(), r.next_item()) {
                (Some(Item::Uint(1)), Some(Item::Uint(why))) => Some(Message::Close(why)),
                _ => None,
            },
            Some(Item::Uint(4)) if n == 2 => match (r.next_item(), r.next_item()) {
                (Some(Item::Uint(1)), Some(Item::Uint(what))) => Some(Message::Wait(what)),
                _ => None,
            },
            _ => None,
        };
        m.ok_or(Error::Invalid)
    }

    /// Write this message at `out`; the length written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(out);
        match self {
            Message::Config(c) => {
                if !(MTU_MIN..=MTU_MAX).contains(&c.mtu) || (c.v6.is_none() && c.v4.is_none()) {
                    return Err(Error::Invalid);
                }
                let dns = c.dns.iter().flatten().count() as u64;
                let routes = c.routes.iter().flatten().count() as u64;
                let n = 1 + u64::from(c.v6.is_some()) + u64::from(c.v4.is_some()) + u64::from(dns > 0) + u64::from(routes > 0) + 2;
                w.map(n);
                w.uint(0);
                w.uint(1);
                let put = |w: &mut Writer<'_>, x: &Net| {
                    w.array(2);
                    w.bytes(x.addr.bytes());
                    w.uint(u64::from(x.prefix));
                };
                for (k, x) in [(1u64, c.v6), (2, c.v4)] {
                    if let Some(x) = x {
                        if x.prefix > x.addr.max_prefix() || (k == 1) != matches!(x.addr, Addr::V6(_)) {
                            return Err(Error::Invalid);
                        }
                        w.uint(k);
                        put(&mut w, &x);
                    }
                }
                if dns > 0 {
                    w.uint(3);
                    w.array(dns);
                    for a in c.dns.iter().flatten() {
                        w.bytes(a.bytes());
                    }
                }
                if routes > 0 {
                    w.uint(4);
                    w.array(routes);
                    for x in c.routes.iter().flatten() {
                        if x.prefix > x.addr.max_prefix() {
                            return Err(Error::Invalid);
                        }
                        put(&mut w, x);
                    }
                }
                w.uint(5);
                w.uint(u64::from(c.mtu));
                w.uint(6);
                w.bool(c.full);
            }
            Message::Path => {
                w.map(1);
                w.uint(0);
                w.uint(2);
            }
            Message::Close(why) => {
                w.map(2);
                w.uint(0);
                w.uint(3);
                w.uint(1);
                w.uint(*why);
            }
            Message::Wait(what) => {
                w.map(2);
                w.uint(0);
                w.uint(4);
                w.uint(1);
                w.uint(*what);
            }
        }
        w.finish().map(<[u8]>::len).map_err(|e| if e == hsp_wire::Error::Full { Error::Full } else { Error::Cbor(e) })
    }
}
