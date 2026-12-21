// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Pairing from the device's side, as one flow (`docs/design/htp-v2-spec.md` section 8): from the bytes of the
//! QR code to an open session that carries the device's enrollment request.
//!
//! The pieces are `htp_wire::pair` (the invite, the key request and answer, the enrollment payload) and
//! [`crate::connect`] (the handshake). This module is their order, and the one rule that order must keep: **the
//! node's keys are used only if they hash to the value in the QR code.** [`Pairing::keys`] is the only way to a
//! [`NodeKeys`] here, and [`Pairing::hello`] takes nothing else.
//!
//! ```text
//! Pairing::scan(qr bytes)
//!   pairing.endpoints()              where the node said it can be reached
//!   pairing.request(out)             one datagram (type 5), sent to an endpoint; again if no answer comes
//!   pairing.keys(datagram)           the answer (type 6)  ->  NodeKeys, or WrongKeys
//!   pairing.hello(identity, keys, entropy, index, name)   ->  connect::Hello, the code and name inside msg1
//! ```
//!
//! After the handshake the device holds a session, but it is **not enrolled until the owner confirms it** on the
//! node. Until then the node gives the session no rights. The device keeps `keys` (they are public) and its own
//! identity; the code is spent and is not kept.
//!
//! Not here: the QR code's image, the owner's confirmation and what the node says after it (the node's side), a
//! device key in ECDSA P-256 (suite 2; the handshake verifies Ed25519 only today).
use crate::connect::{self, Hello};
use htp_noise::entropy::EntropySource;
use crate::connect::Identity;
use htp_noise::ResponderPub;
use htp_wire::pair::{self, Endpoint, Enroll, Invite, Suite, CODE_LEN, NAME_MAX};

pub use htp_wire::pair::KEY_DATAGRAM;

/// The most an enrollment payload takes: a map of four, the code, the suite, an Ed25519 key, the name.
const ENROLL_MAX: usize = 16 + CODE_LEN + 32 + NAME_MAX;

/// Why pairing stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The QR code is not an invite of this version.
    Invite,
    /// Not a key answer: dropped, ask again.
    NotOurs,
    /// A key answer whose keys are not the ones the QR code names. **Somebody else answered.** The keys are not
    /// returned and must not be used; the right answer may still come.
    WrongKeys,
    /// The name is empty, longer than 64 bytes or has control characters.
    Name,
    /// The handshake could not begin.
    Connect(connect::Error),
}

/// The node's static keys, checked against the QR code. Public values: the device keeps them for every later
/// session.
#[derive(Clone)]
pub struct NodeKeys(ResponderPub);

impl NodeKeys {
    /// For [`connect::Hello::new`] on every later session.
    pub fn node(&self) -> &ResponderPub {
        &self.0
    }
}

/// One pairing, from a scanned QR code.
pub struct Pairing {
    invite: Invite,
}

impl Pairing {
    /// Read the QR code's bytes.
    pub fn scan(qr: &[u8]) -> Result<Pairing, Error> {
        Invite::decode(qr).map(|invite| Pairing { invite }).map_err(|_| Error::Invite)
    }

    /// Where the node said it can be reached, in its order.
    pub fn endpoints(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.invite.endpoints.iter().flatten().copied()
    }

    /// The key request, [`KEY_DATAGRAM`] bytes: as long as the answer, so the node never sends more than it was
    /// sent. The same bytes every time.
    pub fn request(&self, out: &mut [u8]) -> Option<usize> {
        pair::key_request(out).ok()
    }

    /// Take a datagram that may be the key answer. The keys are returned only if they hash to the QR code's
    /// value and decode as keys.
    pub fn keys(&self, d: &[u8]) -> Result<NodeKeys, Error> {
        let keys = pair::accept_keys(d, &self.invite).map_err(|e| match e {
            pair::Error::WrongKeys => Error::WrongKeys,
            _ => Error::NotOurs,
        })?;
        // Keys that match the code but do not decode: the code itself names bad keys. Nothing to connect to.
        ResponderPub::from_provisioned(keys.x25519, &keys.mlkem_ek).map(NodeKeys).ok_or(Error::WrongKeys)
    }

    /// Begin the first handshake: msg1 carries the code, the device's public key and `name`, sealed to the
    /// node. `name` is what the owner is shown before confirming.
    pub fn hello<'k>(&self, identity: impl Into<Identity<'k>>, keys: &NodeKeys, entropy: &mut dyn EntropySource, index: u32, name: &str) -> Result<Hello, Error> {
        // The node refuses these too; refusing here says why.
        if name.chars().any(char::is_control) {
            return Err(Error::Name);
        }
        let mut payload = [0u8; ENROLL_MAX];
        let identity = identity.into();
        #[cfg(feature = "suite2")]
        let p256 = match identity {
            Identity::P256(signer) => signer.key(),
            Identity::Ed25519(_) => [0u8; 33],
        };
        let (suite, key): (Suite, &[u8]) = match identity {
            Identity::Ed25519(k) => (Suite::Ed25519, k.pk.as_ref()),
            #[cfg(feature = "suite2")]
            Identity::P256(_) => (Suite::P256, &p256),
        };
        let enroll = Enroll { code: &self.invite.code, suite, key, name };
        let n = enroll.encode(&mut payload).map_err(|_| Error::Name)?;
        let hello = Hello::new(identity, &keys.0, entropy, index, payload.get(..n).ok_or(Error::Name)?);
        // The payload holds the one-time code.
        payload.fill(0);
        hello.map_err(Error::Connect)
    }
}
