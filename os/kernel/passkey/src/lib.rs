// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Is this passkey registration or sign-in genuine? (ADR 0092; W3C Web Authentication Level 3, sections 7.1 and 7.2.)
//!
//! Raw bytes from a browser go in with what the server expects; a verdict with a reason comes out. The crate keeps no
//! state, reads no clock, has no heap, and every length has a fixed limit. It accepts the shapes it needs and refuses
//! everything else: ES256 keys only, no attestation or self attestation only.
//!
//! What the CALLER must do, because this crate cannot:
//! * make a fresh random challenge for each attempt, let it live for a short time, and use it up at the first answer,
//!   also when that answer is refused. Otherwise a recorded sign-in could be played again, or one challenge would
//!   allow many tries;
//! * look the credential up inside the tenant the person signs in to, never across tenants;
//! * refuse a registration whose credential id is already stored;
//! * compare and store the counter in one step per credential, so that two sign-ins at the same moment cannot both pass
//!   against the old one;
//! * report [`Refused::Counter`] and [`Refused::CredentialChanged`] as events of their own: they can mean a copied key,
//!   which a plain wrong signature does not;
//! * tell the browser only "refused". The reason is for the log.
//!
//! `device_bound` asks for a key that cannot be copied (a hardware key). It rests on what the key says about itself:
//! without a manufacturer's certificate a person could register a program that lies. It guards against the wrong kind
//! of passkey, not against its own owner.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod cbor;
mod json;

use cbor::Reader;
use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Longest `clientDataJSON` read. Browsers send 150 to 400 bytes.
pub const MAX_CLIENT_DATA: usize = 1024;
/// Longest authenticator data read (37 bytes at sign-in without extensions).
pub const MAX_AUTH_DATA: usize = 1024;
/// Longest attestation object read.
pub const MAX_ATTESTATION: usize = 1280;
/// Longest credential id. The standard allows 1023; keys in use have 16 to 128.
pub const MAX_CREDENTIAL_ID: usize = 255;
/// Longest ES256 signature in DER.
pub const MAX_SIGNATURE: usize = 72;
/// The challenge the server made: at least 128 bits.
pub const CHALLENGE_LEN: core::ops::RangeInclusive<usize> = 16..=64;

/// Why a registration or a sign-in was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The server's own expectation is unusable (challenge too short or too long, origin not https).
    Caller,
    /// An input is longer than its limit.
    TooLong,
    /// The client data is not the expected JSON.
    ClientData,
    /// A registration was sent as a sign-in, or the other way round.
    WrongType,
    /// Not the challenge of this attempt: an old or foreign message.
    Challenge,
    /// Made for another site.
    Origin,
    /// Made inside a page of another site.
    CrossOrigin,
    /// The authenticator data is malformed.
    AuthData,
    /// The key was asked to act for another relying party.
    RelyingParty,
    /// Nobody touched the key.
    NotPresent,
    /// The key did not check the person (PIN or biometrics), and it had to.
    NotVerified,
    /// A key that can be copied, where one bound to its device is required.
    NotDeviceBound,
    /// The attestation object is malformed or of a kind that is not accepted.
    Attestation,
    /// Not an ES256 key, or not a point on the curve.
    Key,
    /// The credential presented is not the one it was compared with.
    CredentialId,
    /// The key says something else about itself than at registration.
    CredentialChanged,
    /// The signature does not fit.
    Signature,
    /// The key's counter did not go up: the key may have been copied.
    Counter,
}

/// What the server expects of this attempt.
#[derive(Clone, Copy)]
pub struct Expect<'a> {
    /// The random bytes the server sent for this attempt.
    pub challenge: &'a [u8],
    /// The one accepted origin, exactly, such as `https://example.org`.
    pub origin: &'a str,
    /// SHA-256 of the relying party id.
    pub rp_id_hash: &'a [u8; 32],
    /// The key must check the person (PIN or biometrics), not only their touch.
    pub user_verification: bool,
    /// Refuse a passkey that can be synced to other devices (see the crate text for what this proves).
    pub device_bound: bool,
}

/// An accepted registration: what to store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Registration<'a> {
    pub credential: Credential<'a>,
    /// The key's model number. It is not proven.
    pub aaguid: [u8; 16],
    pub user_verified: bool,
    pub backed_up: bool,
}

/// A stored credential.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Credential<'a> {
    pub id: &'a [u8],
    /// The public point, x then y.
    pub public_key: [u8; 64],
    /// The passkey can be synced to other devices.
    pub backup_eligible: bool,
    pub counter: u32,
}

/// An accepted sign-in. Store `counter`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SignIn {
    pub counter: u32,
    pub user_verified: bool,
    pub backed_up: bool,
}

/// Check a registration (`navigator.credentials.create`).
pub fn verify_registration<'a>(client_data: &[u8], attestation: &'a [u8], expect: &Expect) -> Result<Registration<'a>, Refused> {
    let client_hash = client_data_ok(client_data, "webauthn.create", expect)?;
    let (statement, auth_data) = attestation_object(attestation)?;
    let auth = AuthData::parse(auth_data)?;
    auth.policy(expect)?;
    let (aaguid, id, public_key) = auth.attested.ok_or(Refused::AuthData)?;
    let key = point(&public_key)?;
    if let Some(sig) = statement {
        check_signature(&key, auth_data, &client_hash, sig)?;
    }
    Ok(Registration {
        credential: Credential { id, public_key, backup_eligible: auth.has(F_BE), counter: auth.counter },
        aaguid,
        user_verified: auth.has(F_UV),
        backed_up: auth.has(F_BS),
    })
}

/// Check a sign-in (`navigator.credentials.get`) with the stored credential that has the id the browser sent.
pub fn verify_sign_in(stored: &Credential, credential_id: &[u8], client_data: &[u8], auth_data: &[u8], signature: &[u8], expect: &Expect) -> Result<SignIn, Refused> {
    if stored.id.is_empty() || stored.id != credential_id {
        return Err(Refused::CredentialId);
    }
    let client_hash = client_data_ok(client_data, "webauthn.get", expect)?;
    let auth = AuthData::parse(auth_data)?;
    auth.policy(expect)?;
    if auth.attested.is_some() {
        return Err(Refused::AuthData);
    }
    check_signature(&point(&stored.public_key)?, auth_data, &client_hash, signature)?;
    // Only after the signature: this and the counter raise an alarm, and nobody else may cause it.
    if auth.has(F_BE) != stored.backup_eligible {
        return Err(Refused::CredentialChanged);
    }
    // Both zero: this key has no counter (synced passkeys have none).
    if (stored.counter != 0 || auth.counter != 0) && auth.counter <= stored.counter {
        return Err(Refused::Counter);
    }
    Ok(SignIn { counter: auth.counter, user_verified: auth.has(F_UV), backed_up: auth.has(F_BS) })
}

/// The browser's part: the kind of message, this attempt's challenge, this site. Returns its SHA-256.
fn client_data_ok(raw: &[u8], kind: &str, expect: &Expect) -> Result<[u8; 32], Refused> {
    let host = expect.origin.strip_prefix("https://").ok_or(Refused::Caller)?;
    if host.is_empty() || !CHALLENGE_LEN.contains(&expect.challenge.len()) {
        return Err(Refused::Caller);
    }
    if raw.len() > MAX_CLIENT_DATA {
        return Err(Refused::TooLong);
    }
    let c = json::client_data(raw).ok_or(Refused::ClientData)?;
    if c.kind != kind {
        return Err(Refused::WrongType);
    }
    if !json::is_base64url(c.challenge.as_bytes(), expect.challenge) {
        return Err(Refused::Challenge);
    }
    if !json::is_origin(c.origin, expect.origin) {
        return Err(Refused::Origin);
    }
    if c.cross_origin {
        return Err(Refused::CrossOrigin);
    }
    Ok(Sha256::digest(raw).into())
}

const F_UP: u8 = 0x01;
const F_UV: u8 = 0x04;
const F_BE: u8 = 0x08;
const F_BS: u8 = 0x10;
const F_AT: u8 = 0x40;
const F_ED: u8 = 0x80;

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    flags: u8,
    counter: u32,
    attested: Option<([u8; 16], &'a [u8], [u8; 64])>,
}

impl<'a> AuthData<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, Refused> {
        if raw.len() > MAX_AUTH_DATA {
            return Err(Refused::TooLong);
        }
        let mut r = Reader(raw);
        let bad = Refused::AuthData;
        let rp_id_hash = r.take(32).ok_or(bad)?;
        let flags = r.byte().ok_or(bad)?;
        let counter = u32::from_be_bytes(r.array().ok_or(bad)?);
        let attested = if flags & F_AT != 0 {
            let aaguid = r.array().ok_or(bad)?;
            let len = usize::from(u16::from_be_bytes(r.array().ok_or(bad)?));
            if len == 0 || len > MAX_CREDENTIAL_ID {
                return Err(bad);
            }
            let id = r.take(len).ok_or(bad)?;
            Some((aaguid, id, cose_es256(&mut r).ok_or(Refused::Key)?))
        } else {
            None
        };
        if flags & F_ED != 0 {
            // Extensions we did not ask for (a browser may add credProtect): well formed, then ignored.
            r.skip_map().ok_or(bad)?;
        }
        if !r.0.is_empty() || (flags & F_BS != 0 && flags & F_BE == 0) {
            return Err(bad);
        }
        Ok(AuthData { rp_id_hash, flags, counter, attested })
    }

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn policy(&self, expect: &Expect) -> Result<(), Refused> {
        if self.rp_id_hash != expect.rp_id_hash {
            return Err(Refused::RelyingParty);
        }
        if !self.has(F_UP) {
            return Err(Refused::NotPresent);
        }
        if expect.user_verification && !self.has(F_UV) {
            return Err(Refused::NotVerified);
        }
        if expect.device_bound && self.has(F_BE) {
            return Err(Refused::NotDeviceBound);
        }
        Ok(())
    }
}

/// The one accepted key shape, byte for byte: `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` in canonical order.
fn cose_es256(r: &mut Reader) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    let (x, y) = out.split_at_mut(32);
    r.expect(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])?;
    x.copy_from_slice(r.take(32)?);
    r.expect(&[0x22, 0x58, 0x20])?;
    y.copy_from_slice(r.take(32)?);
    Some(out)
}

/// `{"fmt", "attStmt", "authData"}`, each once, in any order. Returns the self signature, if there is one, and the
/// authenticator data.
fn attestation_object(raw: &[u8]) -> Result<(Option<&[u8]>, &[u8]), Refused> {
    if raw.len() > MAX_ATTESTATION {
        return Err(Refused::TooLong);
    }
    attestation_parts(raw).ok_or(Refused::Attestation)
}

fn attestation_parts(raw: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    let mut r = Reader(raw);
    let (mut fmt, mut statement, mut auth_data) = (None, None, None);
    r.expect(&[0xa3])?;
    // Three members are read and all three are needed below, so a repeated one is refused: another is then missing.
    for _ in 0..3 {
        match r.text()? {
            b"fmt" => fmt = Some(r.text()?),
            b"attStmt" => statement = Some(self_statement(&mut r)?),
            b"authData" => auth_data = Some(r.bytes()?),
            _ => return None,
        }
    }
    let statement = statement?;
    let fits = match fmt? {
        b"none" => statement.is_none(),
        b"packed" => statement.is_some(),
        _ => false,
    };
    (fits && r.0.is_empty()).then_some((statement, auth_data?))
}

/// `{}` or `{"alg": -7, "sig": bytes}`. A certificate chain is not accepted: nothing here could judge it.
fn self_statement<'a>(r: &mut Reader<'a>) -> Option<Option<&'a [u8]>> {
    if r.expect(&[0xa0]).is_some() {
        return Some(None);
    }
    r.expect(b"\xa2\x63alg\x26\x63sig")?;
    Some(Some(r.bytes()?))
}

fn point(xy: &[u8; 64]) -> Result<VerifyingKey, Refused> {
    let mut sec1 = [4u8; 65];
    let (_, rest) = sec1.split_at_mut(1);
    rest.copy_from_slice(xy);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| Refused::Key)
}

fn check_signature(key: &VerifyingKey, auth_data: &[u8], client_hash: &[u8; 32], der: &[u8]) -> Result<(), Refused> {
    if der.len() > MAX_SIGNATURE {
        return Err(Refused::Signature);
    }
    let sig = Signature::from_der(der).map_err(|_| Refused::Signature)?;
    let hash: [u8; 32] = Sha256::new().chain_update(auth_data).chain_update(client_hash).finalize().into();
    key.verify_prehash(&hash, &sig).map_err(|_| Refused::Signature)
}
