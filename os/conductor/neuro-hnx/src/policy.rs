// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One trust policy for a model on a device.
//!
//! [`Loader::open`](crate::Loader::open) asks a [`Platform`] five questions. Until now every caller wrote its
//! own answers (the kernel, the worker engine, the build host, the tests), each with the test key and the test
//! tag. [`ModelPolicy`] is the answers in one place, so a release build and a gate differ by one value
//! ([`Channel`]) and by the keys behind the caller's verifier, and by nothing else.
//!
//! | Question | Release | Test |
//! |---|---|---|
//! | Signature scheme | hybrid Ed25519 + SLH-DSA-SHA2-128s only | Ed25519 alone, or hybrid |
//! | What the signature covers | [`RELEASE_TAG`] ‖ digest | [`TEST_TAG`] ‖ digest |
//! | Model id not in the device's table | refused | accepted from SVN 0 |
//! | Rollback floor | the table's, per model id | the table's, if the id is in it |
//! | Licence of the weights | the caller's list ([`OPEN_WEIGHT_LICENCES`] by default, with [`HRL`] since ADR 0086) | the same |
//! | Target, features, engine ABI | the device's facts | the same |
//!
//! The policy does no cryptography and holds no key: it decides which scheme is acceptable, cuts the signature
//! into its legs, builds the message, and hands those to the caller's verifier, which checks **every** leg it
//! is given under the device's model-signing keys. Those keys are not the boot or image keys: a model signer
//! cannot sign an image, and an image signer cannot sign a model.
//!
//! The rollback floor moves only upward and only after the newer model has answered one job on this device
//! ([`raise`]): a bad update can still be replaced by the model before it.

use crate::{scheme, Platform};

/// Domain separation of a release model signature. A signature made for anything else does not verify here.
pub const RELEASE_TAG: &[u8] = b"hookprobe/model-release/v1\0";
/// The SLH-DSA context string (FIPS 205) of a release model signature. It is not the boot chain's: a signature
/// made with a boot or image key's context does not verify as a model's even if the key were the same.
pub const RELEASE_SLHDSA_CTX: &[u8] = b"HEQK-MODEL-v1";
/// The gates' tag. A release policy never builds a message with it.
pub const TEST_TAG: &[u8] = b"test/hnx";
pub const ED25519_SIG: usize = 64;
/// SLH-DSA-SHA2-128s (FIPS 205).
pub const SLHDSA128S_SIG: usize = 7856;
const _: () = assert!(ED25519_SIG + SLHDSA128S_SIG <= crate::MAX_SIG);
const _: () = assert!(RELEASE_TAG.len() <= TAG_MAX && TEST_TAG.len() <= TAG_MAX);
const TAG_MAX: usize = 32;

/// The licence HookProbe's own weights carry since 2026-12-14 (ADR 0086): the HookProbe Home and Research
/// License 1.0. 28 bytes, so it fits the header's 32-byte field.
pub const HRL: &[u8] = b"LicenseRef-HookProbe-HRL-1.0";

/// Licences of weights a device runs unless its owner's policy says otherwise: HookProbe's own ([`HRL`]) and
/// the open licences of base models. The name is from before ADR 0086; the HRL is source-available, not open.
///
/// A bundle packed before ADR 0086 carries an earlier identifier: it is packed again under the HRL, or a caller
/// names that identifier in its own list.
pub const OPEN_WEIGHT_LICENCES: &[&[u8]] = &[HRL, b"Apache-2.0", b"MIT"];
const _: () = assert!(HRL.len() <= 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// A device in the field.
    Release,
    /// A gate, a bench or a build host. Never compiled into a release image.
    Test,
}

/// The lowest SVN of one model this device still accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Floor {
    pub model_id: [u8; 16],
    pub min_svn: u32,
}

impl Floor {
    /// Bytes of one entry in the sealed store.
    pub const LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        let (id, svn) = out.split_at_mut(16);
        id.copy_from_slice(&self.model_id);
        svn.copy_from_slice(&self.min_svn.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8; Self::LEN]) -> Self {
        let (id, svn) = b.split_at(16);
        let mut f = Floor::default();
        f.model_id.copy_from_slice(id);
        f.min_svn = u32::from_le_bytes(svn.try_into().unwrap_or([0xff; 4]));
        f
    }
}

/// After the model `model_id` at `svn` has been admitted and has answered one job on this device: move its
/// floor up to `svn`. Never down, and never for a model the table does not hold. Returns true if the table
/// changed, which is when the caller writes it back to the sealed store.
pub fn raise(floors: &mut [Floor], model_id: &[u8; 16], svn: u32) -> bool {
    match floors.iter_mut().find(|f| f.model_id == *model_id) {
        Some(f) if svn > f.min_svn => {
            f.min_svn = svn;
            true
        }
        _ => false,
    }
}

/// One signature, cut into its legs, with the message every leg covers.
#[derive(Clone, Copy, Debug)]
pub struct Signed<'s> {
    /// [`RELEASE_TAG`] or [`TEST_TAG`], then the header's digest.
    pub message: &'s [u8],
    /// 64 bytes.
    pub ed25519: &'s [u8],
    /// [`SLHDSA128S_SIG`] bytes, or `None` for an Ed25519-only test signature.
    pub slhdsa: Option<&'s [u8]>,
}

/// The policy. `verify` returns true only if every leg in the [`Signed`] it is given verifies.
pub struct ModelPolicy<'a, V: Fn(&Signed<'_>) -> bool> {
    pub channel: Channel,
    /// `target::*` of this device.
    pub target: u8,
    /// `feature::*` this device's compute cores have.
    pub features: u32,
    pub engine_abi: u16,
    pub licences: &'a [&'a [u8]],
    /// The device's models and their floors, from the sealed store.
    pub floors: &'a [Floor],
    pub verify: V,
}

impl<V: Fn(&Signed<'_>) -> bool> ModelPolicy<'_, V> {
    fn tag(&self) -> &'static [u8] {
        match self.channel {
            Channel::Release => RELEASE_TAG,
            Channel::Test => TEST_TAG,
        }
    }
}

impl<V: Fn(&Signed<'_>) -> bool> Platform for ModelPolicy<'_, V> {
    fn target(&self) -> u8 {
        self.target
    }

    fn features(&self) -> u32 {
        self.features
    }

    fn engine_abi(&self) -> u16 {
        self.engine_abi
    }

    fn verify(&self, sig_scheme: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        let (ed25519, slhdsa) = match (self.channel, sig_scheme) {
            (_, scheme::HYBRID_ED25519_SLHDSA128S) => match sig.split_at_checked(ED25519_SIG) {
                Some((a, b)) if b.len() == SLHDSA128S_SIG => (a, Some(b)),
                _ => return false,
            },
            (Channel::Test, scheme::ED25519) if sig.len() == ED25519_SIG => (sig, None),
            _ => return false,
        };
        let tag = self.tag();
        let mut buf = [0u8; TAG_MAX + 32];
        let Some((t, rest)) = buf.split_at_mut_checked(tag.len()) else { return false };
        let Some(d) = rest.get_mut(..32) else { return false };
        t.copy_from_slice(tag);
        d.copy_from_slice(digest);
        let Some(message) = buf.get(..tag.len().saturating_add(32)) else { return false };
        (self.verify)(&Signed { message, ed25519, slhdsa })
    }

    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        self.licences.contains(&spdx)
    }

    fn min_svn(&self, model_id: &[u8; 16]) -> u32 {
        match (self.floors.iter().find(|f| f.model_id == *model_id), self.channel) {
            (Some(f), _) => f.min_svn,
            // A release device runs the models it was given a floor for, and no other: no SVN reaches this.
            (None, Channel::Release) => u32::MAX,
            (None, Channel::Test) => 0,
        }
    }
}
