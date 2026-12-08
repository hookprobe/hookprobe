// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Delegation ledger records. The harness emits one per significant step; the host seals them (C1: the
//! kernel's sealed, append-only store with power-loss recovery). Records carry hashes and codes, never
//! prompt or output content, so the ledger itself holds no sensitive data.

use crate::wire::Writer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Placed = 1,
    Refused = 2,
    Signed = 3,
    ResultAccepted = 4,
    /// A tool ran. `code` = the tool's grant bit in the low byte and, for an investigation tool, its
    /// [`crate::tools::Finding`] in the high byte; `digest` = SHA-256 of an investigation result.
    ToolRun = 5,
    ToolRefused = 6,
    Violation = 7,
    Done = 8,
    Aborted = 9,
    SloMiss = 10,
    LeaseEnded = 11,
    QuoteDeclined = 12,
    QuoteAccepted = 13,
    /// Guard G edited the answer's prose. `code` = distinct tokens removed; `digest` = SHA-256 of the prose before.
    GroundingEdit = 14,
    /// Guard E replaced the answer's prose by the template sentence. `digest` = SHA-256 of the prose before.
    EchoFallback = 15,
    /// An investigation turn ended. `code` = [`crate::harness::Investigation`].
    Investigated = 16,
    /// The model asked for a policy change. Nothing was applied: the call is staged for the owner.
    /// `code` = the tool's grant bit; `digest` = SHA-256 of the model's output.
    Proposed = 17,
    /// A read tool's result was typed `clears` and with it every card of the job was explained, so the
    /// investigation stopped there with no further model call (the rule scoped by sign,
    /// `neuro_contract::stop`). `code` is 0. Before that rule any `clears` stopped, and bit 0 said that an
    /// earlier result of the job was typed `supports`; the rule no longer stops then, so an old ledger may
    /// hold a 1 and a new one never does. `digest` = SHA-256 of the clearing result.
    StoppedCleared = 18,
    /// The device raised its revocation epoch (the kill switch, an unpairing or a narrowed policy). Written by
    /// the device, not by a job: `job_id` and `capability_id` are zero. `code` = the cause ([`revoked`]);
    /// `digest` = the new epoch as a little-endian `u32`, then zeros ([`Record::revoked`]). With this record a
    /// revocation before the first signature still leaves a chain entry, so the anchor can be bound to the epoch.
    Revoked = 19,
}

/// Causes of a [`Kind::Revoked`] record (`Record::code`).
pub mod revoked {
    /// Revoke-all: every pairing forgotten.
    pub const ALL: u16 = 0;
    /// One pairing removed.
    pub const PAIRING: u16 = 1;
    /// The owner's policy narrowed.
    pub const POLICY: u16 = 2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: Kind,
    pub job_id: [u8; 16],
    pub capability_id: [u8; 16],
    pub tier: u8,
    pub step: u8,
    /// Reason / status code (meaning depends on `kind`).
    pub code: u16,
    /// Request hash, output hash or zero.
    pub digest: [u8; 32],
}

pub const RECORD_LEN: usize = 1 + 16 + 16 + 1 + 1 + 2 + 32;

impl Record {
    /// The record for a raised revocation epoch: `cause` is one of [`revoked`], `epoch` the new, durable value.
    pub fn revoked(cause: u16, epoch: u32) -> Self {
        let mut digest = [0u8; 32];
        for (d, b) in digest.iter_mut().zip(epoch.to_le_bytes()) {
            *d = b;
        }
        Self { kind: Kind::Revoked, job_id: [0; 16], capability_id: [0; 16], tier: 0, step: 0, code: cause, digest }
    }

    /// The epoch a [`Kind::Revoked`] record names; `None` for any other kind or a record `revoked` did not write.
    pub fn revoked_epoch(&self) -> Option<u32> {
        let (e, rest) = self.digest.split_first_chunk::<4>()?;
        let plain = self.job_id == [0; 16] && self.capability_id == [0; 16] && self.tier == 0 && self.step == 0;
        (self.kind == Kind::Revoked && plain && rest.iter().all(|&b| b == 0)).then(|| u32::from_le_bytes(*e))
    }

    pub fn encode(&self, out: &mut [u8; RECORD_LEN]) {
        let mut w = Writer::new(out);
        // Fixed sizes that sum to RECORD_LEN, so none of these can fail.
        let _ = w.u8(self.kind as u8);
        let _ = w.put(&self.job_id);
        let _ = w.put(&self.capability_id);
        let _ = w.u8(self.tier);
        let _ = w.u8(self.step);
        let _ = w.u16(self.code);
        let _ = w.put(&self.digest);
    }
}
