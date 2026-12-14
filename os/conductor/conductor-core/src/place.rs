// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Placement as admission (M5). One deterministic function decides which provider tier a job goes to, or
//! refuses with a reason the operator sees. The data class gates the choice before anything else; then
//! availability and the energy policy. The order of preference is the owner's own hardware first.
//!
//! In C0 there is no local inference, so packet-path pressure does not change the remote choice. Worker
//! quotes (Select-N-style SLO admission by the worker) are specified for C2 and not built here.

use crate::cap::energy;
use crate::class::{mask_allowed, OwnerPolicy, Tier};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct WorkerInfo {
    /// A worker is paired for this tier (a flag, not `Option`, so an empty table is all-zero).
    pub present: bool,
    /// The worker's key, pinned when the owner paired it.
    pub public_key: [u8; 32],
    /// The data-plane lease profile for this worker (compute segment, allowlist). The signer re-checks it.
    pub egress_policy_id: [u8; 16],
    pub available: bool,
    /// The worker reports its accelerator idle (no game, no other user).
    pub idle: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Env {
    /// The device's delegation PUBLIC key (the harness verifies what the signer returns).
    pub device_pk: [u8; 32],
    pub policy: OwnerPolicy,
    /// Indexed by [`Tier::slot`]: 0 is this device's own worker core, 1..=3 the remote tiers.
    pub workers: [WorkerInfo; Tier::SLOTS],
}

impl Env {
    pub fn worker(&self, t: Tier) -> Option<&WorkerInfo> {
        self.workers.get(t.slot()).filter(|w| w.present)
    }
}

impl WorkerInfo {
    pub const EMPTY: Self = Self { present: false, public_key: [0; 32], egress_policy_id: [0; 16], available: false, idle: false };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum PlaceRefusal {
    /// Remote execution is off (the default).
    RemoteDisabled = 1,
    /// No enabled tier may see the job's required data classes.
    NoTierForData = 2,
    /// Tiers allow the data, but no paired worker is available.
    NoWorkerAvailable = 3,
    /// The only suitable worker is busy and the job asked for idle-only.
    WorkerBusy = 4,
    /// Every suitable worker quoted that it cannot meet the job's time targets (or did not answer).
    NoWorkerMeetsSlo = 5,
    /// No evidence card may be shown to the chosen provider (the job has none, or none of its class is allowed
    /// there). A model asked about nothing invents facts, so there is no model call. What the operator is
    /// shown instead is the job issuer's rule.
    NoEvidence = 6,
    /// The window's context carries no detection (Neuro doc 74, rule R0). The explainer explains a detection;
    /// it is not a detector, and asked about a quiet window it may raise an alarm of its own. So there is no
    /// model call. What the operator is shown instead is the fixed answer `neuro_contract::NO_DETECTION`
    /// (`insufficient_evidence`, next step `observe`), marked as a rule's answer and not a model's.
    NoDetection = 7,
}

pub fn place(required_mask: u8, energy_policy: u8, env: &Env) -> Result<Tier, PlaceRefusal> {
    place_excluding(required_mask, energy_policy, env, 0)
}

/// As [`place`], skipping tiers in `exclude` (tiers whose worker already declined this job's SLO).
pub fn place_excluding(required_mask: u8, energy_policy: u8, env: &Env, exclude: u8) -> Result<Tier, PlaceRefusal> {
    let local = env.worker(Tier::P0).is_some();
    if !env.policy.remote_enabled && !local {
        return Err(PlaceRefusal::RemoteDisabled);
    }
    let mut data_ok = false;
    let mut busy = false;
    for t in Tier::PREFERENCE {
        // A device with no model of its own is placed exactly as before P0 existed.
        if t == Tier::P0 && !local {
            continue;
        }
        if !env.policy.tier_enabled(t) || !mask_allowed(required_mask, t, &env.policy) {
            continue;
        }
        data_ok = true;
        if exclude & t.bit() != 0 {
            continue;
        }
        let Some(w) = env.worker(t) else { continue };
        if !w.available {
            continue;
        }
        if energy_policy & energy::IDLE_ONLY != 0 && !w.idle {
            busy = true;
            continue;
        }
        return Ok(t);
    }
    Err(if !data_ok {
        PlaceRefusal::NoTierForData
    } else if exclude != 0 {
        PlaceRefusal::NoWorkerMeetsSlo
    } else if busy {
        PlaceRefusal::WorkerBusy
    } else {
        PlaceRefusal::NoWorkerAvailable
    })
}
