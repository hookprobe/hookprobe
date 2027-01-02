// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0055 — the owner policy journal (stage A: records, chain, append, replay, rule table, precedence).
//!
//! Durable owner settings from Mission Control, kept SEPARATE from the operator-signed baseline (operator
//! 2026-11-09). An append-only journal of fixed 256-byte records in the DataVolume `Journal` region (#54),
//! each `mac = HMAC-SHA256(K, prev_mac ‖ record)` with `K = HKDF(SRK, "HQ-owner-journal-v1")`. Replay rebuilds
//! the in-RAM rule table and stops at the first record whose MAC fails — a torn tail after power loss or
//! tampering — and reports which.
//!
//! Stage B (2026-11-09) — compaction: the region is two halves; each starts with an epoch header record and
//! every record carries its epoch inside the MAC'd body. Replay takes the half with the highest valid epoch.
//! When the active half fills, the live rules + the recent artifact audit records are rewritten as a
//! checkpoint into the other half under epoch + 1 — sectors after the first are written first, the header
//! sector LAST, so a power cut mid-compaction leaves the old half in charge. A stale record from an older
//! epoch reads as a clean end of the journal, never as damage. Full = the live state alone no longer fits a
//! half (~500 rules).
//!
//! Precedence (ADR 0055 D2) is applied by the consumers: `devpolicy::policy_of` (an owner rule may TIGHTEN
//! any signed line, LOOSEN only an unpinned one) and `shield::decide_for_dev` (an owner allow never overrides
//! the management floor, an IOC-listed domain or the encrypted-DNS / relay controls).
use hal::{BlockDev, BlockErr};

pub const REC_LEN: usize = 256;
const MAGIC: [u8; 4] = *b"HQOJ";
const BODY: usize = 224; // MAC covers prev_mac ‖ bytes[0..224]
const EPOCH_AT: usize = 192; // u32 epoch inside the MAC'd body
const KIND_HDR: u8 = 0xEE; // epoch header (target = epoch u32 ‖ base seq u64)
pub const TARGET_MAX: usize = 64;
pub const REASON_MAX: usize = 96;
pub const MAX_RULES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    DevicePolicy = 1, // target = MAC, value = devpolicy::Pol
    ShieldAllow = 2,  // target = domain, value = 1
    ShieldBlock = 3,  // target = domain, value = 1
    ShieldProfile = 4, // target = MAC, value = devpolicy::ShieldProfile
    /// ADR 0056 D6: an artifact activation (audit only — never a rule). target = pack type name,
    /// value = 1 done (activated / rolled back / envelope accepted) / 2 refused, reason = "gen A->B sha256:<16 hex>"
    /// (rollback: "rollback gen A->B"; envelope: "<op> gen N <why>"). Shown by `upload::result_label`.
    Artifact = 5,
    /// G28: the owner rotated the Mission Control owner key (target = salt 16 ‖ verifier 32 ‖ sha256(OWNER.TXT)[..16]
    /// at rotation time). Never a rule; `revoke_all` does not touch it; the latest one wins.
    OwnerKey = 6,
    /// Owner alert webhook (operator 2026-11-10): target = alerthook::Hook::encode (ip|port|fmt|min_sev|key),
    /// reason = the request path / topic. OP_SET installs, OP_REMOVE turns it off. Never a rule.
    AlertHook = 7,
    /// Factory reset (owner, re-authenticated, confirm=ERASE): never a rule. Replaying one sets
    /// `factory_reset_requested`; the next boot wipes the owner data (evidence ring, artifact manifest, sealed
    /// snapshot) and LAST this journal — so a power cut mid-wipe leaves the request in place and the wipe re-runs.
    FactoryReset = 8,
    /// G47 (ADR 0058): the owner's name for a device: target = MAC (6) ‖ label (1..=31 bytes, `label_ok`). The latest
    /// set for a MAC wins; remove (target = MAC) returns to the signed DEVICES.TXT label. Cosmetic: never a rule.
    DeviceLabel = 9,
    /// A-01 (operator 2026-11-17): an owner exception to the upstream-private block. target = the scope
    /// (`hal::lanaccess::encode`: device|any, prefix, ports, duration). value 1 = always (applied, replayed at boot);
    /// value 2 = temporary (an AUDIT record only — never replayed: the API holds it in RAM, so a reboot ends it).
    /// OP_REMOVE (target = the scope) removes it.
    LanAccess = 10, #[cfg(feature = "kr3")] Conductor = 11, #[cfg(feature = "htprt")] HtpDevice = 12, #[cfg(feature = "htprt")] NodeKeys = 13, #[cfg(feature = "graphsrv")] GraphLabel = 15, // kr3: KR-3 (4) Conductor pairings + owner policy (condsign.rs); htpwire: HTP v2 paired user devices (htppaired.rs: target = suite ‖ key[33], reason = the name)
    /// D-01 (operator 2026-12-27): the owner's policy for NEW devices, those with neither a signed DEVICES.TXT line nor
    /// an owner `device_policy` rule. target = `NEW_DEVICES_TARGET`, value = `devpolicy::Pol` (internet_only or
    /// quarantine; absent = full, as before). An ordinary rule: it counts in `MAX_RULES`, compaction carries it and
    /// `OP_CLEAR` (revoke-all) removes it in the same record as the approvals.
    NewDevices = 14,
    /// The owner key as a stretched verifier mixed with this device's secret (`hal::stretch`, `mcauth`): target as
    /// `OwnerKey`, value = 2 (the function), the first four bytes of the reason = iterations (LE). Written by a device
    /// with a secret. It stays in force over every `OwnerKey` record for the same OWNER.TXT, also a later one: only an image that cannot read
    /// this kind writes one beside it, and the key in there is the one that was replaced.
    OwnerKey2 = 16,
    /// The trust record of this device (`anchor::v4`) is in force: target = the number that it has at least (u64 LE). Written
    /// after the record, at the move to it and after every change of a key. Never a rule; the highest one counts, a
    /// "start over" does not end it.
    AnchorNote = 17,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        match v {
            1 => Some(Kind::DevicePolicy),
            2 => Some(Kind::ShieldAllow),
            3 => Some(Kind::ShieldBlock),
            4 => Some(Kind::ShieldProfile),
            5 => Some(Kind::Artifact),
            6 => Some(Kind::OwnerKey),
            7 => Some(Kind::AlertHook),
            8 => Some(Kind::FactoryReset),
            9 => Some(Kind::DeviceLabel),
            10 => Some(Kind::LanAccess), #[cfg(feature = "kr3")] 11 => Some(Kind::Conductor), #[cfg(feature = "htprt")] 12 => Some(Kind::HtpDevice), #[cfg(feature = "htprt")] 13 => Some(Kind::NodeKeys), #[cfg(feature = "graphsrv")] 15 => Some(Kind::GraphLabel),
            14 => Some(Kind::NewDevices),
            16 => Some(Kind::OwnerKey2),
            17 => Some(Kind::AnchorNote),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::DevicePolicy => "device_policy",
            Kind::ShieldAllow => "shield_allow",
            Kind::ShieldBlock => "shield_block",
            Kind::ShieldProfile => "shield_profile",
            Kind::Artifact => "artifact",
            Kind::OwnerKey => "owner_key",
            Kind::AlertHook => "alert_hook",
            Kind::FactoryReset => "factory_reset",
            Kind::DeviceLabel => "device_label",
            Kind::LanAccess => "lan_access", #[cfg(feature = "kr3")] Kind::Conductor => "conductor", #[cfg(feature = "htprt")] Kind::HtpDevice => "htp_device", #[cfg(feature = "htprt")] Kind::NodeKeys => "node_keys", #[cfg(feature = "graphsrv")] Kind::GraphLabel => "graph_label",
            Kind::NewDevices => "new_devices",
            Kind::OwnerKey2 => "owner_key",
            Kind::AnchorNote => "anchor_note",
        }
    }
}

pub const OP_SET: u8 = 1;
pub const OP_REMOVE: u8 = 2;
/// ADR 0055 D7/D8: revoke ALL owner rules (target "*"); the audit trail (artifact records) is kept.
pub const OP_CLEAR: u8 = 3;
pub const FLAG_CONFIRMED: u8 = 1; // the owner confirmed a permanent rule (re-auth + permanent: true)

#[derive(Clone, Copy)]
pub struct Record {
    pub seq: u64,
    pub ms: u64,
    pub session: u32,
    pub kind: u8,
    pub op: u8,
    pub flags: u8,
    pub tlen: u8,
    pub target: [u8; TARGET_MAX],
    pub value: u8,
    pub prev: u8,
    pub rlen: u8,
    pub reason: [u8; REASON_MAX],
}

pub const R0: Record = Record { seq: 0, ms: 0, session: 0, kind: 0, op: 0, flags: 0, tlen: 0, target: [0; TARGET_MAX], value: 0, prev: 0, rlen: 0, reason: [0; REASON_MAX] };

impl Record {
    fn encode_e(&self, out: &mut [u8; REC_LEN], epoch: u32) {
        self.encode(out);
        out[EPOCH_AT..EPOCH_AT + 4].copy_from_slice(&epoch.to_le_bytes());
    }
    fn encode(&self, out: &mut [u8; REC_LEN]) {
        out.fill(0);
        out[0..4].copy_from_slice(&MAGIC);
        out[4..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..20].copy_from_slice(&self.ms.to_le_bytes());
        out[20..24].copy_from_slice(&self.session.to_le_bytes());
        out[24] = self.kind;
        out[25] = self.op;
        out[26] = self.flags;
        out[27] = self.tlen;
        out[28..92].copy_from_slice(&self.target);
        out[92] = self.value;
        out[93] = self.prev;
        out[94] = self.rlen;
        out[95..191].copy_from_slice(&self.reason);
    }
    fn decode(b: &[u8]) -> Record {
        let mut r = R0;
        r.seq = u64::from_le_bytes(b[4..12].try_into().unwrap());
        r.ms = u64::from_le_bytes(b[12..20].try_into().unwrap());
        r.session = u32::from_le_bytes(b[20..24].try_into().unwrap());
        r.kind = b[24];
        r.op = b[25];
        r.flags = b[26];
        r.tlen = b[27].min(TARGET_MAX as u8);
        r.target.copy_from_slice(&b[28..92]);
        r.value = b[92];
        r.prev = b[93];
        r.rlen = b[94].min(REASON_MAX as u8);
        r.reason.copy_from_slice(&b[95..191]);
        r
    }
    pub fn target(&self) -> &[u8] {
        &self.target[..self.tlen as usize]
    }
}

/// One active owner rule (the reconciled state).
#[derive(Clone, Copy)]
pub struct Rule {
    pub kind: u8,
    pub tlen: u8,
    pub target: [u8; TARGET_MAX],
    pub value: u8,
    pub seq: u64,
}
const RULE0: Rule = Rule { kind: 0, tlen: 0, target: [0; TARGET_MAX], value: 0, seq: 0 };

static mut RULES: [Rule; MAX_RULES] = [RULE0; MAX_RULES];
static mut NRULES: usize = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Replay {
    pub records: u32,
    /// a record carried the magic but its MAC failed (tampering, or a torn write mid-record)
    pub damaged: bool,
    pub full: bool,
    /// RPMB (decision record D-RPMB): the journal is OLDER than its anchored high-water mark — an older consistent
    /// copy was restored. Owner rules from it are NOT applied; appends are refused until a factory reset.
    pub rollback: bool,
    /// the anchor this boot: 0 none / inactive, 1 verified, 2 verified + caught up (journal ahead after a power
    /// cut), 3 first anchoring, 4 RPMB faulted (alert; the journal is used as before)
    pub anchor: u8,
    /// Records of kinds this image does not know. They are kept as they are and never used as rules.
    pub unknown: u32,
}

// ---- RPMB anchor (decision record 2026-11-10 D-RPMB) -------------------------------------------------------------
/// The journal's rollback high-water mark lives outside the user area (RPMB, `crate::rpmb`). `load` = the anchored
/// record (Ok(None) = never anchored; Err = no anchor this boot); `store` = an authenticated write.
pub trait Anchor {
    fn load(&mut self) -> Result<Option<crate::rpmb::Hw>, ()>;
    fn store(&mut self, hw: &crate::rpmb::Hw) -> bool;
    fn active(&self) -> bool;
    /// RPMB answered but did not verify / failed (an alert), as opposed to simply absent (no key on this unit)
    fn faulted(&self) -> bool;
}
static mut ANCHOR: Option<*mut (dyn Anchor + 'static)> = None;
/// Install (or clear) the anchor. The caller keeps `a` alive while it is installed (single core, one owner).
pub unsafe fn set_anchor(a: Option<&mut dyn Anchor>) {
    ANCHOR = a.map(|r| core::mem::transmute::<*mut (dyn Anchor + '_), *mut (dyn Anchor + 'static)>(r as *mut dyn Anchor));
}
fn anchor() -> Option<&'static mut dyn Anchor> {
    unsafe { ANCHOR.map(|p| &mut *p).filter(|a| a.active()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JErr {
    Full,
    Io,
    Invalid,
    TooManyRules,
    /// a rollback was detected at replay: nothing is appended on top of the old copy (that would launder it into
    /// the anchor); a factory reset (owner token) starts a fresh epoch above the anchor
    RolledBack,
    /// the trust record is gone or damaged (`anchor::start`): the journal is its witness and stays as it is
    Locked,
}

/// A valid epoch header: (epoch, base seq, its MAC).
type Hdr = (u32, u64, [u8; 32]);

/// The most records a compaction writes: header, rules, audits, owner key (2), webhook, note, labels, unknown kinds, "always" exceptions.
const CKPT_N: usize = 5 + MAX_RULES + ART_N + LABELS_N + KEEP_N + hal::lanaccess::EXC_MAX;

/// The journal over one region `[lo, hi)` of a block device (two halves, see the module note).
pub struct Journal {
    lo: u64,
    hi: u64,
    key: [u8; 32],
    last_mac: [u8; 32],
    next_seq: u64,
    next_idx: u64, // record index inside the active half (0 = the epoch header)
    epoch: u32,    // 0 = nothing written yet
    half: u8,
    /// the first epoch a fresh (empty) journal opens: 1, or above the anchor after a factory reset
    epoch_base: u32,
    rolled_back: bool,
    /// nothing is written in this start (`JErr::Locked`)
    pub shut: bool,
    probe_hit: bool,
    /// the anchored record seen at the last replay (the factory reset continues above it)
    anchored: Option<crate::rpmb::Hw>,
}

/// The latest artifact audit records (replayed with the rules; ADR 0056 D6).
pub const ART_N: usize = 16;
/// Of those, the slots kept for records of operations that were carried out.
const ART_DONE_KEPT: usize = 8;

/// Which record leaves a full audit ring (oldest first in `done`; true = carried out) when one arrives. A refusal
/// needs no owner signature, so refusals may push out refusals but never the last `ART_DONE_KEPT` done records.
fn art_victim(done: &[bool]) -> usize {
    if done.iter().filter(|d| **d).count() > ART_DONE_KEPT {
        return 0;
    }
    done.iter().position(|d| !d).unwrap_or(0)
}
static mut ART: [Record; ART_N] = [R0; ART_N];
static mut ART_LEN: usize = 0;
pub fn for_each_artifact(f: &mut dyn FnMut(&Record)) {
    let (a, n) = unsafe { (&*core::ptr::addr_of!(ART), ART_LEN) };
    for r in a[..n].iter().rev() {
        f(r);
    }
}

/// G28: the latest owner-key record of each kind replayed from the journal: [stretched, plain]. Both are kept, because an
/// older image can write one behind the other, and only the OWNER.TXT of this boot says which of them counts.
static mut OWNER_ROT: [Option<Record>; 2] = [None; 2];

/// sha256 of the OWNER.TXT this boot read (G28: a journal owner-key rotation applies only while OWNER.TXT is
/// still the file it replaced — re-flashing a new OWNER.TXT is the physical-access recovery and must win).
static mut OWNER_FILE_HASH: [u8; 32] = [0; 32];
pub fn set_owner_file_hash(h: [u8; 32]) {
    unsafe { *core::ptr::addr_of_mut!(OWNER_FILE_HASH) = h };
}
pub fn owner_file_hash() -> [u8; 32] {
    unsafe { *core::ptr::addr_of!(OWNER_FILE_HASH) }
}

/// The owner-key rotation in force (salt ‖ verifier ‖ OWNER.TXT hash prefix), if the owner ever rotated: the stretched one
/// for this OWNER.TXT, else the plain one for it, else one that it superseded.
pub fn owner_rotation() -> Option<Record> {
    let both = unsafe { *core::ptr::addr_of!(OWNER_ROT) };
    let file = owner_file_hash();
    both.into_iter().flatten().find(|r| r.target[48..] == file[..16]).or(both[0]).or(both[1])
}

/// The note about the trust record (`Kind::AnchorNote`), kept so compaction can carry it.
static mut ANCHOR_NOTE: Option<Record> = None;
/// An owner key changed while an older image ran stands behind the stretched one and is not used (the start says it once).
pub static mut KEY_NOT_USED: bool = false;
fn note_number(r: &Record) -> Option<u64> {
    (r.kind == Kind::AnchorNote as u8 && r.op == OP_SET).then(|| r.target().try_into().ok().map(u64::from_le_bytes)).flatten()
}
/// The number in the note, if there is one.
pub fn anchor_note() -> Option<u64> {
    unsafe { *core::ptr::addr_of!(ANCHOR_NOTE) }.as_ref().and_then(note_number)
}
/// The record for the note: the trust record has this number or a higher one.
pub fn anchor_note_rec(number: u64) -> Record {
    rec(Kind::AnchorNote, OP_SET, &number.to_le_bytes(), 0, b"trust record")
}

/// The alert-hook record in force (kept so compaction can carry it).
static mut HOOK_REC: Option<Record> = None;

/// G47: owner device labels (MAC → label), replayed from the journal and carried through compaction.
pub const LABEL_MAX: usize = 31;
pub const LABELS_N: usize = 64;
#[derive(Clone, Copy)]
pub struct Label {
    pub mac: [u8; 6],
    pub label: [u8; LABEL_MAX],
    pub len: u8,
    pub seq: u64,
}
const LB0: Label = Label { mac: [0; 6], label: [0; LABEL_MAX], len: 0, seq: 0 };
static mut LABELS: [Label; LABELS_N] = [LB0; LABELS_N];
static mut NLABELS: usize = 0;

/// The owner label grammar (G47): 1..=31 printable ASCII — letters, digits, space and . _ - ' ( ) , — no leading /
/// trailing space. A superset of DEVICES.TXT's [A-Za-z0-9._-] and always JSON / log safe.
pub fn label_ok(l: &[u8]) -> bool {
    !l.is_empty() && l.len() <= LABEL_MAX && l[0] != b' ' && l[l.len() - 1] != b' '
        && l.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'_' | b'-' | b'\'' | b'(' | b')' | b','))
}

/// The owner's label for `mac`, if any.
pub fn owner_label(mac: &[u8; 6], out: &mut [u8; LABEL_MAX]) -> usize {
    let t = unsafe { &(&*core::ptr::addr_of!(LABELS))[..NLABELS] };
    match t.iter().find(|l| l.mac == *mac) {
        Some(l) => {
            *out = l.label;
            l.len as usize
        }
        None => 0,
    }
}

pub fn for_each_label(f: &mut dyn FnMut(&Label)) {
    let t = unsafe { &(&*core::ptr::addr_of!(LABELS))[..NLABELS] };
    for l in t {
        f(l);
    }
}

/// A replayed `FactoryReset` record: the boot path wipes the owner data before serving anything.
static mut RESET_REQ: bool = false;
pub fn factory_reset_requested() -> bool {
    unsafe { RESET_REQ }
}

// ---- records of kinds this image does not know ----

/// How many of them this image can carry through a compaction.
const KEEP_N: usize = 64;
/// Records another image wrote with a kind this one does not know (a newer image before a fallback, or a bench build),
/// oldest first. They are never read as rules, and a compaction writes them back with kind, operation, target, value
/// and reason unchanged. A "start over" between two of them is kept at its place, because the image that knows the
/// kinds must see which of them it ended.
static mut KEEP: [Record; KEEP_N] = [R0; KEEP_N];
static mut KEEP_LEN: usize = 0;
/// More of them than `KEEP_N`: a compaction would lose some, so it is refused (except for a factory reset).
static mut KEEP_OVER: bool = false;

fn keep(r: &Record) {
    unsafe {
        if KEEP_LEN < KEEP_N {
            KEEP[KEEP_LEN] = *r;
            KEEP_LEN += 1;
        } else {
            KEEP_OVER = true;
        }
    }
}

fn keep_reset() {
    unsafe { (KEEP_LEN, KEEP_OVER) = (0, false) };
}

fn apply(r: &Record) -> Result<(), JErr> { if Kind::from_u8(r.kind).is_none() { keep(r); return Ok(()); } #[cfg(feature = "kr3")] if r.kind == Kind::Conductor as u8 { return crate::condsign::journal_apply(r); } #[cfg(feature = "htprt")] if r.kind == Kind::HtpDevice as u8 { return crate::htppaired::journal_apply(r); } #[cfg(feature = "htprt")] if r.kind == Kind::NodeKeys as u8 { return crate::htpkeys::journal_apply(r); } #[cfg(feature = "graphsrv")] if r.kind == Kind::GraphLabel as u8 { return crate::graphlabel::journal_apply(r); }
    if r.kind == Kind::DeviceLabel as u8 {
        let tl = r.tlen as usize;
        if tl < 6 {
            return Ok(());
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&r.target[..6]);
        let t = unsafe { &mut *core::ptr::addr_of_mut!(LABELS) };
        let n = unsafe { NLABELS };
        let pos = t[..n].iter().position(|l| l.mac == mac);
        match (r.op, pos) {
            (OP_SET, _) if !label_ok(&r.target[6..tl]) => {}
            (OP_SET, Some(i)) => {
                t[i].label = [0; LABEL_MAX];
                t[i].label[..tl - 6].copy_from_slice(&r.target[6..tl]);
                t[i].len = (tl - 6) as u8;
                t[i].seq = r.seq;
            }
            (OP_SET, None) => {
                if n >= LABELS_N {
                    return Err(JErr::TooManyRules);
                }
                let mut l = Label { mac, seq: r.seq, ..LB0 };
                l.label[..tl - 6].copy_from_slice(&r.target[6..tl]);
                l.len = (tl - 6) as u8;
                t[n] = l;
                unsafe { NLABELS = n + 1 };
            }
            (OP_REMOVE, Some(i)) => {
                t[i] = t[n - 1];
                unsafe { NLABELS = n - 1 };
            }
            _ => {}
        }
        return Ok(());
    }
    if r.kind == Kind::FactoryReset as u8 {
        if r.op == OP_SET {
            unsafe { RESET_REQ = true };
        }
        return Ok(());
    }
    if r.kind == Kind::AlertHook as u8 {
        let rl = (r.rlen as usize).min(REASON_MAX);
        let h = if r.op == OP_SET { crate::alerthook::Hook::decode(&r.target[..r.tlen as usize], &r.reason[..rl]) } else { None };
        crate::alerthook::set(h);
        unsafe { *core::ptr::addr_of_mut!(HOOK_REC) = h.map(|_| *r) };
        return Ok(());
    }
    if r.kind == Kind::AnchorNote as u8 {
        if note_number(r) > anchor_note() {
            unsafe { *core::ptr::addr_of_mut!(ANCHOR_NOTE) = Some(*r) };
        }
        return Ok(());
    }
    if r.kind == Kind::OwnerKey as u8 || r.kind == Kind::OwnerKey2 as u8 {
        if r.op == OP_SET && r.tlen as usize == TARGET_MAX {
            let rot = unsafe { &mut *core::ptr::addr_of_mut!(OWNER_ROT) };
            rot[(r.kind == Kind::OwnerKey as u8) as usize] = Some(*r);
            // for the same OWNER.TXT only the stretched record is kept
            if let [Some(two), Some(plain)] = rot {
                if two.target[48..] == plain.target[48..] {
                    rot[1] = None;
                    unsafe { KEY_NOT_USED |= r.kind == Kind::OwnerKey as u8 };
                }
            }
        }
        return Ok(());
    }
    if r.kind == Kind::LanAccess as u8 {
        let Some((x, _)) = hal::lanaccess::decode(&r.target[..r.tlen as usize]) else { return Ok(()) };
        match (r.op, r.value) {
            (OP_SET, 1) => {
                // always: in force now and after every boot (R4: expired temporaries are dropped first; the API refused a
                // grant that could not be held before journaling it)
                let _ = crate::lanaccess::can_add(&x) && crate::lanaccess::table().add(x);
            }
            (OP_REMOVE, _) => {
                let _ = crate::lanaccess::table().remove(x.device, x.dst, x.ports);
            }
            _ => {} // a temporary grant's audit record: the API holds it in RAM (a reboot ends it)
        }
        return Ok(());
    }
    if r.op == OP_CLEAR {
        if unsafe { KEEP_LEN } > 0 {
            keep(r);
        }
        unsafe { NRULES = 0 };
        crate::lanaccess::table().clear(); #[cfg(feature = "kr3")] crate::condsign::journal_reset(); // "start over" ends every owner exception too (kr3: and every Conductor pairing)
        return Ok(());
    }
    if r.kind == Kind::Artifact as u8 {
        let a = unsafe { &mut *core::ptr::addr_of_mut!(ART) };
        unsafe {
            if ART_LEN == ART_N {
                let done: [bool; ART_N] = core::array::from_fn(|i| a[i].value == 1);
                a.copy_within(art_victim(&done) + 1.., art_victim(&done));
                ART_LEN -= 1;
            }
            a[ART_LEN] = *r;
            ART_LEN += 1;
        }
        return Ok(());
    }
    let t = unsafe { &mut *core::ptr::addr_of_mut!(RULES) };
    let n = unsafe { NRULES };
    let pos = t[..n].iter().position(|x| x.kind == r.kind && x.target[..x.tlen as usize] == *r.target());
    match (r.op, pos) {
        (OP_SET, Some(i)) => {
            t[i].value = r.value;
            t[i].seq = r.seq;
        }
        (OP_SET, None) => {
            if n >= MAX_RULES {
                return Err(JErr::TooManyRules);
            }
            t[n] = Rule { kind: r.kind, tlen: r.tlen, target: r.target, value: r.value, seq: r.seq };
            unsafe { NRULES = n + 1 };
        }
        (OP_REMOVE, Some(i)) => {
            t[i] = t[n - 1];
            unsafe { NRULES = n - 1 };
        }
        _ => {}
    }
    Ok(())
}

impl Journal {
    pub fn new(lo: u64, hi: u64, srk: &[u8; 32]) -> Journal {
        let prk = boot_abi::kdf::hkdf_extract(b"HQ-owner-journal", srk);
        let key = boot_abi::kdf::hkdf_expand32(&prk, b"HQ-owner-journal-v1");
        Journal { lo, hi, key, last_mac: [0; 32], next_seq: 1, next_idx: 0, epoch: 0, half: 0, epoch_base: 1, rolled_back: false, shut: false, probe_hit: false, anchored: None }
    }

    fn half_sect(&self) -> u64 {
        (self.hi - self.lo) / 2
    }
    fn half_cap(&self) -> u64 {
        self.half_sect() * 2
    }
    fn half_lo(&self, h: u8) -> u64 {
        self.lo + h as u64 * self.half_sect()
    }
    /// Bytes of the active half written so far (epoch header + records) — `GET /api/system` storage.
    pub fn used_bytes(&self) -> u64 {
        self.next_idx * REC_LEN as u64
    }
    /// Current epoch (0 = empty) — reported by the API.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    fn hdr(epoch: u32, base_seq: u64) -> Record {
        let mut r = R0;
        r.kind = KIND_HDR;
        r.tlen = 12;
        r.target[..4].copy_from_slice(&epoch.to_le_bytes());
        r.target[4..12].copy_from_slice(&base_seq.to_le_bytes());
        r
    }

    /// Encode + MAC one record under `epoch`, chained on `prev`.
    fn seal(&self, prev: &[u8; 32], r: &Record, epoch: u32) -> ([u8; REC_LEN], [u8; 32]) {
        let mut rec = [0u8; REC_LEN];
        r.encode_e(&mut rec, epoch);
        let mac = boot_abi::kdf::hmac_sha256_2(&self.key, prev, &rec[..BODY]);
        rec[BODY..BODY + 32].copy_from_slice(&mac);
        (rec, mac)
    }

    /// The valid epoch header of half `h`: (epoch, base seq, its MAC). Some(Err) = magic present but invalid.
    fn read_hdr<D: BlockDev + ?Sized>(&self, dev: &D, h: u8) -> Option<Result<Hdr, ()>> {
        let mut sec = [0u8; 512];
        dev.read_block(self.half_lo(h), &mut sec).ok()?;
        let b = &sec[..REC_LEN];
        if b[0..4] != MAGIC {
            return None;
        }
        let want = boot_abi::kdf::hmac_sha256_2(&self.key, &[0u8; 32], &b[..BODY]);
        if b[24] != KIND_HDR || b[BODY..BODY + 32] != want {
            return Some(Err(()));
        }
        let r = Record::decode(b);
        let epoch = u32::from_le_bytes(r.target[..4].try_into().unwrap());
        let e_in = u32::from_le_bytes(b[EPOCH_AT..EPOCH_AT + 4].try_into().unwrap());
        if epoch == 0 || e_in != epoch {
            return Some(Err(()));
        }
        Some(Ok((epoch, u64::from_le_bytes(r.target[4..12].try_into().unwrap()), want)))
    }

    /// Rebuild the rule table from the newest epoch: every record whose chained MAC verifies, in order.
    pub fn replay<D: BlockDev + ?Sized>(&mut self, dev: &D) -> Replay {
        unsafe {
            NRULES = 0;
            ART_LEN = 0;
            *core::ptr::addr_of_mut!(OWNER_ROT) = [None; 2];
            *core::ptr::addr_of_mut!(HOOK_REC) = None;
            crate::alerthook::set(None);
            RESET_REQ = false;
            *core::ptr::addr_of_mut!(ANCHOR_NOTE) = None;
            NLABELS = 0; #[cfg(feature = "kr3")] crate::condsign::journal_reset(); #[cfg(feature = "htprt")] crate::htppaired::journal_reset(); #[cfg(feature = "htprt")] crate::htpkeys::journal_reset(); #[cfg(feature = "graphsrv")] crate::graphlabel::journal_reset();
        }
        keep_reset();
        self.last_mac = [0; 32];
        self.next_seq = 1;
        self.next_idx = 0;
        self.epoch = 0;
        self.half = 0;
        self.rolled_back = false;
        self.anchored = None;
        let mut out = self.replay_chain(dev, &mut apply);
        self.check_anchor(&mut out);
        out
    }

    /// The anchor check after the chain walk (D-RPMB "replay checks the replayed head against the RPMB record").
    fn check_anchor(&mut self, out: &mut Replay) {
        let Some(a) = (unsafe { ANCHOR.map(|p| &mut *p) }) else {
            out.anchor = 0;
            return;
        };
        if !a.active() {
            out.anchor = if a.faulted() { 4 } else { 0 };
            return;
        }
        let hw = match a.load() {
            Ok(h) => h,
            Err(()) => {
                out.anchor = if a.faulted() { 4 } else { 0 };
                return;
            }
        };
        let cur = crate::rpmb::Hw { epoch: self.epoch, seq: self.next_seq - 1, mac: self.last_mac, allow_epoch: 0, wiped: false };
        let Some(h) = hw else {
            // never anchored: anchor what is here (first use on this unit)
            out.anchor = if self.epoch == 0 || a.store(&cur) { 3 } else { 4 };
            return;
        };
        self.anchored = Some(h);
        let ok = if self.epoch == 0 {
            // an empty journal is expected only after an anchored factory reset (or before the first change)
            if h.wiped {
                self.epoch_base = h.allow_epoch.max(1);
            }
            h.wiped || (h.epoch == 0 && h.seq == 0)
        } else if h.wiped {
            self.epoch == h.allow_epoch // the epoch the anchored factory reset opened (an older copy is a rollback)
        } else {
            // the chain passed through the anchored (seq, MAC) — journal equal or ahead; or a compaction whose
            // allowance was anchored but whose final anchor write did not happen (power cut)
            (self.epoch == h.epoch && self.probe_hit) || (h.allow_epoch != 0 && self.epoch == h.allow_epoch)
        };
        if !ok {
            // owner rules from the old copy are not applied — except an owner-requested factory reset, which is the
            // recovery (it erases everything; an attacker replaying an old reset request gains nothing over this)
            let reset = factory_reset_requested();
            clear();
            unsafe { RESET_REQ = reset };
            self.rolled_back = true;
            out.rollback = true;
            out.anchor = 1;
            return;
        }
        let caught_up = cur.epoch != h.epoch || cur.seq != h.seq;
        out.anchor = if caught_up && self.epoch != 0 { if a.store(&cur) { 2 } else { 4 } } else { 1 };
    }

    fn replay_chain<D: BlockDev + ?Sized>(&mut self, dev: &D, f: &mut dyn FnMut(&Record) -> Result<(), JErr>) -> Replay {
        // the anchored (seq, MAC) to look for on the way (a rollback leaves the chain BEFORE it)
        let probe = anchor().and_then(|a| a.load().ok().flatten()).filter(|h| !h.wiped);
        self.probe_hit = false;
        let mut out = Replay::default();
        let (h0, h1) = (self.read_hdr(dev, 0), self.read_hdr(dev, 1));
        let best = match (h0, h1) {
            (Some(Ok(a)), Some(Ok(b))) => Some(if b.0 > a.0 { (1u8, b) } else { (0u8, a) }),
            (Some(Ok(a)), _) => Some((0, a)),
            (_, Some(Ok(b))) => Some((1, b)),
            (x, y) => {
                out.damaged = matches!(x, Some(Err(_))) || matches!(y, Some(Err(_))); // present but not ours / forged
                None
            }
        };
        let Some((h, (epoch, base, mac))) = best else { return out };
        self.half = h;
        self.epoch = epoch;
        self.last_mac = mac;
        self.next_seq = base;
        self.next_idx = 1;
        let hit = |e: u32, s: u64, m: &[u8; 32]| probe.is_some_and(|p| p.epoch == e && p.seq == s && p.mac == *m);
        self.probe_hit |= hit(epoch, base - 1, &mac);
        let mut sec = [0u8; 512];
        'outer: while self.next_idx < self.half_cap() {
            let lba = self.half_lo(h) + self.next_idx / 2;
            if dev.read_block(lba, &mut sec).is_err() {
                break;
            }
            let slot = (self.next_idx % 2) as usize;
            for half in slot..2 {
                let b = &sec[half * REC_LEN..(half + 1) * REC_LEN];
                if b[0..4] != MAGIC || u32::from_le_bytes(b[EPOCH_AT..EPOCH_AT + 4].try_into().unwrap()) != epoch {
                    break 'outer; // the end of this epoch (an older epoch's leftovers are not damage)
                }
                let want = boot_abi::kdf::hmac_sha256_2(&self.key, &self.last_mac, &b[..BODY]);
                let seq = u64::from_le_bytes(b[4..12].try_into().unwrap());
                if b[BODY..BODY + 32] != want || seq != self.next_seq {
                    out.damaged = true;
                    break 'outer;
                }
                let r = Record::decode(b);
                if f(&r).is_err() {
                    out.damaged = true;
                    break 'outer;
                }
                out.unknown += Kind::from_u8(r.kind).is_none() as u32;
                self.last_mac = want;
                self.next_seq += 1;
                self.next_idx += 1;
                out.records += 1;
                self.probe_hit |= hit(epoch, self.next_seq - 1, &want);
            }
        }
        out
    }

    /// What the journal says about the trust record, before it is replayed: the start needs that before it reads any
    /// configuration. Nothing is applied. Without the device secret only whether there is a journal can be seen.
    pub fn look<D: BlockDev + ?Sized>(dev: &D, lo: u64, hi: u64, srk: Option<&[u8; 32]>) -> crate::anchor::v4::Journal {
        use crate::anchor::v4::Journal as Says;
        let mut j = Journal::new(lo, hi, srk.unwrap_or(&[0; 32]));
        let (mut heads, mut bad) = (0, false);
        for h in 0..2u8 {
            let mut sec = [0u8; 512];
            match dev.read_block(j.half_lo(h), &mut sec) {
                Ok(()) if sec[..4] != MAGIC => {}
                Ok(()) if srk.is_none() || matches!(j.read_hdr(dev, h), Some(Ok(_))) => heads += 1,
                _ => bad = true,
            }
        }
        if heads == 0 {
            return if bad { Says::Damaged } else { Says::Empty };
        }
        if srk.is_none() {
            return Says::NoNote;
        }
        let mut note = None;
        j.replay_chain(dev, &mut |r| {
            note = note.max(note_number(r));
            Ok(())
        });
        match note {
            Some(n) => Says::Noted(n),
            // a head beside it that is not ours can be the newer one, which had the note
            None if bad || !j.ends_here(dev) => Says::Damaged,
            None => Says::NoNote,
        }
    }

    /// The walk went to the end: behind the place where it stopped no record of this epoch is left, and every sector reads. A
    /// cut in the last write leaves that; damage in the middle does not.
    fn ends_here<D: BlockDev + ?Sized>(&self, dev: &D) -> bool {
        (self.next_idx / 2..self.half_sect()).all(|i| {
            let mut sec = [0u8; 512];
            let later = |slot: u64| i * 2 + slot > self.next_idx;
            dev.read_block(self.half_lo(self.half) + i, &mut sec).is_ok()
                && (0..2).zip(sec.chunks(REC_LEN)).all(|(n, b)| !later(n) || b[..4] != MAGIC || b[EPOCH_AT..EPOCH_AT + 4] != self.epoch.to_le_bytes())
        })
    }

    /// Write `recs` (already sealed, index 0 = the header) into half `h`: every sector but the first, then the
    /// first (the header) — the switch to the new epoch is that single sector write.
    fn write_half<D: BlockDev + ?Sized>(&self, dev: &mut D, h: u8, recs: &[[u8; REC_LEN]]) -> Result<(), JErr> {
        let nsec = recs.len().div_ceil(2);
        for k in (0..nsec).rev() {
            let mut sec = [0u8; 512];
            for slot in 0..2 {
                if let Some(r) = recs.get(k * 2 + slot) {
                    sec[slot * REC_LEN..(slot + 1) * REC_LEN].copy_from_slice(r);
                }
            }
            dev.write_block(self.half_lo(h) + k as u64, &sec).map_err(|_| JErr::Io)?;
        }
        Ok(())
    }

    /// Start a new epoch in the other half holding the current live state (rules + artifact audits), after the records of
    /// unknown kinds. More of those than this image can carry: refused, nothing is dropped (`erasing` = the record that
    /// needs the room asks for a factory reset, which ends them all anyway).
    fn compact<D: BlockDev + ?Sized>(&mut self, dev: &mut D, erasing: bool) -> Result<(), JErr> {
        let (nr, na, nk) = unsafe { (NRULES, ART_LEN, KEEP_LEN) };
        if unsafe { KEEP_OVER } && !erasing {
            return Err(JErr::Full);
        }
        let rot = unsafe { *core::ptr::addr_of!(OWNER_ROT) };
        let nrot = rot.iter().flatten().count();
        let (hook, note) = unsafe { (*core::ptr::addr_of!(HOOK_REC), *core::ptr::addr_of!(ANCHOR_NOTE)) };
        let nx = crate::lanaccess::table().always().count();
        let nl = unsafe { NLABELS }; #[cfg(feature = "htprt")] if 2 + nr + nx + na + nk + nrot + usize::from(hook.is_some()) + usize::from(note.is_some()) + nl + crate::htppaired::journal_count() + crate::htpkeys::journal_count() + Self::kr3_count() > CKPT_N.min(self.half_cap() as usize) { return Err(JErr::Full); } #[cfg(feature = "kr3")] if 2 + nr + nx + na + nk + nrot + usize::from(hook.is_some()) + usize::from(note.is_some()) + nl + crate::condsign::journal_count() > CKPT_N.min(self.half_cap() as usize) { return Err(JErr::Full); }
        if 1 + nr as u64 + nx as u64 + na as u64 + nk as u64 + nrot as u64 + hook.is_some() as u64 + note.is_some() as u64 + nl as u64 + 1 > self.half_cap() || nr + na > 600 {
            return Err(JErr::Full);
        }
        let e2 = self.epoch + 1;
        let other = 1 - self.half;
        static mut CKPT: [[u8; REC_LEN]; CKPT_N] = [[0u8; REC_LEN]; CKPT_N];
        let recs = unsafe { &mut *core::ptr::addr_of_mut!(CKPT) };
        let (h, mut prev) = self.seal(&[0u8; 32], &Self::hdr(e2, self.next_seq), e2);
        recs[0] = h;
        let mut seq = self.next_seq;
        let rules = unsafe { &(&*core::ptr::addr_of!(RULES))[..nr] };
        let arts = unsafe { &(&*core::ptr::addr_of!(ART))[..na] };
        let mut n = 1;
        // the unknown kinds first: a "start over" among them must not end the rules written after it
        for k in unsafe { &(&*core::ptr::addr_of!(KEEP))[..nk] } {
            let mut r = *k;
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        for x in rules {
            // (a rule of an unknown kind does not exist: `apply` keeps those records apart)
            let Some(kind) = Kind::from_u8(x.kind) else { continue };
            let mut r = rec(kind, OP_SET, &x.target[..x.tlen as usize], x.value, b"checkpoint");
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        // (a temporary one is not carried: a reboot ends it)
        for x in crate::lanaccess::table().always() {
            let mut t = [0u8; hal::lanaccess::SCOPE_LEN];
            hal::lanaccess::encode(x, 0, &mut t);
            let mut r = rec(Kind::LanAccess, OP_SET, &t, 1, b"checkpoint");
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        for a in arts {
            let mut r = *a;
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        for t in rot.into_iter().flatten() {
            // the owner-key rotation must survive compaction (else the next boot falls back to OWNER.TXT)
            let mut r = if t.kind == Kind::OwnerKey2 as u8 { t } else { rec(Kind::OwnerKey, OP_SET, &t.target, 0, b"checkpoint") };
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        for mut r in [note, hook].into_iter().flatten() {
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            seq += 1;
            n += 1;
        }
        #[cfg(feature = "kr3")] self.carry_conductor(&mut recs[..], &mut n, &mut prev, &mut seq, e2); #[cfg(feature = "htprt")] self.carry_paired(&mut recs[..], &mut n, &mut prev, &mut seq, e2); #[cfg(feature = "graphsrv")] self.carry_graph(&mut recs[..], &mut n, &mut prev, &mut seq, e2, nl); // G47: owner device labels survive compaction (kr3: Conductor records first; htpwire: then the paired user devices)
        let labels = unsafe { &(&*core::ptr::addr_of!(LABELS))[..nl] };
        for l in labels {
            let mut t = [0u8; 6 + LABEL_MAX];
            t[..6].copy_from_slice(&l.mac);
            t[6..6 + l.len as usize].copy_from_slice(&l.label[..l.len as usize]);
            let mut r = rec(Kind::DeviceLabel, OP_SET, &t[..6 + l.len as usize], 0, b"checkpoint");
            r.seq = seq;
            let (b, m) = self.seal(&prev, &r, e2);
            recs[n] = b;
            prev = m;
            #[allow(unused_assignments)]
            {
                seq += 1;
            }
            n += 1;
        }
        // D-RPMB two-phase: anchor the allowance for e2 BEFORE the new header can be written (a power cut between
        // the two leaves the old epoch, still anchored-compatible: replay accepts e2 only through this allowance)
        if let Some(a) = anchor() {
            let pre = crate::rpmb::Hw { epoch: self.epoch, seq: self.next_seq - 1, mac: self.last_mac, allow_epoch: e2, wiped: false };
            if !a.store(&pre) {
                return Err(JErr::Io);
            }
        }
        self.write_half(dev, other, &recs[..n])?;
        // the new epoch is live: rebuild the RAM state from exactly what was written (rule seq numbers change)
        let base = self.next_seq;
        unsafe {
            NRULES = 0;
            ART_LEN = 0;
            *core::ptr::addr_of_mut!(OWNER_ROT) = [None; 2];
            *core::ptr::addr_of_mut!(HOOK_REC) = None;
            crate::alerthook::set(None);
            RESET_REQ = false;
            *core::ptr::addr_of_mut!(ANCHOR_NOTE) = None;
            NLABELS = 0; #[cfg(feature = "kr3")] crate::condsign::journal_reset(); #[cfg(feature = "htprt")] crate::htppaired::journal_reset(); #[cfg(feature = "htprt")] crate::htpkeys::journal_reset(); #[cfg(feature = "graphsrv")] crate::graphlabel::journal_reset();
        }
        for b in &recs[1 + nk..n] {
            let _ = apply(&Record::decode(b));
        }
        self.half = other;
        self.epoch = e2;
        self.last_mac = prev;
        self.next_idx = n as u64;
        self.next_seq = base + (n as u64 - 1);
        self.anchor_now();
        Ok(())
    }

    /// Factory reset: zero the whole journal region — every record sector of both halves first (the replay
    /// chain breaks at the first zeroed record, so an interrupted wipe already reads as an empty journal),
    /// then the two epoch headers. RAM state is cleared; the next append starts epoch 1 again.
    pub fn wipe<D: BlockDev + ?Sized>(&mut self, dev: &mut D) -> Result<u64, JErr> {
        if self.shut {
            return Err(JErr::Locked);
        }
        // D-RPMB: "a factory reset writes a fresh empty-journal record, epoch E+1" — anchored FIRST, so an old copy
        // restored after the reset is a rollback, and the next epoch continues above everything ever anchored
        let top = self.epoch.max(self.epoch_base.saturating_sub(1)).max(self.anchored.map_or(0, |h| h.epoch.max(h.allow_epoch)));
        if let Some(a) = anchor() {
            let w = crate::rpmb::Hw { epoch: top, seq: 0, mac: [0; 32], allow_epoch: top + 1, wiped: true };
            if !a.store(&w) {
                return Err(JErr::Io); // RPMB fault: refuse rather than reset into a permanent false rollback
            }
            self.anchored = Some(w);
        }
        let z = [0u8; 512];
        let mut n = 0u64;
        for h in 0..2u8 {
            for k in 1..self.half_sect() {
                dev.write_block(self.half_lo(h) + k, &z).map_err(|_| JErr::Io)?;
                n += 1;
            }
        }
        for h in 0..2u8 {
            dev.write_block(self.half_lo(h), &z).map_err(|_| JErr::Io)?;
            n += 1;
        }
        clear();
        self.last_mac = [0; 32];
        self.next_seq = 1;
        self.next_idx = 0;
        self.epoch = 0;
        self.half = 0;
        self.rolled_back = false;
        self.epoch_base = if anchor().is_some() { top + 1 } else { 1 };
        Ok(n)
    }

    /// Append one record (seq + MAC are assigned here) and apply it. The device must be armed for the region.
    #[optimize(size)] pub fn append<D: BlockDev + ?Sized>(&mut self, dev: &mut D, r: Record) -> Result<u64, JErr> {
        if Kind::from_u8(r.kind).is_none() || !(r.op == OP_SET || r.op == OP_REMOVE || r.op == OP_CLEAR) || r.tlen == 0 {
            return Err(JErr::Invalid);
        }
        if self.shut {
            return Err(JErr::Locked);
        }
        // after a detected rollback only the owner's factory reset is accepted (the recovery path); it is not
        // anchored, so the old copy is never laundered into the high-water mark
        if self.rolled_back && r.kind != Kind::FactoryReset as u8 {
            return Err(JErr::RolledBack);
        }
        self.put(dev, r)
    }

    /// `append` after its checks.
    fn put<D: BlockDev + ?Sized>(&mut self, dev: &mut D, mut r: Record) -> Result<u64, JErr> {
        if self.half_cap() < 4 {
            return Err(JErr::Full);
        }
        if self.epoch == 0 {
            // first write ever: epoch 1 in half 0 (or the epoch an anchored factory reset opened)
            let e = self.epoch_base.max(1);
            let (h, m) = self.seal(&[0u8; 32], &Self::hdr(e, self.next_seq), e);
            self.write_half(dev, 0, &[h])?;
            self.epoch = e;
            self.half = 0;
            self.last_mac = m;
            self.next_idx = 1;
        }
        if self.next_idx >= self.half_cap() {
            self.compact(dev, r.kind == Kind::FactoryReset as u8)?;
        }
        r.seq = self.next_seq;
        let (rec, mac) = self.seal(&self.last_mac, &r, self.epoch);
        let lba = self.half_lo(self.half) + self.next_idx / 2;
        let half = (self.next_idx % 2) as usize;
        let mut sec = [0u8; 512];
        if half == 1 {
            dev.read_block(lba, &mut sec).map_err(|_| JErr::Io)?;
        }
        sec[half * REC_LEN..(half + 1) * REC_LEN].copy_from_slice(&rec);
        dev.write_block(lba, &sec).map_err(|_| JErr::Io)?;
        apply(&r)?;
        self.last_mac = mac;
        self.next_seq += 1;
        self.next_idx += 1;
        // D-RPMB: journal first, then the anchor (a power cut between = journal one ahead = accepted + caught up)
        if !self.rolled_back {
            self.anchor_now();
        }
        Ok(r.seq)
    }

    /// Anchor the current head (best effort: a failed write leaves the journal ahead, which replay accepts).
    fn anchor_now(&mut self) {
        if let Some(a) = anchor() {
            let h = crate::rpmb::Hw { epoch: self.epoch, seq: self.next_seq - 1, mac: self.last_mac, allow_epoch: 0, wiped: false };
            if a.store(&h) {
                self.anchored = Some(h);
            }
        }
    }

    /// D-01: would `extra` more rules still fit: under `MAX_RULES`, and with the live state still inside one half
    /// (the bound `compact` applies)? The API asks BEFORE it writes a set of approvals, so it can refuse and change
    /// nothing. (Builds with `kr3` / `htprt` carry more records through a compaction and apply a tighter bound there.)
    #[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
    pub fn room_for(&self, extra: usize) -> bool {
        let (nr, na, nl) = unsafe { (NRULES + extra, ART_LEN + KEEP_LEN, NLABELS) };
        if unsafe { KEEP_OVER } && self.next_idx + extra as u64 >= self.half_cap() {
            return false; // no compaction makes room
        }
        let fixed = crate::lanaccess::table().always().count() + unsafe { (*core::ptr::addr_of!(OWNER_ROT)).iter().flatten().count() } + unsafe { (*core::ptr::addr_of!(HOOK_REC)).is_some() } as usize + anchor_note().is_some() as usize;
        !self.rolled_back && nr <= MAX_RULES && (2 + nr + na + fixed + nl) as u64 <= self.half_cap() && nr + na <= 600 + KEEP_N
    }

    /// A rollback was detected at the last replay (the API reports it; appends are refused).
    pub fn rolled_back(&self) -> bool {
        self.rolled_back
    }
}

// ---- lookups used by the enforcement points (ADR 0055 D2) ----

fn lookup(kind: Kind, target: &[u8]) -> Option<u8> {
    let t = unsafe { &(&*core::ptr::addr_of!(RULES))[..NRULES] };
    t.iter().find(|x| x.kind == kind as u8 && x.target[..x.tlen as usize] == *target).map(|x| x.value)
}

/// The owner's device policy for `mac`, if any (raw `devpolicy::Pol` value).
pub fn device_policy(mac: &[u8; 6]) -> Option<u8> {
    lookup(Kind::DevicePolicy, mac)
}

/// Did the owner remove this device from the Wi-Fi (`wifikeys`)?
pub fn wifi_removed(mac: &[u8; 6]) -> bool {
    lookup(Kind::DevicePolicy, &crate::wifikeys::target(mac)).is_some()
}

/// D-01: the target of the one `NewDevices` rule.
pub const NEW_DEVICES_TARGET: &[u8] = b"*";

/// D-01: the owner's `device_policy` rule for `mac` and the `new_devices` setting, in ONE pass over the table (this
/// runs for every client frame): (rule value, setting value), each None when absent.
pub fn device_rule_and_default(mac: &[u8; 6]) -> (Option<u8>, Option<u8>) {
    let t = unsafe { &(&*core::ptr::addr_of!(RULES))[..NRULES] };
    let (mut rule, mut dflt) = (None, None);
    for x in t {
        if x.kind == Kind::DevicePolicy as u8 && x.target[..x.tlen as usize] == mac[..] {
            rule = Some(x.value);
        } else if x.kind == Kind::NewDevices as u8 && x.target[..x.tlen as usize] == *NEW_DEVICES_TARGET {
            dflt = Some(x.value);
        }
    }
    (rule, dflt)
}

/// D-01: the `new_devices` setting (raw `devpolicy::Pol` value), None when absent.
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub fn new_devices() -> Option<u8> {
    lookup(Kind::NewDevices, NEW_DEVICES_TARGET)
}

/// Test hook (D-01 rows): put a rule in the RAM table, or take it out, as a replayed record would.
pub fn test_rule(kind: Kind, target: &[u8], v: Option<u8>) {
    let _ = apply(&rec(kind, if v.is_some() { OP_SET } else { OP_REMOVE }, target, v.unwrap_or(0), b"selftest"));
}

/// The owner's Shield profile for `mac`, if any.
pub fn shield_profile(mac: &[u8; 6]) -> Option<u8> {
    lookup(Kind::ShieldProfile, mac)
}

/// Does an owner rule of `kind` cover `name` (exact, or a parent on a label boundary)?
fn domain_rule(kind: Kind, name: &[u8]) -> bool {
    let name = name.strip_suffix(b".").unwrap_or(name);
    let t = unsafe { &(&*core::ptr::addr_of!(RULES))[..NRULES] };
    t.iter().any(|x| {
        if x.kind != kind as u8 {
            return false;
        }
        let d = &x.target[..x.tlen as usize];
        name.len() >= d.len()
            && name[name.len() - d.len()..].eq_ignore_ascii_case(d)
            && (name.len() == d.len() || name[name.len() - d.len() - 1] == b'.')
    })
}

pub fn shield_allowed(name: &[u8]) -> bool {
    domain_rule(Kind::ShieldAllow, name)
}
pub fn shield_blocked(name: &[u8]) -> bool {
    domain_rule(Kind::ShieldBlock, name)
}

pub fn rule_count() -> usize {
    unsafe { NRULES }
}

pub fn for_each(f: &mut dyn FnMut(&Rule)) {
    let t = unsafe { &(&*core::ptr::addr_of!(RULES))[..NRULES] };
    for r in t {
        f(r);
    }
}

/// Test hook: forget every rule (the selftests share the global table).
pub fn clear() {
    keep_reset();
    crate::lanaccess::table().clear();
    unsafe {
        NRULES = 0;
        ART_LEN = 0;
        *core::ptr::addr_of_mut!(OWNER_ROT) = [None; 2];
        *core::ptr::addr_of_mut!(HOOK_REC) = None;
        crate::alerthook::set(None);
        RESET_REQ = false;
        *core::ptr::addr_of_mut!(ANCHOR_NOTE) = None;
        KEY_NOT_USED = false;
        NLABELS = 0; #[cfg(feature = "kr3")] crate::condsign::journal_reset(); #[cfg(feature = "htprt")] crate::htppaired::journal_reset(); #[cfg(feature = "htprt")] crate::htpkeys::journal_reset(); #[cfg(feature = "graphsrv")] crate::graphlabel::journal_reset();
    }
}

// ---- [P-ownerjournal] ----

pub(crate) struct MemDisk {
    s: [[u8; 512]; 8],
    writes: u32,
    /// refuse writes once `writes` reaches this (power-cut simulation)
    fail_at: u32,
}
impl MemDisk {
    pub(crate) fn new() -> MemDisk {
        MemDisk { s: [[0u8; 512]; 8], writes: 0, fail_at: u32::MAX }
    }
}
impl BlockDev for MemDisk {
    fn block_count(&self) -> u64 {
        8
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        *buf = *self.s.get(lba as usize).ok_or(BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if self.writes >= self.fail_at {
            return Err(BlockErr::Io);
        }
        *self.s.get_mut(lba as usize).ok_or(BlockErr::OutOfRange)? = *buf;
        self.writes += 1;
        Ok(())
    }
}

pub fn rec(kind: Kind, op: u8, target: &[u8], value: u8, reason: &[u8]) -> Record {
    let mut r = R0;
    r.kind = kind as u8;
    r.op = op;
    r.flags = FLAG_CONFIRMED;
    r.tlen = target.len().min(TARGET_MAX) as u8;
    r.target[..r.tlen as usize].copy_from_slice(&target[..r.tlen as usize]);
    r.value = value;
    r.rlen = reason.len().min(REASON_MAX) as u8;
    r.reason[..r.rlen as usize].copy_from_slice(&reason[..r.rlen as usize]);
    r
}

/// `[P-journal-sweep]` (release plan A9): a deterministic corruption sweep over the REAL replay — the owner journal
/// is the device's on-disk rule state, read back at every boot from a medium an attacker with the card can edit. 3000
/// mutated copies of a 5-record journal (random bytes, zeroed / swapped / duplicated sectors, both halves): replay
/// never panics, never yields more records than were written, and whenever it reports the full chain undamaged the
/// rule state is exactly the original (the chained MAC admits no edit).
#[cfg_attr(feature = "cm5", allow(dead_code))]
pub fn sweep_selftest() -> bool {
    let srk = [0x5au8; 32];
    let mut d = MemDisk::new();
    clear();
    let mut j = Journal::new(0, 8, &srk);
    let mut built = true;
    for (i, t) in [&b"a.example"[..], b"b.example", b"c.example", b"d.example", b"e.example"].iter().enumerate() {
        let k = if i % 2 == 0 { Kind::ShieldBlock } else { Kind::ShieldAllow };
        built &= j.append(&mut d, rec(k, OP_SET, t, 1, b"sweep")).is_ok();
    }
    built &= rule_count() == 5;
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (mut iters, mut bad, mut full, mut refused) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..3000 {
        let mut t = MemDisk { s: d.s, writes: 0, fail_at: u32::MAX };
        let edits = 1 + (rnd() % 4) as usize;
        for _ in 0..edits {
            let sec = (rnd() % 8) as usize;
            match rnd() % 5 {
                0 => t.s[sec] = [0; 512],
                1 => {
                    let other = (rnd() % 8) as usize;
                    t.s[sec] = t.s[other];
                }
                2 => {
                    let off = (rnd() % 512) as usize;
                    t.s[sec][off] = rnd() as u8;
                }
                3 => {
                    let off = (rnd() % 508) as usize;
                    t.s[sec][off..off + 4].copy_from_slice(&(rnd() as u32).to_le_bytes());
                }
                _ => {
                    let off = (rnd() % 512) as usize;
                    t.s[sec][off] ^= 1 << (rnd() % 8);
                }
            }
        }
        clear();
        let r = Journal::new(0, 8, &srk).replay(&t);
        iters += 1;
        if r.records > 5 || rule_count() > 5 {
            bad += 1;
        }
        if r.records == 5 && !r.damaged {
            full += 1;
            // the chain verified end to end: the state must be exactly the original one
            let same = rule_count() == 5 && shield_blocked(b"a.example") && shield_allowed(b"b.example") && shield_blocked(b"c.example")
                && shield_allowed(b"d.example") && shield_blocked(b"e.example");
            if !same {
                bad += 1;
            }
        } else {
            refused += 1;
        }
    }
    clear();
    let pass = built && iters == 3000 && bad == 0 && refused > 0;
    arch_aarch64::_print(format_args!(
        " [P-journal-sweep] {} — owner-journal replay under {} random corruptions (bytes, zeroed / swapped / duplicated sectors, both halves): no panic, never more records than written, a fully verified chain always equals the original state; violations={} (full chains {} / refused or truncated {})\n",
        if pass { "PASS" } else { "FAIL" }, iters, bad, full, refused
    ));
    pass
}

pub fn selftest() -> bool {
    use crate::devpolicy::{self, Pol};
    let srk = [0x42u8; 32];
    // 8 sectors = two halves of 4 sectors = 8 records each (1 header + 7)
    let mut d = MemDisk::new();
    let mut j = Journal::new(0, 8, &srk);
    let kid = [0x02u8, 0, 0, 0, 0, 0x71];
    let tv = [0x02u8, 0, 0, 0, 0, 0x72];
    // 1. append + apply (the first write also lays down the epoch-1 header)
    let a1 = j.append(&mut d, rec(Kind::DevicePolicy, OP_SET, &kid, Pol::Quarantine as u8, b"kids tablet at night")).is_ok();
    let a2 = j.append(&mut d, rec(Kind::ShieldAllow, OP_SET, b"school.example", 1, b"wrongly blocked")).is_ok();
    let a3 = j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"games.example", 1, b"homework")).is_ok();
    let appended = a1 && a2 && a3 && rule_count() == 3 && j.epoch() == 1;
    // 2. replay into a fresh table reproduces the state (deterministic reconcile)
    clear();
    let mut j2 = Journal::new(0, 8, &srk);
    let r = j2.replay(&d);
    let replayed = r.records == 3 && !r.damaged && rule_count() == 3 && device_policy(&kid) == Some(Pol::Quarantine as u8)
        && shield_allowed(b"www.school.example") && !shield_allowed(b"notschool.example") && shield_blocked(b"games.example");
    // 3. removal is a record too; replay agrees
    let rm = j2.append(&mut d, rec(Kind::ShieldBlock, OP_REMOVE, b"games.example", 0, b"done")).is_ok() && !shield_blocked(b"games.example");
    clear();
    let mut j3 = Journal::new(0, 8, &srk);
    let after_rm = j3.replay(&d).records == 4 && !shield_blocked(b"games.example") && rule_count() == 2;
    // 4. a different device key reads nothing; tampering stops replay at the bad record
    clear();
    let foreign = Journal::new(0, 8, &[0x43u8; 32]).replay(&d);
    let keyed = foreign.records == 0 && foreign.damaged;
    let mut t = MemDisk { s: d.s, writes: 0, fail_at: u32::MAX };
    t.s[1][100] ^= 1; // record 2 (sector 1, slot 0)
    clear();
    let tampered = Journal::new(0, 8, &srk).replay(&t);
    let tamper_ok = tampered.records == 1 && tampered.damaged;
    // a torn tail (record 4's MAC never written) recovers the verified prefix
    let mut torn = MemDisk { s: d.s, writes: 0, fail_at: u32::MAX };
    for b in torn.s[2][BODY..REC_LEN].iter_mut() {
        *b = 0;
    }
    clear();
    let tr = Journal::new(0, 8, &srk).replay(&torn);
    let torn_ok = tr.records == 3 && tr.damaged;
    // 5. precedence (ADR 0055 D2): an owner rule tightens any signed line, loosens only an unpinned one
    clear();
    let mut jp = Journal::new(0, 8, &srk);
    let mut dp = MemDisk::new();
    devpolicy::load_text(b"02:00:00:00:00:71 quarantine pin\n02:00:00:00:00:72 internet_only\n");
    let _ = jp.append(&mut dp, rec(Kind::DevicePolicy, OP_SET, &kid, Pol::Full as u8, b"try to loosen a pinned line"));
    let _ = jp.append(&mut dp, rec(Kind::DevicePolicy, OP_SET, &tv, Pol::Full as u8, b"loosen an unpinned line"));
    let pinned_holds = devpolicy::policy_of(&kid) == Pol::Quarantine;
    let unpinned_loosened = devpolicy::policy_of(&tv) == Pol::Full;
    let _ = jp.append(&mut dp, rec(Kind::DevicePolicy, OP_SET, &[0x02, 0, 0, 0, 0, 0x73], Pol::Quarantine as u8, b"tighten an unlisted device"));
    let tightened = devpolicy::policy_of(&[0x02, 0, 0, 0, 0, 0x73]) == Pol::Quarantine;
    devpolicy::load_text(b"");
    // 6. compaction (stage B): 40 changes through a 7-record half — the journal never fills while the live
    // state fits; every epoch switch keeps exactly the live rules; a fresh replay reproduces them
    clear();
    let mut jc = Journal::new(0, 8, &srk);
    let mut dc = MemDisk::new();
    let mut churn = jc.append(&mut dc, rec(Kind::ShieldBlock, OP_SET, b"keep.example", 1, b"long-lived")).is_ok()
        && jc.append(&mut dc, rec(Kind::DevicePolicy, OP_SET, &kid, Pol::LanOnly as u8, b"long-lived")).is_ok();
    for i in 0..38u8 {
        let op = if i % 2 == 0 { OP_SET } else { OP_REMOVE };
        churn &= jc.append(&mut dc, rec(Kind::ShieldAllow, op, b"churn.example", 1, b"toggle")).is_ok();
    }
    let epochs = jc.epoch();
    // the owner's exceptions for upstream private networks: "always" is carried, a removed and a temporary one are not
    let exc = |host: u8| hal::lanaccess::Exception { device: Some(kid), dst: hal::policy::Prefix { addr: hal::policy::Addr::v4([192, 168, 7, host]), len: 32 }, ports: (631, 631), expires_ms: 0 };
    let exc_rec = |op: u8, host: u8, dur: u32| {
        let mut t = [0u8; hal::lanaccess::SCOPE_LEN];
        hal::lanaccess::encode(&exc(host), dur, &mut t);
        rec(Kind::LanAccess, op, &t, if dur > 0 { 2 } else { 1 }, b"printer")
    };
    let holds = |host: u8| crate::lanaccess::table().allows(&kid, &exc(host).dst.addr, 631, 0);
    let always = {
        clear();
        let (mut d, mut j) = (MemDisk::new(), Journal::new(0, 8, &srk));
        let mut ok = [(OP_SET, 1, 0), (OP_SET, 2, 0), (OP_REMOVE, 2, 0), (OP_SET, 3, 600)].iter().all(|&(op, host, dur)| j.append(&mut d, exc_rec(op, host, dur)).is_ok());
        let _ = crate::lanaccess::table().add(hal::lanaccess::Exception { expires_ms: u64::MAX, ..exc(3) }); // as the API does
        for i in 0..20u8 {
            ok &= j.append(&mut d, rec(Kind::ShieldAllow, if i % 2 == 0 { OP_SET } else { OP_REMOVE }, b"churn.example", 1, b"toggle")).is_ok();
        }
        ok &= j.epoch() >= 3 && holds(1) && !holds(2) && holds(3);
        clear();
        ok &= !holds(1);
        ok && !Journal::new(0, 8, &srk).replay(&d).damaged && holds(1) && !holds(2) && !holds(3)
    };
    clear();
    let _ = Journal::new(0, 8, &srk).replay(&dc);
    let live = rule_count() == 2 && shield_blocked(b"keep.example") && !shield_allowed(b"churn.example") && device_policy(&kid) == Some(Pol::LanOnly as u8);
    clear();
    let mut jr = Journal::new(0, 8, &srk);
    let rr = jr.replay(&dc);
    let compacted = churn && epochs >= 5 && live && !rr.damaged && jr.epoch() == epochs && rule_count() == 2 && shield_blocked(b"keep.example")
        && device_policy(&kid) == Some(Pol::LanOnly as u8) && !shield_allowed(b"churn.example");
    // 7. power cut in the middle of a compaction: the header sector (written last) never lands -> the old
    // epoch is still what boots, with every rule it had
    let mut jx = Journal::new(0, 8, &srk);
    let _ = jx.replay(&dc);
    let mut n = 0;
    while jx.next_idx < jx.half_cap() && n < 20 {
        let _ = jx.append(&mut dc, rec(Kind::ShieldAllow, OP_SET, b"fill.example", 1, b"fill"));
        n += 1;
    }
    let e_before = jx.epoch();
    let rules_before = rule_count();
    dc.fail_at = dc.writes + 1; // the compaction writes its data sector, then the header write fails
    let cut = jx.append(&mut dc, rec(Kind::ShieldAllow, OP_SET, b"after-cut.example", 1, b"x")).is_err();
    dc.fail_at = u32::MAX;
    clear();
    let mut jy = Journal::new(0, 8, &srk);
    let ry = jy.replay(&dc);
    let power_cut = cut && jy.epoch() == e_before && rule_count() == rules_before && !shield_allowed(b"after-cut.example") && !ry.damaged;
    // 8. full: only when the live state itself no longer fits a half
    clear();
    let mut jf = Journal::new(0, 8, &srk);
    let mut df = MemDisk::new();
    let mut ok_n = 0;
    let mut full = false;
    for i in 0..12u8 {
        let mut t = *b"r0.example";
        t[1] = b'a' + i;
        match jf.append(&mut df, rec(Kind::ShieldAllow, OP_SET, &t, 1, b"x")) {
            Ok(_) => ok_n += 1,
            Err(JErr::Full) => {
                full = true;
                break;
            }
            Err(_) => break,
        }
    }
    let full_ok = full && ok_n >= 6 && rule_count() == ok_n;
    clear();
    // ADR 0055 D7/D8: revoke-all is one sealed record; a replay (reboot) keeps the device rule-free
    let revoke_all = {
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let _ = j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"games.example", 1, b"homework"));
        let _ = j.append(&mut d, rec(Kind::ShieldAllow, OP_SET, b"school.example", 1, b"school"));
        let cleared = j.append(&mut d, rec(Kind::DevicePolicy, OP_CLEAR, b"*", 0, b"start over")).is_ok() && rule_count() == 0;
        clear();
        let mut j2 = Journal::new(0, 8, &srk);
        let r = j2.replay(&d);
        let stays = r.records == 3 && !r.damaged && rule_count() == 0 && !shield_blocked(b"games.example");
        let after = j2.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1, b"again")).is_ok() && rule_count() == 1;
        clear();
        cleared && stays && after
    };
    // factory reset: the record replays as a request (and is never a rule); wipe zeroes the region, a replay of the
    // wiped journal is empty (no request, no rule, nothing damaged) and the next append starts a fresh epoch 1
    let factory = {
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let _ = j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"games.example", 1, b"homework"));
        let asked = j.append(&mut d, rec(Kind::FactoryReset, OP_SET, b"erase", 0, b"selling the box")).is_ok() && factory_reset_requested() && rule_count() == 1;
        clear();
        let mut j2 = Journal::new(0, 8, &srk);
        let r = j2.replay(&d);
        let replays = r.records == 2 && factory_reset_requested() && rule_count() == 1;
        let wiped = j2.wipe(&mut d).is_ok_and(|n| n == 8) && d.s.iter().all(|x| x.iter().all(|b| *b == 0)) && !factory_reset_requested() && rule_count() == 0;
        let mut j3 = Journal::new(0, 8, &srk);
        let r3 = j3.replay(&d);
        let empty = r3.records == 0 && !r3.damaged && !factory_reset_requested() && j3.epoch() == 0;
        let fresh = j3.append(&mut d, rec(Kind::ShieldAllow, OP_SET, b"school.example", 1, b"new owner")).is_ok() && j3.epoch() == 1 && rule_count() == 1;
        clear();
        asked && replays && wiped && empty && fresh
    };
    // G47 device labels: set, rename (latest wins), replay, remove; bad grammar never applies
    let labels = {
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let m = [2u8, 0, 0, 0, 0, 0x47];
        let mut t = [0u8; 6 + LABEL_MAX];
        t[..6].copy_from_slice(&m);
        t[6..17].copy_from_slice(b"Mia's iPad ");
        let bad = rec(Kind::DeviceLabel, OP_SET, &t[..17], 0, b"bad: trailing space");
        let _ = j.append(&mut d, bad);
        let mut ob = [0u8; LABEL_MAX];
        let refused = owner_label(&m, &mut ob) == 0;
        t[6..16].copy_from_slice(b"Mia's iPad");
        let _ = j.append(&mut d, rec(Kind::DeviceLabel, OP_SET, &t[..16], 0, b"rename"));
        t[6..18].copy_from_slice(b"Kitchen (TV)");
        let _ = j.append(&mut d, rec(Kind::DeviceLabel, OP_SET, &t[..18], 0, b"rename again"));
        let latest = owner_label(&m, &mut ob) == 12 && &ob[..12] == b"Kitchen (TV)" && rule_count() == 0;
        clear();
        let mut j2 = Journal::new(0, 8, &srk);
        let _ = j2.replay(&d);
        let replayed = owner_label(&m, &mut ob) == 12 && &ob[..12] == b"Kitchen (TV)";
        let _ = j2.append(&mut d, rec(Kind::DeviceLabel, OP_REMOVE, &m, 0, b"back to signed"));
        let removed = owner_label(&m, &mut ob) == 0;
        clear();
        refused && latest && replayed && removed && label_ok(b"a") && !label_ok(b"x\"y") && !label_ok(&[b'a'; 32])
    };
    let pass = labels && factory && revoke_all && appended && replayed && rm && after_rm && keyed && tamper_ok && torn_ok && pinned_holds && unpinned_loosened && tightened && compacted && always && power_cut && full_ok;
    arch_aarch64::_print(format_args!(
        " [P-ownerjournal] {} — ADR 0055 owner policy journal (stage A + B compaction): append + apply={} replay reproduces the rules (deterministic reconcile)={} removal is a record={} another device key reads nothing={} tampering stops replay at the bad record={} torn tail -> verified prefix={} | precedence: a pinned signed line holds={} an unpinned one is loosened={} an owner rule tightens={} | compaction: 40 changes through a 7-record half, {} epochs, live rules kept, replay identical={} an exception for \"always\" is kept, a removed and a temporary one are not={} power cut mid-compaction -> the old epoch boots intact={} full only when the live state no longer fits ({} rules)={} | revoke-all record survives a replay (no owner rule after reboot, new rules accepted again)={} | factory reset: request replays, wipe zeroes the region, the wiped journal is empty and starts a fresh epoch={} | G47 device labels: grammar enforced, latest rename wins, replayed, removable, never a rule={}\n",
        if pass { "PASS" } else { "FAIL" }, appended, replayed, rm && after_rm, keyed, tamper_ok, torn_ok, pinned_holds, unpinned_loosened, tightened, epochs, compacted, always, power_cut, ok_n, full_ok, revoke_all, factory, labels
    ));
    pass
}

/// The journal rows of `[P-newdev]` (finding D-01), on the 8-sector journal of [P-ownerjournal]: [a reboot replays the
/// approvals and the setting, a power cut between the approvals and the setting replays the approvals alone (every
/// device as before) and a torn setting record is reported as damage, revoke-all removes the approvals and the setting
/// in one record (and a replay agrees), the setting survives compaction, the room check is exact].
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
pub(crate) fn newdev_rows() -> [bool; 5] {
    use crate::devpolicy::{self, Basis, Pol};
    let srk = [0x44u8; 32];
    let (a, b, n) = ([0x02u8, 0, 0, 0, 0, 0xa1], [0x02u8, 0, 0, 0, 0, 0xa2], [0x02u8, 0, 0, 0, 0, 0xa9]);
    clear();
    devpolicy::load_text(b"");
    let mut d = MemDisk::new();
    let mut j = Journal::new(0, 8, &srk);
    let mut wrote = j.append(&mut d, rec(Kind::DevicePolicy, OP_SET, &a, Pol::Full as u8, b"approved")).is_ok()
        && j.append(&mut d, rec(Kind::DevicePolicy, OP_SET, &b, Pol::Full as u8, b"approved")).is_ok();
    let before_setting = d.s; // the power cut: the approvals are on the disk, the setting is not
    wrote &= j.append(&mut d, rec(Kind::NewDevices, OP_SET, NEW_DEVICES_TARGET, Pol::Quarantine as u8, b"new devices wait")).is_ok();
    let room = j.room_for(3) && !j.room_for(4); // 8 records a half: header + 3 rules + 3 more + the spare one
    let on = |want: Option<Pol>| {
        new_devices() == want.map(|p| p as u8)
            && devpolicy::policy_basis(&n) == want.map_or((Pol::Full, Basis::Default), |p| (p, Basis::NewDevice))
            && devpolicy::policy_basis(&a) == (Pol::Full, Basis::OwnerRule)
            && devpolicy::policy_basis(&b) == (Pol::Full, Basis::OwnerRule)
    };
    wrote &= on(Some(Pol::Quarantine));
    clear();
    let r = Journal::new(0, 8, &srk).replay(&d);
    let reboot = wrote && r.records == 3 && !r.damaged && on(Some(Pol::Quarantine));
    clear();
    let cut = MemDisk { s: before_setting, writes: 0, fail_at: u32::MAX };
    let rc = Journal::new(0, 8, &srk).replay(&cut);
    let mut power_cut = rc.records == 2 && !rc.damaged && on(None);
    let mut torn = MemDisk { s: d.s, writes: 0, fail_at: u32::MAX };
    for x in torn.s[1][REC_LEN + BODY..].iter_mut() {
        *x = 0; // the setting's record (the 4th of the half: sector 1, second slot): its MAC never landed
    }
    clear();
    let rt = Journal::new(0, 8, &srk).replay(&torn);
    power_cut &= rt.records == 2 && rt.damaged && on(None);
    // revoke-all: one record takes the approvals and the setting together
    clear();
    let mut j2 = Journal::new(0, 8, &srk);
    let _ = j2.replay(&d);
    let mut revoke = on(Some(Pol::Quarantine)) && j2.append(&mut d, rec(Kind::DevicePolicy, OP_CLEAR, b"*", 0, b"start over")).is_ok()
        && rule_count() == 0 && new_devices().is_none() && devpolicy::policy_of(&n) == Pol::Full && devpolicy::policy_of(&a) == Pol::Full;
    clear();
    let r2 = Journal::new(0, 8, &srk).replay(&d);
    revoke &= r2.records == 4 && !r2.damaged && rule_count() == 0 && new_devices().is_none();
    // compaction: the setting is an ordinary rule and is carried
    clear();
    let mut dc = MemDisk::new();
    let mut jc = Journal::new(0, 8, &srk);
    let mut carried = jc.append(&mut dc, rec(Kind::DevicePolicy, OP_SET, &a, Pol::Full as u8, b"approved")).is_ok()
        && jc.append(&mut dc, rec(Kind::NewDevices, OP_SET, NEW_DEVICES_TARGET, Pol::InternetOnly as u8, b"guests")).is_ok();
    for i in 0..20u8 {
        carried &= jc.append(&mut dc, rec(Kind::ShieldAllow, if i % 2 == 0 { OP_SET } else { OP_REMOVE }, b"churn.example", 1, b"toggle")).is_ok();
    }
    carried &= jc.epoch() >= 3 && new_devices() == Some(Pol::InternetOnly as u8);
    clear();
    let r3 = Journal::new(0, 8, &srk).replay(&dc);
    carried &= !r3.damaged && new_devices() == Some(Pol::InternetOnly as u8) && devpolicy::policy_basis(&n) == (Pol::InternetOnly, Basis::NewDevice) && device_policy(&a) == Some(0);
    clear();
    [reboot, power_cut, revoke, carried, room]
}

// ---- [P-rpmb] journal side (decision record D-RPMB) -------------------------------------------------------------

/// The anchor scenarios on the same 8-sector journal as [P-ownerjournal], each over a fresh RPMB model:
/// (rollback detected + owner rules not applied + appends refused, factory reset continues above the anchor and an
/// older copy after it is a rollback, a power cut between the journal write and the anchor write is accepted and
/// caught up, compactions stay anchored and a pre-compaction copy is a rollback, no key = inactive and unchanged).
pub fn anchor_selftest() -> (bool, bool, bool, bool, bool) {
    use crate::rpmb::{unit_key, RpmbAnchor, SimRpmb};
    let srk = [0x42u8; 32];
    let blk = |d: &[u8]| rec(Kind::ShieldBlock, OP_SET, d, 1, b"rpmb test");
    let unblk = |d: &[u8]| rec(Kind::ShieldBlock, OP_REMOVE, d, 0, b"rpmb test");
    let mut n = 0u8;
    let mut fresh = move || {
        n = n.wrapping_add(1);
        [n; 16]
    };
    // 1 + 2: rollback of an owner's revoke, then the factory reset
    let (rb_ok, reset_ok) = {
        let mut sim: SimRpmb<2> = SimRpmb::new();
        sim.sim_program(unit_key(&srk));
        let mut a = RpmbAnchor::new(&mut sim, unit_key(&srk), &mut fresh);
        unsafe { set_anchor(Some(&mut a)) };
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let _ = j.replay(&d);
        let first = true;
        let w = j.append(&mut d, blk(b"games.example")).is_ok() && j.append(&mut d, blk(b"chat.example")).is_ok();
        let before_revoke = d.s;
        let revoke = j.append(&mut d, unblk(b"games.example")).is_ok();
        let mut j2 = Journal::new(0, 8, &srk);
        let r2 = j2.replay(&d);
        let normal = !r2.rollback && r2.anchor == 1 && !shield_blocked(b"games.example") && shield_blocked(b"chat.example");
        d.s = before_revoke; // an attacker restores the older, validly MAC'd copy
        let mut j3 = Journal::new(0, 8, &srk);
        let r3 = j3.replay(&d);
        let rb = r3.rollback && rule_count() == 0 && !shield_blocked(b"games.example") && j3.append(&mut d, blk(b"x.example")) == Err(JErr::RolledBack);
        // the recovery: the owner's factory-reset request is still accepted, and survives the next boot's rollback check
        let asked = j3.append(&mut d, rec(Kind::FactoryReset, OP_SET, b"erase", 0, b"recover")).is_ok();
        let mut j3b = Journal::new(0, 8, &srk);
        let r3b = j3b.replay(&d);
        let rb = rb && asked && r3b.rollback && factory_reset_requested() && rule_count() == 0;
        let mut j3 = j3b;
        // factory reset with the owner token: anchored first, then the wipe; the next epoch is above everything
        let wiped = j3.wipe(&mut d).is_ok();
        let fresh_ok = j3.append(&mut d, blk(b"new.example")).is_ok() && j3.epoch() > 1;
        let after_reset = d.s;
        let mut j4 = Journal::new(0, 8, &srk);
        let r4 = j4.replay(&d);
        let clean = !r4.rollback && shield_blocked(b"new.example");
        d.s = before_revoke; // the pre-reset copy again
        let r5 = Journal::new(0, 8, &srk).replay(&d);
        let old_after_reset = r5.rollback && rule_count() == 0;
        d.s = after_reset;
        let _ = Journal::new(0, 8, &srk).replay(&d);
        unsafe { set_anchor(None) };
        (first && w && revoke && normal && rb, wiped && fresh_ok && clean && old_after_reset)
    };
    // 3: power cut between the journal write and the anchor write -> journal one ahead -> accepted, caught up
    let ahead_ok = {
        let mut sim: SimRpmb<2> = SimRpmb::new();
        sim.sim_program(unit_key(&srk));
        let mut a = RpmbAnchor::new(&mut sim, unit_key(&srk), &mut fresh);
        unsafe { set_anchor(Some(&mut a)) };
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let _ = j.replay(&d);
        let w = j.append(&mut d, blk(b"a.example")).is_ok();
        unsafe { set_anchor(None) };
        let w2 = j.append(&mut d, blk(b"b.example")).is_ok(); // the anchor write "lost"
        unsafe { set_anchor(Some(&mut a)) };
        let r = Journal::new(0, 8, &srk).replay(&d);
        let r2 = Journal::new(0, 8, &srk).replay(&d);
        unsafe { set_anchor(None) };
        w && w2 && !r.rollback && r.anchor == 2 && shield_blocked(b"b.example") && !r2.rollback && r2.anchor == 1
    };
    // 4: compactions (7 records per half) stay anchored; a copy from before a compaction is a rollback
    let compact_ok = {
        let mut sim: SimRpmb<2> = SimRpmb::new();
        sim.sim_program(unit_key(&srk));
        let mut a = RpmbAnchor::new(&mut sim, unit_key(&srk), &mut fresh);
        unsafe { set_anchor(Some(&mut a)) };
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let _ = j.replay(&d);
        let mut ok = true;
        let mut snap = d.s;
        for i in 0..24u8 {
            let name = [b'h', b'0' + i % 10, b'.', b'e', b'x'];
            ok &= j.append(&mut d, if i % 2 == 0 { blk(&name) } else { unblk(&name) }).is_ok();
            if i == 5 {
                snap = d.s;
            }
        }
        let epochs = j.epoch();
        let r = Journal::new(0, 8, &srk).replay(&d);
        d.s = snap;
        let r_old = Journal::new(0, 8, &srk).replay(&d);
        unsafe { set_anchor(None) };
        ok && epochs > 2 && !r.rollback && r.anchor == 1 && r_old.rollback
    };
    // 5: an unprogrammed unit: RPMB inactive, the journal behaves exactly as before (never a false rollback)
    let inactive_ok = {
        let mut sim: SimRpmb<2> = SimRpmb::new();
        let mut a = RpmbAnchor::new(&mut sim, unit_key(&srk), &mut fresh);
        unsafe { set_anchor(Some(&mut a)) };
        let mut d = MemDisk::new();
        let mut j = Journal::new(0, 8, &srk);
        let r0 = j.replay(&d);
        let w = j.append(&mut d, blk(b"a.example")).is_ok();
        let snap = d.s;
        let w2 = j.append(&mut d, unblk(b"a.example")).is_ok();
        d.s = snap;
        let r = Journal::new(0, 8, &srk).replay(&d);
        unsafe { set_anchor(None) };
        r0.anchor == 0 && w && w2 && !r.rollback && r.anchor == 0 && shield_blocked(b"a.example") && a.writes == 0
    };
    clear();
    (rb_ok, reset_ok, ahead_ok, compact_ok, inactive_ok)
}

// ---- KR-3 (4), bench `kr3`: the Conductor records (pairings + owner policy) survive compaction ----
#[cfg(feature = "kr3")]
impl Journal {
    /// Write the live Conductor state into the checkpoint being built (`compact`); the caller checked the room.
    fn carry_conductor(&self, recs: &mut [[u8; REC_LEN]], n: &mut usize, prev: &mut [u8; 32], seq: &mut u64, e2: u32) {
        crate::condsign::journal_records(&mut |mut r: Record| {
            r.seq = *seq;
            let (b, m) = self.seal(prev, &r, e2);
            if let Some(slot) = recs.get_mut(*n) {
                *slot = b;
                *prev = m;
                *seq += 1;
                *n += 1;
            }
        });
    }
}

// ---- HTP v2 paired user devices, bench `htpwire` (htppaired.rs): carried through compaction ----
#[cfg(feature = "htprt")]
impl Journal {
    fn kr3_count() -> usize {
        #[cfg(feature = "kr3")]
        return crate::condsign::journal_count();
        #[cfg(not(feature = "kr3"))]
        0
    }
    /// Write the paired devices into the checkpoint being built (`compact`); the caller checked the room.
    fn carry_paired(&self, recs: &mut [[u8; REC_LEN]], n: &mut usize, prev: &mut [u8; 32], seq: &mut u64, e2: u32) {
        let mut each = |mut r: Record| {
            r.seq = *seq;
            let (b, m) = self.seal(prev, &r, e2);
            if let Some(slot) = recs.get_mut(*n) {
                *slot = b;
                *prev = m;
                *seq += 1;
                *n += 1;
            }
        };
        crate::htppaired::journal_records(&mut each);
        crate::htpkeys::journal_records(&mut each); // the node's static keys (htpkeys.rs) too
    }
}

/// [P-htp-node] row (10): the paired user devices in the journal. Pair a P-256 phone and an Ed25519 laptop;
/// rename the phone (latest wins); replay into an empty table gives both back by handle; revoke the phone, and the
/// replay agrees; enough records to force compaction carry the laptop into the new epoch; a record whose key is not
/// a key of its suite (an Ed25519 key with a non-zero pad byte, an off-curve P-256 point) is skipped while replay
/// goes on; the 17th device is refused. Returns (pass, epoch after compaction).
#[cfg(feature = "htpwire")]
pub fn paired_selftest() -> (bool, u32) {
    use crate::htppaired as hp;
    use crate::securechannel::{test_vectors, DeviceId, TestP256Device};
    let srk = [0x5au8; 32];
    hp::journal_reset();
    let phone = TestP256Device::new(b"HTP2-paired-phone").id();
    let laptop = DeviceId::ed25519(&*test_vectors().dev.pk);
    let (ph, lh) = (phone.handle(), laptop.handle());
    let mut d = MemDisk::new();
    let mut j = Journal::new(0, 8, &srk);
    let put = |j: &mut Journal, d: &mut MemDisk, r: Option<Record>| r.is_some_and(|r| j.append(d, r).is_ok());
    let paired = put(&mut j, &mut d, hp::set_record(&phone, "Ana phone")) && put(&mut j, &mut d, hp::set_record(&laptop, "laptop"))
        && hp::known(&ph) && hp::known(&lh) && hp::journal_count() == 2;
    let renamed = put(&mut j, &mut d, hp::set_record(&phone, "Ana's phone")) && hp::journal_count() == 2
        && hp::get(&ph).is_some_and(|p| p.name() == "Ana's phone");
    // malformed: an Ed25519 key with a non-zero pad byte, and a P-256 "key" that is not a curve point
    let mut bad1 = hp::target(&laptop);
    bad1[33] = 1;
    let mut bad2 = [0u8; hp::TARGET_LEN];
    bad2[0] = 2;
    bad2[1] = 0x02;
    bad2[2..].fill(0xff);
    let skipped = put(&mut j, &mut d, Some(rec(Kind::HtpDevice, OP_SET, &bad1, 0, b"x"))) && put(&mut j, &mut d, Some(rec(Kind::HtpDevice, OP_SET, &bad2, 0, b"y")))
        && hp::journal_count() == 2;
    hp::journal_reset();
    let r = Journal::new(0, 8, &srk).replay(&d);
    let replayed = r.records == 5 && !r.damaged && hp::known(&ph) && hp::known(&lh)
        && hp::get(&ph).is_some_and(|p| p.id == phone && p.name() == "Ana's phone") && hp::get(&lh).is_some_and(|p| p.id == laptop);
    // revoke (appended through a journal that replayed the disk, as after a boot)
    let mut j2 = Journal::new(0, 8, &srk);
    let _ = j2.replay(&d);
    let revoked = put(&mut j2, &mut d, Some(hp::remove_record(&phone))) && !hp::known(&ph) && hp::known(&lh);
    // a half holds 7 records: these force a compaction, which must carry the laptop
    let e0 = j2.epoch();
    let mut more = true;
    for _ in 0..4 {
        more &= put(&mut j2, &mut d, hp::set_record(&laptop, "laptop"));
    }
    let e1 = j2.epoch();
    hp::journal_reset();
    let r2 = Journal::new(0, 8, &srk).replay(&d);
    let compacted = more && e1 > e0 && !r2.damaged && hp::known(&lh) && !hp::known(&ph) && hp::journal_count() == 1;
    // capacity: 16 devices, the 17th refused (RAM only: the journal is not needed for the bound)
    hp::journal_reset();
    let mut filled = 0;
    let mut refused = false;
    for k in 0..17u8 {
        let mut pk = [0u8; 32];
        pk[0] = k; // suite 1 checks the length only: any 32 bytes are a key here
        let r = rec(Kind::HtpDevice, OP_SET, &hp::target(&DeviceId::ed25519(&pk)), 0, b"n");
        match apply(&r) {
            Ok(()) if hp::journal_count() == filled + 1 => filled += 1,
            Err(JErr::TooManyRules) => refused = true,
            _ => {}
        }
    }
    let bounded = filled == hp::MAX && refused;
    hp::journal_reset();
    (paired && renamed && skipped && replayed && revoked && compacted && bounded, e1)
}

/// [P-htp-node] row (11): the node's static keys in the journal (htpkeys.rs, operator 2026-12-21 option B). No record: new
/// keys are made and kept; a replay (the reboot) gives the same public keys; under another SRK the record does not
/// open, nor with one ciphertext bit changed; a failing entropy source gives no keys and writes nothing; a rotation
/// gives new keys that the replay keeps; compaction carries them; a factory wipe leaves none and the next start makes
/// new ones. Returns (pass, the epoch after compaction).
#[cfg(feature = "htpwire")]
pub fn node_keys_selftest() -> (bool, u32) {
    use crate::htpkeys as hk;
    use crate::securechannel::entropy::{EntropyError, EntropySource};
    struct Counter(u64);
    impl EntropySource for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
            for c in out.chunks_mut(32) {
                self.0 += 1;
                let h = boot_abi::sha256::digest(&self.0.to_le_bytes());
                c.copy_from_slice(&h[..c.len()]);
            }
            Ok(())
        }
        fn health_check(&mut self) -> Result<(), EntropyError> {
            Ok(())
        }
    }
    struct Dead;
    impl EntropySource for Dead {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
        fn health_check(&mut self) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
    }
    let srk = [0x6bu8; 32];
    let mut ent = Counter(0);
    hk::journal_reset();
    let mut d = MemDisk::new();
    let mut j = Journal::new(0, 8, &srk);
    let pk = |k: &crate::securechannel::ResponderStatic| k.public().x_pk();
    // a dead entropy source: no keys, nothing written
    let dead = hk::load_or_create(&srk, &mut Dead, &mut |r| j.append(&mut d, r).is_ok()).is_none() && hk::journal_count() == 0;
    // first start: made and kept
    let a = hk::load_or_create(&srk, &mut ent, &mut |r| j.append(&mut d, r).is_ok());
    let made = a.is_some() && hk::journal_count() == 1;
    let pa = a.as_ref().map(pk);
    // the reboot: the same keys, and none made
    hk::journal_reset();
    let mut j = Journal::new(0, 8, &srk);
    let r = j.replay(&d);
    let mut wrote = false;
    let again = hk::load_or_create(&srk, &mut ent, &mut |_| { wrote = true; false });
    let kept = !r.damaged && again.as_ref().map(pk) == pa && pa.is_some() && !wrote
        && again.as_ref().is_some_and(|k| a.as_ref().is_some_and(|a0| k.public().k_ek_bytes() == a0.public().k_ek_bytes()));
    // another SRK cannot open it; nor a changed ciphertext bit
    let other_srk = hk::load(&[0x6cu8; 32]).is_none();
    let mut tampered = false;
    hk::journal_records(&mut |mut x: Record| {
        x.reason[5] ^= 1;
        let _ = apply(&x);
        tampered = hk::load(&srk).is_none();
    });
    // rotation: new keys, which the replay keeps
    hk::journal_reset();
    let _ = Journal::new(0, 8, &srk).replay(&d);
    let b = hk::create(&srk, &mut ent).and_then(|(rec_b, k)| j.append(&mut d, rec_b).is_ok().then_some(k));
    let pb = b.as_ref().map(pk);
    hk::journal_reset();
    let mut j = Journal::new(0, 8, &srk);
    let _ = j.replay(&d);
    let rotated = pb.is_some() && pb != pa && hk::load(&srk).as_ref().map(pk) == pb;
    // compaction carries the latest keys (a half holds 7 records)
    let e0 = j.epoch();
    for _ in 0..6 {
        let _ = j.append(&mut d, rec(Kind::ShieldAllow, OP_SET, b"keys.example", 1, b"fill"));
    }
    let e1 = j.epoch();
    hk::journal_reset();
    let _ = Journal::new(0, 8, &srk).replay(&d);
    let carried = e1 > e0 && hk::load(&srk).as_ref().map(pk) == pb;
    // factory wipe: no keys; the next start makes new ones
    let mut j = Journal::new(0, 8, &srk);
    let _ = j.replay(&d);
    let wiped = j.wipe(&mut d).is_ok();
    hk::journal_reset();
    clear();
    let mut j = Journal::new(0, 8, &srk);
    let _ = j.replay(&d);
    let none = hk::load(&srk).is_none();
    let c = hk::load_or_create(&srk, &mut ent, &mut |r| j.append(&mut d, r).is_ok());
    let fresh = wiped && none && c.as_ref().map(pk).is_some_and(|x| Some(x) != pa && Some(x) != pb);
    hk::journal_reset();
    clear();
    (dead && made && kept && other_srk && tampered && rotated && carried && fresh, e1)
}

// ---- the owner's answers about detections, feature `graphsrv` (graphlabel.rs): carried through compaction ----
#[cfg(feature = "graphsrv")]
impl Journal {
    /// Write the newest of the owner's answers into the checkpoint being built (`compact`): as many as fit beside
    /// `nl` device labels and the record that caused the compaction. They never make the journal full: a rule
    /// always comes before an answer.
    fn carry_graph(&self, recs: &mut [[u8; REC_LEN]], n: &mut usize, prev: &mut [u8; 32], seq: &mut u64, e2: u32, nl: usize) {
        let room = recs.len().min(self.half_cap() as usize).saturating_sub(*n + nl + 1);
        let have = crate::graphlabel::journal_count();
        crate::graphlabel::journal_records(have.saturating_sub(room), &mut |mut r| {
            r.seq = *seq;
            let (b, m) = self.seal(prev, &r, e2);
            if let Some(slot) = recs.get_mut(*n) {
                *slot = b;
                *prev = m;
                *seq += 1;
                *n += 1;
            }
        });
    }
}

/// `[P-graphkeep]`, the journal's part: 70 answers leave the newest 64, an answer given again counts once and is the
/// newest, a replay gives the same table back, damaged records are skipped, a compaction in a small half keeps the
/// newest that fit and every rule. Returns (each check, the epoch after the compaction).
#[cfg(all(feature = "graphsrv", not(feature = "cm5")))]
pub fn graph_selftest() -> ([bool; 4], u32) {
    use crate::graphlabel as gl;
    use neuro_core::labeltab as lt;
    let srk = [0x33u8; 32];
    let label = |i: u64, verdict: u8| lt::Rec { target: 3 << 48 | i, ts: 100 + i as u32, tkind: lt::T_DETECTION, what: lt::W_LABEL, verdict, reason: lt::R_OTHER };
    gl::journal_reset();
    // RAM only: the table's own rules
    for i in 1..=70 {
        let _ = apply(&gl::journal_record(&label(i, lt::V_RIGHT)));
    }
    let _ = apply(&gl::journal_record(&label(20, lt::V_WRONG)));
    let bounded = gl::journal_count() == gl::KEEP && gl::kept(&label(6, 0)).is_none() && gl::kept(&label(7, 0)).is_some()
        && gl::kept(&label(20, 0)).is_some_and(|r| r.verdict == lt::V_WRONG);
    // the disk: a half holds 7 records
    gl::journal_reset();
    let mut d = MemDisk::new();
    let mut j = Journal::new(0, 8, &srk);
    let mut wrote = j.append(&mut d, rec(Kind::ShieldAllow, OP_SET, b"kept.example", 1, b"rule")).is_ok();
    for i in 1..=3 {
        wrote &= j.append(&mut d, gl::journal_record(&label(i, lt::V_RIGHT))).is_ok();
    }
    gl::journal_reset();
    let r = Journal::new(0, 8, &srk).replay(&d);
    let replayed = wrote && !r.damaged && gl::journal_count() == 3 && gl::kept(&label(2, 0)).is_some_and(|r| r.verdict == lt::V_RIGHT && r.ts == 102);
    // values off the closed lists, no target, an id that names no boot, a short record: skipped, nothing stored
    let mut bad = [gl::journal_record(&label(9, 9)), gl::journal_record(&lt::Rec { target: 0, ..label(0, lt::V_RIGHT) }), gl::journal_record(&lt::Rec { target: 0xffff << 48 | 5, ..label(0, lt::V_RIGHT) }), gl::journal_record(&label(9, lt::V_RIGHT))];
    bad[3].tlen = 15;
    let skipped = bad.iter().all(|b| apply(b).is_ok()) && gl::journal_count() == 3;
    // more answers than a half holds: every append is taken, the rule stays, the newest answer is there after a replay
    let mut j = Journal::new(0, 8, &srk);
    let _ = j.replay(&d);
    let e0 = j.epoch();
    let mut more = true;
    for i in 10..=30 {
        more &= j.append(&mut d, gl::journal_record(&label(i, lt::V_UNSURE))).is_ok();
    }
    let e1 = j.epoch();
    let live = gl::journal_count();
    gl::journal_reset();
    let r = Journal::new(0, 8, &srk).replay(&d);
    let rule = unsafe { (&(&*core::ptr::addr_of!(RULES))[..NRULES]).iter().any(|x| x.kind == Kind::ShieldAllow as u8 && &x.target[..x.tlen as usize] == b"kept.example") };
    let carried = more && e1 > e0 && !r.damaged && rule && gl::kept(&label(30, 0)).is_some() && gl::kept(&label(1, 0)).is_none() && gl::journal_count() == live;
    gl::journal_reset();
    ([bounded, replayed, skipped, carried], e1)
}

// ---- [P-journal-keep] ----

/// `[P-journal-keep]`: records of kinds this image does not know. [they are no rules, and rules and "start over" beside
/// them work, compactions carry them unchanged and in order (with the "start over" at its place), a replay agrees, more
/// of them than fit: replay goes on, a compaction is refused and changes nothing, a factory reset is still accepted].
#[cfg(not(feature = "cm5"))]
pub fn keep_selftest() -> bool {
    const SECT: usize = 80; // two halves of 80 records
    struct Disk(&'static mut [[u8; 512]; SECT]);
    impl BlockDev for Disk {
        fn block_count(&self) -> u64 {
            SECT as u64
        }
        fn read_block(&self, lba: u64, b: &mut [u8; 512]) -> Result<(), BlockErr> {
            *b = *self.0.get(lba as usize).ok_or(BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, b: &[u8; 512]) -> Result<(), BlockErr> {
            *self.0.get_mut(lba as usize).ok_or(BlockErr::OutOfRange)? = *b;
            Ok(())
        }
    }
    static mut MEM: [[u8; 512]; SECT] = [[0; 512]; SECT];
    let srk = [0x45u8; 32];
    let other = |kind: u8, op: u8, target: &[u8], value: u8, reason: &[u8]| Record { kind, flags: 0x82, session: 0x51, ms: 7, prev: 3, ..rec(Kind::ShieldAllow, op, target, value, reason) };
    let written = [other(200, OP_SET, b"first.example", 1, b"a newer image"), other(201, OP_REMOVE, b"\x00\xff", 9, b""), other(200, OP_CLEAR, b"*", 0, b"its own clear"),
        rec(Kind::DevicePolicy, OP_CLEAR, b"*", 0, b"start over"), other(200, OP_SET, b"first.example", 2, b"again")];
    let kept = || unsafe { &(&*core::ptr::addr_of!(KEEP))[..KEEP_LEN] };
    let same = |k: &[Record]| {
        k.len() == written.len() && k.iter().zip(&written).all(|(a, b)| {
            let (mut x, mut y) = ([0u8; REC_LEN], [0u8; REC_LEN]);
            a.encode(&mut x);
            b.encode(&mut y);
            x[12..] == y[12..] // all but magic and sequence number
        })
    };
    clear();
    let (mut d, mut j) = (MemDisk::new(), Journal::new(0, 8, &srk));
    let mut ok = j.put(&mut d, written[0]).is_ok() && j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"old.example", 1, b"x")).is_ok();
    ok &= j.put(&mut d, written[1]).is_ok() && j.put(&mut d, written[2]).is_ok() && rule_count() == 1; // their clear is not ours
    ok &= j.append(&mut d, written[3]).is_ok() && rule_count() == 0 && j.put(&mut d, written[4]).is_ok();
    ok &= j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1, b"x")).is_ok();
    let apart = ok && rule_count() == 1 && !shield_allowed(b"first.example") && shield_blocked(b"new.example") && !shield_blocked(b"old.example") && same(kept())
        && j.append(&mut d, written[0]) == Err(JErr::Invalid); // this image writes none
    // the half holds 8: every append from here on compacts
    let e0 = j.epoch();
    let mut toggled = true;
    for i in 0..6u8 {
        toggled &= j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1 + i % 2, b"toggle")).is_ok();
    }
    let carried = toggled && j.epoch() >= e0 + 3 && same(kept()) && rule_count() == 1 && shield_blocked(b"new.example");
    clear();
    let r = Journal::new(0, 8, &srk).replay(&d);
    let replayed = !r.damaged && r.unknown == 4 && same(kept()) && rule_count() == 1 && shield_blocked(b"new.example") && !shield_blocked(b"old.example");
    // more of them than this image can carry: written by an image that knows them, read by this one
    clear();
    let mut b = Disk(unsafe { &mut *core::ptr::addr_of_mut!(MEM) });
    let mut j = Journal::new(0, SECT as u64, &srk);
    let mut ok = true;
    for i in 0..KEEP_N as u8 + 2 {
        ok &= j.put(&mut b, other(202, OP_SET, &[i, 1], i, b"many")).is_ok();
    }
    ok &= j.append(&mut b, rec(Kind::ShieldBlock, OP_SET, b"after.example", 1, b"behind them")).is_ok();
    clear();
    let mut j = Journal::new(0, SECT as u64, &srk);
    let r = j.replay(&b);
    ok &= !r.damaged && r.unknown == KEEP_N as u32 + 2 && shield_blocked(b"after.example"); // the replay went on
    let mut left = 0;
    ok &= j.room_for(5);
    while j.append(&mut b, rec(Kind::ShieldBlock, OP_SET, b"after.example", 1, b"fill")).is_ok() {
        left += 1;
    }
    let (e, seq) = (j.epoch(), j.next_seq);
    ok &= left == 80 - 1 - 67 && j.append(&mut b, rec(Kind::ShieldBlock, OP_SET, b"x.example", 1, b"")) == Err(JErr::Full) && !j.room_for(1);
    clear();
    let mut j = Journal::new(0, SECT as u64, &srk);
    let r = j.replay(&b);
    ok &= !r.damaged && r.unknown == KEEP_N as u32 + 2 && (j.epoch(), j.next_seq) == (e, seq) && !shield_blocked(b"x.example");
    let over = ok && j.append(&mut b, rec(Kind::FactoryReset, OP_SET, b"erase", 0, b"selling it")).is_ok() && factory_reset_requested();
    clear();
    // the stretched owner key: carried whole (its count is in the reason), after an earlier plain one
    let (mut d, mut j) = (MemDisk::new(), Journal::new(0, 8, &srk));
    let mut two = rec(Kind::OwnerKey2, OP_SET, &[0x61; TARGET_MAX], 2, &600_000u32.to_le_bytes());
    two.ms = 9;
    let mut owner = j.append(&mut d, rec(Kind::OwnerKey, OP_SET, &[0x60; TARGET_MAX], 0, b"old")).is_ok() && j.append(&mut d, two).is_ok();
    for i in 0..20u8 {
        owner &= j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1 + i % 2, b"toggle")).is_ok();
    }
    clear();
    owner &= !Journal::new(0, 8, &srk).replay(&d).damaged && j.epoch() > 2
        && owner_rotation().is_some_and(|r| r.kind == Kind::OwnerKey2 as u8 && r.value == 2 && r.target == [0x61; TARGET_MAX] && r.rlen == 4 && r.reason[..4] == 600_000u32.to_le_bytes());
    clear();
    // an older image compacted: the replaced key stands behind the one in force. It stays replaced, here and after our own
    // compaction; a key for another OWNER.TXT (a re-flash) is a new start
    let (mut d, mut j) = (MemDisk::new(), Journal::new(0, 8, &srk));
    let mut old = rec(Kind::OwnerKey, OP_SET, &[0x60; TARGET_MAX], 0, b"old");
    old.target[48..].fill(0x61);
    let mine = || owner_rotation().is_some_and(|r| r.target == [0x61; TARGET_MAX]);
    let file = owner_file_hash();
    set_owner_file_hash([0x61; 32]);
    let mut back = j.put(&mut d, two).is_ok() && j.put(&mut d, old).is_ok();
    clear();
    let mut j = Journal::new(0, 8, &srk);
    back &= !j.replay(&d).damaged && mine() && unsafe { core::mem::take(&mut *core::ptr::addr_of_mut!(KEY_NOT_USED)) };
    for i in 0..8u8 {
        back &= j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1 + i % 2, b"toggle")).is_ok();
    }
    clear();
    let mut j = Journal::new(0, 8, &srk);
    let alone = || unsafe { (*core::ptr::addr_of!(OWNER_ROT))[1].is_none() };
    back &= !j.replay(&d).damaged && mine() && alone();
    // the same with the plain one first, as a change of the key writes them: one is left, also on the card
    clear();
    let (mut d1, mut j1) = (MemDisk::new(), Journal::new(0, 8, &srk));
    back &= j1.append(&mut d1, old).is_ok() && j1.append(&mut d1, two).is_ok() && mine() && alone();
    for i in 0..8u8 {
        back &= j1.append(&mut d1, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1 + i % 2, b"toggle")).is_ok();
    }
    clear();
    let mut plain = 0;
    let mut j1 = Journal::new(0, 8, &srk);
    back &= !j1.replay(&d1).damaged && mine() && j1.epoch() > 1;
    for l in 0..8 {
        let mut s = [0u8; 512];
        back &= d1.read_block(l, &mut s).is_ok();
        plain += s.as_chunks::<REC_LEN>().0.iter().filter(|b| b[..4] == MAGIC && b[EPOCH_AT..EPOCH_AT + 4] == j1.epoch().to_le_bytes() && Record::decode(&b[..]).kind == Kind::OwnerKey as u8).count();
    }
    back &= plain == 0;
    clear();
    let mut j = Journal::new(0, 8, &srk);
    back &= !j.replay(&d).damaged && mine();
    // a plain key for another OWNER.TXT behind it (written by an older image, or before a re-flash) does not push it out,
    // and counts itself once that OWNER.TXT is the one on the device; both outlast a compaction
    back &= j.append(&mut d, rec(Kind::OwnerKey, OP_SET, &[0x62; TARGET_MAX], 0, b"another file")).is_ok() && mine();
    for i in 0..8u8 {
        back &= j.append(&mut d, rec(Kind::ShieldBlock, OP_SET, b"new.example", 1 + i % 2, b"toggle")).is_ok();
    }
    clear();
    let mut j = Journal::new(0, 8, &srk);
    back &= !j.replay(&d).damaged && mine();
    set_owner_file_hash([0x62; 32]);
    back &= owner_rotation().is_some_and(|r| r.target == [0x62; TARGET_MAX]);
    set_owner_file_hash(file);
    clear();
    let pass = apart && carried && replayed && over && owner && back;
    arch_aarch64::_print(format_args!(
        " [P-journal-keep] {} — owner journal: records of kinds this image does not know are no rules={} compactions carry them unchanged and in order={} a replay agrees={} more of them than fit ({}): the replay goes on, a compaction is refused and changes nothing, a factory reset is accepted={} the stretched owner key is carried whole={} a replaced key that an older image wrote behind it stays replaced={}\n",
        if pass { "PASS" } else { "FAIL" }, apart, carried, replayed, KEEP_N, over, owner, back));
    pass
}
