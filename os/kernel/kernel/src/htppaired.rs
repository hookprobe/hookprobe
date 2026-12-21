// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node's paired user devices (bench `htpwire`): who may open an HTP v2 session without the pairing code,
//! kept in the owner journal (ADR 0055) so a pairing survives a reboot (operator 2026-12-21: the device config,
//! names stored as typed).
//!
//! One journal record per device, kind `HtpDevice`:
//! - `OP_SET`: target = suite (1 byte) ‖ key (33 bytes: suite 1 = the 32-byte Ed25519 key and a zero byte,
//!   suite 2 = the SEC 1 compressed P-256 key), reason = the name the device gave when it enrolled (≤ 64 bytes,
//!   UTF-8). A second `OP_SET` for the same key renames it.
//! - `OP_REMOVE`: target = suite ‖ key. Revoked: its next handshake needs the code again.
//!
//! A record whose key is not a valid key of its suite is skipped (replay goes on). The table holds the handle the
//! handshake reports (`DeviceId::handle()`), worked out once when the record is applied. A journal "start over"
//! (`OP_CLEAR`, the owner rules) leaves the paired devices alone; a factory reset wipes the journal and with it
//! every pairing.

use crate::ownerjournal::{self as oj, Kind, OP_REMOVE, OP_SET};
use crate::securechannel::{DeviceId, Suite};

/// Devices one node pairs (a household's phones, tablets and computers).
pub const MAX: usize = 16;
/// suite ‖ key[33]
pub const TARGET_LEN: usize = 34;
pub const NAME_MAX: usize = htp_wire::pair::NAME_MAX;

#[derive(Clone, Copy)]
pub struct Paired {
    pub id: DeviceId,
    pub handle: [u8; 32],
    pub name: [u8; NAME_MAX],
    pub name_len: u8,
}

impl Paired {
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

static mut TABLE: [Option<Paired>; MAX] = [None; MAX];

fn table() -> &'static mut [Option<Paired>; MAX] {
    // single core: the journal's replay / append and the node's lookups run on core 0 only
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

/// The record target for `id`.
pub fn target(id: &DeviceId) -> [u8; TARGET_LEN] {
    let mut t = [0u8; TARGET_LEN];
    t[0] = id.suite() as u8;
    t[1..1 + id.key().len()].copy_from_slice(id.key());
    t
}

fn decode(t: &[u8]) -> Option<DeviceId> {
    if t.len() != TARGET_LEN {
        return None;
    }
    match Suite::from_u8(t[0])? {
        Suite::Ed25519 if t[33] == 0 => DeviceId::new(Suite::Ed25519, &t[1..33]),
        Suite::Ed25519 => None,
        Suite::P256 => DeviceId::new(Suite::P256, &t[1..]),
    }
}

/// The record that pairs `id` under `name` (append it to the journal; the journal applies it).
pub fn set_record(id: &DeviceId, name: &str) -> Option<oj::Record> {
    (name.len() <= NAME_MAX && name.len() <= oj::REASON_MAX).then(|| oj::rec(Kind::HtpDevice, OP_SET, &target(id), 0, name.as_bytes()))
}

/// The record that revokes `id`.
pub fn remove_record(id: &DeviceId) -> oj::Record {
    oj::rec(Kind::HtpDevice, OP_REMOVE, &target(id), 0, b"revoked")
}

/// The journal applies an `HtpDevice` record (append and replay).
pub fn journal_apply(r: &oj::Record) -> Result<(), oj::JErr> {
    let Some(id) = decode(r.target()) else { return Ok(()) };
    let t = table();
    let pos = t.iter().position(|p| p.is_some_and(|p| p.id == id));
    match (r.op, pos) {
        (OP_SET, _) => {
            let n = (r.rlen as usize).min(NAME_MAX);
            let Ok(name) = core::str::from_utf8(&r.reason[..n]) else { return Ok(()) };
            let mut p = Paired { id, handle: id.handle(), name: [0; NAME_MAX], name_len: name.len() as u8 };
            p.name[..name.len()].copy_from_slice(name.as_bytes());
            match pos.or_else(|| t.iter().position(|p| p.is_none())) {
                Some(i) => t[i] = Some(p),
                None => return Err(oj::JErr::TooManyRules),
            }
        }
        (OP_REMOVE, Some(i)) => t[i] = None,
        _ => {}
    }
    Ok(())
}

/// Forget the RAM table (the journal's replay starts from nothing; the selftests share it).
pub fn journal_reset() {
    *table() = [None; MAX];
}

/// Records the live table needs in a compaction checkpoint.
pub fn journal_count() -> usize {
    table().iter().flatten().count()
}

/// The live table as journal records (the compaction checkpoint).
pub fn journal_records(f: &mut dyn FnMut(oj::Record)) {
    for p in table().iter().flatten() {
        f(oj::rec(Kind::HtpDevice, OP_SET, &target(&p.id), 0, &p.name[..p.name_len as usize]));
    }
}

/// Is the device with this handshake handle paired? (`htpnode::Node::datagram`'s `enrolled`.)
pub fn known(handle: &[u8; 32]) -> bool {
    table().iter().flatten().any(|p| p.handle == *handle)
}

/// The paired device with this handle.
pub fn get(handle: &[u8; 32]) -> Option<Paired> {
    table().iter().flatten().find(|p| p.handle == *handle).copied()
}

pub fn for_each(f: &mut dyn FnMut(&Paired)) {
    for p in table().iter().flatten() {
        f(p);
    }
}
