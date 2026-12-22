// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Storage inside HTP v2 sessions, the node's side put together (spec section 11; storage requirement K7 after
//! ADR 0078 amendment 1): the session table (`htpnode`) opens and seals the records, the storage service
//! (`storsvc`, EL0 `el0-stor`) runs HSP on their `0x03` frames.
//!
//! ```text
//! datagram ─▶ htpnode::Node::datagram ─ Event::Storage ─▶ storsvc::on_session(device id, slot, gen, frame)
//!                                                          storsvc::poll  (the service runs)
//! datagram ◀─ htpnode::Node::send_storage ◀───────────── storsvc::take_session_frames
//! ```
//!
//! The service never sees a key or an address: a device is a number ([`device_id`]) and a session is its slot
//! and generation in the table. A frame for a session that ended is dropped; the device's link layer sends its
//! request again in the next session.
//!
//! **Devices (pairing, spec section 8).** A key enrolled with the pairing code is held here **pending** until the
//! owner confirms its name ([`Stor::confirm`]): its session opens, but its storage frames are refused, and the
//! node says `WAIT` (section 6): once when such a session opens, once for every refused frame, never for a
//! keepalive (never more than it receives). Declined
//! ([`Stor::revoke`]), or not confirmed within [`CONFIRM_MS`], it is revoked: `CLOSE` reason 1 in each of its
//! sessions and the key forgotten, and the same for an enrolled device the owner removes. BENCH (feature
//! `htpstor`, QEMU only): the node's static keys are the caller's (TEST keys), and the caller's predicate still names
//! keys enrolled before (the self-tests' devices). A pending device is held in RAM only; the owner's confirm writes
//! it to the owner journal (htppaired.rs, operator 2026-12-21), and removing it writes the revocation, so a confirmed
//! device opens again after a reboot without the code. A device the journal knows counts as confirmed.
use crate::htpnode::{Event, Fresh, Node, Peer, SessionId, Why};
use crate::securechannel::DeviceId;
use core::cell::RefCell;

/// True where the storage service takes the sessions' frames (QEMU, bench `htpstor`). On the CM5 (bench `htpcm5`)
/// the service has no live turn yet: a confirmed device's storage frame is counted (`frames_refused`) and dropped,
/// nothing is queued, and the device's command ends at its own timeout. Pairing and sessions do not depend on it.
/// With bench `htpstorcm5` the CM5 has that turn too (storsvc.rs, `cm5_live_*`): frames reach the service while the
/// store on the eMMC volume is open, and are refused (counted) while it is not.
#[cfg_attr(all(feature = "htpstorcm5", feature = "cm5"), allow(dead_code))] // there `storage_on` asks the live store
pub const STORAGE: bool = cfg!(any(all(feature = "htpstor", not(feature = "cm5")), all(feature = "htpstorcm5", feature = "cm5")));
#[cfg(all(feature = "htpstor", not(feature = "cm5")))]
use crate::storsvc::{on_session, take_session_frames};
#[cfg(all(feature = "htpstorcm5", feature = "cm5"))]
use crate::storsvc::{cm5_live_on_session as on_session, take_session_frames};
#[cfg(not(any(all(feature = "htpstor", not(feature = "cm5")), all(feature = "htpstorcm5", feature = "cm5"))))]
fn on_session(_device: u64, _slot: u8, _gen: u32, _frame: &[u8]) -> bool {
    false
}
#[cfg(not(any(all(feature = "htpstor", not(feature = "cm5")), all(feature = "htpstorcm5", feature = "cm5"))))]
fn take_session_frames(_f: &mut dyn FnMut(u8, u32, &[u8])) {}

/// True while a confirmed device's storage frames are taken: wherever `STORAGE` is, and on the CM5 only while the
/// store on the eMMC volume is open.
pub fn storage_on() -> bool {
    #[cfg(all(feature = "htpstorcm5", feature = "cm5"))]
    return crate::storsvc::cm5_live_open();
    #[cfg(not(all(feature = "htpstorcm5", feature = "cm5")))]
    STORAGE
}

/// Devices the store holds.
pub const DEVICES: usize = 16;
/// A pending device the owner has not confirmed within this is revoked (the pairing window's ten minutes).
pub const CONFIRM_MS: i64 = htp_wire::pair::WINDOW_MS;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Enrolled with the code, waiting for the owner (since when).
    Pending(i64),
    Enrolled,
}

#[derive(Clone, Copy)]
pub struct Device {
    pub key: [u8; 32],
    /// Its suite and key (what the journal keeps; `key` is `who.handle()`).
    pub who: DeviceId,
    pub state: State,
    name: [u8; htp_wire::pair::NAME_MAX],
    name_len: u8,
}

impl Device {
    /// The name it gave, for the owner.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

/// The paired devices (RAM on the bench).
pub struct Devices {
    d: [Option<Device>; DEVICES],
}

impl Devices {
    pub const fn new() -> Devices {
        Devices { d: [None; DEVICES] }
    }
    pub fn get(&self, key: &[u8; 32]) -> Option<&Device> {
        self.d.iter().flatten().find(|d| d.key == *key)
    }
    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.d.iter().flatten()
    }
    /// A new key, pending. False if the store is full (the key stays unknown: refused, never enrolled).
    fn add(&mut self, key: &[u8; 32], who: &DeviceId, name: &str, now_ms: i64) -> bool {
        if self.get(key).is_some() {
            return true;
        }
        let Some(slot) = self.d.iter_mut().find(|d| d.is_none()) else { return false };
        let mut n = [0u8; htp_wire::pair::NAME_MAX];
        let len = name.len().min(n.len());
        n[..len].copy_from_slice(&name.as_bytes()[..len]);
        *slot = Some(Device { key: *key, who: *who, state: State::Pending(now_ms), name: n, name_len: len as u8 });
        true
    }
    pub(crate) fn remove(&mut self, key: &[u8; 32]) -> bool {
        match self.d.iter_mut().find(|d| d.as_ref().is_some_and(|d| d.key == *key)) {
            Some(d) => {
                *d = None;
                true
            }
            None => false,
        }
    }
}
use crate::securechannel::ResponderStatic;

/// The storage service's number for a device: the first 8 bytes (LE) of SHA-256("HTP2-device-v1" ‖ the device
/// key the session's handshake proved). The same key is the same device in every session.
pub fn device_id(key: &[u8; 32]) -> u64 {
    let mut b = [0u8; 14 + 32];
    b[..14].copy_from_slice(b"HTP2-device-v1");
    b[14..].copy_from_slice(key);
    let h = boot_abi::sha256::digest(&b);
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub opened: u32,
    /// Sessions ended, by why: the device's `CLOSE`, quiet, 24 hours, replaced, a stream it may not send, revoked.
    pub closed: [u32; 6],
    /// Storage frames handed to the service, and refused by it (its queue full: the device sends again).
    pub frames_in: u32,
    pub frames_refused: u32,
    /// The service's frames sealed into their sessions, and dropped because the session had ended.
    pub frames_out: u32,
    pub frames_lost: u32,
    /// Pairing: keys enrolled pending, confirmed by the owner, revoked (declined, timed out or removed), storage
    /// frames refused because their device is pending, new keys refused because the store was full.
    pub pending: u32,
    pub confirmed: u32,
    pub revoked: u32,
    pub frames_pending: u32,
    pub store_full: u32,
    /// `WAIT` messages sent.
    pub waits: u32,
    /// The owner journal: confirmed devices written, removed devices' revocations written, writes it refused.
    pub kept: u32,
    pub unkept: u32,
    pub keep_failed: u32,
}

/// Sessions owed a `WAIT`, collected while the table runs and sent after (the table is busy then).
struct Owed {
    ids: [Option<SessionId>; 8],
}

impl Owed {
    fn push(&mut self, id: SessionId) {
        if let Some(s) = self.ids.iter_mut().find(|s| s.is_none()) {
            *s = Some(id);
        }
    }
}

/// The node's storage sessions.
pub struct Stor {
    pub node: Node,
    pub stats: Stats,
    pub devices: RefCell<Devices>,
    owed: Owed,
}

fn why(w: Why) -> usize {
    match w {
        Why::Close => 0,
        Why::Quiet => 1,
        Why::Lifetime => 2,
        Why::Replaced => 3,
        Why::Stream => 4,
        Why::Revoked => 5,
    }
}

impl Stor {
    pub fn new(node: Node) -> Stor {
        Stor { node, stats: Stats::default(), devices: RefCell::new(Devices::new()), owed: Owed { ids: [None; 8] } }
    }

    /// A key the store holds may handshake (pending or enrolled), beside the caller's.
    fn known(devs: &RefCell<Devices>, key: &[u8; 32]) -> bool {
        devs.borrow().get(key).is_some() || crate::htppaired::known(key)
    }

    fn is_pending(devs: &RefCell<Devices>, key: &[u8; 32]) -> bool {
        devs.borrow().get(key).is_some_and(|d| d.state != State::Enrolled)
    }

    fn event(st: &mut Stats, devs: &RefCell<Devices>, owed: &mut Owed, now_ms: i64, e: Event) {
        match e {
            Event::Opened { id, device } => {
                st.opened += 1;
                // a pending device's later session (a renewal): told at once
                if Self::is_pending(devs, device) {
                    owed.push(id);
                }
            }
            Event::Enrolling { id, device, who, name } => {
                if devs.borrow_mut().add(device, &who, name, now_ms) {
                    st.pending += 1;
                    owed.push(id);
                } else {
                    st.store_full += 1;
                }
            }
            Event::Storage { id, device, .. } if Self::is_pending(devs, device) => {
                st.frames_pending += 1;
                owed.push(id);
            }
            Event::Storage { id, device, frame } => {
                if on_session(device_id(device), id.slot, id.gen, frame) {
                    st.frames_in += 1;
                } else {
                    st.frames_refused += 1;
                }
            }
            Event::Closed { why: w, .. } => st.closed[why(w)] += 1,
        }
    }

    /// A datagram for the node's HTP v2 port.
    #[allow(clippy::too_many_arguments)]
    pub fn datagram(&mut self, now_ms: i64, from: Peer, d: &[u8], keys: &ResponderStatic, enrolled: &dyn Fn(&[u8; 32]) -> bool, fresh: &mut dyn Fresh, send: &mut dyn FnMut(&Peer, &[u8])) {
        let (st, devs, owed) = (&mut self.stats, &self.devices, &mut self.owed);
        let known = |k: &[u8; 32]| enrolled(k) || Self::known(devs, k);
        self.node.datagram(now_ms, from, d, keys, &known, fresh, send, &mut |e| Self::event(st, devs, owed, now_ms, e));
        self.waits(now_ms, send);
    }

    /// The `WAIT`s owed, sent.
    fn waits(&mut self, now_ms: i64, send: &mut dyn FnMut(&Peer, &[u8])) {
        let mut msg = [0u8; 8];
        let Ok(m) = htp_wire::control::Message::Wait(htp_wire::control::wait::OWNER).encode(&mut msg) else { return };
        for s in self.owed.ids.iter_mut() {
            if let Some(id) = s.take() {
                if self.node.send_control(now_ms, id, &msg[..m], send) {
                    self.stats.waits += 1;
                }
            }
        }
    }

    /// The owner confirmed a pending device: its storage frames are served from now on.
    /// Written to the owner journal at the confirm (a device the journal already holds is confirmed already).
    pub fn confirm(&mut self, key: &[u8; 32]) -> bool {
        let mut devs = self.devices.borrow_mut();
        let Some(d) = devs.d.iter_mut().flatten().find(|d| d.key == *key) else { return crate::htppaired::known(key) };
        if d.state != State::Enrolled {
            d.state = State::Enrolled;
            self.stats.confirmed += 1;
            let kept = crate::htppaired::set_record(&d.who, d.name()).is_some_and(crate::ownerapi::append_paired);
            if kept { self.stats.kept += 1 } else { self.stats.keep_failed += 1 }
        }
        true
    }

    /// The owner declined a pending device or removed an enrolled one: `CLOSE` reason 1 in each of its sessions,
    /// then the key is forgotten. False if the store did not hold it.
    /// A device the journal holds is revoked there too (its next handshake needs the code again).
    pub fn revoke(&mut self, now_ms: i64, key: &[u8; 32], send: &mut dyn FnMut(&Peer, &[u8])) -> bool {
        let in_ram = self.devices.borrow_mut().remove(key);
        let kept = crate::htppaired::get(key);
        if let Some(p) = kept {
            if crate::ownerapi::append_paired(crate::htppaired::remove_record(&p.id)) { self.stats.unkept += 1 } else { self.stats.keep_failed += 1 }
        }
        if !in_ram && kept.is_none() {
            return false;
        }
        self.stats.revoked += 1;
        let (st, devs, owed) = (&mut self.stats, &self.devices, &mut self.owed);
        self.node.revoke(now_ms, key, send, &mut |e| Self::event(st, devs, owed, now_ms, e));
        true
    }

    /// The table's timers (quiet sessions, the 24 hours, the cookie key).
    /// Also revokes a pending device the owner has not confirmed within [`CONFIRM_MS`].
    pub fn tick(&mut self, now_ms: i64, fresh: &mut dyn Fresh, send: &mut dyn FnMut(&Peer, &[u8])) {
        let (st, devs, owed) = (&mut self.stats, &self.devices, &mut self.owed);
        self.node.tick(now_ms, fresh, &mut |e| Self::event(st, devs, owed, now_ms, e));
        loop {
            let stale = self.devices.borrow().iter().find(|d| matches!(d.state, State::Pending(t) if now_ms - t >= CONFIRM_MS)).map(|d| d.key);
            let Some(k) = stale else { break };
            self.revoke(now_ms, &k, send);
        }
    }

    /// After the service ran: its frames sealed into their sessions.
    pub fn flush(&mut self, now_ms: i64, send: &mut dyn FnMut(&Peer, &[u8])) {
        let (node, st) = (&mut self.node, &mut self.stats);
        take_session_frames(&mut |slot, gen, f| {
            if node.send_storage(now_ms, SessionId { slot, gen }, f, send) {
                st.frames_out += 1;
            } else {
                st.frames_lost += 1;
            }
        });
    }
}
