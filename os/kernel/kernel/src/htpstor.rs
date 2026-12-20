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
//! request again in the next session. BENCH (feature `htpstor`, QEMU only): the node's keys and the enrolled
//! devices are the caller's, TEST keys until pairing is built.
use crate::htpnode::{Event, Fresh, Node, Peer, SessionId, Why};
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
    /// Sessions ended, by why: the device's `CLOSE`, quiet, 24 hours, replaced, a stream it may not send.
    pub closed: [u32; 5],
    /// Storage frames handed to the service, and refused by it (its queue full: the device sends again).
    pub frames_in: u32,
    pub frames_refused: u32,
    /// The service's frames sealed into their sessions, and dropped because the session had ended.
    pub frames_out: u32,
    pub frames_lost: u32,
}

/// The node's storage sessions.
pub struct Stor {
    pub node: Node,
    pub stats: Stats,
}

fn why(w: Why) -> usize {
    match w {
        Why::Close => 0,
        Why::Quiet => 1,
        Why::Lifetime => 2,
        Why::Replaced => 3,
        Why::Stream => 4,
    }
}

impl Stor {
    pub fn new(node: Node) -> Stor {
        Stor { node, stats: Stats::default() }
    }

    fn event(st: &mut Stats, e: Event) {
        match e {
            Event::Opened { .. } => st.opened += 1,
            Event::Storage { id, device, frame } => {
                if crate::storsvc::on_session(device_id(device), id.slot, id.gen, frame) {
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
        let st = &mut self.stats;
        self.node.datagram(now_ms, from, d, keys, enrolled, fresh, send, &mut |e| Self::event(st, e));
    }

    /// The table's timers (quiet sessions, the 24 hours, the cookie key).
    pub fn tick(&mut self, now_ms: i64, fresh: &mut dyn Fresh) {
        let st = &mut self.stats;
        self.node.tick(now_ms, fresh, &mut |e| Self::event(st, e));
    }

    /// After the service ran: its frames sealed into their sessions.
    pub fn flush(&mut self, now_ms: i64, send: &mut dyn FnMut(&Peer, &[u8])) {
        let (node, st) = (&mut self.node, &mut self.stats);
        crate::storsvc::take_session_frames(&mut |slot, gen, f| {
            if node.send_storage(now_ms, SessionId { slot, gen }, f, send) {
                st.frames_out += 1;
            } else {
                st.frames_lost += 1;
            }
        });
    }
}
