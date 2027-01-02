// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Did the machine begin something with this frame? (ADR 0089 Amendment A8, for `outtab`.) The kernel asks at the last place
//! before the network card, so that no part of heqk can send past it, and **only after the card has taken the frame**: one that
//! it did not take is offered again. `Sent` is what the kernel keeps for it.
//!
//! - A TCP SYN without ACK begins a connection. Everything else of TCP belongs to one that is known or that a visitor began.
//! - UDP always counts: a cloud machine as built today answers nobody over UDP. **Once it does (HTTP/3, the storage service, HTP),
//!   this has to change first.**
//! - ICMP: an echo request counts. Errors and answers do not.
//! - Any other protocol inside IP counts (a tunnel, for example).
//! - A later fragment belongs to the first one. A first fragment without the ports cannot be read.
//! - ARP, neighbour discovery and group membership stay in the local network and do not count.
//! - **What cannot be read counts as `UNREAD`,** and is never passed over: it left the machine.
//!
//! - A SYN that is sent again, because nobody answered, is the same start (`Sent`).
//!
//! No visitor is read here: the source of a frame is the machine, and what answers a visitor is not a start.

use crate::outtab::{TCP, UDP, UNREAD};
use crate::peerkey::Ip;

/// Where to. `dst` is `None` only with `UNREAD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub proto: u8,
    pub dst: Option<Ip>,
    pub port: u16,
    /// Of TCP: the source port and the sequence number. A SYN that is sent again has the same ones.
    pub syn: (u16, u32),
}

/// What the kernel keeps: the last connections begun over TCP. All-zero bytes are an empty one.
pub struct Sent {
    last: [Option<Start>; 16],
    at: usize,
}

impl Sent {
    pub const fn new() -> Self {
        Sent { last: [None; 16], at: 0 }
    }

    /// The card has taken `frame`. What it begins, and `None` for a SYN that was sent before. With more than 16 connections waiting at
    /// once a repeated one counts again: then the number of tries is too high, and nothing is hidden.
    pub fn sent(&mut self, frame: &[u8]) -> Option<Start> {
        let s = start(frame)?;
        if s.proto == TCP {
            if self.last.contains(&Some(s)) {
                return None;
            }
            self.last[self.at] = Some(s);
            self.at = (self.at + 1) % self.last.len();
        }
        Some(s)
    }
}

impl Default for Sent {
    fn default() -> Self {
        Self::new()
    }
}

const LOST: Option<Start> = Some(Start { proto: UNREAD, dst: None, port: 0, syn: (0, 0) });

/// An Ethernet frame on its way out. `None`: it begins nothing.
pub fn start(frame: &[u8]) -> Option<Start> {
    let (Some(ty), Some(ip)) = (frame.get(12..14), frame.get(14..)) else { return LOST };
    match ty {
        [0x08, 0x06] => None, // ARP
        [0x08, 0x00] => v4(ip),
        [0x86, 0xDD] => v6(ip),
        _ => LOST,
    }
}

fn v4(ip: &[u8]) -> Option<Start> {
    let Some(h) = ip.first_chunk::<20>() else { return LOST };
    let (hl, total) = ((h[0] & 15) as usize * 4, u16::from_be_bytes([h[2], h[3]]) as usize);
    if h[0] >> 4 != 4 || hl < 20 || total < hl || total > ip.len() {
        return LOST;
    }
    if u16::from_be_bytes([h[6], h[7]]) & 0x1FFF != 0 {
        // the offset 1 begins at byte 8 and can write over the flags of a TCP header (RFC 3128): nothing of ours sends it
        return if u16::from_be_bytes([h[6], h[7]]) & 0x1FFF == 1 { LOST } else { None };
    }
    let dst = Ip::V4([h[16], h[17], h[18], h[19]]);
    match h[9] {
        1 => icmp(&ip[hl..total], dst, 1, 8, &[0, 3, 11, 12]),
        2 => None, // IGMP
        p => l4(&ip[hl..total], dst, p),
    }
}

fn v6(ip: &[u8]) -> Option<Start> {
    let Some(h) = ip.first_chunk::<40>() else { return LOST };
    let end = 40 + u16::from_be_bytes([h[4], h[5]]) as usize;
    if h[0] >> 4 != 6 || end > ip.len() {
        return LOST;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(&h[24..40]);
    let (dst, mut next, mut at) = (Ip::V6(a), h[6], 40);
    for _ in 0..4 {
        match next {
            0 | 43 | 60 => {
                let Some(e) = ip[at..end].first_chunk::<2>() else { return LOST };
                next = e[0];
                at += 8 + e[1] as usize * 8;
            }
            44 => {
                let Some(e) = ip[at..end].first_chunk::<8>() else { return LOST };
                if u16::from_be_bytes([e[2], e[3]]) >> 3 != 0 {
                    return None;
                }
                next = e[0];
                at += 8;
            }
            58 => return icmp(&ip[at..end], dst, 58, 128, &[1, 2, 3, 4, 129, 130, 131, 132, 133, 135, 136, 143]),
            p => return l4(&ip[at..end], dst, p),
        }
        if at > end {
            return LOST;
        }
    }
    LOST
}

/// `quiet`: the types that answer or stay in the local network.
fn icmp(b: &[u8], dst: Ip, proto: u8, echo: u8, quiet: &[u8]) -> Option<Start> {
    match b.first() {
        Some(&t) if t == echo => Some(Start { proto, dst: Some(dst), port: 0, syn: (0, 0) }),
        Some(t) if quiet.contains(t) => None,
        _ => LOST,
    }
}

fn l4(b: &[u8], dst: Ip, proto: u8) -> Option<Start> {
    let port = |b: &[u8]| u16::from_be_bytes([b[2], b[3]]);
    match proto {
        // the flags: SYN without ACK, whatever else is set
        TCP if b.len() >= 20 => (b[13] & 0x12 == 0x02).then(|| Start { proto, dst: Some(dst), port: port(b), syn: (u16::from_be_bytes([b[0], b[1]]), u32::from_be_bytes([b[4], b[5], b[6], b[7]])) }),
        UDP if b.len() >= 8 => Some(Start { proto, dst: Some(dst), port: port(b), syn: (0, 0) }),
        TCP | UDP | UNREAD => LOST,
        _ => Some(Start { proto, dst: Some(dst), port: 0, syn: (0, 0) }),
    }
}
