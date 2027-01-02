// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The call ABI of the bench sensor-ingest service (kernel feature `sensorsvc`, never shipped; backlog I-1 and I-2): a second
//! instance of `el0-ridtap`, in an address space of its own, that ends the channel of ONE simulated sensor unit and judges its
//! records with `os/rf/sensor-ingest`. The header words and the window are `hal::ridtap`'s.
//!
//! **A bench format that decides nothing.** The port, the stream number, this page and the counts exist for the emulator only.
//! What a unit says and how it is stored, alerted and assessed is the kernel rule path's (ADR 0089 D4).

use crate::ridtap::{IN_OFF, IO_SIZE, OUT_OFF};

/// UDP port of the bench (no registered meaning), and the port whose one-byte datagrams break the service on purpose.
pub const PORT: u16 = 7661;
pub const BREAK_PORT: u16 = 7662;
/// Datagrams to this port are other traffic: counted once they passed the packet path's gate, and not read.
pub const BACKGROUND_PORT: u16 = 7663;
/// The stream a unit's records travel in. Not one of `htp_rec`'s: no HTP peer may take them for its own.
pub const STREAM: u8 = 0xB1;

/// Load the keys and start with an empty table: the input is a `Setup`.
pub const CMD_SETUP: u32 = 16;
/// One datagram, or none (`H_IN_LEN` 0): only the time moves on.
pub const CMD_DATAGRAM: u32 = 17;

/// The longest datagram handed over. A record of the unit is far shorter, a handshake datagram is at most 1,052 bytes.
pub const DATAGRAM_MAX: usize = 1_200;
/// How many bytes of replies follow at `REPLY_OFF`: each is a length (u16 LE) and a datagram.
pub const H_REPLY_LEN: usize = 36;
pub const REPLY_OFF: usize = 0x640;
pub const REPLY_MAX: usize = OUT_OFF - REPLY_OFF;
const _: () = assert!(IN_OFF + DATAGRAM_MAX <= REPLY_OFF && OUT_OFF + COUNTS_LEN <= IO_SIZE);

/// What the service needs before it can read anything. **Bench keys only**: made by the host tool for one run.
/// No `Debug`: it holds keys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// The node's static keys as seeds: X25519, and the two halves of ML-KEM-768 key generation.
    pub node: [[u8; 32]; 3],
    /// Drawn anew for each start of the service, or a recorded handshake would open the same channel again.
    pub fresh: [u8; 32],
    /// The unit's public key, the reference its records carry, and the measurement it was enrolled with.
    pub unit: [u8; 32],
    pub key_ref: u32,
    pub measurement: [u8; 32],
}

/// **TEST keys, never for a device**: every byte of them is public in this file, so they protect nothing. `TEST_UNIT_SEED` is
/// the simulated unit's Ed25519 seed; the host tool checks that `TEST_SETUP.unit` is its public key.
pub const TEST_UNIT_SEED: [u8; 32] = [0xB5; 32];
pub const TEST_SETUP: Setup = Setup {
    node: [[0xB1; 32], [0xB2; 32], [0xB3; 32]],
    fresh: [0xB4; 32],
    unit: [
        0x91, 0xEA, 0x2D, 0xB8, 0x26, 0x00, 0x39, 0x04, 0x9B, 0xD3, 0xB1, 0x6D, 0xB0, 0xF4, 0x27, 0x55,
        0x86, 0x1E, 0x7D, 0x23, 0x8F, 0x4C, 0x78, 0xD0, 0x64, 0xD9, 0xA2, 0x20, 0x1A, 0x2E, 0x13, 0x50,
    ],
    key_ref: 0xB6B6_0001,
    measurement: [0xB7; 32],
};

pub const SETUP_LEN: usize = 6 * 32 + 4;

impl Setup {
    pub fn encode(&self) -> [u8; SETUP_LEN] {
        let mut b = [0u8; SETUP_LEN];
        let parts = [&self.node[0], &self.node[1], &self.node[2], &self.fresh, &self.unit, &self.measurement];
        for (to, part) in b.chunks_exact_mut(32).zip(parts) {
            to.copy_from_slice(part);
        }
        b[192..].copy_from_slice(&self.key_ref.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Setup> {
        let b: &[u8; SETUP_LEN] = b.try_into().ok()?;
        let part = |i: usize| {
            let mut p = [0u8; 32];
            p.copy_from_slice(&b[32 * i..32 * i + 32]);
            p
        };
        let key_ref = u32::from_le_bytes([b[192], b[193], b[194], b[195]]);
        Some(Setup { node: [part(0), part(1), part(2)], fresh: part(3), unit: part(4), key_ref, measurement: part(5) })
    }
}

/// What the service counted since it started. Counts only: no record and no field of one leaves it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts(pub [u32; COUNTS]);

pub const COUNTS: usize = 17;
pub const COUNTS_LEN: usize = 4 * COUNTS;

/// Positions in `Counts`, and the name each has on the console.
pub const ACCEPTED: usize = 0;
pub const OVER_SIZE: usize = 1;
pub const OVER_RATE: usize = 2;
pub const MALFORMED: usize = 3;
pub const WRONG_SENSOR: usize = 4;
/// A record number or boot number seen before, inside a datagram that was new.
pub const REPLAYED: usize = 5;
/// A datagram seen before, refused by the channel's own window.
pub const DATAGRAM_REPLAYED: usize = 6;
/// A datagram for an open channel whose tag does not hold.
pub const NOT_AUTHENTIC: usize = 7;
/// Neither a handshake nor a record of an open channel.
pub const NOT_OURS: usize = 8;
pub const MISSING: usize = 9;
pub const UNIT_RESTARTS: usize = 10;
pub const CHANNELS: usize = 11;
pub const HANDSHAKE_REFUSED: usize = 12;
/// Complete handshakes not computed, since too many came at once.
pub const HANDSHAKE_OVER_RATE: usize = 13;
/// Observations that could single out a device or a person: counted, and dropped unread.
pub const IDENTIFYING: usize = 14;
/// The standing conditions of the unit, and the happenings since the start (`sensor_ingest::OpSet`, bit n = OP-n).
pub const CONDITIONS: usize = 15;
pub const HAPPENED: usize = 16;

pub const NAMES: [&str; COUNTS] = [
    "accepted", "over_size", "over_rate", "malformed", "wrong_sensor", "replayed", "datagram_replayed", "not_authentic", "not_ours", "missing",
    "unit_restarts", "channels", "handshake_refused", "handshake_over_rate", "identifying", "conditions", "happened",
];

impl Counts {
    pub fn encode(&self) -> [u8; COUNTS_LEN] {
        let mut b = [0u8; COUNTS_LEN];
        for (to, v) in b.chunks_exact_mut(4).zip(self.0) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn decode(b: &[u8; COUNTS_LEN]) -> Counts {
        let mut c = Counts::default();
        for (to, v) in c.0.iter_mut().zip(b.chunks_exact(4)) {
            *to = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
        }
        c
    }

    pub fn add(&mut self, at: usize) {
        self.0[at] = self.0[at].saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_crosses_the_page_reads_back() {
        let n = |v: u8| [v; 32];
        let s = Setup { node: [n(1), n(2), n(3)], fresh: n(4), unit: n(5), key_ref: 0x0102_0304, measurement: n(6) };
        assert!(Setup::decode(&s.encode()) == Some(s));
        assert!(Setup::decode(&s.encode()[1..]).is_none());
        let mut c = Counts::default();
        for (i, v) in c.0.iter_mut().enumerate() {
            *v = 1 << i;
        }
        assert_eq!(Counts::decode(&c.encode()), c);
        c.0[ACCEPTED] = u32::MAX;
        c.add(ACCEPTED);
        assert_eq!(c.0[ACCEPTED], u32::MAX);
    }
}
