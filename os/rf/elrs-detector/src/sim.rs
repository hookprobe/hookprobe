// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A stand-in transmitter for tests and simulations.
//!
//! [`hop_channel`] gives a channel for each hop of an imaginary link: arbitrary,
//! repeatable, and different from the hop before. It is **not** the ExpressLRS hop
//! sequence. This crate does not contain that sequence, and the detector never looks at
//! the order of channels — only at whether they sit on a channel plan and change on the
//! right cadence.

/// An arbitrary channel in `0..channels` for hop number `hop` of test link `seed`.
fn pick(seed: u32, hop: u64, channels: u8) -> u8 {
    // Written for this crate: multiply by odd constants chosen here and fold the high
    // bits down. It only has to scatter test channels; it comes from no radio firmware
    // and from no library.
    let mut x = (seed as u64 + 1).wrapping_mul(0x2F6B_3A91_C4D7_E85B) ^ hop.wrapping_mul(0xD1A5_4C39_7E2B_6F8D);
    x ^= x >> 29;
    x = x.wrapping_mul(0x8B71_E3A5_96D2_4C17);
    x ^= x >> 32;
    ((x >> 16) % channels as u64) as u8
}

/// The channel a test link is on during hop number `hop`. It always differs from the
/// hop before (when there is more than one channel): each hop moves on by an arbitrary
/// non-zero number of channels. The cost grows with `hop`, which is fine for a test.
pub fn hop_channel(seed: u32, hop: u64, channels: u8) -> u8 {
    if channels < 2 {
        return 0;
    }
    let n = channels as u16;
    let mut c = pick(seed, 0, channels) as u16;
    for h in 1..=hop {
        c = (c + 1 + pick(seed, h, channels - 1) as u16) % n;
    }
    c as u8
}
