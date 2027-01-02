// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! **TEST values, never for a device**: they are public in this file and protect nothing. They are those of
//! `hal::sensorsvc`, which builds for 64-bit processors only; a test of `unit-node` holds the two together.
pub const STREAM: u8 = 0xB1;
/// The stream an update image comes in.
pub const IMAGE_STREAM: u8 = 0xB2;
pub const UNIT_SEED: [u8; 32] = [0xB5; 32];
pub const KEY_REF: u32 = 0xB6B6_0001;
pub const MEASUREMENT: [u8; 32] = [0xB7; 32];
/// The TEST node's public keys: X25519, then ML-KEM-768. Written by `unit-node key`.
pub static NODE: &[u8; 32 + 1_184] = include_bytes!("../../bench-node.pub");
