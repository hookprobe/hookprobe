// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ExpressLRS air rates.
//!
//! The packet intervals and hop intervals are facts about how an ExpressLRS link appears
//! on air. They were read from `ExpressLRS_AirRateConfig[]` in the firmware's
//! `src/src/common.cpp` (master, 2026-12-24) for the SX127x (sub-GHz) and SX128x
//! (2.4 GHz) builds; the firmware is GPL-3.0 and no code from it is in this crate. The
//! LR1121 / LR2021 dual-band tables are not included.

use crate::domains::Band;

/// Modulation family of an air rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modulation {
    LoRa,
    Flrc,
}

/// One ExpressLRS air rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirRate {
    pub name: &'static str,
    pub band: Band,
    pub modulation: Modulation,
    /// On-air packet slot interval, microseconds.
    pub interval_us: u32,
    /// The link hops to a new channel every this many packet slots.
    pub hop_interval: u8,
    /// Packets sent per control frame (DVDA rates repeat a frame).
    pub num_sends: u8,
}

const fn r(name: &'static str, band: Band, modulation: Modulation, interval_us: u32, hop_interval: u8, num_sends: u8) -> AirRate {
    AirRate { name, band, modulation, interval_us, hop_interval, num_sends }
}

/// The verified air-rate table. A detection's `rate_candidates` bitmask indexes this.
pub const RATES: [AirRate; 16] = [
    // SX127x, sub-GHz (all LoRa, 500 kHz bandwidth)
    r("LORA_900_200HZ", Band::Sub1G, Modulation::LoRa, 5_000, 4, 1),
    r("LORA_900_100HZ_8CH", Band::Sub1G, Modulation::LoRa, 10_000, 4, 1),
    r("LORA_900_100HZ", Band::Sub1G, Modulation::LoRa, 10_000, 4, 1),
    r("LORA_900_50HZ", Band::Sub1G, Modulation::LoRa, 20_000, 4, 1),
    r("LORA_900_25HZ", Band::Sub1G, Modulation::LoRa, 40_000, 2, 1),
    r("LORA_900_50HZ_DVDA", Band::Sub1G, Modulation::LoRa, 5_000, 2, 4),
    // SX128x, 2.4 GHz
    r("FLRC_2G4_1000HZ", Band::Ism2G4, Modulation::Flrc, 1_000, 2, 1),
    r("FLRC_2G4_500HZ", Band::Ism2G4, Modulation::Flrc, 2_000, 2, 1),
    r("FLRC_2G4_500HZ_DVDA", Band::Ism2G4, Modulation::Flrc, 1_000, 2, 2),
    r("FLRC_2G4_250HZ_DVDA", Band::Ism2G4, Modulation::Flrc, 1_000, 2, 4),
    r("LORA_2G4_500HZ", Band::Ism2G4, Modulation::LoRa, 2_000, 4, 1),
    r("LORA_2G4_333HZ_8CH", Band::Ism2G4, Modulation::LoRa, 3_003, 4, 1),
    r("LORA_2G4_250HZ", Band::Ism2G4, Modulation::LoRa, 4_000, 4, 1),
    r("LORA_2G4_150HZ", Band::Ism2G4, Modulation::LoRa, 6_666, 4, 1),
    r("LORA_2G4_100HZ_8CH", Band::Ism2G4, Modulation::LoRa, 10_000, 4, 1),
    r("LORA_2G4_50HZ", Band::Ism2G4, Modulation::LoRa, 20_000, 2, 1),
];
