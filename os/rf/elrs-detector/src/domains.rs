// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ExpressLRS regulatory domains (FHSS channel plans).
//!
//! Values are the `domains[]` table of ExpressLRS `src/lib/FHSS/FHSS.cpp` (master,
//! read 2026-12-24). `BR915` is omitted: it excludes channels 8 to 20 of its 42, and the
//! sequence build for a plan with excluded channels has not been ported. Channel centres here are computed in Hz with integer
//! arithmetic; the firmware computes them in radio register units, so a real emitter
//! can differ from these by a small quantisation step.

/// Which radio family a domain belongs to (decides which air rates apply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    /// SX127x-class radios: 433 / 868 / 915 MHz.
    Sub1G,
    /// SX128x-class radios: 2.4 GHz.
    Ism2G4,
}

/// One FHSS channel plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    pub name: &'static str,
    pub band: Band,
    /// Centre of channel 0, Hz.
    pub start_hz: u64,
    /// Centre of the last channel, Hz.
    pub stop_hz: u64,
    /// Number of FHSS channels.
    pub channels: u8,
}

/// The verified domain table.
pub const DOMAINS: [Domain; 10] = [
    Domain { name: "AU915", band: Band::Sub1G, start_hz: 915_500_000, stop_hz: 926_900_000, channels: 20 },
    Domain { name: "FCC915", band: Band::Sub1G, start_hz: 903_500_000, stop_hz: 926_900_000, channels: 40 },
    Domain { name: "EU868", band: Band::Sub1G, start_hz: 863_275_000, stop_hz: 869_575_000, channels: 13 },
    Domain { name: "IN866", band: Band::Sub1G, start_hz: 865_375_000, stop_hz: 866_950_000, channels: 4 },
    Domain { name: "AU433", band: Band::Sub1G, start_hz: 433_420_000, stop_hz: 434_420_000, channels: 3 },
    Domain { name: "EU433", band: Band::Sub1G, start_hz: 433_100_000, stop_hz: 434_450_000, channels: 3 },
    Domain { name: "US433", band: Band::Sub1G, start_hz: 433_250_000, stop_hz: 438_000_000, channels: 8 },
    Domain { name: "US433W", band: Band::Sub1G, start_hz: 423_500_000, stop_hz: 438_000_000, channels: 20 },
    Domain { name: "TH920", band: Band::Sub1G, start_hz: 920_500_000, stop_hz: 924_700_000, channels: 8 },
    Domain { name: "ISM2G4", band: Band::Ism2G4, start_hz: 2_400_400_000, stop_hz: 2_479_400_000, channels: 80 },
];

impl Domain {
    /// The sync channel: `channels / 2` (no excluded channels in these domains).
    pub const fn sync_channel(&self) -> u8 {
        self.channels / 2
    }

    /// Centre frequency of channel `ch`, in Hz.
    pub fn channel_hz(&self, ch: u8) -> u64 {
        let span = self.stop_hz - self.start_hz;
        self.start_hz + span * ch as u64 / (self.channels as u64 - 1)
    }

    /// Map a measured frequency to a channel index, if it lies within `tol_hz` of a
    /// channel centre.
    pub fn channel_of(&self, freq_hz: u64, tol_hz: u32) -> Option<u8> {
        let tol = tol_hz as u64;
        if freq_hz + tol < self.start_hz || freq_hz > self.stop_hz + tol {
            return None;
        }
        let span = self.stop_hz - self.start_hz;
        let n = self.channels as u64 - 1;
        let off = freq_hz.saturating_sub(self.start_hz);
        let mut idx = (off * n + span / 2) / span;
        if idx > n {
            idx = n;
        }
        let centre = self.channel_hz(idx as u8);
        if centre.abs_diff(freq_hz) <= tol {
            Some(idx as u8)
        } else {
            None
        }
    }
}
