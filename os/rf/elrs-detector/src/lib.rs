// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # elrs-detector
//!
//! Receive-only detector for **ExpressLRS** radio-control links — Layer 3 of the drone
//! detection model, starting with the one link family whose protocol is fully open.
//!
//! ## Relation to the ExpressLRS firmware
//!
//! The ExpressLRS firmware is open source under **GPL-3.0**. **This crate contains no
//! code from it.** What it takes from the firmware's source are facts about how a link
//! appears on air — channel-plan frequencies and channel counts, packet intervals and
//! hop intervals — and each table names the file the values were read from.
//!
//! An earlier version of this crate also held a port of the firmware's hop-sequence
//! build and seed derivation, and wrongly described the firmware as MIT-licensed. Both
//! functions were removed (rule version 2). The detector therefore no longer confirms a
//! particular link's hop sequence, and its highest result is `Medium`.
//!
//! ## Scope
//!
//! This crate is the **decision core**. It consumes a list of observed bursts (time +
//! centre frequency) and decides whether they behave like an ExpressLRS link. It does
//! **not** contain the signal processing that turns SDR I/Q samples into that burst
//! list (LoRa chirp / FLRC detection, frequency estimation, timestamping) — that is the
//! SDR + FPGA stage and needs hardware and real captures.
//!
//! It detects and classifies a **signal**. It does not demodulate or decode the link's
//! control payload, and its output is never an identity or an attribution.
//!
//! ## Not validated
//!
//! Tested only against bursts synthesised from the same model. It has **not** been run
//! against a real ExpressLRS transmitter or a real capture, and no detection or
//! false-alarm rate is claimed.

pub mod detect;
pub mod domains;
pub mod rates;
pub mod sim;

pub use detect::{detect, Burst, Confidence, Config, Detection, MAX_CONFIDENCE, RULE_NAME, RULE_VERSION};
pub use domains::{Band, Domain, DOMAINS};
pub use rates::{AirRate, Modulation, RATES};

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> &'static Domain {
        DOMAINS.iter().find(|d| d.name == name).unwrap()
    }
    fn rate(name: &str) -> (usize, &'static AirRate) {
        RATES.iter().enumerate().find(|(_, r)| r.name == name).unwrap()
    }

    /// Synthesise the bursts a link on `dom` at `rate` would produce. The channel of
    /// each hop comes from [`sim::hop_channel`]: an arbitrary pattern, not a real link's.
    #[allow(clippy::too_many_arguments)]
    fn simulate(seed: u32, dom: &Domain, rate: &AirRate, hop_offset: u64, first_slot: u64, slots: u64, tlm_every: u64, drop_mod: u64) -> Vec<Burst> {
        let mut out = Vec::new();
        for n in first_slot..first_slot + slots {
            if tlm_every > 0 && n % tlm_every == tlm_every - 1 {
                continue; // telemetry slot: the transmitter is silent
            }
            if drop_mod > 0 && (n * 7 + 3) % drop_mod == 0 {
                continue; // a burst the sensor missed
            }
            let ch = sim::hop_channel(seed, hop_offset + n / rate.hop_interval as u64, dom.channels);
            let jitter = ((n * 37) % 41) as i64 - 20;
            let t = (1_000_000 + n * rate.interval_us as u64) as i64 + jitter;
            out.push(Burst { t_us: t as u64, freq_hz: dom.channel_hz(ch) });
        }
        out
    }

    /// A small generator for irregular test inputs.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    // ---- channel plans and the test transmitter ----

    #[test]
    fn channel_frequency_round_trips() {
        for dom in DOMAINS.iter() {
            for ch in 0..dom.channels {
                assert_eq!(dom.channel_of(dom.channel_hz(ch), 50_000), Some(ch), "{} ch {ch}", dom.name);
            }
        }
        assert_eq!(domain("ISM2G4").channel_of(2_440_900_000, 100_000), None); // between channels
    }

    #[test]
    fn the_test_transmitter_stays_in_range_repeats_and_keeps_moving() {
        for channels in [2u8, 3, 13, 80] {
            let mut seen = vec![false; channels as usize];
            for hop in 0..1_500u64 {
                let c = sim::hop_channel(0xC0FFEE, hop, channels);
                assert!(c < channels);
                assert_eq!(c, sim::hop_channel(0xC0FFEE, hop, channels));
                assert!(hop == 0 || c != sim::hop_channel(0xC0FFEE, hop - 1, channels), "{channels} channels: hop {hop} did not move");
                seen[c as usize] = true;
            }
            assert!(seen.iter().all(|&s| s), "{channels} channels: every one is visited");
        }
        assert_eq!((sim::hop_channel(1, 5, 0), sim::hop_channel(1, 5, 1)), (0, 0));
        assert_ne!(
            (0..40).map(|h| sim::hop_channel(1, h, 80)).collect::<Vec<_>>(),
            (0..40).map(|h| sim::hop_channel(2, h, 80)).collect::<Vec<_>>()
        );
    }

    // ---- detector ----

    #[test]
    fn the_ceiling_is_medium() {
        assert_eq!((MAX_CONFIDENCE, Confidence::Medium.pct(), Confidence::Low.pct()), (60, 60, 30));
        assert_eq!((RULE_NAME, RULE_VERSION), ("expresslrs-fhss", 2));
    }

    #[test]
    fn detects_2g4_lora_250hz() {
        let (idx, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(0xDEADBEEF, domain("ISM2G4"), r, 17, 0, 200, 64, 11);
        let d = detect(&bursts, &Config::default()).unwrap();
        assert_eq!(d.domain.name, "ISM2G4");
        assert_eq!(d.interval_us, 4000);
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.rate_candidates, 1 << idx);
        assert_eq!(d.confidence, Confidence::Medium);
    }

    #[test]
    fn hop_cadence_is_recovered_when_capture_starts_mid_hop() {
        let (_, r) = rate("LORA_2G4_250HZ");
        // start at slot 2: the first hop is seen for only two of its four slots
        let bursts = simulate(7, domain("ISM2G4"), r, 0, 2, 200, 0, 0);
        let d = detect(&bursts, &Config::default()).unwrap();
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.confidence, Confidence::Medium);
    }

    #[test]
    fn detects_eu868_50hz() {
        let (idx, r) = rate("LORA_900_50HZ");
        let bursts = simulate(42, domain("EU868"), r, 5, 0, 180, 16, 13);
        let d = detect(&bursts, &Config::default()).unwrap();
        assert_eq!(d.domain.name, "EU868");
        assert_eq!(d.interval_us, 20_000);
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.rate_candidates, 1 << idx);
        assert_eq!(d.confidence, Confidence::Medium);
    }

    #[test]
    fn flrc_1000hz_leaves_three_rate_candidates() {
        // 1000 Hz FLRC and both DVDA rates share the same on-air interval and cadence;
        // timing alone cannot tell them apart, and the detector must say so.
        let (_, r) = rate("FLRC_2G4_1000HZ");
        let bursts = simulate(99, domain("ISM2G4"), r, 0, 0, 240, 128, 0);
        let d = detect(&bursts, &Config::default()).unwrap();
        assert_eq!(d.interval_us, 1000);
        assert_eq!(d.hop_interval, 2);
        assert_eq!(d.rate_candidates.count_ones(), 3);
    }

    #[test]
    fn hop_interval_separates_flrc_500_from_lora_500() {
        let cfg = Config::default();
        let (fi, f) = rate("FLRC_2G4_500HZ");
        let (li, l) = rate("LORA_2G4_500HZ");
        let df = detect(&simulate(3, domain("ISM2G4"), f, 0, 0, 200, 0, 0), &cfg).unwrap();
        let dl = detect(&simulate(3, domain("ISM2G4"), l, 0, 0, 200, 0, 0), &cfg).unwrap();
        assert_eq!((df.hop_interval, df.rate_candidates), (2, 1 << fi));
        assert_eq!((dl.hop_interval, dl.rate_candidates), (4, 1 << li));
    }

    #[test]
    fn fixed_frequency_periodic_emitter_is_not_a_detection() {
        let d = domain("ISM2G4");
        let bursts: Vec<Burst> = (0..100).map(|n| Burst { t_us: 1_000_000 + n * 4000, freq_hz: d.channel_hz(40) }).collect();
        assert!(detect(&bursts, &Config::default()).is_none());
    }

    #[test]
    fn aperiodic_bursts_are_not_a_detection() {
        let d = domain("ISM2G4");
        let mut g = Rng(5);
        let mut t = 1_000_000u64;
        let bursts: Vec<Burst> = (0..120)
            .map(|_| {
                t += 300 + g.below(9000);
                Burst { t_us: t, freq_hz: d.channel_hz(g.below(80) as u8) }
            })
            .collect();
        assert!(detect(&bursts, &Config::default()).is_none());
    }

    #[test]
    fn off_grid_hopper_is_not_a_detection() {
        // periodic and hopping, but 400 kHz off the 2.4 GHz channel grid
        let d = domain("ISM2G4");
        let bursts: Vec<Burst> = (0..120u64)
            .map(|n| Burst { t_us: 1_000_000 + n * 4000, freq_hz: d.channel_hz(((n / 4) * 7 % 80) as u8) + 400_000 })
            .collect();
        assert!(detect(&bursts, &Config::default()).is_none());
    }

    #[test]
    fn too_few_bursts_is_not_a_detection() {
        let (_, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(1, domain("ISM2G4"), r, 0, 0, 8, 0, 0);
        assert!(detect(&bursts, &Config::default()).is_none());
    }
}
