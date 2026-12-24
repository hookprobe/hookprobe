// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # elrs-detector
//!
//! Receive-only detector for **ExpressLRS** radio-control links — Layer 3 of the drone
//! detection model, starting with the one link family whose protocol is fully open.
//!
//! ExpressLRS is MIT-licensed open source, so nothing here is reverse-engineered: the
//! channel plans, air rates, PRNG and hop-sequence build are ported from the firmware
//! source (see each module for the file it came from).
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
pub mod fhss;
pub mod rates;

pub use detect::{detect, Burst, Confidence, Config, Detection, SequenceMatch, MAX_CONFIDENCE, RULE_NAME, RULE_VERSION};
pub use domains::{Band, Domain, DOMAINS};
pub use fhss::{seed_from_uid, HopSequence, Lcg};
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

    /// Synthesise the bursts an ExpressLRS transmitter would produce.
    #[allow(clippy::too_many_arguments)]
    fn simulate(
        seed: u32,
        dom: &Domain,
        rate: &AirRate,
        seq_offset: usize,
        first_slot: u64,
        slots: u64,
        tlm_every: u64,
        drop_mod: u64,
    ) -> Vec<Burst> {
        let seq = HopSequence::build(seed, dom);
        let mut out = Vec::new();
        for n in first_slot..first_slot + slots {
            if tlm_every > 0 && n % tlm_every == tlm_every - 1 {
                continue; // telemetry slot: the transmitter is silent
            }
            if drop_mod > 0 && (n * 7 + 3) % drop_mod == 0 {
                continue; // a burst the sensor missed
            }
            let block = (n / rate.hop_interval as u64) as usize;
            let ch = seq.channel_at(seq_offset + block);
            let jitter = ((n * 37) % 41) as i64 - 20;
            let t = (1_000_000 + n * rate.interval_us as u64) as i64 + jitter;
            out.push(Burst { t_us: t as u64, freq_hz: dom.channel_hz(ch) });
        }
        out
    }

    // ---- PRNG and sequence ----

    #[test]
    fn seed_from_uid_follows_the_firmware_expression() {
        let uid = [0xAA, 0xBB, 0x12, 0x34, 0x56, 0x78];
        // the first two UID bytes do not enter the seed
        assert_eq!(seed_from_uid(&uid, 0), 0x1234_5678);
        assert_eq!(seed_from_uid(&[0, 0, 0x12, 0x34, 0x56, 0x78], 0), 0x1234_5678);
        // the protocol version is XORed into the last byte only
        assert_eq!(seed_from_uid(&uid, 4), 0x1234_567C);
        assert_eq!(seed_from_uid(&[0xFF; 6], 15), 0xFFFF_FFF0);
    }

    #[test]
    fn lcg_matches_known_sequence() {
        // a=214013, c=2531011, m=2^31, output seed>>16. First two checked by hand:
        // 2531011>>16 = 38; (214013*2531011 + 2531011) mod 2^31 = 505908858, >>16 = 7719.
        let mut g = Lcg::new(0);
        assert_eq!(g.next(), 38);
        assert_eq!(g.next(), 7719);
        assert_eq!(g.next(), 21238);
        assert_eq!(g.next(), 2437);
    }

    #[test]
    fn sequence_lengths_match_firmware_rule() {
        for (name, len) in [("ISM2G4", 240), ("FCC915", 240), ("AU915", 240), ("EU868", 247), ("US433", 256), ("IN866", 256), ("AU433", 255)] {
            assert_eq!(HopSequence::build(1, domain(name)).len(), len, "{name}");
        }
    }

    #[test]
    fn every_block_starts_on_sync_and_is_a_permutation() {
        for dom in DOMAINS.iter() {
            let seq = HopSequence::build(0xC0FFEE, dom);
            let c = dom.channels as usize;
            for block in seq.as_slice().chunks(c) {
                assert_eq!(block[0], dom.sync_channel(), "{}", dom.name);
                let mut seen = vec![false; c];
                for &ch in block {
                    assert!(!seen[ch as usize], "{} repeats a channel", dom.name);
                    seen[ch as usize] = true;
                }
            }
        }
    }

    #[test]
    fn different_seeds_give_different_sequences() {
        let d = domain("ISM2G4");
        assert_ne!(HopSequence::build(1, d).as_slice(), HopSequence::build(2, d).as_slice());
    }

    #[test]
    fn channel_frequency_round_trips() {
        for dom in DOMAINS.iter() {
            for ch in 0..dom.channels {
                assert_eq!(dom.channel_of(dom.channel_hz(ch), 50_000), Some(ch), "{} ch {ch}", dom.name);
            }
        }
        assert_eq!(domain("ISM2G4").channel_of(2_440_900_000, 100_000), None); // between channels
    }

    // ---- detector ----

    #[test]
    fn detects_2g4_lora_250hz_with_seed() {
        let (idx, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(0xDEADBEEF, domain("ISM2G4"), r, 17, 0, 200, 64, 11);
        let d = detect(&bursts, Some(0xDEADBEEF), &Config::default()).unwrap();
        assert_eq!(d.domain.name, "ISM2G4");
        assert_eq!(d.interval_us, 4000);
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.rate_candidates, 1 << idx);
        assert_eq!(d.confidence, Confidence::High);
        let s = d.sequence.unwrap();
        assert_eq!(s.matched, s.compared);
        assert_eq!(s.offset, 17);
    }

    #[test]
    fn without_seed_the_ceiling_is_medium() {
        let (_, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(0xDEADBEEF, domain("ISM2G4"), r, 0, 0, 200, 64, 11);
        let d = detect(&bursts, None, &Config::default()).unwrap();
        assert_eq!(d.confidence, Confidence::Medium);
        assert!(d.sequence.is_none());
        assert_eq!(d.hop_interval, 4);
    }

    #[test]
    fn wrong_seed_does_not_reach_high() {
        let (_, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(0xDEADBEEF, domain("ISM2G4"), r, 0, 0, 200, 64, 11);
        let d = detect(&bursts, Some(0x12345678), &Config::default()).unwrap();
        assert_eq!(d.confidence, Confidence::Medium);
        let s = d.sequence.unwrap();
        assert!((s.matched as u32) * 2 < s.compared as u32, "matched {} of {}", s.matched, s.compared);
    }

    #[test]
    fn hop_phase_is_recovered_when_capture_starts_mid_hop() {
        let (_, r) = rate("LORA_2G4_250HZ");
        // start at slot 2: the first hop is seen for only two of its four slots
        let bursts = simulate(7, domain("ISM2G4"), r, 0, 2, 200, 0, 0);
        let d = detect(&bursts, Some(7), &Config::default()).unwrap();
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.confidence, Confidence::High);
    }

    #[test]
    fn detects_eu868_50hz() {
        let (idx, r) = rate("LORA_900_50HZ");
        let bursts = simulate(42, domain("EU868"), r, 5, 0, 180, 16, 13);
        let d = detect(&bursts, Some(42), &Config::default()).unwrap();
        assert_eq!(d.domain.name, "EU868");
        assert_eq!(d.interval_us, 20_000);
        assert_eq!(d.hop_interval, 4);
        assert_eq!(d.rate_candidates, 1 << idx);
        assert_eq!(d.confidence, Confidence::High);
    }

    #[test]
    fn flrc_1000hz_leaves_three_rate_candidates() {
        // 1000 Hz FLRC and both DVDA rates share the same on-air interval and cadence;
        // timing alone cannot tell them apart, and the detector must say so.
        let (_, r) = rate("FLRC_2G4_1000HZ");
        let bursts = simulate(99, domain("ISM2G4"), r, 0, 0, 240, 128, 0);
        let d = detect(&bursts, None, &Config::default()).unwrap();
        assert_eq!(d.interval_us, 1000);
        assert_eq!(d.hop_interval, 2);
        assert_eq!(d.rate_candidates.count_ones(), 3);
    }

    #[test]
    fn hop_interval_separates_flrc_500_from_lora_500() {
        let cfg = Config::default();
        let (fi, f) = rate("FLRC_2G4_500HZ");
        let (li, l) = rate("LORA_2G4_500HZ");
        let df = detect(&simulate(3, domain("ISM2G4"), f, 0, 0, 200, 0, 0), None, &cfg).unwrap();
        let dl = detect(&simulate(3, domain("ISM2G4"), l, 0, 0, 200, 0, 0), None, &cfg).unwrap();
        assert_eq!((df.hop_interval, df.rate_candidates), (2, 1 << fi));
        assert_eq!((dl.hop_interval, dl.rate_candidates), (4, 1 << li));
    }

    #[test]
    fn fixed_frequency_periodic_emitter_is_not_a_detection() {
        let d = domain("ISM2G4");
        let bursts: Vec<Burst> = (0..100).map(|n| Burst { t_us: 1_000_000 + n * 4000, freq_hz: d.channel_hz(40) }).collect();
        assert!(detect(&bursts, None, &Config::default()).is_none());
    }

    #[test]
    fn aperiodic_bursts_are_not_a_detection() {
        let d = domain("ISM2G4");
        let mut g = Lcg::new(5);
        let mut t = 1_000_000u64;
        let bursts: Vec<Burst> = (0..120)
            .map(|_| {
                t += 300 + g.next() as u64 % 9000;
                Burst { t_us: t, freq_hz: d.channel_hz(g.next_n(80)) }
            })
            .collect();
        assert!(detect(&bursts, None, &Config::default()).is_none());
    }

    #[test]
    fn off_grid_hopper_is_not_a_detection() {
        // periodic and hopping, but 400 kHz off the 2.4 GHz channel grid
        let d = domain("ISM2G4");
        let bursts: Vec<Burst> = (0..120u64)
            .map(|n| Burst { t_us: 1_000_000 + n * 4000, freq_hz: d.channel_hz(((n / 4) * 7 % 80) as u8) + 400_000 })
            .collect();
        assert!(detect(&bursts, None, &Config::default()).is_none());
    }

    #[test]
    fn too_few_bursts_is_not_a_detection() {
        let (_, r) = rate("LORA_2G4_250HZ");
        let bursts = simulate(1, domain("ISM2G4"), r, 0, 0, 8, 0, 0);
        assert!(detect(&bursts, None, &Config::default()).is_none());
    }

    #[test]
    fn small_channel_plan_needs_many_hops_before_high() {
        // AU433 has 3 channels, so a seed's sequence matches by chance easily: a short
        // capture must not be called High even when every hop agrees.
        let (_, r) = rate("LORA_900_200HZ");
        let bursts = simulate(11, domain("AU433"), r, 0, 0, 120, 0, 0); // 30 hops
        let d = detect(&bursts, Some(11), &Config::default()).unwrap();
        assert_ne!(d.confidence, Confidence::High);
    }
}
