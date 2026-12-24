// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Replay vectors for the rule `expresslrs-fhss` version 1.
//!
//! Each vector is a fixed burst list and the exact result the rule must give. The hop
//! sequences are pinned as literal channel numbers, so a change to the ported sequence
//! build shows up here too. **If an expected value here has to change, the rule's
//! behaviour changed: bump `RULE_VERSION`.**

use elrs_detector::{detect, Burst, Confidence, Config, HopSequence, DOMAINS, RULE_NAME, RULE_VERSION};

fn bursts(domain: &str, seed: u32, interval_us: u64, hop_interval: u64, packets: u64) -> Vec<Burst> {
    let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
    let seq = HopSequence::build(seed, dom);
    (0..packets)
        .map(|n| Burst { t_us: 1_000_000 + n * interval_us, freq_hz: dom.channel_hz(seq.channel_at((n / hop_interval) as usize)) })
        .collect()
}

fn first_channels(domain: &str, seed: u32, n: usize) -> Vec<u8> {
    let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
    HopSequence::build(seed, dom).as_slice()[..n].to_vec()
}

#[test]
fn rule_identity() {
    assert_eq!((RULE_NAME, RULE_VERSION), ("expresslrs-fhss", 1));
}

#[test]
fn pinned_hop_sequences() {
    assert_eq!(first_channels("ISM2G4", 0x1234_5678, 16), SEQ_ISM2G4);
    assert_eq!(first_channels("EU868", 0x1234_5678, 16), SEQ_EU868);
}

/// (domain, interval µs, hop interval, bursts used, distinct channels, sequence offset,
/// matched, compared, confidence)
type Summary = (&'static str, u32, u8, u16, u8, Option<(u16, u16, u16)>, Confidence);

fn summary(b: &[Burst], seed: Option<u32>) -> Option<Summary> {
    detect(b, seed, &Config::default()).map(|d| {
        (
            d.domain.name,
            d.interval_us,
            d.hop_interval,
            d.bursts_used,
            d.distinct_channels,
            d.sequence.map(|s| (s.offset, s.matched, s.compared)),
            d.confidence,
        )
    })
}

#[test]
fn vector_1_2g4_lora_250hz_with_its_seed() {
    let got = summary(&bursts("ISM2G4", 0x1234_5678, 4_000, 4, 200), Some(0x1234_5678));
    assert_eq!(got, EXPECT_1);
}

#[test]
fn vector_2_same_bursts_without_a_seed() {
    let got = summary(&bursts("ISM2G4", 0x1234_5678, 4_000, 4, 200), None);
    assert_eq!(got, EXPECT_2);
}

#[test]
fn vector_3_eu868_50hz_with_its_seed() {
    let got = summary(&bursts("EU868", 0x1234_5678, 20_000, 4, 160), Some(0x1234_5678));
    assert_eq!(got, EXPECT_3);
}

#[test]
fn vector_4_fixed_frequency_is_nothing() {
    let b: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: n * 4_000, freq_hz: 2_440_400_000 }).collect();
    assert_eq!(summary(&b, None), None);
}

const SEQ_ISM2G4: [u8; 16] = [40, 19, 55, 78, 11, 12, 22, 6, 4, 24, 32, 64, 39, 47, 53, 20];
const SEQ_EU868: [u8; 16] = [6, 2, 12, 1, 3, 11, 10, 8, 0, 4, 7, 5, 9, 6, 9, 2];
const EXPECT_1: Option<Summary> = Some(("ISM2G4", 4_000, 4, 200, 50, Some((0, 50, 50)), Confidence::High));
const EXPECT_2: Option<Summary> = Some(("ISM2G4", 4_000, 4, 200, 50, None, Confidence::Medium));
const EXPECT_3: Option<Summary> = Some(("EU868", 20_000, 4, 160, 13, Some((0, 40, 40)), Confidence::High));
