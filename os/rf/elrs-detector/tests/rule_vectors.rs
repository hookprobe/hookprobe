// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Replay vectors for the rule `expresslrs-fhss` version 2.
//!
//! Each vector is a fixed burst list and the exact result the rule must give. The burst
//! lists come from the crate's test transmitter (`sim::hop_channel`), whose first hops
//! are pinned below as literal channel numbers so a change to it shows up here too.
//! **If an expected value here has to change, the rule's behaviour changed: bump
//! `RULE_VERSION`.**

use elrs_detector::{detect, sim, Burst, Confidence, Config, DOMAINS, RULE_NAME, RULE_VERSION};

fn bursts(domain: &str, seed: u32, interval_us: u64, hop_interval: u64, packets: u64) -> Vec<Burst> {
    let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
    (0..packets)
        .map(|n| Burst { t_us: 1_000_000 + n * interval_us, freq_hz: dom.channel_hz(sim::hop_channel(seed, n / hop_interval, dom.channels)) })
        .collect()
}

fn first_channels(seed: u32, channels: u8, n: u64) -> Vec<u8> {
    (0..n).map(|hop| sim::hop_channel(seed, hop, channels)).collect()
}

#[test]
fn rule_identity() {
    assert_eq!((RULE_NAME, RULE_VERSION), ("expresslrs-fhss", 2));
}

#[test]
fn pinned_test_transmitter() {
    assert_eq!(first_channels(0x1234_5678, 80, 16), HOPS_80);
    assert_eq!(first_channels(0x1234_5678, 13, 16), HOPS_13);
}

/// (domain, interval µs, hop interval, bursts used, distinct channels, confidence)
type Summary = (&'static str, u32, u8, u16, u8, Confidence);

fn summary(b: &[Burst]) -> Option<Summary> {
    detect(b, &Config::default()).map(|d| (d.domain.name, d.interval_us, d.hop_interval, d.bursts_used, d.distinct_channels, d.confidence))
}

#[test]
fn vector_1_2g4_lora_250hz() {
    let got = summary(&bursts("ISM2G4", 0x1234_5678, 4_000, 4, 200));
    assert_eq!(got, EXPECT_1);
}

#[test]
fn vector_2_eu868_50hz() {
    let got = summary(&bursts("EU868", 0x1234_5678, 20_000, 4, 160));
    assert_eq!(got, EXPECT_2);
}

#[test]
fn vector_3_a_new_channel_every_packet_has_no_confirmed_cadence() {
    let got = summary(&bursts("ISM2G4", 0x1234_5678, 4_000, 1, 200));
    assert_eq!(got, EXPECT_3);
}

#[test]
fn vector_4_fixed_frequency_is_nothing() {
    let b: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: n * 4_000, freq_hz: 2_440_400_000 }).collect();
    assert_eq!(summary(&b), None);
}

const HOPS_80: [u8; 16] = [67, 78, 24, 53, 69, 1, 16, 39, 19, 78, 60, 27, 37, 47, 3, 74];
const HOPS_13: [u8; 16] = [7, 5, 0, 12, 3, 11, 8, 5, 9, 10, 0, 12, 5, 10, 3, 10];
const EXPECT_1: Option<Summary> = Some(("ISM2G4", 4_000, 4, 200, 37, Confidence::Medium));
const EXPECT_2: Option<Summary> = Some(("EU868", 20_000, 4, 160, 12, Confidence::Medium));
const EXPECT_3: Option<Summary> = Some(("ISM2G4", 4_000, 0, 200, 76, Confidence::Low));
