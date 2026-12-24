// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Replay vectors for the rule `unknown-frequency-hopper` version 1.
//!
//! Each vector is a fixed burst list (built by the fixed generator below, which must
//! never change) and the exact result the rule must give. **If an expected value here
//! has to change, the rule's behaviour changed: bump `RULE_VERSION`.**

use hop_detector::{detect_hopper, Burst, Config, Confidence, Hopper, RULE_NAME, RULE_VERSION};

/// Fixed generator: frequency `start + c * spacing` with `c` from a 64-bit LCG, a new
/// channel every `dwell` packets, one packet per `interval` µs from t = 1 s.
fn vector(seed: u64, start: u64, spacing: u64, channels: u64, interval: u64, dwell: u64, packets: u64) -> Vec<Burst> {
    let mut state = seed;
    let mut ch = 0;
    (0..packets)
        .map(|p| {
            if p % dwell == 0 {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                ch = (state >> 33) % channels;
            }
            Burst { t_us: 1_000_000 + p * interval, freq_hz: start + ch * spacing }
        })
        .collect()
}

#[test]
fn rule_identity() {
    assert_eq!((RULE_NAME, RULE_VERSION), ("unknown-frequency-hopper", 1));
}

#[test]
fn vector_1_sub_ghz_hopper() {
    let got = detect_hopper(&vector(7, 860_165_000, 260_000, 100, 6_667, 1, 120), &Config::default());
    assert_eq!(got, EXPECT_1);
}

#[test]
fn vector_2_2g4_hopper_with_dwell() {
    let got = detect_hopper(&vector(11, 2_406_000_000, 1_000_000, 70, 4_000, 4, 240), &Config::default());
    assert_eq!(got, EXPECT_2);
}

#[test]
fn vector_3_fixed_frequency_is_nothing() {
    assert_eq!(detect_hopper(&vector(3, 2_437_000_000, 0, 1, 5_000, 1, 100), &Config::default()), None);
}

const EXPECT_1: Option<Hopper> = Some(Hopper {
    low_hz: 860_165_000,
    high_hz: 885_905_000,
    distinct_channels: 72,
    channel_changes: 117,
    bursts_used: 120,
    interval_us: 6_667,
    interval_fit_pct: 100,
    spacing_hz: Some(260_000),
    confidence: Confidence::Medium,
});
const EXPECT_2: Option<Hopper> = Some(Hopper {
    low_hz: 2_406_000_000,
    high_hz: 2_475_000_000,
    distinct_channels: 39,
    channel_changes: 58,
    bursts_used: 240,
    interval_us: 4_000,
    interval_fit_pct: 100,
    spacing_hz: Some(1_000_000),
    confidence: Confidence::Medium,
});
