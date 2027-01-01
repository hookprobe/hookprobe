// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every packet here is made up, by an encoder written from the document's steps for a
//! sender. The worked values are the document's own. No device's packet has been read.

use super::*;
use crate::signal::{Reader, Received};
use crate::track::{Limits, Place, Setup, Step, Tracker};

/// A small generator of repeatable numbers.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
}

/// Fields laid one after another, each with its lowest bit first, as the document's
/// example of the bit order does.
#[derive(Clone, Default)]
struct Bits(Vec<bool>);
impl Bits {
    fn put(mut self, value: i64, width: usize) -> Self {
        self.0.extend((0..width).map(|k| value >> k & 1 == 1));
        self
    }
    fn bytes(&self) -> Vec<u8> {
        assert_eq!(self.0.len() % 8, 0);
        self.0.chunks(8).map(|byte| byte.iter().enumerate().map(|(k, one)| (*one as u8) << k).sum()).collect()
    }
}

/// What a sender puts into one packet, as codes.
#[derive(Clone, Copy, Debug)]
struct Sent {
    version: i64,
    signature: i64,
    key: i64,
    forward: i64,
    payload_type: i64,
    table: i64,
    address: i64,
    relay: i64,
    time: i64,
    state: i64,
    category: i64,
    emergency: i64,
    lat: i64,
    lon: i64,
    speed: i64,
    altitude: i64,
    climb: i64,
    track: i64,
    quality: i64,
}

/// A glider over the middle of the North Sea, where none is.
const GLIDER: Sent = Sent {
    version: 1,
    signature: 0,
    key: 0,
    forward: 0,
    payload_type: 2,
    table: 6,
    address: 0xABCDEF,
    relay: 0,
    time: 17,
    state: 2,
    category: 4,
    emergency: 1,
    lat: 56 * 93_206,
    lon: 3 * 46_603,
    speed: 0x45,
    altitude: 0x0528,
    climb: 0x148,
    track: 128,
    quality: 0x2A51,
};

impl Sent {
    fn data(&self) -> Vec<u8> {
        Bits::default()
            .put(self.payload_type, 8).put(self.table, 6).put(self.address, 24).put(0, 1).put(self.relay, 1)
            .put(self.time, 6).put(self.state, 2).put(self.category, 5).put(self.emergency, 3)
            .put(self.lat, 24).put(self.lon, 24).put(self.speed, 8).put(self.altitude, 14)
            .put(self.climb, 9).put(self.track, 9).put(self.quality, 15).put(1, 1)
            .bytes()
    }
    fn packet(&self) -> Vec<u8> {
        packet(self, &self.data())
    }
    fn read(&self) -> Result<Packet, Error> {
        read(&self.packet())
    }
    fn traffic(&self) -> Traffic {
        match self.read().unwrap().message {
            Message::Traffic(t) => t,
            other => panic!("{other:?}"),
        }
    }
}

/// The document's scrambling, in the direction a sender runs it, with the key in it.
fn scramble(data: &mut [u8], key: [u32; 4]) {
    let mut v: Vec<u32> = data.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let n = v.len();
    let mut z = v[n - 1];
    let mut sum = 0u32;
    for _ in 0..6 {
        sum = sum.wrapping_add(0x9E37_79B9);
        let e = (sum >> 2 & 3) as usize;
        for p in 0..n {
            let y = v[(p + 1) % n];
            let mx = ((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)) ^ (sum ^ y).wrapping_add(key[(p & 3) ^ e] ^ z);
            v[p] = v[p].wrapping_add(mx);
            z = v[p];
        }
    }
    data.chunks_mut(4).zip(v).for_each(|(c, w)| c.copy_from_slice(&w.to_le_bytes()));
}

/// The check sequence by long division over single bits.
fn divided(data: &[u8]) -> u32 {
    let mut rest = 0u32;
    for bit in data.iter().flat_map(|b| (0..8).rev().map(move |k| b >> k & 1)).chain([0; 24]) {
        rest = rest << 1 | bit as u32;
        if rest >> 24 & 1 == 1 {
            rest ^= 0x1FF_F409;
        }
    }
    rest
}

/// Header, data and check sequence behind a length.
fn packet(sent: &Sent, data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    if sent.key != 3 && data.len() >= 8 && data.len().is_multiple_of(4) {
        scramble(&mut data, [0; 4]);
    }
    let mut out = Bits::default().put(sent.version, 4).put(sent.signature, 1).put(sent.key, 2).put(sent.forward, 1).bytes();
    out.extend(data);
    let check = divided(&out);
    out.extend(&check.to_be_bytes()[1..]);
    out.insert(0, out.len() as u8);
    out
}

// ---- the layout ----

#[test]
fn bits_are_laid_as_in_the_documents_example() {
    // A = 0x12AA in 14 bits, then B = 0x355 in 10: the document's bit sequence
    assert_eq!(Bits::default().put(0x12AA, 14).put(0x355, 10).bytes(), [0b1010_1010, 0b0101_0010, 0b1101_0101]);
    let words = [u32::from_le_bytes([0xAA, 0x52, 0xD5, 0]), 0, 0, 0, 0];
    assert_eq!((field(&words, 0, 14), field(&words, 14, 10)), (0x12AA, 0x355));
}

#[test]
fn the_check_sequence_is_the_one_used_on_1090_mhz() {
    let mut noise = Lcg(1);
    for length in [1, 2, 11, 21, 100] {
        let data: Vec<u8> = (0..length).map(|_| noise.next(256) as u8).collect();
        assert_eq!(check_sequence(&data), divided(&data));
        assert_eq!(check_sequence(&data), adsb_decoder::parity(&data));
    }
}

#[test]
fn a_report_reads_back_field_by_field() {
    let p = GLIDER.read().unwrap();
    assert_eq!((p.version, p.signed, p.relayed), (1, false, false));
    assert_eq!(p.sender, Sender { table: 6, address: 0xABCDEF });
    assert!(!p.sender.is_random() && !p.sender.is_icao());
    assert_eq!(
        p.message,
        Message::Traffic(Traffic {
            quarter_seconds: Some(17),
            state: FlightState::Airborne,
            category: 4,
            kind: Kind::Crewed,
            emergency: 1,
            position: Position::At(Place { lat: 560_000_000, lon: 30_000_000 }),
            speed_quarter_mps: Value::Is(2 * (64 + 5) - 64),
            altitude_m: Value::Is(1_000),
            climb_eighth_mps: Value::Is(-80),
            track_512: Some(128),
            quality: 0x2A51,
        })
    );
    assert_eq!(GLIDER.packet().len(), 1 + TRAFFIC_LENGTH as usize);
}

#[test]
fn the_documents_worked_values_come_out() {
    for (code, want) in [(0x140, 0), (0x528, 1_000)] {
        assert_eq!(Sent { altitude: code, ..GLIDER }.traffic().altitude_m, Value::Is(want));
    }
    assert_eq!(Sent { altitude: 0, ..GLIDER }.traffic().altitude_m, Value::AtLimit(-320));
    assert_eq!(Sent { altitude: 0x3FFE, ..GLIDER }.traffic().altitude_m, Value::AtLimit(61_104));
    // quarters of a metre a second
    for (code, want) in [(0, 0), (1, 1), (3, 3), (0xC4, 480)] {
        assert_eq!(Sent { speed: code, ..GLIDER }.traffic().speed_quarter_mps, Value::Is(want));
    }
    assert_eq!(Sent { speed: 0xFE, ..GLIDER }.traffic().speed_quarter_mps, Value::AtLimit(4 * 236));
    // eighths of a metre a second
    for (code, want) in [(0, 0), (1, 1), (0x101, -1), (0x48, 80), (0x148, -80), (0x100, 0), (0x0FE, 944)] {
        assert_eq!(Sent { climb: code, ..GLIDER }.traffic().climb_eighth_mps, Value::Is(want), "{code:#x}");
    }
    assert_eq!(Sent { climb: 0x0FF, ..GLIDER }.traffic().climb_eighth_mps, Value::AtLimit(8 * 119));
    assert_eq!(Sent { climb: 0x1FE, ..GLIDER }.traffic().climb_eighth_mps, Value::AtLimit(-8 * 118));
}

#[test]
fn every_speed_altitude_and_rate_comes_back_from_the_documents_way_of_encoding() {
    // "the largest exponent for which the value is at least 2^(N+e) - 2^N"
    let encoded = |value: i64, n: u32| {
        let e = (0..4).rev().find(|e| value >= (1 << (n + e)) - (1 << n)).unwrap();
        (e as i64) << n | (value - (1 << (n + e)) + (1 << n)) >> e
    };
    for quarter in 0..944 {
        let Value::Is(read) = Sent { speed: encoded(quarter, 6), ..GLIDER }.traffic().speed_quarter_mps else { panic!("{quarter}") };
        assert!((0..8).contains(&(quarter - read as i64)), "{quarter}: {read}");
    }
    for metres in (-319..61_100).step_by(37) {
        let Value::Is(read) = Sent { altitude: encoded(metres + 320, 12), ..GLIDER }.traffic().altitude_m else { panic!("{metres}") };
        assert!((0..8).contains(&(metres - read as i64)), "{metres}: {read}");
    }
}

#[test]
fn what_is_not_available_is_never_a_measurement() {
    for version in [0, 1] {
        let t = Sent { version, speed: 0xFF, altitude: 0x3FFF, climb: 0x1FF, time: 60, ..GLIDER }.traffic();
        assert_eq!((t.speed_quarter_mps, t.altitude_m, t.climb_eighth_mps), (Value::NotAvailable, Value::NotAvailable, Value::NotAvailable));
        assert_eq!((t.track_512, t.quarter_seconds), (None, None));
        // no way it moves when it does not move
        assert_eq!(Sent { version, speed: 0, ..GLIDER }.traffic().track_512, None);
        assert_eq!(Sent { version, speed: 1, track: 511, time: 59, ..GLIDER }.traffic().track_512, Some(511));
        assert_eq!(Sent { version, time: 59, ..GLIDER }.traffic().quarter_seconds, Some(59));
    }
}

#[test]
fn each_issue_has_its_own_mark_for_no_position() {
    let at = |version, lat, lon| Sent { version, lat, lon, ..GLIDER }.traffic().position;
    for (version, none) in [(0, 0xFF_FFFF), (1, 0x80_0000)] {
        assert_eq!(at(version, none, none), Position::NotAvailable);
        assert_eq!(at(version, none, 7), Position::NotAvailable);
        assert_eq!(at(version, 7, none), Position::NotAvailable);
    }
    // the other issue's mark is a number like any other: one step south and west of 0, 0,
    // and one just beyond the pole
    assert_eq!(at(1, 0xFF_FFFF, 0xFF_FFFF), Position::At(Place { lat: -107, lon: -215 }));
    assert_eq!(at(0, 0x80_0000, 0), Position::OffGlobe);
}

#[test]
fn a_place_is_within_half_a_unit_of_what_was_sent_and_on_the_globe() {
    let mut noise = Lcg(2);
    for _ in 0..2_000 {
        let (lat, lon) = (noise.next(2 * 90 * 93_206) as i64 - 90 * 93_206, noise.next(2 * 180 * 46_603) as i64 - 180 * 46_603);
        let Position::At(place) = Sent { lat, lon, ..GLIDER }.traffic().position else { panic!("{lat} {lon}") };
        assert!((place.lat as f64 - lat as f64 * 1e7 / 93_206.0).abs() <= 0.501, "{lat}");
        assert!((place.lon as f64 - lon as f64 * 1e7 / 46_603.0).abs() <= 0.501, "{lon}");
    }
    let at = |lat, lon| Sent { lat, lon, ..GLIDER }.traffic().position;
    assert_eq!(at(90 * 93_206, 180 * 46_603), Position::At(Place { lat: 900_000_000, lon: 1_800_000_000 }));
    assert_eq!(at(-90 * 93_206, -180 * 46_603), Position::At(Place { lat: -900_000_000, lon: -1_800_000_000 }));
    assert_eq!((at(90 * 93_206 + 1, 0), at(0, 180 * 46_603 + 1), at(0, -180 * 46_603 - 1)), (Position::OffGlobe, Position::OffGlobe, Position::OffGlobe));
}

#[test]
fn what_a_sender_says_it_is() {
    let kind = |version, category| Sent { version, category, ..GLIDER }.traffic().kind;
    for version in [0, 1] {
        assert_eq!(kind(version, 0), Kind::NotSaid);
        assert!((1..=10).all(|c| kind(version, c) == Kind::Crewed));
        assert!((11..=13).all(|c| kind(version, c) == Kind::Uncrewed));
        assert!((18..=31).all(|c| kind(version, c) == Kind::Reserved));
    }
    // four numbers Issue 2 gave a meaning
    assert!((14..=17).all(|c| kind(0, c) == Kind::Reserved));
    assert_eq!([14, 15, 16, 17].map(|c| kind(1, c)), [Kind::Model, Kind::Crewed, Kind::Crewed, Kind::Crewed]);
    let states = [0, 1, 2, 3].map(|state| Sent { state, ..GLIDER }.traffic().state);
    assert_eq!(states, [FlightState::Undefined, FlightState::OnGround, FlightState::Airborne, FlightState::Reserved]);
    assert_eq!(Sent { category: 31, emergency: 6, ..GLIDER }.traffic().emergency, 6);
}

// ---- what is refused ----

#[test]
fn a_changed_bit_is_refused_wherever_it_is() {
    let good = GLIDER.packet();
    for bit in 8..8 * good.len() {
        let mut bad = good.clone();
        bad[bit / 8] ^= 0x80 >> (bit % 8);
        // the bit that names the other error control is looked at first
        let want = if bit == 8 { Error::ForwardCorrection } else { Error::CheckSequence };
        assert_eq!(read(&bad), Err(want), "bit {bit}");
    }
}

#[test]
fn a_length_that_does_not_fit_is_refused() {
    let good = GLIDER.packet();
    for cut in 0..good.len() {
        assert_eq!(read(&good[..cut]), Err(Error::Length), "{cut}");
    }
    let mut more = good.clone();
    more.push(0);
    assert_eq!(read(&more), Err(Error::Length));
    for length in 0..5u8 {
        assert_eq!(read(&[&[length][..], &vec![0; length as usize]].concat()), Err(Error::Length));
    }
    assert_eq!((read_network(&[]), read_network(&[0; 4]), read_network(&[0; 256])), (Err(Error::Length), Err(Error::Length), Err(Error::Length)));
    // the longest there can be is read as far as its check sequence
    assert_eq!(read_network(&[1; 255]), Err(Error::CheckSequence));
}

#[test]
fn a_signature_is_announced_and_may_be_there_or_not() {
    let signed = Sent { signature: 1, ..GLIDER };
    let mut bytes = signed.packet();
    assert!(read(&bytes).unwrap().signed);
    bytes.extend([0x5A; SIGNATURE_BYTES]);
    assert_eq!(read(&bytes), signed.read());
    bytes.pop();
    assert_eq!(read(&bytes), Err(Error::Length));
    // one that was not announced is no part of the packet
    assert_eq!(read(&[GLIDER.packet(), vec![0x5A; SIGNATURE_BYTES]].concat()), Err(Error::Length));
}

#[test]
fn a_later_version_and_a_key_set_aside_are_refused_and_not_tried() {
    for version in 2..16 {
        assert_eq!(Sent { version, ..GLIDER }.read(), Err(Error::Version(version as u8)));
    }
    for (version, key) in [(0, 1), (0, 2), (0, 3), (1, 1), (1, 2)] {
        assert_eq!(Sent { version, key, ..GLIDER }.read(), Err(Error::Key(key as u8)));
    }
    // in Issue 2 number 3 is "not scrambled"
    assert_eq!(Sent { key: 3, ..GLIDER }.read(), GLIDER.read());
    assert_eq!(Sent { forward: 1, ..GLIDER }.read(), Err(Error::ForwardCorrection));
}

#[test]
fn any_other_payload_is_named_and_not_read() {
    for payload_type in (0..256).filter(|t| *t != 2) {
        let p = Sent { payload_type, ..GLIDER }.read().unwrap();
        assert_eq!((p.message, p.sighting(0)), (Message::Other { payload_type: payload_type as u8 }, None));
    }
    // of every length there can be, and a traffic report only of its own
    for words in 2..=62usize {
        let mut data = vec![4u8; 4 * words];
        assert_eq!(read(&packet(&GLIDER, &data)).unwrap().message, Message::Other { payload_type: 4 }, "{words} words");
        data[0] = 2;
        assert_eq!(read(&packet(&GLIDER, &data)).is_ok(), words == 5, "{words} words");
        if words != 5 {
            assert_eq!(read(&packet(&GLIDER, &data)), Err(Error::TrafficLength));
        }
    }
    for bytes in [1, 3, 4, 5, 7, 9, 21, 22, 23] {
        assert_eq!(read(&packet(&GLIDER, &vec![2; bytes])), Err(Error::DataLength), "{bytes} bytes");
    }
}

#[test]
fn any_bytes_at_all_give_an_answer() {
    let mut noise = Lcg(3);
    for _ in 0..200_000 {
        let mut bytes: Vec<u8> = (0..noise.next(80)).map(|_| noise.next(256) as u8).collect();
        if let Some(first) = bytes.first_mut() {
            *first = noise.next(80) as u8;
        }
        let _ = read(&bytes);
    }
    // and any data behind a check sequence that holds
    for _ in 0..20_000 {
        let data: Vec<u8> = (0..20).map(|k| if k == 0 { 2 } else { noise.next(256) as u8 }).collect();
        let Message::Traffic(t) = read(&packet(&GLIDER, &data)).unwrap().message else { panic!() };
        if let Position::At(place) = t.position {
            assert!(place.is_on_globe());
        }
        assert!(t.quarter_seconds.is_none_or(|q| q < 60) && t.track_512.is_none_or(|t| t < 512) && t.quality < 1 << 15);
    }
}

// ---- several senders ----

fn tracker() -> Tracker<8> {
    let limits = Limits { max_knots10: 4_000, place_error_m: 200 };
    Tracker::new(Setup { limits, time_slack_ms: 100, forget_after_ms: 60_000, together_ms: 10_000 }).unwrap()
}

#[test]
fn what_the_tracker_is_handed() {
    let s = GLIDER.read().unwrap().sighting(1_234).unwrap();
    assert_eq!((s.at_ms, s.place), (1_234, Place { lat: 560_000_000, lon: 30_000_000 }));
    // the same address in another table is another sender
    let other = Sent { table: 7, ..GLIDER }.read().unwrap().sighting(1_234).unwrap();
    assert_ne!(s.key, other.key);
    assert_ne!(s.key, Sent { address: 0xABCDEE, ..GLIDER }.read().unwrap().sighting(0).unwrap().key);
    // a random address is a sender like any other for the time it lasts
    let random = Sent { table: 0, ..GLIDER }.read().unwrap();
    assert!(random.sender.is_random() && random.sighting(0).is_some());
    // nothing without a place, and nothing relayed
    assert_eq!(Sent { lat: 0x80_0000, ..GLIDER }.read().unwrap().sighting(0), None);
    assert_eq!(Sent { lat: 90 * 93_206 + 1, ..GLIDER }.read().unwrap().sighting(0), None);
    let relayed = Sent { relay: 1, ..GLIDER }.read().unwrap();
    assert!(relayed.relayed && matches!(relayed.message, Message::Traffic(_)));
    assert_eq!(relayed.sighting(0), None);
}

#[test]
fn aircraft_that_jump_together_are_counted_and_the_others_are_not() {
    let mut tracker = tracker();
    let mut last = Vec::new();
    for second in 0..12i64 {
        for aircraft in 0..4i64 {
            // 40 m/s north, each its own way east; from second 8 on, two are a degree away
            let east = if second >= 8 && aircraft < 2 { 46_603 } else { 0 };
            let sent = Sent { table: 5, address: 100 + aircraft, lat: GLIDER.lat + 33 * second, lon: GLIDER.lon + 9_000 * aircraft + east, ..GLIDER };
            let p = sent.read().unwrap();
            assert!(p.sender.is_icao());
            let step = tracker.report(&p.sighting((1_000 * second + 10 * aircraft) as u64).unwrap()).unwrap();
            if let Step::Implausible { together, .. } = step {
                last.push((second, aircraft, together));
            }
        }
    }
    assert_eq!(last, [(8, 0, 1), (8, 1, 2)]);
    assert_eq!((tracker.senders(), tracker.stats().first), (4, 4));
}

// ---- from samples to packets ----

/// The chips of a packet on air, from the preamble on, as the document lays them down.
fn on_air(packet: &[u8]) -> Vec<bool> {
    let mut chips: Vec<bool> = [false, true].repeat(8);
    chips.extend([true, false, false, true].repeat(2));
    for byte in [0x72, 0x4B].iter().chain(packet) {
        for k in (0..8).rev() {
            let one = byte >> k & 1 == 1;
            chips.extend([!one, one]);
        }
    }
    chips
}

/// A channel's samples, in floating point.
struct Air {
    samples: Vec<(f64, f64)>,
    per_chip: usize,
}

impl Air {
    fn new(per_chip: usize, samples: usize) -> Self {
        Air { samples: vec![(0.0, 0.0); samples], per_chip }
    }
    /// Chips from sample `at` on: 50 kHz under or over a carrier that is `offset_hz` off,
    /// through a Gaussian filter of half the chip rate.
    fn send(mut self, chips: &[bool], at: f64, amplitude: f64, offset_hz: f64) -> Self {
        use std::f64::consts::PI;
        let sd = 2f64.ln().sqrt() / (2.0 * PI * 0.5);
        let bell = |x: f64| (-(x / sd).powi(2) / 2.0).exp();
        let pulse = |x: f64| (0..16).map(|k| bell(x - 0.5 + (k as f64 + 0.5) / 16.0)).sum::<f64>() / 16.0 / (sd * (2.0 * PI).sqrt());
        let rate = (100_000 * self.per_chip) as f64;
        let mut phase = 1.0f64;
        let last = at + (chips.len() * self.per_chip) as f64;
        for n in at.ceil() as usize..(last as usize).min(self.samples.len()) {
            let chip = (n as f64 - at) / self.per_chip as f64;
            let near = (chip as isize - 3).max(0) as usize..(chip as usize + 4).min(chips.len());
            let level: f64 = near.map(|k| if chips[k] { 1.0 } else { -1.0 } * pulse(chip - k as f64 - 0.5)).sum();
            phase += 2.0 * PI * (50_000.0 * level + offset_hz) / rate;
            self.samples[n].0 += amplitude * phase.cos();
            self.samples[n].1 += amplitude * phase.sin();
        }
        self
    }
    fn heard(self, noise: &mut Lcg, spread: f64) -> Vec<[i16; 2]> {
        let mut one = || spread * ((0..12).map(|_| noise.next(1 << 20) as f64 / (1 << 20) as f64).sum::<f64>() - 6.0);
        self.samples.iter().map(|(i, q)| [(i + one()).round() as i16, (q + one()).round() as i16]).collect()
    }
}

fn read_all(per_chip: usize, samples: &[[i16; 2]]) -> (Vec<Received>, signal::Stats) {
    let mut reader = Reader::new(100_000 * per_chip as u32).unwrap();
    let mut out = Vec::new();
    reader.push(samples, |r| out.push(r));
    (out, reader.stats())
}

fn made_up(noise: &mut Lcg) -> Sent {
    Sent { address: noise.next(1 << 24) as i64, lat: noise.next(1 << 22) as i64, lon: noise.next(1 << 22) as i64, track: noise.next(512) as i64, ..GLIDER }
}

/// How many of 50 made-up packets are read, alone on the channel, in noise of a spread of
/// 300 in each branch; `ratio` is the carrier's amplitude over that.
fn read_of_50(per_chip: usize, ratio: f64, offset_hz: f64) -> usize {
    let mut noise = Lcg(21);
    (0..50)
        .filter(|k| {
            let sent = made_up(&mut noise);
            let at = 9.0 + *k as f64 / 25.0 * per_chip as f64;
            let samples = Air::new(per_chip, 500 * per_chip).send(&on_air(&sent.packet()), at, 300.0 * ratio, offset_hz).heard(&mut noise, 300.0);
            let (out, _) = read_all(per_chip, &samples);
            assert!(out.len() <= 1);
            out.first().is_some_and(|r| Ok(r.packet) == sent.read())
        })
        .count()
}

#[test]
fn a_packet_on_air_is_read_at_every_rate_and_wherever_a_chip_begins() {
    for per_chip in [4, 6, 8, 10, 20] {
        assert_eq!(read_of_50(per_chip, 10.0, 0.0), 50, "{per_chip}");
    }
}

#[test]
fn packets_one_after_another_come_out_once_each_and_the_pieces_do_not_matter() {
    let mut noise = Lcg(23);
    let sent: Vec<Sent> = (0..10).map(|_| made_up(&mut noise)).collect();
    let chips = on_air(&GLIDER.packet()).len();
    let mut air = Air::new(4, 10 * 2_000);
    for (k, s) in sent.iter().enumerate() {
        // strong and weak by turns, each on its own carrier
        air = air.send(&on_air(&s.packet()), 2_000.0 * k as f64 + 20.4, if k % 2 == 0 { 20_000.0 } else { 900.0 }, 2_000.0 * k as f64 - 9_000.0);
    }
    let samples = air.heard(&mut noise, 60.0);
    let (out, stats) = read_all(4, &samples);
    assert_eq!(out.iter().map(|r| r.packet).collect::<Vec<_>>(), sent.iter().map(|s| s.read().unwrap()).collect::<Vec<_>>());
    assert_eq!((stats.packets, stats.samples), (10, samples.len() as u64));
    for (k, r) in out.iter().enumerate() {
        let end = 2_000.0 * k as f64 + 20.4 + 4.0 * chips as f64;
        assert!((r.last_sample as f64 - end).abs() <= 4.0, "{k}: {} and {end}", r.last_sample);
    }
    let mut reader = Reader::new(400_000).unwrap();
    let (mut pieces, mut rest) = (Vec::new(), &samples[..]);
    while !rest.is_empty() {
        let (piece, after) = rest.split_at((noise.next(400) as usize).min(rest.len()));
        reader.push(piece, |r| pieces.push(r));
        rest = after;
    }
    assert_eq!((pieces, reader.stats()), (out, stats));
}

#[test]
fn a_changed_chip_pair_a_cut_packet_and_another_length_give_nothing() {
    let heard = |chips: &[bool]| read_all(4, &Air::new(4, 4 * chips.len() + 60).send(chips, 12.0, 5_000.0, 0.0).heard(&mut Lcg(25), 20.0));
    let chips = on_air(&GLIDER.packet());
    let (out, stats) = heard(&chips);
    assert_eq!((out.len(), stats.packets), (1, 1));
    // read from more than one of the eight places in a bit, and from each at most once
    assert!((2..=8).contains(&stats.tries), "{stats:?}");
    // every bit from the sync word on, in turn: 24 chips of preamble before it
    for bit in 0..(chips.len() - 24) / 2 {
        let mut changed = chips.clone();
        changed.swap(24 + 2 * bit, 25 + 2 * bit);
        assert!(heard(&changed).0.is_empty(), "bit {bit}");
    }
    assert!(heard(&chips[..chips.len() - 48]).0.is_empty());
    // a signed packet is read and its signature is not
    let mut signed = on_air(&Sent { signature: 1, ..GLIDER }.packet());
    signed.extend((0..8 * SIGNATURE_BYTES).map(|k| k % 3 == 0));
    assert!(heard(&signed).0.iter().map(|r| r.packet.signed).eq([true]));
    // other lengths are never tried
    for words in [2, 4, 6, 20] {
        let (out, stats) = heard(&on_air(&packet(&GLIDER, &vec![4; 4 * words])));
        assert!(out.is_empty() && stats.tries == 0, "{words} words: {stats:?}");
    }
}

#[test]
fn silence_gives_no_try_and_a_reader_is_made_only_for_an_even_number_of_samples_a_chip() {
    for level in [0i16, 900, i16::MAX, i16::MIN] {
        assert_eq!(read_all(4, &vec![[level, level]; 20_000]).1.tries, 0);
    }
    for rate in [0, 100_000, 200_000, 300_000, 500_000, 400_001, 2_200_000, u32::MAX] {
        assert!(Reader::new(rate).is_none(), "{rate}");
    }
    assert!([400_000, 600_000, 1_000_000, 2_000_000].into_iter().all(|rate| Reader::new(rate).is_some()));
    let reader = Reader::new(400_000).unwrap();
    assert_eq!(format!("{reader:?}"), format!("Reader {{ per_chip: 4, stats: {:?}, .. }}", reader.stats()));
}

#[test]
fn how_strong_and_how_far_off_a_carrier_may_be() {
    // Figures of this made-up noise, not of any receiver.
    let ratios = [1.0, 1.5, 2.0, 3.0, 4.0];
    assert_eq!(ratios.map(|ratio| read_of_50(4, ratio, 0.0)), [0, 2, 37, 50, 50]);
    assert_eq!(ratios.map(|ratio| read_of_50(10, ratio, 0.0)), [2, 50, 50, 50, 50]);
    for per_chip in [4, 10] {
        assert_eq!([-30_000.0, -20_000.0, 20_000.0, 30_000.0].map(|hz| read_of_50(per_chip, 10.0, hz)), [50; 4]);
        assert_eq!([-50_000.0, 50_000.0].map(|hz| read_of_50(per_chip, 10.0, hz)), [0; 2]);
    }
}

#[test]
fn ten_seconds_of_noise_give_no_packet() {
    let (out, stats) = read_all(4, &Air::new(4, 4_000_000).heard(&mut Lcg(26), 1_000.0));
    assert!(out.is_empty());
    assert!(stats.tries < 5, "{stats:?}");
}
