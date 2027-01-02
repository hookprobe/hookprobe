// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The positions ships, aircraft and drones broadcast, out of a recording.
//!
//! ```text
//! bytes of a recording → samples ─┬→ adsb-decoder's `pulses`                      → aircraft
//!                                 ├→ iq-spectrum's `channel` → ais-decoder's `signal` → ships, 161.975 MHz
//!                                 ├→ the same                                     → ships, 162.025 MHz
//!                                 ├→ iq-spectrum's `channel` → adsl-decoder's `signal` → light aircraft, 868.2 MHz
//!                                 └→ the same                                     → light aircraft, 868.4 MHz
//! bytes of a recording → samples ──→ dji-droneid-signal → dji-droneid-decoder      → drones
//! ```
//!
//! This is the one part of the crate that reads what a transmission carries, and it reads
//! only what those services send for others to hear: where the sender is. What the
//! recording covers follows from the tuned frequency and the sample rate that are stated
//! for it; a service that is not in it, or whose reader cannot work at that rate, is left
//! out ([`Listener::hears`]).
//!
//! What is handed on holds a sender's address or number and its place. Those can lead to
//! a person: this module keeps none of it, and prints counts only.

use crate::{Capture, Correction, Cut};
use adsb_decoder::{pulses, Squitter};
use ais_decoder::{signal, Report};
use dji_droneid_decoder::DroneId;
use dji_droneid_signal::burst;
use iq_spectrum::channel;

/// Where aircraft broadcast, and how far off a sender's carrier may be: 1090 MHz plus or
/// minus 1 MHz.
pub const AIRCRAFT_HZ: u64 = 1_090_000_000;
const AIRCRAFT_OFF_HZ: u64 = 1_000_000;
/// The two channels ships broadcast on, and their spacing from the next ones.
pub const SHIPS_HZ: [u64; 2] = [161_975_000, 162_025_000];
const SHIP_SPACING_HZ: u32 = 25_000;
/// The two channels light aircraft, gliders and some drones broadcast on near 868 MHz, and
/// how far apart they are.
pub const LIGHT_HZ: [u64; 2] = [868_200_000, 868_400_000];
const LIGHT_SPACING_HZ: u32 = 200_000;
/// The highest sample rate read, samples a second.
pub const MOST_RATE_HZ: u32 = 20_000_000;
const SUMS: usize = match pulses::Reader::<1>::kept(MOST_RATE_HZ) {
    Some(sums) => sums,
    None => 0,
};
const LONGEST: usize = (MOST_RATE_HZ / SHIP_SPACING_HZ) as usize;
const LIGHT_LONGEST: usize = (MOST_RATE_HZ / LIGHT_SPACING_HZ) as usize;

/// One message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heard {
    /// When: the first pulse of an aircraft's frame, the end of a ship's message or of a
    /// light aircraft's packet, on the clock the recording's start is stated on. A ship's
    /// is good to a bit or so, a tenth of a millisecond; a light aircraft's to a hundredth.
    pub at_us: u64,
    pub message: Message,
}

/// What was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Aircraft(Squitter),
    /// `channel` is the place in [`SHIPS_HZ`].
    Ship { channel: usize, report: Report },
    /// `channel` is the place in [`LIGHT_HZ`].
    Light { channel: usize, packet: adsl_decoder::Packet },
}

/// Counts of what one recording held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub samples: u64,
    /// Components that were not a number, read as zero.
    pub not_numbers: u64,
    pub aircraft_positions: u32,
    pub aircraft_velocities: u32,
    /// Frames whose parity holds and that are not read any further.
    pub aircraft_other: u32,
    /// Position reports by channel.
    pub ship_positions: [u32; 2],
    /// Messages of the same length that are no position report, by channel.
    pub ship_other: [u32; 2],
    /// Packets of light aircraft with a place the sender gave itself, by channel.
    pub light_positions: [u32; 2],
    /// Packets that are not that and whose check sequence holds: no place, a place somebody
    /// relayed, or another payload of the same length.
    pub light_other: [u32; 2],
}

struct Ships {
    channel: channel::Channel<LONGEST>,
    reader: signal::Reader,
}

struct Light {
    channel: channel::Channel<LIGHT_LONGEST>,
    reader: adsl_decoder::signal::Reader,
}

/// When the last of the samples a channel's output sample `last` was made from was taken,
/// less the channel's delay.
fn sample_in<const N: usize>(channel: &channel::Channel<N>, last: u64) -> u64 {
    let every = (channel.setup().sample_rate_hz / channel.setup().output_hz) as u64;
    ((last + 1) * every).saturating_sub(1 + channel.delay())
}

/// Reads one recording. It holds some 110 kB; the example keeps it on the heap.
pub struct Listener {
    capture: Capture,
    correction: Option<Correction>,
    cut: Cut,
    aircraft: Option<pulses::Reader<SUMS>>,
    ships: [Option<Ships>; 2],
    light: [Option<Light>; 2],
    counts: Counts,
}

impl Listener {
    /// `None` if the recording covers none of the services. Aircraft need 1090 MHz with 1 MHz
    /// to either side inside the band and an even number of million samples a second;
    /// a ship channel needs itself inside the band and a sample rate that some whole
    /// number of times 9600, from 38 400 to 192 000, divides; a light aircraft's channel
    /// needs 100 kHz to either side of it inside the band and a sample rate that some whole
    /// number of times 200 000, from 400 000 to 2 000 000, divides.
    pub fn new(capture: Capture, correction: Option<Correction>) -> Option<Listener> {
        let rate = capture.sample_rate_hz;
        let covers = |hz: u64, off: u64| hz.abs_diff(capture.centre_hz) + off <= rate as u64 / 2;
        let aircraft = covers(AIRCRAFT_HZ, AIRCRAFT_OFF_HZ).then(|| pulses::Reader::new(rate)).flatten();
        // samples of eight bits are raised to sixteen, which none of them can pass
        let gain_bits = if capture.format.full_scale() < 128 { channel::MAX_GAIN_BITS } else { 0 };
        let setup = |hz: u64, spacing_hz, output_hz| channel::Setup { sample_rate_hz: rate, offset_hz: (hz as i64 - capture.centre_hz as i64) as i32, spacing_hz, output_hz, gain_bits };
        let ships = SHIPS_HZ.map(|hz| {
            if !covers(hz, SHIP_SPACING_HZ as u64 / 2) {
                return None;
            }
            // ten samples a bit if it can be, or as many more or fewer as there have to be
            let output_hz = [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 9, 8, 7, 6, 5, 4].into_iter().map(|per_bit| per_bit * signal::BIT_RATE).find(|hz| rate.is_multiple_of(*hz))?;
            Some(Ships { channel: channel::Channel::new(setup(hz, SHIP_SPACING_HZ, output_hz))?, reader: signal::Reader::new(output_hz)? })
        });
        let light = LIGHT_HZ.map(|hz| {
            if !covers(hz, LIGHT_SPACING_HZ as u64 / 2) {
                return None;
            }
            // ten samples a chip if it can be
            let output_hz = [10, 12, 14, 16, 18, 20, 8, 6, 4].into_iter().map(|per_chip| per_chip * adsl_decoder::signal::CHIP_RATE).find(|hz| rate.is_multiple_of(*hz))?;
            Some(Light { channel: channel::Channel::new(setup(hz, LIGHT_SPACING_HZ, output_hz))?, reader: adsl_decoder::signal::Reader::new(output_hz)? })
        });
        let any = aircraft.is_some() || ships.iter().any(Option::is_some) || light.iter().any(Option::is_some);
        any.then(|| Listener { capture, correction, cut: Cut::new(capture.format), aircraft, ships, light, counts: Counts::default() })
    }

    /// Whether aircraft are read, and each of the two ship channels.
    pub fn hears(&self) -> (bool, [bool; 2]) {
        (self.aircraft.is_some(), [self.ships[0].is_some(), self.ships[1].is_some()])
    }

    /// Whether each of the two channels of light aircraft is read.
    pub fn hears_light(&self) -> [bool; 2] {
        [self.light[0].is_some(), self.light[1].is_some()]
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Bytes at the end so far that do not make a whole sample.
    pub fn trailing_bytes(&self) -> u8 {
        self.cut.carried as u8
    }

    /// The next bytes of the recording, in pieces of any length. `sink` is given each
    /// message once.
    pub fn push_bytes(&mut self, bytes: &[u8], mut sink: impl FnMut(Heard)) {
        let Listener { capture, correction, cut, aircraft, ships, light, counts } = self;
        let rate = capture.sample_rate_hz as u128;
        let time = |sample: u64| capture.start_us.saturating_add((sample as u128 * 1_000_000 / rate) as u64);
        cut.push(bytes, |raw| {
            let (mut sample, numbers) = capture.format.sample(raw);
            counts.samples += 1;
            counts.not_numbers += numbers;
            if let Some(correction) = correction {
                sample = correction.apply(sample[0], sample[1]).0;
            }
            if let Some(reader) = aircraft {
                reader.push(&[sample], |r| {
                    match r.squitter.message {
                        adsb_decoder::Message::AirbornePosition(_) => counts.aircraft_positions += 1,
                        adsb_decoder::Message::AirborneVelocity(_) => counts.aircraft_velocities += 1,
                        adsb_decoder::Message::Other { .. } => counts.aircraft_other += 1,
                    }
                    sink(Heard { at_us: time(r.first_sample), message: Message::Aircraft(r.squitter) });
                });
            }
            for (at, ships) in ships.iter_mut().enumerate() {
                let Some(Ships { channel, reader }) = ships else { continue };
                let mut out = None;
                channel.push(&[sample], |s| out = Some(s));
                if let Some(s) = out {
                    reader.push(&[s], |r| {
                        match r.report {
                            Report::Other { .. } => counts.ship_other[at] += 1,
                            _ => counts.ship_positions[at] += 1,
                        }
                        sink(Heard { at_us: time(sample_in(channel, r.last_sample)), message: Message::Ship { channel: at, report: r.report } });
                    });
                }
            }
            for (at, light) in light.iter_mut().enumerate() {
                let Some(Light { channel, reader }) = light else { continue };
                let mut out = None;
                channel.push(&[sample], |s| out = Some(s));
                if let Some(s) = out {
                    reader.push(&[s], |r| {
                        // the time is not used: this asks whether there is a place of its own
                        let places = if r.packet.sighting(0).is_some() { &mut counts.light_positions } else { &mut counts.light_other };
                        places[at] += 1;
                        sink(Heard { at_us: time(sample_in(channel, r.last_sample)), message: Message::Light { channel: at, packet: r.packet } });
                    });
                }
            }
        });
    }
}

/// Reads the DroneID broadcasts of DJI aircraft out of a recording of the 10 MHz one is
/// in. The channel changes and no list of channels is settled, so unlike a [`Listener`] this
/// one takes the caller's word that the recording holds one. It holds some 360 kB, and is
/// made on the stack.
pub struct DroneIds {
    capture: Capture,
    correction: Option<Correction>,
    cut: Cut,
    reader: burst::Reader,
    counts: DroneIdCounts,
}

/// Counts of what one recording held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroneIdCounts {
    pub samples: u64,
    /// Components that were not a number, read as zero.
    pub not_numbers: u64,
    /// Bursts with both known symbols.
    pub bursts: u32,
    /// Frames `dji-droneid-decoder` reads and finds plausible.
    pub positions: u32,
    /// Frames whose 24-bit check holds and that are something else.
    pub other: u32,
}

/// One frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DroneIdHeard {
    /// When its second symbol began, on the clock the recording's start is stated on.
    pub at_us: u64,
    pub centre_hz: u64,
    pub frame: DroneId,
}

impl DroneIds {
    /// `None` unless the recording has [`burst::RATE_HZ`] samples a second.
    pub fn new(capture: Capture, correction: Option<Correction>) -> Option<DroneIds> {
        if capture.sample_rate_hz != burst::RATE_HZ {
            return None;
        }
        Some(DroneIds { capture, correction, cut: Cut::new(capture.format), reader: burst::Reader::new()?, counts: DroneIdCounts::default() })
    }

    pub fn counts(&self) -> DroneIdCounts {
        DroneIdCounts { bursts: self.reader.stats().bursts, ..self.counts }
    }

    /// Bytes at the end so far that do not make a whole sample.
    pub fn trailing_bytes(&self) -> u8 {
        self.cut.carried as u8
    }

    /// The recording has ended: a burst just before its end is read too.
    pub fn finish(&mut self, mut sink: impl FnMut(DroneIdHeard)) {
        let DroneIds { capture, reader, counts, .. } = self;
        reader.finish(|r| counts.take(capture, r, &mut sink));
    }

    /// The next bytes of the recording, in pieces of any length. `sink` is given each
    /// plausible frame once.
    pub fn push_bytes(&mut self, bytes: &[u8], mut sink: impl FnMut(DroneIdHeard)) {
        let DroneIds { capture, correction, cut, reader, counts } = self;
        cut.push(bytes, |raw| {
            let (mut sample, numbers) = capture.format.sample(raw);
            counts.samples += 1;
            counts.not_numbers += numbers;
            if let Some(correction) = correction {
                sample = correction.apply(sample[0], sample[1]).0;
            }
            reader.push(&[sample], |r| counts.take(capture, r, &mut sink));
        });
    }
}

impl DroneIdCounts {
    fn take(&mut self, capture: &Capture, r: burst::Received, sink: &mut impl FnMut(DroneIdHeard)) {
        match dji_droneid_decoder::decode(&r.decoded.bytes) {
            Ok(frame) if frame.is_plausible() => {
                self.positions += 1;
                let after = (r.first_sample as u128 * 1_000_000 / burst::RATE_HZ as u128) as u64;
                sink(DroneIdHeard { at_us: capture.start_us.saturating_add(after), centre_hz: capture.centre_hz.saturating_add_signed(r.offset_hz as i64), frame });
            }
            _ => self.other += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::droneid_air as air;
    use crate::Format;
    use std::f64::consts::PI;

    /// What is on air, as I and Q in parts of the format's full scale.
    struct Air(Vec<(f64, f64)>, f64);

    impl Air {
        fn new(rate: u32, seconds: f64) -> Air {
            Air(vec![(0.0, 0.0); (rate as f64 * seconds) as usize], rate as f64)
        }
        fn carrier(mut self, hz: f64, height: f64) -> Air {
            for (n, s) in self.0.iter_mut().enumerate() {
                let a = 2.0 * PI * hz * n as f64 / self.1;
                *s = (s.0 + height * a.cos(), s.1 + height * a.sin());
            }
            self
        }
        /// An aircraft's frame from `at` seconds on, its carrier `hz` from the middle.
        fn aircraft(mut self, frame: &[u8; 14], at: f64, hz: f64, height: f64) -> Air {
            let mut on = vec![false; 240];
            [0, 2, 7, 9].into_iter().for_each(|k| on[k] = true);
            (0..112).for_each(|bit| on[16 + 2 * bit + (frame[bit / 8] >> (7 - bit % 8) & 1 == 0) as usize] = true);
            for (n, s) in self.0.iter_mut().enumerate() {
                let half = (n as f64 / self.1 - at) * 2e6;
                if half >= 0.0 && on.get(half as usize) == Some(&true) {
                    let a = 2.0 * PI * hz * n as f64 / self.1;
                    *s = (s.0 + height * a.cos(), s.1 + height * a.sin());
                }
            }
            self
        }
        /// A ship's message from `at` seconds on; gives the time its last flag ends too.
        fn ship(mut self, message: &[u8; 21], at: f64, hz: f64, height: f64) -> (Air, f64) {
            let mut data = message.to_vec();
            data.extend(signal::check_sequence(message).to_le_bytes());
            let flag = [false, true, true, true, true, true, true, false];
            let mut bits: Vec<bool> = (0..24).map(|k| k % 2 == 1).chain(flag).collect();
            let mut ones = 0;
            for k in 0..184 {
                let one = data[k / 8] >> (k % 8) & 1 == 1;
                bits.push(one);
                ones = if one { ones + 1 } else { 0 };
                if ones == 5 {
                    bits.push(false);
                    ones = 0;
                }
            }
            bits.extend(flag);
            let mut up = false;
            let turns: Vec<f64> = bits.iter().map(|one| { up ^= !one; if up { 0.25 } else { -0.25 } }).collect();
            let mut phase = 0.0;
            for (n, s) in self.0.iter_mut().enumerate() {
                let bit = (n as f64 / self.1 - at) * 9_600.0;
                if bit >= 0.0 && (bit as usize) < turns.len() {
                    phase += turns[bit as usize] * 9_600.0 / self.1 + hz / self.1;
                    let a = 2.0 * PI * phase;
                    *s = (s.0 + height * a.cos(), s.1 + height * a.sin());
                }
            }
            let end = at + bits.len() as f64 / 9_600.0;
            (self, end)
        }
        /// A light aircraft's packet from `at` seconds on, 50 kHz over or under its channel
        /// for each chip, without the smoothing between chips; gives the time it ends too.
        fn light(mut self, packet: &[u8], at: f64, hz: f64, height: f64) -> (Air, f64) {
            let mut chips: Vec<bool> = [false, true].repeat(8);
            for bit in [0x55].iter().chain(&adsl_decoder::signal::SYNC).chain(packet).flat_map(|byte| (0..8).rev().map(move |k| byte >> k & 1 == 1)) {
                chips.extend([!bit, bit]);
            }
            let mut phase = 0.0;
            for (n, s) in self.0.iter_mut().enumerate() {
                let chip = (n as f64 / self.1 - at) * 1e5;
                if chip >= 0.0 && (chip as usize) < chips.len() {
                    phase += (hz + if chips[chip as usize] { 50_000.0 } else { -50_000.0 }) / self.1;
                    let a = 2.0 * PI * phase;
                    *s = (s.0 + height * a.cos(), s.1 + height * a.sin());
                }
            }
            let end = at + chips.len() as f64 / 1e5;
            (self, end)
        }
        /// The bytes of a recording of it, with noise of this spread.
        fn recorded(&self, format: Format, noise: f64) -> Vec<u8> {
            let mut x = 7u64;
            let mut one = || {
                (0..12).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as f64 / (1u64 << 31) as f64 }).sum::<f64>() - 6.0
            };
            let mut out = Vec::new();
            for (i, q) in &self.0 {
                for v in [i + noise * one(), q + noise * one()] {
                    match format {
                        Format::U8 => out.push((v * 127.0).round().clamp(-128.0, 127.0) as i16 as u8 ^ 0x80),
                        Format::I8 => out.push((v * 127.0).round().clamp(-128.0, 127.0) as i8 as u8),
                        Format::I16Le => out.extend(((v * 32_767.0).round() as i16).to_le_bytes()),
                        Format::F32Le => out.extend((v as f32).to_le_bytes()),
                    }
                }
            }
            out
        }
    }

    const FORMATS: [Format; 4] = [Format::U8, Format::I8, Format::I16Le, Format::F32Le];

    fn capture(format: Format, centre_hz: u64, sample_rate_hz: u32) -> Capture {
        Capture { format, centre_hz, sample_rate_hz, start_us: 5_000_000 }
    }

    fn heard(capture: Capture, bytes: &[u8], piece: usize) -> (Vec<Heard>, Counts) {
        let mut listener = Box::new(Listener::new(capture, None).unwrap());
        let mut out = Vec::new();
        bytes.chunks(piece).for_each(|part| listener.push_bytes(part, |h| out.push(h)));
        assert_eq!(listener.trailing_bytes() as usize, bytes.len() % capture.format.sample_bytes());
        (out, listener.counts())
    }

    /// A type 1 report, all fields nought but the sender's number.
    fn ship(n: u8) -> [u8; 21] {
        let mut m = [0; 21];
        (m[0], m[3]) = (1 << 2, n);
        m
    }

    /// A light aircraft's packet: every field nought but the sender's number, and a relayed
    /// place if asked for. Key number 3 of the second issue leaves it unscrambled.
    fn light(n: u8, payload_type: u8, relayed: bool) -> Vec<u8> {
        let mut p = vec![0x61, payload_type, (n & 3) << 6, n >> 2, 0, (relayed as u8) << 7];
        p.resize(21, 0);
        p.extend(&adsl_decoder::check_sequence(&p).to_be_bytes()[1..]);
        p.insert(0, p.len() as u8);
        p
    }

    fn lights(heard: &[Heard]) -> Vec<(usize, u32, bool)> {
        heard
            .iter()
            .map(|h| match h.message {
                Message::Light { channel, packet } => (channel, packet.sender.address, packet.relayed),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn numbers(heard: &[Heard]) -> Vec<(usize, u32)> {
        heard
            .iter()
            .map(|h| match h.message {
                Message::Ship { channel, report: Report::ClassA(a) } => (channel, a.mmsi),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn ships_on_both_channels_at_once_come_out_of_one_recording_in_every_format() {
        // 2.4 million samples a second around 162.1 MHz, a strong carrier on the next channel
        // above the upper one, and two messages a millisecond apart, one on each channel
        let (air, first_ends) = Air::new(2_400_000, 0.045).carrier(-50_000.0, 0.4).ship(&ship(1), 0.010, -125_000.0, 0.05);
        let (air, second_ends) = air.ship(&ship(2), 0.011, -75_000.0, 0.02);
        for format in FORMATS {
            let capture = capture(format, 162_100_000, 2_400_000);
            let bytes = air.recorded(format, 0.01);
            let (out, counts) = heard(capture, &bytes, 1 << 16);
            // the number's 30 bits begin at bit 8, so the fourth byte counts for 64
            assert_eq!(numbers(&out), [(0, 64), (1, 128)], "{format:?}");
            for (h, ends) in out.iter().zip([first_ends, second_ends]) {
                let late = h.at_us as f64 - 5_000_000.0 - ends * 1e6;
                assert!(late.abs() < 50.0, "{format:?}: {late}");
            }
            assert_eq!((counts.ship_positions, counts.ship_other, counts.samples), ([1, 1], [0, 0], 108_000));
        }
    }

    #[test]
    fn a_message_a_count_high_in_eight_bits_and_one_that_is_no_position_are_told_apart() {
        // 1.3 counts of 127, in noise of two and a half
        let mut other = ship(9);
        other[0] = 24 << 2;
        let (air, _) = Air::new(2_400_000, 0.08).ship(&ship(5), 0.010, 25_000.0, 0.01);
        let (air, _) = air.ship(&other, 0.045, -25_000.0, 0.05);
        let (out, counts) = heard(capture(Format::I8, 162_000_000, 2_400_000), &air.recorded(Format::I8, 0.02), 1 << 16);
        assert_eq!(numbers(&out[..1]), [(1, 5 * 64)]);
        assert_eq!(out[1].message, Message::Ship { channel: 0, report: Report::Other { message_type: 24 } });
        assert_eq!((out.len(), counts.ship_positions, counts.ship_other), (2, [0, 1], [1, 0]));
    }

    #[test]
    fn light_aircraft_on_both_channels_at_once_come_out_in_every_format_with_the_time_they_ended() {
        // tuned 300 kHz low; a strong carrier on the next channel above, one packet on each
        // channel at the same time, the second five times as weak, then a relayed place and a
        // packet of another kind
        let air = Air::new(2_400_000, 0.030).carrier(700_000.0, 0.4);
        let (air, first) = air.light(&light(1, 2, false), 0.002, 300_000.0, 0.25);
        let (air, second) = air.light(&light(2, 2, false), 0.0025, 500_000.0, 0.05);
        let (air, third) = air.light(&light(3, 2, true), 0.012, 500_000.0, 0.1);
        let (air, fourth) = air.light(&light(4, 1, false), 0.022, 300_000.0, 0.1);
        for format in FORMATS {
            let (out, counts) = heard(capture(format, 867_900_000, 2_400_000), &air.recorded(format, 0.01), 4_099);
            assert_eq!(lights(&out), [(0, 1, false), (1, 2, false), (1, 3, true), (0, 4, false)], "{format:?}");
            for (h, ends) in out.iter().zip([first, second, third, fourth]) {
                let late = h.at_us as f64 - 5_000_000.0 - ends * 1e6;
                assert!(late.abs() < 10.0, "{format:?}: {late}");
            }
            assert_eq!((counts.light_positions, counts.light_other), ([1, 1], [1, 1]));
            assert_eq!((counts.ship_positions, counts.aircraft_positions), ([0, 0], 0));
        }
    }

    #[test]
    fn a_light_aircraft_is_read_at_every_rate_its_reader_can_be_given() {
        for rate in [400_000, 600_000, 800_000, 1_000_000, 2_000_000, 2_400_000, 2_800_000, 3_200_000, 10_000_000, 20_000_000] {
            let (air, ends) = Air::new(rate, 0.008).light(&light(9, 2, false), 0.001, 0.0, 0.3);
            let (out, _) = heard(capture(Format::I16Le, 868_400_000, rate), &air.recorded(Format::I16Le, 0.01), usize::MAX);
            assert_eq!(lights(&out), [(1, 9, false)], "{rate}");
            assert!((out[0].at_us as f64 - 5_000_000.0 - ends * 1e6).abs() < 15.0, "{rate}: {} {ends}", out[0].at_us);
        }
    }

    #[test]
    fn aircraft_come_out_of_a_recording_in_every_format_with_the_time_they_were_sent() {
        let frame = |n: u8, type_code: u8| {
            let mut f = [17 << 3 | 5, 0, 0x10, n, type_code << 3 | 1, 2, 3, 4, 5, 6, 7, 0, 0, 0];
            let parity = adsb_decoder::parity(&f[..11]);
            f[11..].copy_from_slice(&parity.to_be_bytes()[1..]);
            f
        };
        let sent = [(frame(1, 11), 0.0002), (frame(2, 19), 0.0005), (frame(3, 4), 0.0009)];
        // tuned half a megahertz low, so the carriers are half a megahertz up, more or less
        let air = sent.iter().enumerate().fold(Air::new(8_000_000, 0.0012), |air, (k, (f, at))| air.aircraft(f, *at, 500_000.0 + 90_000.0 * k as f64, 0.3 / (k + 1) as f64));
        for format in FORMATS {
            let (out, counts) = heard(capture(format, 1_089_500_000, 8_000_000), &air.recorded(format, 0.01), 4_099);
            assert_eq!(out.len(), 3, "{format:?}");
            for (h, (f, at)) in out.iter().zip(&sent) {
                assert_eq!(h.message, Message::Aircraft(adsb_decoder::read(f).unwrap()));
                assert!((h.at_us as f64 - 5_000_000.0 - at * 1e6).abs() <= 1.5, "{}", h.at_us);
            }
            assert_eq!((counts.aircraft_positions, counts.aircraft_velocities, counts.aircraft_other), (1, 1, 1));
        }
    }

    #[test]
    fn a_time_is_that_of_the_sample_a_channels_output_lies_on() {
        // 50 samples in for one out, averaged over 96 four times: 190 samples of delay
        let setup = channel::Setup { sample_rate_hz: 2_400_000, offset_hz: 0, spacing_hz: 25_000, output_hz: 48_000, gain_bits: 0 };
        let channel = Box::new(channel::Channel::<LONGEST>::new(setup).unwrap());
        // the 100th sample out was made when sample 4999 had come in, and lies 190 before it
        assert_eq!([99, 4, 3, 0].map(|last| sample_in(&channel, last)), [4_999 - 190, 249 - 190, 199 - 190, 0]);
    }

    #[test]
    fn what_a_recording_covers_follows_from_what_is_stated_for_it() {
        let hears = |centre: u64, rate: u32| Listener::new(capture(Format::I8, centre, rate), None).map(|l| l.hears());
        assert_eq!(hears(162_000_000, 2_400_000), Some((false, [true, true])));
        assert_eq!(hears(1_090_000_000, 2_000_000), Some((true, [false, false])));
        // one ship channel at the very edge, and one hertz past it
        assert_eq!(hears(162_025_000 + 96_000 - 12_500, 192_000), Some((false, [false, true])));
        assert_eq!(hears(162_025_000 + 96_000 - 12_499, 192_000), None);
        assert_eq!(hears(1_091_000_000, 4_000_000), Some((true, [false, false])));
        assert_eq!(hears(1_091_000_001, 4_000_000), None);
        // rates the readers cannot use, a band with neither service, and too high a rate
        assert_eq!(hears(162_000_000, 2_048_000), None);
        assert_eq!(hears(1_090_000_000, 3_000_000), None);
        assert_eq!(hears(915_000_000, 8_000_000), None);
        // light aircraft: each channel at the very edge and one hertz past it, a rate the
        // reader cannot use, and no other service with them
        let light = |centre: u64, rate: u32| Listener::new(capture(Format::I8, centre, rate), None).map(|l| (l.hears(), l.hears_light()));
        let only = |channels| Some(((false, [false, false]), channels));
        assert_eq!(light(868_000_000, 8_000_000), only([true, true]));
        assert_eq!(light(868_100_000, 800_000), only([true, true]));
        assert_eq!(light(868_099_999, 800_000), only([true, false]));
        assert_eq!(light(868_700_001, 800_000), None);
        assert_eq!(light(868_500_001, 800_000), only([false, true]));
        assert_eq!((light(868_100_000, 400_000), light(868_099_999, 400_000)), (only([true, false]), None));
        assert_eq!((light(868_300_000, 2_048_000), light(868_300_000, 2_100_000)), (None, None));
        assert_eq!((light(868_300_000, 20_000_000), light(868_300_000, 20_400_000)), (only([true, true]), None));
        assert_eq!((hears(1_090_000_000, 20_000_000).is_some(), hears(1_090_000_000, 22_000_000)), (true, None));
        assert_eq!((hears(0, 0), hears(u64::MAX, u32::MAX)), (None, None));
        assert!((100_000..120_000).contains(&size_of::<Listener>()), "{}", size_of::<Listener>());
    }

    #[test]
    fn a_drones_position_comes_out_of_a_recording_in_every_format() {
        // the reader is made on the stack before it is boxed, more than once in a debug
        // build, and a test's own stack is 2 MB
        std::thread::Builder::new().stack_size(16 << 20).spawn(drones_in_every_format).unwrap().join().unwrap();
    }

    fn drones_in_every_format() {
        let mut data = [0u8; 173];
        (data[0], data[1], data[2]) = (88, 16, 2);
        data[7..15].copy_from_slice(b"MADE-UP1");
        for (at, raw) in [(23, 4_555_746i32), (27, 7_753_939), (59, 4_555_690), (63, 7_753_880)] {
            data[at..at + 4].copy_from_slice(&raw.to_le_bytes());
        }
        let sum = dji_droneid_decoder::checksum(&data[..89]);
        data[89..91].copy_from_slice(&sum.to_le_bytes());
        // the same with a bit changed after its check word was worked out: some other frame
        let mut other = data;
        other[40] ^= 1;
        let (first, second) = (air::sent(&air::coded(&data), true), air::sent(&air::coded(&other), true));
        let mut samples = air::heard(&first, 12_000, 1_000, 20_000.0, None, 4_000.0, 0.3, 1);
        samples.extend(air::heard(&second, 10_000, 100, 20_000.0, None, 4_000.0, 0.3, 2));
        samples.extend(air::heard(&air::sent(&air::coded(&data), false), 8_800, 0, 20_000.0, None, 4_000.0, 0.3, 3));
        let wave = Air(samples.iter().map(|s| (s[0] as f64 / 32_767.0, s[1] as f64 / 32_767.0)).collect(), 15.36e6);
        for format in FORMATS {
            let capture = capture(format, 2_400_000_000, burst::RATE_HZ);
            let mut drones = Box::new(DroneIds::new(capture, None).unwrap());
            let mut out = Vec::new();
            wave.recorded(format, 0.0).chunks(4_099).for_each(|part| drones.push_bytes(part, |h| out.push(h)));
            assert_eq!(out.len(), 1, "the last one's end has not come");
            drones.finish(|h| out.push(h));
            assert_eq!(out.len(), 2, "{format:?}");
            for (h, start) in out.iter().zip([1_000 + 1_104, 22_000]) {
                assert!(h.at_us.abs_diff(5_000_000 + start * 1_000_000 / 15_360_000) <= 1, "{}", h.at_us);
                assert!(h.centre_hz.abs_diff(2_400_020_000) < 500, "{}", h.centre_hz);
                assert_eq!(h.frame, dji_droneid_decoder::decode(&data).unwrap());
            }
            assert_eq!(drones.counts(), DroneIdCounts { samples: 30_800, not_numbers: 0, bursts: 3, positions: 2, other: 1 });
            assert_eq!(drones.trailing_bytes(), 0);
        }
        assert!(DroneIds::new(capture(Format::I8, 2_400_000_000, 15_000_000), None).is_none());
    }

    #[test]
    fn a_correction_is_taken_out_before_anything_is_read() {
        let mut f = [17 << 3, 0, 0x10, 9, 11 << 3, 2, 3, 4, 5, 6, 7, 0, 0, 0];
        let parity = adsb_decoder::parity(&f[..11]);
        f[11..].copy_from_slice(&parity.to_be_bytes()[1..]);
        // an offset three times the frame's height; the frame starts between two samples
        let mut air = Air::new(4_000_000, 0.0004).aircraft(&f, 0.000_100_1, 700_000.0, 0.1);
        air.0.iter_mut().for_each(|s| *s = (s.0 + 0.3, s.1 - 0.3));
        let bytes = air.recorded(Format::I16Le, 0.005);
        let capture = capture(Format::I16Le, 1_090_000_000, 4_000_000);
        let count = |correction| {
            let mut listener = Box::new(Listener::new(capture, correction).unwrap());
            listener.push_bytes(&bytes, |_| {});
            listener.counts().aircraft_positions
        };
        assert_eq!((count(None), count(Some(Correction { dc_milli: (9_830_000, -9_830_000), ..Correction::NONE }))), (0, 1));
    }

    #[test]
    fn bytes_cut_anywhere_give_the_same_and_any_bytes_stop_nothing() {
        let (air, _) = Air::new(1_920_000, 0.04).ship(&ship(3), 0.008, 25_000.0, 0.2);
        let capture = capture(Format::F32Le, 162_000_000, 1_920_000);
        let mut bytes = air.recorded(Format::F32Le, 0.02);
        bytes.truncate(bytes.len() - 5);
        let whole = heard(capture, &bytes, usize::MAX);
        assert_eq!(numbers(&whole.0), [(1, 192)]);
        for piece in [1, 7, 4_097] {
            assert_eq!(heard(capture, &bytes, piece), whole);
        }
        // a recording said to start at the end of the clock, with two values that are none
        let late = Capture { start_us: u64::MAX, ..capture };
        bytes[..4].copy_from_slice(&f32::NAN.to_le_bytes());
        bytes[12..16].copy_from_slice(&f32::NAN.to_le_bytes());
        let (out, counts) = heard(late, &bytes, 4_096);
        assert_eq!((out.len(), out[0].at_us, counts.not_numbers), (1, u64::MAX, 2));
        let mut x = 3u64;
        let noise: Vec<u8> = (0..400_000).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 40) as u8 }).collect();
        for format in FORMATS {
            for (centre, rate) in [(162_000_000, 2_400_000), (1_090_000_000, 2_000_000), (868_300_000, 2_000_000)] {
                let capture = Capture { start_us: u64::MAX, ..self::capture(format, centre, rate) };
                assert_eq!(heard(capture, &noise, 999).0, []);
            }
        }
    }
}
