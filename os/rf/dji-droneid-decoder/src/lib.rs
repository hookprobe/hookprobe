// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # dji-droneid-decoder
//!
//! Receive-only parser for the **DJI "DroneID"** broadcast payload (version 2) — a
//! location beacon that DJI drones transmit, carrying the drone's position plus the
//! operator's phone and home-point positions. This parser turns the already-decoded
//! payload **bytes** into typed fields. It never transmits.
//!
//! ## Scope — this is the payload layer only
//!
//! A full DroneID receiver has two stages:
//!   1. **OFDM demodulation** (I/Q samples → payload bytes): the crate
//!      `dji-droneid-signal`. **Out of scope here.**
//!   2. **Payload parsing** (bytes → fields): *this crate.*
//!
//! ## Provenance and honesty
//!
//! DJI DroneID is **proprietary and has no published specification**. This layout was
//! taken from the open-source `anarkiwi/samples2djidroneid` decoder (whose field table
//! derives from Kismet's `dot11_ie_221_dji_droneid.h`), for the **version-2** frame.
//! Several things are explicitly **unconfirmed** and must be validated against a real
//! capture before operational use:
//!   - **Unit scaling** of `height`, `altitude` and the velocity fields is *not stated*
//!     by the source decoder; this crate exposes them as raw integers only.
//!   - **Height comes before altitude** in three of the four sources, and after it in the
//!     fourth (see the README).
//!   - The frame's own `frame_len` byte (often 88) disagrees with the 91-byte struct
//!     the reference decoder unpacks; see [`MIN_PAYLOAD_LEN`].
//!   - Latitude/longitude are **int32 in units of 1e-7 radian** (not degrees):
//!     `degrees = raw / 174532.925` (the reference decoder rounds to `174533.0`).
//!
//! Treat decoded output as a provisional **observation** (per the RF evidence schema),
//! never as an identity or attribution.
//!
//! ## Privacy
//!
//! The operator phone position ([`DroneId::operator_position_e7`]) and home-point
//! position ([`DroneId::home_position_e7`]) are **personal data**. Downstream code must
//! minimise and pseudonymise (keyed-hash) these per GDPR; do not persist raw operator
//! coordinates. This crate only parses; it stores nothing.

/// Exact conversion: raw lat/lon units are 1e-7 radian, so degrees = raw / (1e7 * pi/180).
/// `pi/180 * 1e7 = 174532.925`. The reference decoder rounds this to `174533.0`
/// (~4e-6 relative error); we use the exact constant.
#[cfg(feature = "float")]
pub const RAW_PER_DEGREE: f64 = 174_532.925_199_433;

/// Minimum bytes needed to read every field through the UUID (offset 69 + 19 = 88).
/// The optional trailing `null` (offset 88) and `crc` (offset 89..91) need 91 bytes.
pub const MIN_PAYLOAD_LEN: usize = 88;
/// Length that also carries the trailing null byte and the 2-byte CRC word.
pub const FULL_PAYLOAD_LEN: usize = 91;
/// The message `version` this layout was validated against.
pub const VERSION_2: u8 = 2;

/// Errors returned while parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Fewer than [`MIN_PAYLOAD_LEN`] bytes were available.
    TooShort,
}

/// A decoded DJI DroneID v2 payload. Position/angle fields are raw encoded integers;
/// use the accessor methods for physical units. Fields whose unit scaling the source
/// decoder does not state are exposed as raw integers (`*_raw`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DroneId {
    /// Frame length byte as transmitted (often 88; see [`MIN_PAYLOAD_LEN`]).
    pub frame_len: u8,
    /// Message type byte (observed value 16).
    pub msg_type: u8,
    /// Protocol version (this layout is validated for [`VERSION_2`]).
    pub version: u8,
    pub sequence_number: u16,
    pub state_info: i16,
    /// Raw 16-byte serial number field (UTF-8/ASCII, NUL-padded).
    pub serial: [u8; 16],
    lon_raw: i32,
    lat_raw: i32,
    /// Height field, raw (unit unconfirmed by the source decoder).
    pub height_raw: u16,
    /// Altitude field, raw (unit unconfirmed by the source decoder).
    pub altitude_raw: u16,
    /// North velocity, raw (unit unconfirmed).
    pub velocity_north_raw: i16,
    /// East velocity, raw (unit unconfirmed).
    pub velocity_east_raw: i16,
    /// Up velocity, raw (unit unconfirmed).
    pub velocity_up_raw: i16,
    yaw_raw: i16,
    /// GPS time field, raw (appears to be Unix milliseconds; inferred, not stated).
    pub gps_time_raw: u64,
    app_lat_raw: i32,
    app_lon_raw: i32,
    home_lat_raw: i32,
    home_lon_raw: i32,
    /// Product/device type byte.
    pub product_type: u8,
    /// Declared UUID length byte.
    pub uuid_length: u8,
    /// Raw 19-byte UUID field.
    pub uuid: [u8; 19],
    /// Trailing CRC word, if the payload was long enough to contain it.
    pub crc: Option<i16>,
    /// Whether that word is the [`checksum`] of the 89 bytes before it. It says the bytes
    /// are the ones that were sent, and nothing about who sent them.
    pub crc_holds: Option<bool>,
}

impl DroneId {
    /// Drone latitude in degrees (WGS-84).
    #[cfg(feature = "float")]
    pub fn latitude_deg(&self) -> f64 {
        self.lat_raw as f64 / RAW_PER_DEGREE
    }
    /// Drone longitude in degrees (WGS-84).
    #[cfg(feature = "float")]
    pub fn longitude_deg(&self) -> f64 {
        self.lon_raw as f64 / RAW_PER_DEGREE
    }
    /// Drone `(latitude, longitude)` in degrees, or `None` if there is no fix (both 0)
    /// or the values are off the globe (which is what a corrupted frame looks like).
    #[cfg(feature = "float")]
    pub fn drone_position_deg(&self) -> Option<(f64, f64)> {
        position(self.lat_raw, self.lon_raw)
    }
    /// Drone position as integers in units of 1e-7 degree (no floating point).
    pub fn drone_position_e7(&self) -> Option<(i32, i32)> {
        position_e7(self.lat_raw, self.lon_raw)
    }

    /// Operator (phone/app) `(latitude, longitude)` in degrees, or `None` if absent or
    /// off the globe. **Personal data — minimise/pseudonymise downstream.**
    #[cfg(feature = "float")]
    pub fn operator_position_deg(&self) -> Option<(f64, f64)> {
        position(self.app_lat_raw, self.app_lon_raw)
    }
    /// Operator position as integers in units of 1e-7 degree.
    /// **Personal data — minimise/pseudonymise downstream.**
    pub fn operator_position_e7(&self) -> Option<(i32, i32)> {
        position_e7(self.app_lat_raw, self.app_lon_raw)
    }

    /// Home-point `(latitude, longitude)` in degrees, or `None` if absent or off the
    /// globe. **Personal data — minimise/pseudonymise downstream.**
    #[cfg(feature = "float")]
    pub fn home_position_deg(&self) -> Option<(f64, f64)> {
        position(self.home_lat_raw, self.home_lon_raw)
    }
    /// Home-point position as integers in units of 1e-7 degree.
    /// **Personal data — minimise/pseudonymise downstream.**
    pub fn home_position_e7(&self) -> Option<(i32, i32)> {
        position_e7(self.home_lat_raw, self.home_lon_raw)
    }

    /// Whether there is a serial number and it is printable throughout. Real frames whose
    /// CRC holds have been seen without.
    pub fn serial_is_printable(&self) -> bool {
        let serial = self.serial_bytes();
        !serial.is_empty() && serial.iter().all(|c| c.is_ascii_graphic())
    }

    /// Whether the frame can be taken for what it seems: the version is the one this layout
    /// was written for, every position is absent or on the globe, and the CRC holds. A
    /// frame too short to have one must have a serial number of printable characters in
    /// its place. It says nothing about who sent the frame.
    pub fn is_plausible(&self) -> bool {
        self.is_known_version()
            && self.crc_holds.unwrap_or(self.serial_is_printable())
            && on_globe_or_absent(self.lat_raw, self.lon_raw)
            && on_globe_or_absent(self.app_lat_raw, self.app_lon_raw)
            && on_globe_or_absent(self.home_lat_raw, self.home_lon_raw)
    }

    /// Yaw in hundredths of a degree (the raw field), with no floating point.
    pub fn yaw_cdeg(&self) -> i16 {
        self.yaw_raw
    }

    /// Yaw in degrees (raw field is 0.01-degree units).
    #[cfg(feature = "float")]
    pub fn yaw_deg(&self) -> f32 {
        self.yaw_raw as f32 / 100.0
    }
    /// Yaw in radians.
    #[cfg(feature = "float")]
    pub fn yaw_rad(&self) -> f32 {
        self.yaw_deg() * core::f32::consts::PI / 180.0
    }

    /// Serial number as a trimmed byte slice (stops at the first NUL).
    pub fn serial_bytes(&self) -> &[u8] {
        trim_nul(&self.serial)
    }
    /// UUID as a byte slice: at most `uuid_length` bytes, stopping at the first NUL.
    pub fn uuid_bytes(&self) -> &[u8] {
        let declared = core::cmp::min(self.uuid_length as usize, self.uuid.len());
        trim_nul(&self.uuid[..declared])
    }

    /// True if this payload's version matches the layout this parser was validated for.
    pub fn is_known_version(&self) -> bool {
        self.version == VERSION_2
    }
}

/// Parse a DJI DroneID v2 payload from `payload`.
///
/// Requires at least [`MIN_PAYLOAD_LEN`] bytes; the trailing CRC is read only if at
/// least [`FULL_PAYLOAD_LEN`] bytes are present. Extra trailing bytes are ignored. A frame
/// whose CRC does not hold is not rejected, and neither is an unknown version: see
/// [`DroneId::crc_holds`] and [`DroneId::is_known_version`].
pub fn decode(payload: &[u8]) -> Result<DroneId, Error> {
    let b = payload;
    if b.len() < MIN_PAYLOAD_LEN {
        return Err(Error::TooShort);
    }
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&b[7..23]);
    let mut uuid = [0u8; 19];
    uuid.copy_from_slice(&b[69..88]);

    let crc = if b.len() >= FULL_PAYLOAD_LEN {
        Some(read_i16(&b[89..91]))
    } else {
        None
    };

    Ok(DroneId {
        frame_len: b[0],
        msg_type: b[1],
        version: b[2],
        sequence_number: read_u16(&b[3..5]),
        state_info: read_i16(&b[5..7]),
        serial,
        lon_raw: read_i32(&b[23..27]),
        lat_raw: read_i32(&b[27..31]),
        height_raw: read_u16(&b[31..33]),
        altitude_raw: read_u16(&b[33..35]),
        velocity_north_raw: read_i16(&b[35..37]),
        velocity_east_raw: read_i16(&b[37..39]),
        velocity_up_raw: read_i16(&b[39..41]),
        yaw_raw: read_i16(&b[41..43]),
        gps_time_raw: read_u64(&b[43..51]),
        app_lat_raw: read_i32(&b[51..55]),
        app_lon_raw: read_i32(&b[55..59]),
        // the longitude first, unlike the operator's
        home_lon_raw: read_i32(&b[59..63]),
        home_lat_raw: read_i32(&b[63..67]),
        product_type: b[67],
        uuid_length: b[68],
        uuid,
        crc,
        crc_holds: crc.map(|crc| checksum(&b[..89]) == crc as u16),
    })
}

/// The check a frame ends with: 16 bits, the polynomial `x¹⁶ + x¹² + x⁵ + 1` with the
/// lowest bit first, from a start value of `0x3692`.
pub fn checksum(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0x3692, |crc, byte| (0..8).fold(crc ^ *byte as u16, |crc, _| crc >> 1 ^ if crc & 1 == 1 { 0x8408 } else { 0 }))
}

// ---- helpers -------------------------------------------------------------------

/// The greatest latitude on the globe in raw units: 90 degrees is pi/2 * 1e7 =
/// 15 707 963.27, rounded down. One more is 90.0000042 degrees.
const LAT_LIMIT_RAW: i32 = 15_707_963;
/// The greatest longitude on the globe in raw units: 180 degrees is pi * 1e7 =
/// 31 415 926.54, rounded down. One more is 180.0000027 degrees.
const LON_LIMIT_RAW: i32 = 31_415_926;

fn on_globe(lat_raw: i32, lon_raw: i32) -> bool {
    (-LAT_LIMIT_RAW..=LAT_LIMIT_RAW).contains(&lat_raw) && (-LON_LIMIT_RAW..=LON_LIMIT_RAW).contains(&lon_raw)
}

fn on_globe_or_absent(lat_raw: i32, lon_raw: i32) -> bool {
    (lat_raw == 0 && lon_raw == 0) || on_globe(lat_raw, lon_raw)
}

fn usable(lat_raw: i32, lon_raw: i32) -> bool {
    !(lat_raw == 0 && lon_raw == 0) && on_globe(lat_raw, lon_raw)
}

#[cfg(feature = "float")]
fn position(lat_raw: i32, lon_raw: i32) -> Option<(f64, f64)> {
    if usable(lat_raw, lon_raw) {
        Some((lat_raw as f64 / RAW_PER_DEGREE, lon_raw as f64 / RAW_PER_DEGREE))
    } else {
        None
    }
}

/// Raw (1e-7 radian) to 1e-7 degree, integer only: multiply by 180/pi = 57.29577951.
fn raw_to_e7(raw: i32) -> i32 {
    (raw as i64 * 5_729_577_951 / 100_000_000) as i32
}

fn position_e7(lat_raw: i32, lon_raw: i32) -> Option<(i32, i32)> {
    if usable(lat_raw, lon_raw) {
        Some((raw_to_e7(lat_raw), raw_to_e7(lon_raw)))
    } else {
        None
    }
}

fn trim_nul(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    &buf[..end]
}

fn read_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn read_i16(b: &[u8]) -> i16 {
    i16::from_le_bytes([b[0], b[1]])
}
fn read_i32(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn read_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

// ---- tests ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a 91-byte v2 payload with known raw values.
    fn sample() -> [u8; FULL_PAYLOAD_LEN] {
        let mut b = [0u8; FULL_PAYLOAD_LEN];
        b[0] = 88; // frame_len
        b[1] = 16; // msg_type
        b[2] = 2; // version
        b[3..5].copy_from_slice(&878u16.to_le_bytes()); // seq
        b[5..7].copy_from_slice(&8179i16.to_le_bytes()); // state_info
        b[7..23].copy_from_slice(b"1581F5FABC123456"); // serial (16 bytes)
        // 47.0 deg -> raw = 47 * 174532.925 = 8203147.5 -> 8203148
        b[23..27].copy_from_slice(&((28.0 * RAW_PER_DEGREE) as i32).to_le_bytes()); // lon=28
        b[27..31].copy_from_slice(&((47.0 * RAW_PER_DEGREE) as i32).to_le_bytes()); // lat=47
        b[31..33].copy_from_slice(&120u16.to_le_bytes()); // height raw
        b[33..35].copy_from_slice(&340u16.to_le_bytes()); // altitude raw
        b[35..37].copy_from_slice(&(-5i16).to_le_bytes()); // v_north
        b[37..39].copy_from_slice(&7i16.to_le_bytes()); // v_east
        b[39..41].copy_from_slice(&2i16.to_le_bytes()); // v_up
        b[41..43].copy_from_slice(&9000i16.to_le_bytes()); // yaw = 90.00 deg
        b[43..51].copy_from_slice(&1657086670618u64.to_le_bytes()); // gps_time
        b[51..55].copy_from_slice(&((45.5 * RAW_PER_DEGREE) as i32).to_le_bytes()); // app_lat
        b[55..59].copy_from_slice(&((25.5 * RAW_PER_DEGREE) as i32).to_le_bytes()); // app_lon
        b[59..63].copy_from_slice(&((25.6 * RAW_PER_DEGREE) as i32).to_le_bytes()); // home_lon
        b[63..67].copy_from_slice(&((45.6 * RAW_PER_DEGREE) as i32).to_le_bytes()); // home_lat
        b[67] = 63; // product_type
        b[68] = 19; // uuid_length
        b[69..88].copy_from_slice(b"UUID0123456789ABCDE"); // uuid (19 bytes)
        b[88] = 0; // null
        summed(b)
    }

    /// The same with the CRC that belongs to it.
    fn summed(mut b: [u8; FULL_PAYLOAD_LEN]) -> [u8; FULL_PAYLOAD_LEN] {
        let sum = checksum(&b[..89]);
        b[89..91].copy_from_slice(&sum.to_le_bytes());
        b
    }

    #[test]
    fn a_zero_in_one_field_does_not_excuse_the_other() {
        assert!(on_globe_or_absent(0, 0) && !usable(0, 0));
        for (lat, lon) in [(LAT_LIMIT_RAW, 0), (0, LON_LIMIT_RAW), (-LAT_LIMIT_RAW, 0), (0, -LON_LIMIT_RAW)] {
            assert!(on_globe_or_absent(lat, lon) && usable(lat, lon));
        }
        for (lat, lon) in [(LAT_LIMIT_RAW + 1, 0), (0, LON_LIMIT_RAW + 1), (-LAT_LIMIT_RAW - 1, 0), (0, -LON_LIMIT_RAW - 1)] {
            assert!(!on_globe_or_absent(lat, lon) && !usable(lat, lon));
        }
    }

    #[test]
    fn the_last_position_on_the_globe_is_given_and_the_next_one_is_not() {
        // 90 degrees is 15 707 963.27 of the frame's units and 180 degrees 31 415 926.54.
        let mut b = sample();
        b[27..31].copy_from_slice(&15_707_963i32.to_le_bytes());
        b[23..27].copy_from_slice(&(-31_415_926i32).to_le_bytes());
        let d = decode(&summed(b)).unwrap();
        let (lat, lon) = d.drone_position_e7().expect("on the globe");
        assert!((899_999_900..=900_000_000).contains(&lat) && (-1_800_000_000..=-1_799_999_900).contains(&lon), "{lat} {lon}");
        assert!(d.is_plausible());

        // one unit further is past the pole, or past the date line
        for (lat_raw, lon_raw) in [(15_707_964i32, 0i32), (-15_707_964, 0), (1, 31_415_927), (1, -31_415_927)] {
            b[27..31].copy_from_slice(&lat_raw.to_le_bytes());
            b[23..27].copy_from_slice(&lon_raw.to_le_bytes());
            let d = decode(&summed(b)).unwrap();
            assert_eq!(d.drone_position_e7(), None, "{lat_raw} {lon_raw}");
            assert!(!d.is_plausible(), "{lat_raw} {lon_raw}");
        }
    }

    #[test]
    fn too_short_is_rejected() {
        assert_eq!(decode(&[0u8; 80]), Err(Error::TooShort));
    }

    #[test]
    fn decodes_header_and_serial() {
        let m = decode(&sample()).unwrap();
        assert_eq!(m.frame_len, 88);
        assert_eq!(m.msg_type, 16);
        assert_eq!(m.version, 2);
        assert!(m.is_known_version());
        assert_eq!(m.sequence_number, 878);
        assert_eq!(m.state_info, 8179);
        assert_eq!(m.serial_bytes(), b"1581F5FABC123456");
        assert_eq!(m.product_type, 63);
        assert_eq!(m.uuid_length, 19);
        assert_eq!(m.uuid_bytes(), b"UUID0123456789ABCDE");
        assert_eq!((m.crc, m.crc_holds), (Some(checksum(&sample()[..89]) as i16), Some(true)));
    }

    #[test]
    fn decodes_positions_in_degrees() {
        let m = decode(&sample()).unwrap();
        let (lat, lon) = m.drone_position_deg().unwrap();
        assert!((lat - 47.0).abs() < 1e-3, "lat={lat}");
        assert!((lon - 28.0).abs() < 1e-3, "lon={lon}");
        let (op_lat, op_lon) = m.operator_position_deg().unwrap();
        assert!((op_lat - 45.5).abs() < 1e-3);
        assert!((op_lon - 25.5).abs() < 1e-3);
        let (h_lat, h_lon) = m.home_position_deg().unwrap();
        assert!((h_lat - 45.6).abs() < 1e-3);
        assert!((h_lon - 25.6).abs() < 1e-3);
    }

    #[test]
    fn a_home_point_east_of_ninety_degrees_is_on_the_globe() {
        // the paper's published frame has the two in this order; the other way round this
        // one would lie past the pole, and the whole frame would be refused
        let mut b = sample();
        b[59..63].copy_from_slice(&((139.7 * RAW_PER_DEGREE) as i32).to_le_bytes());
        b[63..67].copy_from_slice(&((35.7 * RAW_PER_DEGREE) as i32).to_le_bytes());
        let m = decode(&summed(b)).unwrap();
        let (lat, lon) = m.home_position_deg().unwrap();
        assert!((lat - 35.7).abs() < 1e-3 && (lon - 139.7).abs() < 1e-3, "{lat} {lon}");
        assert!(m.is_plausible());
    }

    #[test]
    fn the_checksum_holds_until_any_bit_is_changed() {
        let b = sample();
        assert_eq!(decode(&b).unwrap().crc_holds, Some(true));
        for bit in 0..8 * 91 {
            let mut one = b;
            one[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(decode(&one).unwrap().crc_holds, Some(false), "{bit}");
        }
        // the start value with nothing after it, and the first two entries of the published
        // table: what a byte adds when it and the start value come to 0 and to 1
        assert_eq!((checksum(&[]), checksum(&[0x92]), checksum(&[0x93])), (0x3692, 0x0036, 0x0036 ^ 0x1189));
    }

    #[test]
    fn decodes_velocity_yaw_and_raw_fields() {
        let m = decode(&sample()).unwrap();
        assert_eq!(m.velocity_north_raw, -5);
        assert_eq!(m.velocity_east_raw, 7);
        assert_eq!(m.velocity_up_raw, 2);
        assert_eq!(m.height_raw, 120);
        assert_eq!(m.altitude_raw, 340);
        assert_eq!(m.gps_time_raw, 1657086670618);
        assert!((m.yaw_deg() - 90.0).abs() < 1e-3);
        assert!((m.yaw_rad() - core::f32::consts::FRAC_PI_2).abs() < 1e-3);
    }

    #[test]
    fn crc_absent_when_payload_is_minimal() {
        let full = sample();
        let m = decode(&full[..MIN_PAYLOAD_LEN]).unwrap();
        assert_eq!((m.crc, m.crc_holds), (None, None));
        // core fields still decode
        assert_eq!(m.serial_bytes(), b"1581F5FABC123456");
        assert_eq!(m.uuid_bytes(), b"UUID0123456789ABCDE");
    }

    #[test]
    fn no_fix_returns_none() {
        let mut b = sample();
        b[23..31].fill(0); // zero drone lat/lon
        let m = decode(&b).unwrap();
        assert_eq!(m.drone_position_deg(), None);
    }

    #[test]
    fn unknown_version_is_flagged_not_rejected() {
        let mut b = sample();
        b[2] = 1; // version 1
        let m = decode(&b).unwrap();
        assert!(!m.is_known_version());
        assert!(!m.is_plausible());
    }

    #[test]
    fn integer_positions_agree_with_float_positions() {
        let m = decode(&sample()).unwrap();
        let (lat, lon) = m.drone_position_deg().unwrap();
        let (lat_e7, lon_e7) = m.drone_position_e7().unwrap();
        assert!((lat_e7 as f64 / 1e7 - lat).abs() < 1e-6);
        assert!((lon_e7 as f64 / 1e7 - lon).abs() < 1e-6);
        assert!((lat_e7 - 470_000_000).abs() < 100, "lat_e7={lat_e7}");
        assert!(m.operator_position_e7().is_some());
        assert!(m.home_position_e7().is_some());
    }

    #[test]
    fn off_globe_position_is_rejected_and_fails_plausibility() {
        let mut b = sample();
        assert!(decode(&b).unwrap().is_plausible());
        // 0x7FFFFFFF raw is ~12300 degrees: what a corrupted frame looks like
        b[27..31].copy_from_slice(&i32::MAX.to_le_bytes());
        let m = decode(&summed(b)).unwrap();
        assert_eq!(m.drone_position_deg(), None);
        assert_eq!(m.drone_position_e7(), None);
        assert!(!m.is_plausible());
    }

    /// A sample with one of its three positions replaced, and its CRC.
    fn with_position(lat_at: usize, lon_at: usize, lat_raw: i32, lon_raw: i32) -> DroneId {
        let mut b = sample();
        b[lat_at..lat_at + 4].copy_from_slice(&lat_raw.to_le_bytes());
        b[lon_at..lon_at + 4].copy_from_slice(&lon_raw.to_le_bytes());
        decode(&summed(b)).unwrap()
    }

    #[test]
    fn each_position_is_read_from_its_own_place_and_checked_on_its_own() {
        // where the latitude and the longitude lie: the drone's, the operator's, the home point's
        for (which, (lat_at, lon_at)) in [(27, 23), (51, 55), (63, 59)].into_iter().enumerate() {
            let given = |m: &DroneId| [m.drone_position_e7(), m.operator_position_e7(), m.home_position_e7()][which];
            let given_deg = |m: &DroneId| [m.drone_position_deg(), m.operator_position_deg(), m.home_position_deg()][which];
            // 10 000 000 raw is one radian, 57.2957795 degrees
            let m = with_position(lat_at, lon_at, 10_000_000, -20_000_000);
            assert_eq!(given(&m), Some((572_957_795, -1_145_915_590)));
            let (lat, lon) = given_deg(&m).unwrap();
            assert!((lat - 57.2957795).abs() < 1e-6 && (lon + 114.591559).abs() < 1e-6, "{lat} {lon}");
            // on the equator or on the first meridian is a place; both at once is no fix
            for (lat_raw, lon_raw) in [(0, 5_000_000), (5_000_000, 0)] {
                let m = with_position(lat_at, lon_at, lat_raw, lon_raw);
                assert!(given(&m).is_some() && given_deg(&m).is_some() && m.is_plausible());
            }
            let none = with_position(lat_at, lon_at, 0, 0);
            assert_eq!((given(&none), given_deg(&none), none.is_plausible()), (None, None, true), "a position may be absent");
            // off the globe in this one alone is enough
            let off = with_position(lat_at, lon_at, 15_707_964, 0);
            assert_eq!((given(&off), given_deg(&off), off.is_plausible()), (None, None, false));
        }
    }

    #[test]
    fn the_drone_s_latitude_and_longitude_are_given_in_degrees_one_by_one() {
        let m = with_position(27, 23, 10_000_000, -20_000_000);
        assert!((m.latitude_deg() - 57.2957795).abs() < 1e-6 && (m.longitude_deg() + 114.591559).abs() < 1e-6);
    }

    #[test]
    fn integer_yaw_agrees_with_float_yaw() {
        let m = decode(&sample()).unwrap();
        assert!((m.yaw_cdeg() as f32 / 100.0 - m.yaw_deg()).abs() < 1e-6);
    }

    #[test]
    fn the_crc_decides_and_the_serial_only_where_there_is_none() {
        let mut b = sample();
        b[7] = 0x01; // control character in the serial
        assert!(!decode(&b).unwrap().is_plausible(), "the CRC is of other bytes");
        assert!(!decode(&b[..88]).unwrap().is_plausible(), "no CRC and no serial");
        let m = decode(&summed(b)).unwrap();
        assert_eq!((m.is_plausible(), m.serial_is_printable()), (true, false));
        assert!(decode(&sample()[..88]).unwrap().is_plausible());
        // a frame of another kind, whose CRC lies elsewhere
        let mut other = sample();
        other[2] = 49;
        assert!(!decode(&summed(other)).unwrap().is_plausible());
    }

    #[test]
    fn uuid_honours_declared_length() {
        let mut b = sample();
        b[68] = 4; // uuid_length
        assert_eq!(decode(&b).unwrap().uuid_bytes(), b"UUID");
        b[68] = 200; // longer than the field: clamp, do not panic
        assert_eq!(decode(&b).unwrap().uuid_bytes(), b"UUID0123456789ABCDE");
    }
}
