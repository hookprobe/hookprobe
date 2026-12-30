// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # remoteid-decoder
//!
//! Receive-only decoder for **ASTM F3411 / EN 4709-002 "Open Drone ID"** broadcast
//! Remote ID messages: the 25-byte application-layer messages (Basic ID, Location,
//! Authentication, Self ID, System, Operator ID) and the Message Pack, plus a helper
//! to lift the message out of a Bluetooth-4 "Service Data" advertising structure.
//!
//! This crate only **parses bytes already received over the air**. It never transmits
//! and holds no network state. It is `no_std`, has no dependencies, performs no heap
//! allocation, and performs no `unsafe`. Physical-unit conversions (degrees, metres,
//! m/s) are kept out of the parsed structs — the structs hold the raw encoded integers,
//! and conversion is done in accessor methods, so the integer core stays usable on a
//! soft-float target.
//!
//! ## Field layout provenance
//!
//! The byte offsets, bit widths, enum values and scaling formulas below were taken from
//! the open-source OpenDroneID reference library (`opendroneid-core-c`,
//! `libopendroneid/opendroneid.{h,c}`, protocol version 2). Two things still require
//! validation against the normative **ASTM F3411** text and a **real over-the-air
//! capture** before this is relied on operationally:
//!
//! 1. **Multi-byte endianness.** The reference C library copies multi-byte fields as
//!    native structs with no explicit byte swap. The over-the-air format is
//!    little-endian; this decoder assumes little-endian (see `read_i32_le`). Confirm.
//! 2. **Transport framing.** The Bluetooth service-data layout (UUID `0xFFFA`, app code
//!    `0x0D`, then a 1-byte message counter, then the message) follows the
//!    `opendroneid/receiver-android` parser, which reads the counter from the byte
//!    immediately before the message. The Wi-Fi beacon layout (vendor IE, OUI
//!    `FA-0B-BC`, type `0x0D`, counter, message pack) follows `opendroneid-core-c`
//!    `wifi.c`. Neither has been checked here against a real capture.
//!
//! Until both are confirmed against a capture, treat decoded output as provisional
//! evidence (an *observation*), never as an identity or an attribution.
//!
//! Authentication messages are parsed and their pages can be joined
//! ([`AuthAssembler`]), but they are **not verified**: no signature is checked.

pub mod auth;

pub use auth::{auth_type_name, AuthAssembler, AuthError, AuthPush, AuthStatus, AUTH_MAX_DATA, AUTH_MAX_PAGES};

/// Size of a single Open Drone ID message, in bytes.
pub const MESSAGE_SIZE: usize = 25;
/// Maximum number of messages carried in a Message Pack.
pub const PACK_MAX_MESSAGES: usize = 9;
/// Size in bytes of the Basic ID / Operator ID / UAS ID text field.
pub const ID_SIZE: usize = 20;
/// The protocol version this decoder was written against.
pub const PROTOCOL_VERSION: u8 = 2;

/// ASTM-assigned 16-bit Service UUID used in the Bluetooth advertising framing.
pub const BT_SERVICE_UUID: u16 = 0xFFFA;
/// Open Drone ID application code that follows the Service UUID in BT framing, and the
/// vendor type that follows the OUI in the Wi-Fi beacon framing.
pub const ODID_APP_CODE: u8 = 0x0D;
/// Bluetooth AD structure type for "Service Data - 16-bit UUID".
pub const AD_TYPE_SERVICE_DATA_16: u8 = 0x16;
/// IEEE 802.11 vendor-specific information element id.
pub const WIFI_IE_VENDOR: u8 = 0xDD;
/// OUI carried in the Wi-Fi beacon vendor element for Open Drone ID.
pub const WIFI_OUI: [u8; 3] = [0xFA, 0x0B, 0xBC];
/// Wi-Fi NAN service id for `org.opendroneid.remoteid`.
pub const NAN_SERVICE_ID: [u8; 6] = [0x88, 0x69, 0x19, 0x9D, 0x92, 0x09];

const LAT_LIMIT_E7: i32 = 900_000_000;
const LON_LIMIT_E7: i32 = 1_800_000_000;

/// Errors returned while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Fewer than [`MESSAGE_SIZE`] bytes were available.
    TooShort,
    /// The message type nibble was not a known type.
    UnknownType(u8),
    /// A Message Pack declared a per-message size other than [`MESSAGE_SIZE`].
    BadPackMessageSize(u8),
    /// A Message Pack declared more than [`PACK_MAX_MESSAGES`] messages.
    BadPackCount(u8),
}

/// Top-level message type (high nibble of byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    BasicId,
    Location,
    Auth,
    SelfId,
    System,
    OperatorId,
    MessagePack,
}

impl MessageType {
    fn from_nibble(n: u8) -> Option<Self> {
        Some(match n {
            0 => MessageType::BasicId,
            1 => MessageType::Location,
            2 => MessageType::Auth,
            3 => MessageType::SelfId,
            4 => MessageType::System,
            5 => MessageType::OperatorId,
            0xF => MessageType::MessagePack,
            _ => return None,
        })
    }
}

/// Kind of UAS identifier carried in a Basic ID message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdType {
    None,
    SerialNumber,
    CaaRegistrationId,
    UtmAssignedUuid,
    SpecificSessionId,
    Reserved(u8),
}

impl IdType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => IdType::None,
            1 => IdType::SerialNumber,
            2 => IdType::CaaRegistrationId,
            3 => IdType::UtmAssignedUuid,
            4 => IdType::SpecificSessionId,
            other => IdType::Reserved(other),
        }
    }
}

/// Category of unmanned aircraft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UaType {
    None,
    Aeroplane,
    HelicopterOrMultirotor,
    Gyroplane,
    HybridLift,
    Ornithopter,
    Glider,
    Kite,
    FreeBalloon,
    CaptiveBalloon,
    Airship,
    FreeFallParachute,
    Rocket,
    TetheredPoweredAircraft,
    GroundObstacle,
    Other,
}

impl UaType {
    fn from_u8(v: u8) -> Self {
        match v & 0x0F {
            0 => UaType::None,
            1 => UaType::Aeroplane,
            2 => UaType::HelicopterOrMultirotor,
            3 => UaType::Gyroplane,
            4 => UaType::HybridLift,
            5 => UaType::Ornithopter,
            6 => UaType::Glider,
            7 => UaType::Kite,
            8 => UaType::FreeBalloon,
            9 => UaType::CaptiveBalloon,
            10 => UaType::Airship,
            11 => UaType::FreeFallParachute,
            12 => UaType::Rocket,
            13 => UaType::TetheredPoweredAircraft,
            14 => UaType::GroundObstacle,
            _ => UaType::Other,
        }
    }
}

/// Operational status reported in a Location message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalStatus {
    Undeclared,
    Ground,
    Airborne,
    Emergency,
    RemoteIdSystemFailure,
    Reserved(u8),
}

impl OperationalStatus {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => OperationalStatus::Undeclared,
            1 => OperationalStatus::Ground,
            2 => OperationalStatus::Airborne,
            3 => OperationalStatus::Emergency,
            4 => OperationalStatus::RemoteIdSystemFailure,
            other => OperationalStatus::Reserved(other),
        }
    }
}

/// Reference that the Height field in a Location message is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeightType {
    AboveTakeoff,
    AboveGround,
}

/// A decoded Basic ID message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicId {
    pub id_type: IdType,
    pub ua_type: UaType,
    /// Raw 20-byte UAS ID field (may be null-padded ASCII, or binary for UUID types).
    pub uas_id: [u8; ID_SIZE],
}

impl BasicId {
    /// The UAS ID as a trimmed ASCII string, for the text ID types (serial, CAA reg).
    /// Stops at the first NUL and drops trailing spaces/NULs. Non-ASCII bytes are
    /// returned as the Unicode replacement via `from_utf8` fallback handling by the
    /// caller; here we only expose the trimmed byte slice.
    pub fn uas_id_bytes(&self) -> &[u8] {
        trim_text(&self.uas_id)
    }
}

/// A decoded Location/Vector message. Fields are the raw encoded integers; use the
/// accessor methods for physical units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub status: OperationalStatus,
    pub height_type: HeightType,
    speed_mult: bool,
    ew_direction: bool,
    direction_enc: u8,
    speed_enc: u8,
    vspeed_enc: i8,
    lat_e7: i32,
    lon_e7: i32,
    alt_baro_enc: u16,
    alt_geo_enc: u16,
    height_enc: u16,
    pub horizontal_accuracy: u8,
    pub vertical_accuracy: u8,
    pub speed_accuracy: u8,
    pub baro_accuracy: u8,
    timestamp_enc: u16,
    pub timestamp_accuracy: u8,
}

impl Location {
    /// Track direction in whole degrees, 0..=359, or `None` if unknown/invalid.
    pub fn direction_deg(&self) -> Option<u16> {
        let v = self.direction_enc as u16 + if self.ew_direction { 180 } else { 0 };
        if v < 360 {
            Some(v)
        } else {
            None
        }
    }

    /// Horizontal speed in m/s (two-range multiplier encoding).
    #[cfg(feature = "float")]
    pub fn speed_horizontal_m_s(&self) -> f32 {
        if self.speed_mult {
            self.speed_enc as f32 * 0.75 + 63.75
        } else {
            self.speed_enc as f32 * 0.25
        }
    }

    /// Vertical speed in m/s (positive = up).
    #[cfg(feature = "float")]
    pub fn speed_vertical_m_s(&self) -> f32 {
        self.vspeed_enc as f32 * 0.5
    }

    /// Latitude in degrees (WGS-84). `0.0` means no position fix.
    #[cfg(feature = "float")]
    pub fn latitude_deg(&self) -> f64 {
        self.lat_e7 as f64 / 1.0e7
    }

    /// Longitude in degrees (WGS-84). `0.0` means no position fix.
    #[cfg(feature = "float")]
    pub fn longitude_deg(&self) -> f64 {
        self.lon_e7 as f64 / 1.0e7
    }

    /// `(latitude, longitude)` in degrees, or `None` if there is no fix (both zero) or
    /// the encoded values are outside ±90° / ±180°.
    #[cfg(feature = "float")]
    pub fn position_deg(&self) -> Option<(f64, f64)> {
        self.position_e7()
            .map(|(lat, lon)| (lat as f64 / 1.0e7, lon as f64 / 1.0e7))
    }

    /// `(latitude, longitude)` as integers in units of 1e-7 degree, or `None` if there
    /// is no fix (both zero) or the values are outside ±90° / ±180°. No floating point.
    pub fn position_e7(&self) -> Option<(i32, i32)> {
        valid_position_e7(self.lat_e7, self.lon_e7)
    }

    /// Horizontal speed in cm/s (two-range multiplier encoding), with no floating point.
    pub fn speed_horizontal_cm_s(&self) -> u32 {
        if self.speed_mult {
            self.speed_enc as u32 * 75 + 6_375
        } else {
            self.speed_enc as u32 * 25
        }
    }

    /// Vertical speed in cm/s (positive = up), with no floating point.
    pub fn speed_vertical_cm_s(&self) -> i32 {
        self.vspeed_enc as i32 * 50
    }

    /// Barometric pressure altitude in decimetres, or `None` if unknown.
    pub fn altitude_baro_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.alt_baro_enc)
    }

    /// Geodetic (GNSS) altitude in decimetres, or `None` if unknown.
    pub fn altitude_geo_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.alt_geo_enc)
    }

    /// Height above the [`HeightType`] reference in decimetres, or `None` if unknown.
    pub fn height_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.height_enc)
    }

    /// Timestamp in tenths of a second since the top of the current UTC hour
    /// (0..36000), or `None`.
    pub fn timestamp_ds(&self) -> Option<u16> {
        if self.timestamp_enc == 0xFFFF {
            None
        } else {
            Some(self.timestamp_enc)
        }
    }

    /// Barometric pressure altitude in metres, or `None` if unknown.
    #[cfg(feature = "float")]
    pub fn altitude_baro_m(&self) -> Option<f32> {
        decode_altitude(self.alt_baro_enc)
    }

    /// Geodetic (GNSS) altitude in metres, or `None` if unknown.
    #[cfg(feature = "float")]
    pub fn altitude_geo_m(&self) -> Option<f32> {
        decode_altitude(self.alt_geo_enc)
    }

    /// Height above the [`HeightType`] reference in metres, or `None` if unknown.
    #[cfg(feature = "float")]
    pub fn height_m(&self) -> Option<f32> {
        decode_altitude(self.height_enc)
    }

    /// Timestamp in seconds since the top of the current UTC hour (0..3600), or `None`.
    #[cfg(feature = "float")]
    pub fn timestamp_s(&self) -> Option<f32> {
        if self.timestamp_enc == 0xFFFF {
            None
        } else {
            Some(self.timestamp_enc as f32 / 10.0)
        }
    }
}

/// A decoded System message (operator location and area/classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct System {
    /// 0 = takeoff location, 1 = live GNSS, 2 = fixed location (2 bits).
    pub operator_location_type: u8,
    /// 0 = undeclared, 1 = EU (3 bits).
    pub classification_type: u8,
    op_lat_e7: i32,
    op_lon_e7: i32,
    pub area_count: u16,
    area_radius_enc: u8,
    area_ceiling_enc: u16,
    area_floor_enc: u16,
    /// EU UA class (low nibble of byte 17).
    pub class_eu: u8,
    /// EU category (high nibble of byte 17).
    pub category_eu: u8,
    op_alt_geo_enc: u16,
    /// Seconds since 2019-01-01 00:00:00 UTC.
    pub timestamp: u32,
}

impl System {
    #[cfg(feature = "float")]
    pub fn operator_latitude_deg(&self) -> f64 {
        self.op_lat_e7 as f64 / 1.0e7
    }
    #[cfg(feature = "float")]
    pub fn operator_longitude_deg(&self) -> f64 {
        self.op_lon_e7 as f64 / 1.0e7
    }
    /// Operator `(latitude, longitude)` in degrees, or `None` if absent or out of range.
    /// **Personal data — minimise/pseudonymise downstream.**
    #[cfg(feature = "float")]
    pub fn operator_position_deg(&self) -> Option<(f64, f64)> {
        self.operator_position_e7()
            .map(|(lat, lon)| (lat as f64 / 1.0e7, lon as f64 / 1.0e7))
    }
    /// Operator position as integers in units of 1e-7 degree.
    /// **Personal data — minimise/pseudonymise downstream.**
    pub fn operator_position_e7(&self) -> Option<(i32, i32)> {
        valid_position_e7(self.op_lat_e7, self.op_lon_e7)
    }
    /// Operation area radius in metres.
    pub fn area_radius_m(&self) -> u16 {
        self.area_radius_enc as u16 * 10
    }
    /// Operation area ceiling in decimetres, or `None` if unknown.
    pub fn area_ceiling_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.area_ceiling_enc)
    }
    /// Operation area floor in decimetres, or `None` if unknown.
    pub fn area_floor_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.area_floor_enc)
    }
    /// Operator geodetic altitude in decimetres, or `None` if unknown.
    pub fn operator_altitude_geo_dm(&self) -> Option<i32> {
        decode_altitude_dm(self.op_alt_geo_enc)
    }
    #[cfg(feature = "float")]
    pub fn area_ceiling_m(&self) -> Option<f32> {
        decode_altitude(self.area_ceiling_enc)
    }
    #[cfg(feature = "float")]
    pub fn area_floor_m(&self) -> Option<f32> {
        decode_altitude(self.area_floor_enc)
    }
    #[cfg(feature = "float")]
    pub fn operator_altitude_geo_m(&self) -> Option<f32> {
        decode_altitude(self.op_alt_geo_enc)
    }
}

/// A decoded Operator ID message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorId {
    pub operator_id_type: u8,
    pub operator_id: [u8; ID_SIZE],
}

impl OperatorId {
    pub fn operator_id_bytes(&self) -> &[u8] {
        trim_text(&self.operator_id)
    }
}

/// A decoded Self ID message (free-text description).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfId {
    pub description_type: u8,
    pub description: [u8; 23],
}

impl SelfId {
    pub fn description_bytes(&self) -> &[u8] {
        trim_text(&self.description)
    }
}

/// A decoded Authentication message header (the signature bytes are exposed raw).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auth {
    pub auth_type: u8,
    pub data_page: u8,
    /// Present only on page 0.
    pub last_page_index: Option<u8>,
    /// Present only on page 0.
    pub length: Option<u8>,
    /// Present only on page 0 (seconds since 2019-01-01 UTC).
    pub timestamp: Option<u32>,
    /// 17 bytes on page 0, 23 bytes on later pages. Unused tail is zero.
    pub auth_data: [u8; 23],
    pub auth_data_len: u8,
}

/// Any single decoded message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    BasicId(BasicId),
    Location(Location),
    Auth(Auth),
    SelfId(SelfId),
    System(System),
    OperatorId(OperatorId),
    /// A Message Pack: use [`pack_messages`] to iterate the contained messages.
    MessagePack,
}

/// The protocol version carried in a message header (low nibble of byte 0).
pub fn protocol_version(frame: &[u8]) -> Result<u8, Error> {
    if frame.is_empty() {
        return Err(Error::TooShort);
    }
    Ok(frame[0] & 0x0F)
}

/// Returns the [`MessageType`] of a frame without fully decoding it.
pub fn message_type(frame: &[u8]) -> Result<MessageType, Error> {
    if frame.is_empty() {
        return Err(Error::TooShort);
    }
    let nibble = frame[0] >> 4;
    MessageType::from_nibble(nibble).ok_or(Error::UnknownType(nibble))
}

/// Decode a single 25-byte Open Drone ID message from the start of `frame`.
///
/// `frame` must be at least [`MESSAGE_SIZE`] bytes; extra trailing bytes are ignored.
/// For a Message Pack this returns [`Message::MessagePack`]; call [`pack_messages`] to
/// walk its contents.
pub fn decode(frame: &[u8]) -> Result<Message, Error> {
    if frame.len() < MESSAGE_SIZE {
        return Err(Error::TooShort);
    }
    let b = &frame[..MESSAGE_SIZE];
    match message_type(b)? {
        MessageType::BasicId => {
            let mut uas_id = [0u8; ID_SIZE];
            uas_id.copy_from_slice(&b[2..22]);
            Ok(Message::BasicId(BasicId {
                id_type: IdType::from_u8(b[1] >> 4),
                ua_type: UaType::from_u8(b[1] & 0x0F),
                uas_id,
            }))
        }
        MessageType::Location => {
            let f = b[1];
            Ok(Message::Location(Location {
                status: OperationalStatus::from_u8(f >> 4),
                height_type: if (f >> 2) & 0x01 == 1 {
                    HeightType::AboveGround
                } else {
                    HeightType::AboveTakeoff
                },
                speed_mult: f & 0x01 == 1,
                ew_direction: (f >> 1) & 0x01 == 1,
                direction_enc: b[2],
                speed_enc: b[3],
                vspeed_enc: b[4] as i8,
                lat_e7: read_i32_le(&b[5..9]),
                lon_e7: read_i32_le(&b[9..13]),
                alt_baro_enc: read_u16_le(&b[13..15]),
                alt_geo_enc: read_u16_le(&b[15..17]),
                height_enc: read_u16_le(&b[17..19]),
                horizontal_accuracy: b[19] & 0x0F,
                vertical_accuracy: b[19] >> 4,
                speed_accuracy: b[20] & 0x0F,
                baro_accuracy: b[20] >> 4,
                timestamp_enc: read_u16_le(&b[21..23]),
                timestamp_accuracy: b[23] & 0x0F,
            }))
        }
        MessageType::Auth => {
            let auth_type = b[1] >> 4;
            let data_page = b[1] & 0x0F;
            let mut auth_data = [0u8; 23];
            if data_page == 0 {
                auth_data[..17].copy_from_slice(&b[8..25]);
                Ok(Message::Auth(Auth {
                    auth_type,
                    data_page,
                    last_page_index: Some(b[2]),
                    length: Some(b[3]),
                    timestamp: Some(read_u32_le(&b[4..8])),
                    auth_data,
                    auth_data_len: 17,
                }))
            } else {
                auth_data.copy_from_slice(&b[2..25]);
                Ok(Message::Auth(Auth {
                    auth_type,
                    data_page,
                    last_page_index: None,
                    length: None,
                    timestamp: None,
                    auth_data,
                    auth_data_len: 23,
                }))
            }
        }
        MessageType::SelfId => {
            let mut description = [0u8; 23];
            description.copy_from_slice(&b[2..25]);
            Ok(Message::SelfId(SelfId {
                description_type: b[1],
                description,
            }))
        }
        MessageType::System => Ok(Message::System(System {
            operator_location_type: b[1] & 0x03,
            classification_type: (b[1] >> 2) & 0x07,
            op_lat_e7: read_i32_le(&b[2..6]),
            op_lon_e7: read_i32_le(&b[6..10]),
            area_count: read_u16_le(&b[10..12]),
            area_radius_enc: b[12],
            area_ceiling_enc: read_u16_le(&b[13..15]),
            area_floor_enc: read_u16_le(&b[15..17]),
            class_eu: b[17] & 0x0F,
            category_eu: b[17] >> 4,
            op_alt_geo_enc: read_u16_le(&b[18..20]),
            timestamp: read_u32_le(&b[20..24]),
        })),
        MessageType::OperatorId => {
            let mut operator_id = [0u8; ID_SIZE];
            operator_id.copy_from_slice(&b[2..22]);
            Ok(Message::OperatorId(OperatorId {
                operator_id_type: b[1],
                operator_id,
            }))
        }
        MessageType::MessagePack => {
            // Validate the pack header here so callers get a clear error early.
            let single = b[1];
            let count = b[2];
            if single as usize != MESSAGE_SIZE {
                return Err(Error::BadPackMessageSize(single));
            }
            if count as usize > PACK_MAX_MESSAGES {
                return Err(Error::BadPackCount(count));
            }
            Ok(Message::MessagePack)
        }
    }
}

/// Iterator over the messages contained in a Message Pack frame.
pub struct PackMessages<'a> {
    frame: &'a [u8],
    index: usize,
    count: usize,
}

impl<'a> Iterator for PackMessages<'a> {
    type Item = Result<Message, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }
        let start = 3 + self.index * MESSAGE_SIZE;
        self.index += 1;
        let end = start + MESSAGE_SIZE;
        if end > self.frame.len() {
            return Some(Err(Error::TooShort));
        }
        Some(decode(&self.frame[start..end]))
    }
}

/// Decode a Message Pack frame into an iterator over its contained messages.
///
/// The frame's first byte must be a Message Pack header. Each contained message is
/// decoded on demand; any contained message that is itself a pack decodes to
/// [`Message::MessagePack`] (nested packs are not expanded).
pub fn pack_messages(frame: &[u8]) -> Result<PackMessages<'_>, Error> {
    if frame.len() < 3 {
        return Err(Error::TooShort);
    }
    if message_type(frame)? != MessageType::MessagePack {
        return Err(Error::UnknownType(frame[0] >> 4));
    }
    let single = frame[1];
    let count = frame[2];
    if single as usize != MESSAGE_SIZE {
        return Err(Error::BadPackMessageSize(single));
    }
    if count as usize > PACK_MAX_MESSAGES {
        return Err(Error::BadPackCount(count));
    }
    Ok(PackMessages {
        frame,
        index: 0,
        count: count as usize,
    })
}

/// An Open Drone ID payload lifted out of a radio transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framed<'a> {
    /// The transport's 1-byte message counter (increments per transmitted message).
    pub counter: u8,
    /// A single 25-byte message, or a Message Pack. Walk it with [`messages`].
    pub payload: &'a [u8],
}

/// Lift the Open Drone ID payload out of a Bluetooth advertisement (legacy BT4, or BT5
/// extended/long-range).
///
/// `ad_payload` is the advertisement's AD-structure sequence, each structure being
/// `[len][ad_type][data…]` with `len` covering `ad_type`+`data`. The Open Drone ID
/// structure is "Service Data - 16-bit UUID": `[uuid_lo][uuid_hi][0x0D][counter]` and
/// then one 25-byte message (BT4) or a Message Pack (BT5).
pub fn from_bt_service_data(ad_payload: &[u8]) -> Option<Framed<'_>> {
    let mut i = 0usize;
    while i + 1 < ad_payload.len() {
        let len = ad_payload[i] as usize;
        if len == 0 {
            break; // zero-length AD structure marks the end of significant data
        }
        let struct_end = i + 1 + len;
        if struct_end > ad_payload.len() {
            break; // truncated structure
        }
        let ad_type = ad_payload[i + 1];
        let data = &ad_payload[i + 2..struct_end];
        if ad_type == AD_TYPE_SERVICE_DATA_16 && data.len() >= 4 + MESSAGE_SIZE {
            let uuid = u16::from_le_bytes([data[0], data[1]]);
            if uuid == BT_SERVICE_UUID && data[2] == ODID_APP_CODE {
                return Some(Framed { counter: data[3], payload: &data[4..] });
            }
        }
        i = struct_end;
    }
    None
}

/// Lift the Open Drone ID payload out of a Wi-Fi beacon's information elements.
///
/// `ies` is the element area of the beacon — the bytes after the 24-byte management
/// header and the 12 bytes of fixed beacon fields. The Open Drone ID element is
/// vendor-specific: `[0xDD][len][FA 0B BC][0x0D][counter]` and then a Message Pack.
pub fn from_wifi_beacon_ies(ies: &[u8]) -> Option<Framed<'_>> {
    let mut i = 0usize;
    while i + 2 <= ies.len() {
        let id = ies[i];
        let len = ies[i + 1] as usize;
        let end = i + 2 + len;
        if end > ies.len() {
            break; // truncated element
        }
        let body = &ies[i + 2..end];
        if id == WIFI_IE_VENDOR && body.len() >= 5 + 3 && body[..3] == WIFI_OUI && body[3] == ODID_APP_CODE {
            return Some(Framed { counter: body[4], payload: &body[5..] });
        }
        i = end;
    }
    None
}

/// Lift the Open Drone ID payload out of a Wi-Fi NAN service-info field (the service
/// descriptor attribute's service info for [`NAN_SERVICE_ID`]): `[counter]` and then a
/// Message Pack. Locating that field inside the NAN action frame is left to the caller.
pub fn from_nan_service_info(service_info: &[u8]) -> Option<Framed<'_>> {
    if service_info.len() < 1 + 3 {
        return None;
    }
    Some(Framed { counter: service_info[0], payload: &service_info[1..] })
}

/// Iterator over every message in a transport payload, whether it holds one message or
/// a Message Pack.
pub struct Messages<'a> {
    inner: MessagesInner<'a>,
}

enum MessagesInner<'a> {
    Single(Option<&'a [u8]>),
    Pack(PackMessages<'a>),
    Failed(Option<Error>),
}

impl<'a> Iterator for Messages<'a> {
    type Item = Result<Message, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            MessagesInner::Single(frame) => frame.take().map(decode),
            MessagesInner::Pack(pack) => pack.next(),
            MessagesInner::Failed(err) => err.take().map(Err),
        }
    }
}

/// Walk every message in `payload` (as carried in [`Framed::payload`]): the messages of
/// a Message Pack, or the single message otherwise. A malformed pack header yields one
/// `Err` and then ends.
pub fn messages(payload: &[u8]) -> Messages<'_> {
    let inner = match message_type(payload) {
        Ok(MessageType::MessagePack) => match pack_messages(payload) {
            Ok(pack) => MessagesInner::Pack(pack),
            Err(e) => MessagesInner::Failed(Some(e)),
        },
        Ok(_) => MessagesInner::Single(Some(payload)),
        Err(e) => MessagesInner::Failed(Some(e)),
    };
    Messages { inner }
}

// ---- helpers -------------------------------------------------------------------

/// Decode an altitude field to decimetres: the standard's `enc * 0.5 - 1000` metres is
/// `enc * 5 - 10000` decimetres, with `enc == 0` meaning unknown.
fn decode_altitude_dm(enc: u16) -> Option<i32> {
    if enc == 0 {
        None
    } else {
        Some(enc as i32 * 5 - 10_000)
    }
}

/// The same in metres.
#[cfg(feature = "float")]
fn decode_altitude(enc: u16) -> Option<f32> {
    decode_altitude_dm(enc).map(|dm| dm as f32 / 10.0)
}

/// A position is usable if it is not the "no fix" value (0, 0) and lies on the globe.
fn valid_position_e7(lat_e7: i32, lon_e7: i32) -> Option<(i32, i32)> {
    if lat_e7 == 0 && lon_e7 == 0 {
        return None;
    }
    if !(-LAT_LIMIT_E7..=LAT_LIMIT_E7).contains(&lat_e7) || !(-LON_LIMIT_E7..=LON_LIMIT_E7).contains(&lon_e7) {
        return None;
    }
    Some((lat_e7, lon_e7))
}

/// Trim an ASCII text field: stop at the first NUL, then drop trailing spaces.
fn trim_text(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let mut e = end;
    while e > 0 && buf[e - 1] == b' ' {
        e -= 1;
    }
    &buf[..e]
}

fn read_i32_le(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

// ---- tests ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn header(msg_type: u8) -> u8 {
        (msg_type << 4) | PROTOCOL_VERSION
    }

    #[test]
    fn too_short_is_rejected() {
        assert_eq!(decode(&[0u8; 24]), Err(Error::TooShort));
    }

    #[test]
    fn unknown_type_is_rejected() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = 0x60 | PROTOCOL_VERSION; // type 6 is not defined
        assert_eq!(decode(&b), Err(Error::UnknownType(6)));
    }

    #[test]
    fn decodes_basic_id_serial() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(0);
        // IDType = SerialNumber (1) high nibble, UAType = Multirotor (2) low nibble
        b[1] = (1 << 4) | 2;
        let id = b"ABC123\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        b[2..22].copy_from_slice(id);
        match decode(&b).unwrap() {
            Message::BasicId(m) => {
                assert_eq!(m.id_type, IdType::SerialNumber);
                assert_eq!(m.ua_type, UaType::HelicopterOrMultirotor);
                assert_eq!(m.uas_id_bytes(), b"ABC123");
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn decodes_location_fields() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(1);
        // status = Airborne(2) high nibble; height_type above-ground(bit2);
        // ew=0, speed_mult=0 -> flags = (2<<4) | (1<<2) = 0x24
        b[1] = (2 << 4) | (1 << 2);
        b[2] = 90; // direction 90 deg (ew=0)
        b[3] = 40; // speed 40 * 0.25 = 10.0 m/s
        b[4] = 4i8 as u8; // vertical speed 4 * 0.5 = 2.0 m/s
        b[5..9].copy_from_slice(&471234567i32.to_le_bytes()); // 47.1234567 deg
        b[9..13].copy_from_slice(&287654321i32.to_le_bytes()); // 28.7654321 deg
        b[13..15].copy_from_slice(&2200u16.to_le_bytes()); // baro alt (2200*0.5-1000)=100 m
        b[15..17].copy_from_slice(&2400u16.to_le_bytes()); // geo alt = 200 m
        b[17..19].copy_from_slice(&2100u16.to_le_bytes()); // height = 50 m
        b[19] = (3 << 4) | 11; // vert acc 3, horiz acc 11
        b[20] = (4 << 4) | 3; // baro acc 4, speed acc 3
        b[21..23].copy_from_slice(&12345u16.to_le_bytes()); // 1234.5 s
        b[23] = 5; // ts accuracy 5
        match decode(&b).unwrap() {
            Message::Location(m) => {
                assert_eq!(m.status, OperationalStatus::Airborne);
                assert_eq!(m.height_type, HeightType::AboveGround);
                assert_eq!(m.direction_deg(), Some(90));
                assert!((m.speed_horizontal_m_s() - 10.0).abs() < 1e-6);
                assert!((m.speed_vertical_m_s() - 2.0).abs() < 1e-6);
                let (lat, lon) = m.position_deg().unwrap();
                assert!((lat - 47.1234567).abs() < 1e-7);
                assert!((lon - 28.7654321).abs() < 1e-7);
                assert!((m.altitude_baro_m().unwrap() - 100.0).abs() < 1e-3);
                assert!((m.altitude_geo_m().unwrap() - 200.0).abs() < 1e-3);
                assert!((m.height_m().unwrap() - 50.0).abs() < 1e-3);
                assert!((m.timestamp_s().unwrap() - 1234.5).abs() < 1e-3);
                // the integer accessors say the same, with no floating point
                assert_eq!(m.speed_horizontal_cm_s(), 1_000);
                assert_eq!(m.speed_vertical_cm_s(), 200);
                assert_eq!(m.altitude_baro_dm(), Some(1_000));
                assert_eq!(m.altitude_geo_dm(), Some(2_000));
                assert_eq!(m.height_dm(), Some(500));
                assert_eq!(m.timestamp_ds(), Some(12_345));
                assert_eq!(m.horizontal_accuracy, 11);
                assert_eq!(m.vertical_accuracy, 3);
                assert_eq!(m.speed_accuracy, 3);
                assert_eq!(m.baro_accuracy, 4);
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn location_high_speed_range_and_ew() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(1);
        b[1] = (1 << 1) | 1; // ew=1, speed_mult=1
        b[2] = 100; // direction 100 + 180 = 280
        b[3] = 100; // speed 100*0.75 + 63.75 = 138.75
        match decode(&b).unwrap() {
            Message::Location(m) => {
                assert_eq!(m.direction_deg(), Some(280));
                assert!((m.speed_horizontal_m_s() - 138.75).abs() < 1e-6);
                // no position -> None
                assert_eq!(m.position_deg(), None);
                // altitude enc 0 -> unknown
                assert_eq!(m.altitude_geo_m(), None);
                assert_eq!(m.speed_horizontal_cm_s(), 13_875);
                assert_eq!(m.altitude_geo_dm(), None);
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn decodes_system() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(4);
        b[1] = 0x01 | (1 << 2); // op loc type 1 (live GNSS), classification 1 (EU)
        b[2..6].copy_from_slice(&451111111i32.to_le_bytes());
        b[6..10].copy_from_slice(&252222222i32.to_le_bytes());
        b[10..12].copy_from_slice(&1u16.to_le_bytes()); // area count
        b[12] = 50; // area radius 500 m
        b[13..15].copy_from_slice(&2200u16.to_le_bytes()); // ceiling 100 m
        b[15..17].copy_from_slice(&2000u16.to_le_bytes()); // floor 0 m
        b[17] = (2 << 4) | 1; // category 2 (specific), class 1 (class 0)
        b[18..20].copy_from_slice(&2100u16.to_le_bytes()); // op alt 50 m
        b[20..24].copy_from_slice(&123456789u32.to_le_bytes());
        match decode(&b).unwrap() {
            Message::System(m) => {
                assert_eq!(m.operator_location_type, 1);
                assert_eq!(m.classification_type, 1);
                let (lat, lon) = m.operator_position_deg().unwrap();
                assert!((lat - 45.1111111).abs() < 1e-7);
                assert!((lon - 25.2222222).abs() < 1e-7);
                assert_eq!(m.area_count, 1);
                assert_eq!(m.area_radius_m(), 500);
                assert!((m.area_ceiling_m().unwrap() - 100.0).abs() < 1e-3);
                assert!((m.area_floor_m().unwrap() - 0.0).abs() < 1e-3);
                assert_eq!(m.category_eu, 2);
                assert_eq!(m.class_eu, 1);
                assert!((m.operator_altitude_geo_m().unwrap() - 50.0).abs() < 1e-3);
                assert_eq!(m.operator_altitude_geo_dm(), Some(500));
                assert_eq!(m.timestamp, 123456789);
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn decodes_operator_id() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(5);
        b[1] = 0; // operator id type
        b[2..22].copy_from_slice(b"OP-OPERATOR-12345678");
        match decode(&b).unwrap() {
            Message::OperatorId(m) => {
                assert_eq!(m.operator_id_bytes(), b"OP-OPERATOR-12345678");
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn decodes_auth_page_zero() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(2);
        b[1] = 1 << 4; // auth type 1, page 0
        b[2] = 1; // last page index
        b[3] = 40; // length
        b[4..8].copy_from_slice(&111222333u32.to_le_bytes());
        for (i, slot) in b[8..25].iter_mut().enumerate() {
            *slot = i as u8;
        }
        match decode(&b).unwrap() {
            Message::Auth(m) => {
                assert_eq!(m.auth_type, 1);
                assert_eq!(m.data_page, 0);
                assert_eq!(m.last_page_index, Some(1));
                assert_eq!(m.length, Some(40));
                assert_eq!(m.timestamp, Some(111222333));
                assert_eq!(m.auth_data_len, 17);
                assert_eq!(m.auth_data[0], 0);
                assert_eq!(m.auth_data[16], 16);
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn decodes_message_pack() {
        let mut pack = [0u8; 3 + 2 * MESSAGE_SIZE];
        pack[0] = header(0xF);
        pack[1] = MESSAGE_SIZE as u8;
        pack[2] = 2;
        // message 0: basic id
        pack[3] = header(0);
        pack[3 + 1] = (1 << 4) | 2;
        pack[3 + 2..3 + 22].copy_from_slice(b"SERIAL0000000000000\0");
        // message 1: operator id
        let m1 = 3 + MESSAGE_SIZE;
        pack[m1] = header(5);
        pack[m1 + 2..m1 + 22].copy_from_slice(b"OP-AAAAAAAAAAAAAAAAA");

        assert_eq!(decode(&pack).unwrap(), Message::MessagePack);
        let msgs: heapless_vec = pack_messages(&pack)
            .unwrap()
            .map(|r| r.unwrap())
            .fold(heapless_vec::new(), |mut acc, m| {
                acc.push(m);
                acc
            });
        assert_eq!(msgs.len, 2);
        assert!(matches!(msgs.items[0], Message::BasicId(_)));
        assert!(matches!(msgs.items[1], Message::OperatorId(_)));
    }

    fn basic_id_message(id: &[u8; 20]) -> [u8; MESSAGE_SIZE] {
        let mut msg = [0u8; MESSAGE_SIZE];
        msg[0] = header(0);
        msg[1] = (1 << 4) | 2;
        msg[2..22].copy_from_slice(id);
        msg
    }

    #[test]
    fn bt4_service_data_unwrap_reads_the_message_counter() {
        let msg = basic_id_message(b"DRONE00000000000000X");
        let mut ad = heapless_ad::new();
        // service data AD: len = 1(type)+2(uuid)+1(app)+1(counter)+25 = 30, so the
        // whole structure is the 31 bytes a legacy advertisement can carry.
        ad.push(30);
        ad.push(AD_TYPE_SERVICE_DATA_16);
        ad.push(0xFA); // uuid lo
        ad.push(0xFF); // uuid hi
        ad.push(ODID_APP_CODE);
        ad.push(0x2A); // message counter
        for &byte in msg.iter() {
            ad.push(byte);
        }
        assert_eq!(ad.as_slice().len(), 31);

        let framed = from_bt_service_data(ad.as_slice()).unwrap();
        assert_eq!(framed.counter, 0x2A);
        assert_eq!(framed.payload.len(), MESSAGE_SIZE);
        let mut it = messages(framed.payload);
        match it.next().unwrap().unwrap() {
            Message::BasicId(m) => assert_eq!(m.uas_id_bytes(), b"DRONE00000000000000X"),
            other => panic!("wrong type: {:?}", other),
        }
        assert!(it.next().is_none());
    }

    #[test]
    fn bt_unwrap_skips_other_structures_and_rejects_other_uuids() {
        let msg = basic_id_message(b"DRONE00000000000000X");
        let mut ad = heapless_ad::new();
        ad.push(2); // flags AD first
        ad.push(0x01);
        ad.push(0x06);
        ad.push(30);
        ad.push(AD_TYPE_SERVICE_DATA_16);
        ad.push(0xFA);
        ad.push(0xFF);
        ad.push(ODID_APP_CODE);
        ad.push(1);
        for &byte in msg.iter() {
            ad.push(byte);
        }
        assert!(from_bt_service_data(ad.as_slice()).is_some());

        let mut other = heapless_ad::new();
        other.push(30);
        other.push(AD_TYPE_SERVICE_DATA_16);
        other.push(0xAA); // not the ASTM UUID
        other.push(0xFE);
        other.push(ODID_APP_CODE);
        other.push(1);
        for &byte in msg.iter() {
            other.push(byte);
        }
        assert!(from_bt_service_data(other.as_slice()).is_none());
    }

    #[test]
    fn wifi_beacon_vendor_element_unwrap_walks_a_pack() {
        // [SSID IE][vendor IE: OUI, type, counter, pack of 2 messages]
        let m0 = basic_id_message(b"SERIAL0000000000000\0");
        let mut m1 = [0u8; MESSAGE_SIZE];
        m1[0] = header(5);
        m1[2..22].copy_from_slice(b"OP-AAAAAAAAAAAAAAAAA");

        let mut ies = heapless_ad::new();
        ies.push(0x00); // SSID element
        ies.push(3);
        for &b in b"abc" {
            ies.push(b);
        }
        ies.push(WIFI_IE_VENDOR);
        ies.push((3 + 1 + 1 + 3 + 2 * MESSAGE_SIZE) as u8);
        for &b in WIFI_OUI.iter() {
            ies.push(b);
        }
        ies.push(ODID_APP_CODE);
        ies.push(7); // counter
        ies.push(header(0xF));
        ies.push(MESSAGE_SIZE as u8);
        ies.push(2);
        for &b in m0.iter().chain(m1.iter()) {
            ies.push(b);
        }

        let framed = from_wifi_beacon_ies(ies.as_slice()).unwrap();
        assert_eq!(framed.counter, 7);
        let mut it = messages(framed.payload);
        assert!(matches!(it.next().unwrap().unwrap(), Message::BasicId(_)));
        assert!(matches!(it.next().unwrap().unwrap(), Message::OperatorId(_)));
        assert!(it.next().is_none());
    }

    #[test]
    fn nan_service_info_unwrap() {
        let mut si = [0u8; 1 + 3 + MESSAGE_SIZE];
        si[0] = 9;
        si[1] = header(0xF);
        si[2] = MESSAGE_SIZE as u8;
        si[3] = 1;
        si[4..].copy_from_slice(&basic_id_message(b"DRONE00000000000000X"));
        let framed = from_nan_service_info(&si).unwrap();
        assert_eq!(framed.counter, 9);
        assert_eq!(messages(framed.payload).count(), 1);
    }

    #[test]
    fn malformed_pack_yields_one_error() {
        let mut bad = [0u8; 3 + MESSAGE_SIZE];
        bad[0] = header(0xF);
        bad[1] = 24; // wrong per-message size
        bad[2] = 1;
        let mut it = messages(&bad);
        assert_eq!(it.next(), Some(Err(Error::BadPackMessageSize(24))));
        assert!(it.next().is_none());
    }

    #[test]
    fn out_of_range_position_is_rejected() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(1);
        b[5..9].copy_from_slice(&950_000_000i32.to_le_bytes()); // 95 deg latitude
        b[9..13].copy_from_slice(&100_000_000i32.to_le_bytes());
        match decode(&b).unwrap() {
            Message::Location(m) => {
                assert_eq!(m.position_deg(), None);
                assert_eq!(m.position_e7(), None);
            }
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn integer_position_matches_float_position() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(1);
        b[5..9].copy_from_slice(&471234567i32.to_le_bytes());
        b[9..13].copy_from_slice(&287654321i32.to_le_bytes());
        match decode(&b).unwrap() {
            Message::Location(m) => assert_eq!(m.position_e7(), Some((471234567, 287654321))),
            other => panic!("wrong type: {:?}", other),
        }
    }

    #[test]
    fn one_flag_or_accuracy_is_not_read_into_its_neighbour() {
        let mut b = [0u8; MESSAGE_SIZE];
        b[0] = header(1);
        b[2] = 10;
        // the direction's half circle beside every value of the status above it and the speed range below
        for status in 0..16u8 {
            for low in 0..8u8 {
                b[1] = status << 4 | low;
                let Ok(Message::Location(m)) = decode(&b) else { panic!("not a location") };
                assert_eq!(m.direction_deg(), Some(if low & 2 != 0 { 190 } else { 10 }), "flags {:#04x}", b[1]);
                assert_eq!(m.height_type == HeightType::AboveGround, low & 4 != 0);
                assert_eq!(m.speed_horizontal_cm_s(), if low & 1 != 0 { 6_375 } else { 0 });
            }
        }
        // two accuracies to a byte, and the reserved half of the last byte that has one
        (b[19], b[20], b[23]) = (0x5A, 0x3C, 0xF7);
        let Ok(Message::Location(m)) = decode(&b) else { panic!("not a location") };
        assert_eq!((m.horizontal_accuracy, m.vertical_accuracy, m.speed_accuracy, m.baro_accuracy, m.timestamp_accuracy), (0xA, 5, 0xC, 3, 7));
    }

    #[test]
    fn a_pack_of_no_messages_is_a_pack_and_holds_none() {
        let empty = [header(0xF), MESSAGE_SIZE as u8, 0];
        assert_eq!(pack_messages(&empty).map(|p| p.count()), Ok(0));
        assert_eq!(messages(&empty).count(), 0);
    }

    #[test]
    fn the_beacon_walk_reaches_an_element_behind_a_long_one_and_takes_no_elements_at_all() {
        assert_eq!(from_wifi_beacon_ies(&[]), None);
        assert_eq!(from_wifi_beacon_ies(&[WIFI_IE_VENDOR]), None);
        // sixty-two bytes of another element before ten of ours
        let mut ies = [0u8; 62 + 10];
        (ies[0], ies[1]) = (0x30, 60);
        ies[62..].copy_from_slice(&[WIFI_IE_VENDOR, 8, 0xFA, 0x0B, 0xBC, ODID_APP_CODE, 9, header(0xF), 25, 0]);
        assert_eq!(from_wifi_beacon_ies(&ies).map(|f| (f.counter, f.payload.len())), Some((9, 3)));
    }

    // tiny fixed-capacity helpers so the tests stay allocation-free
    #[allow(non_camel_case_types)]
    struct heapless_vec {
        items: [Message; PACK_MAX_MESSAGES],
        len: usize,
    }
    impl heapless_vec {
        fn new() -> Self {
            heapless_vec {
                items: [Message::MessagePack; PACK_MAX_MESSAGES],
                len: 0,
            }
        }
        fn push(&mut self, m: Message) {
            self.items[self.len] = m;
            self.len += 1;
        }
    }

    #[allow(non_camel_case_types)]
    struct heapless_ad {
        buf: [u8; 128],
        len: usize,
    }
    impl heapless_ad {
        fn new() -> Self {
            heapless_ad {
                buf: [0u8; 128],
                len: 0,
            }
        }
        fn push(&mut self, b: u8) {
            self.buf[self.len] = b;
            self.len += 1;
        }
        fn as_slice(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }
}
