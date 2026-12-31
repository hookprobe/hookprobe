// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # rf-evidence
//!
//! The interconnect between the three receive-only drone-detection layers. Each layer
//! has its own output type; this crate maps all of them into one [`RfEvidence`] record
//! so that everything downstream (the evidence graph, correlation, the operator's
//! view) reads a single shape.
//!
//! | Layer | Crate | Becomes |
//! |---|---|---|
//! | 1 | `remoteid-decoder` (ASTM F3411 Remote ID) | an **Observation** |
//! | 2 | `dji-droneid-decoder` (DJI DroneID v2) | an **Observation** |
//! | 3 | `elrs-detector` (ExpressLRS link) | a **Detection** |
//! | 3 | `hop-detector` (frequency hopper of unknown protocol) | a **Detection** |
//! | 3 | `steady-detector` (emitter that stays on air on one frequency) | a **Detection** |
//! | 3 | `steady-detector`, second rule (emitter that switches on and off at a fixed period) | a **Detection** |
//!
//! ## Relation to the RF evidence schema
//!
//! `docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md` is a proposal, and the kernel owner
//! fixes the record formats (ADR 0089 D4). [`RfEvidence`] is an in-memory hand-off type
//! that follows the schema's rules and carries the section 8 fields it can fill: sensor,
//! time and time uncertainty, privacy class, and for a detection the rule's name and
//! version and a 0-to-100 confidence capped by the rule's declared maximum. It is still
//! **not** the section 8 record: it has no assigned schema version, no record
//! identifier, no wall-clock estimate or synchronisation source, no hardware state and
//! no references from a detection to the observations it fired on.
//!
//! - A decoded broadcast is an **Observation** (kind "protocol message"): it records what
//!   a frame *claimed*. Nothing here verified that claim —
//!   [`RfEvidence::integrity_verified`] is `false` for every source today (Remote ID
//!   authentication is not checked; the DJI CRC algorithm is unknown).
//! - A classified signal is the output of a deterministic rule. [`Stage::Detection`]
//!   marks it; it becomes a schema Detection only once that rule is authorised under
//!   section 5 (signed rule set, identifier and version, replayed test vectors, named in
//!   the deployment-profile manifest). No such authorisation exists yet.
//! - **Neither raises a threat alert on its own**, and **neither establishes an identity
//!   or an intent** — see [`RfEvidence::raises_threat_alert_alone`] and
//!   [`RfEvidence::establishes_identity`]. A channel plan and a packet timing are signal features and
//!   must never be used as a key that creates, selects or merges a device (section 7).
//! - Operator and home positions and claimed identifiers are **personal data**.
//!   [`RfEvidence::minimised`] drops them; keyed-hash pseudonymisation needs a key and
//!   so belongs to the node, not to this crate.
//!
//! `no_std`, no heap, no floating point.

use dji_droneid_decoder::DroneId;
use elrs_detector::Detection;
use remoteid_decoder::Message;

/// Which layer produced the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    RemoteId,
    DjiDroneId,
    ElrsSignature,
    /// A frequency hopper that no protocol-specific detector explained.
    UnknownHopper,
    /// An emitter that stays on air on one frequency. What it is, is not known.
    SteadyEmitter,
    /// An emitter on one frequency that switches on and off at a fixed period. What it
    /// is, is not known.
    PeriodicEmitter,
}

/// Where the record sits in the evidence progression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// What a received frame claimed. Unverified.
    Observation,
    /// A deterministic signal rule matched. A schema Detection only once the rule is
    /// authorised (schema section 5); until then, a candidate.
    Detection,
}

/// Confidence in the record's *signal-level* statement — never in who is behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Who received it and when. Supplied by the caller; this crate cannot know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance {
    /// The enrolled sensor that received the signal.
    pub sensor_id: u32,
    /// Receive time on that sensor's clock, microseconds.
    pub rx_time_us: u64,
    /// How far off that time may be, microseconds. The schema requires it on every
    /// record; only the sensor knows it.
    pub time_uncertainty_us: u32,
}

/// The schema's privacy class of a record (section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrivacyClass {
    /// Nothing that singles out a device or a person.
    PublicBroadcast,
    /// Carries a claimed identifier, an operator or home position, or a feature that is
    /// specific to one device.
    DeviceIdentifier,
    /// Raw samples. Never produced by this crate.
    RawSamples,
}

/// The rule a detection came from. The name is the detector crate's proposal; the
/// signed rule set assigns the identifier a device uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleRef {
    pub name: &'static str,
    pub version: u16,
}

/// A position in units of 1e-7 degree (WGS-84).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoE7 {
    pub lat_e7: i32,
    pub lon_e7: i32,
}

impl GeoE7 {
    fn from_pair(p: (i32, i32)) -> Self {
        GeoE7 { lat_e7: p.0, lon_e7: p.1 }
    }
}

/// An identifier a frame claimed for itself, as raw bytes. Personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimedId {
    bytes: [u8; 20],
    len: u8,
}

impl ClaimedId {
    fn new(src: &[u8]) -> Option<Self> {
        if src.is_empty() {
            return None;
        }
        let n = core::cmp::min(src.len(), 20);
        let mut bytes = [0u8; 20];
        bytes[..n].copy_from_slice(&src[..n]);
        Some(ClaimedId { bytes, len: n as u8 })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Summary of a classified emitter (Layer 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emitter {
    /// The rule that fired.
    pub rule: RuleRef,
    /// 0 to 100, never above the rule's declared maximum.
    pub confidence_pct: u8,
    pub protocol: &'static str,
    /// Channel plan the bursts fit; empty when no plan is known.
    pub domain: &'static str,
    /// Lowest frequency of the band the emitter occupies, Hz.
    pub band_low_hz: u64,
    /// Highest frequency of that band, Hz.
    pub band_high_hz: u64,
    /// More than one channel plan fits.
    pub domain_ambiguous: bool,
    pub interval_us: u32,
    /// Hop interval in packet slots; 0 if the cadence was not confirmed.
    pub hop_interval: u8,
    /// Bitmask over `elrs_detector::RATES`.
    pub rate_candidates: u16,
}

/// One piece of receive-only RF evidence, whatever layer it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfEvidence {
    pub source: Source,
    pub stage: Stage,
    pub confidence: Confidence,
    pub provenance: Provenance,
    /// Where the frame said the aircraft is.
    pub drone_position: Option<GeoE7>,
    /// Where the frame said the operator is. Personal data.
    pub operator_position: Option<GeoE7>,
    /// Where the frame said the home / take-off point is. Personal data.
    pub home_position: Option<GeoE7>,
    /// The aircraft identifier the frame claimed. Personal data.
    pub aircraft_id: Option<ClaimedId>,
    /// The operator identifier the frame claimed. Personal data.
    pub operator_id: Option<ClaimedId>,
    /// Present for a classified signal.
    pub emitter: Option<Emitter>,
    /// Whether the frame's integrity or authenticity was checked. Always `false` today.
    pub integrity_verified: bool,
}

impl RfEvidence {
    fn empty(source: Source, stage: Stage, confidence: Confidence, provenance: Provenance) -> Self {
        RfEvidence {
            source,
            stage,
            confidence,
            provenance,
            drone_position: None,
            operator_position: None,
            home_position: None,
            aircraft_id: None,
            operator_id: None,
            emitter: None,
            integrity_verified: false,
        }
    }

    /// RF evidence never raises a threat alert on its own. Always `false`.
    pub const fn raises_threat_alert_alone(&self) -> bool {
        false
    }

    /// RF evidence never establishes an identity, an intent or an attribution. Always
    /// `false` — a claimed identifier is a claim, and a channel plan with a packet
    /// timing names a radio configuration, not a person.
    pub const fn establishes_identity(&self) -> bool {
        false
    }

    /// The schema's privacy class of this record as it stands. A record that has been
    /// [`minimised`](Self::minimised) drops to `PublicBroadcast`. An emitter summary
    /// names a kind of signal, not one transmitter, so it is `PublicBroadcast` too.
    pub fn privacy_class(&self) -> PrivacyClass {
        if self.contains_personal_data() {
            PrivacyClass::DeviceIdentifier
        } else {
            PrivacyClass::PublicBroadcast
        }
    }

    /// True if the record holds operator/home positions or claimed identifiers.
    pub fn contains_personal_data(&self) -> bool {
        self.operator_position.is_some()
            || self.home_position.is_some()
            || self.aircraft_id.is_some()
            || self.operator_id.is_some()
    }

    /// A copy with every personal-data field removed (data minimisation). The aircraft
    /// position and the signal classification are kept.
    pub fn minimised(&self) -> Self {
        RfEvidence {
            operator_position: None,
            home_position: None,
            aircraft_id: None,
            operator_id: None,
            ..*self
        }
    }

    /// True if the record says anything at all beyond its header.
    fn has_content(&self) -> bool {
        self.drone_position.is_some() || self.contains_personal_data() || self.emitter.is_some()
    }

    /// Fold a further Remote ID payload from the **same transmitter** into this record:
    /// a value the payload carries replaces the one held, and the provenance moves to
    /// the new frame. A payload that carries no usable value changes nothing — a lost
    /// position fix does not erase the last position. Returns whether anything was
    /// written. Does nothing on a record that did not come from Remote ID.
    ///
    /// The payload is read as [`from_remote_id_payload`] reads it: where it carries two
    /// values of one kind, the first is the one taken. So a payload means the same
    /// whether it is the first from its transmitter or a later one, and the same payload
    /// a second time moves the provenance and nothing else.
    ///
    /// Grouping frames by transmitter is the caller's job; see the `rid-ingest` crate.
    pub fn update_from_remote_id_payload(&mut self, payload: &[u8], provenance: Provenance) -> bool {
        if self.source != Source::RemoteId {
            return false;
        }
        let Some(new) = from_remote_id_payload(payload, provenance) else { return false };
        fn replace<T>(held: &mut Option<T>, new: Option<T>) {
            if new.is_some() {
                *held = new;
            }
        }
        replace(&mut self.drone_position, new.drone_position);
        replace(&mut self.operator_position, new.operator_position);
        replace(&mut self.aircraft_id, new.aircraft_id);
        replace(&mut self.operator_id, new.operator_id);
        self.provenance = provenance;
        true
    }

    /// Fold one message in: a field still empty is filled. A message that carries no
    /// usable value, or a value for a field already filled, changes nothing; where that
    /// value is another than the one held, it is counted in `beside`.
    fn absorb(&mut self, msg: &Message, beside: &mut Unreported) {
        /// Whether a value was passed over that is not the one held.
        fn put<T: PartialEq>(slot: &mut Option<T>, new: Option<T>) -> u8 {
            match (&*slot, new) {
                (None, new) => {
                    *slot = new;
                    0
                }
                (Some(held), Some(new)) => (*held != new) as u8,
                (Some(_), None) => 0,
            }
        }
        match msg {
            Message::BasicId(m) => beside.aircraft_ids = beside.aircraft_ids.saturating_add(put(&mut self.aircraft_id, ClaimedId::new(m.uas_id_bytes()))),
            Message::Location(m) => beside.drone_positions = beside.drone_positions.saturating_add(put(&mut self.drone_position, m.position_e7().map(GeoE7::from_pair))),
            Message::System(m) => beside.operator_positions = beside.operator_positions.saturating_add(put(&mut self.operator_position, m.operator_position_e7().map(GeoE7::from_pair))),
            Message::OperatorId(m) => beside.operator_ids = beside.operator_ids.saturating_add(put(&mut self.operator_id, ClaimedId::new(m.operator_id_bytes()))),
            Message::Auth(_) | Message::SelfId(_) | Message::MessagePack => {}
        }
    }
}

/// What one Remote ID payload carried beside the values a record made from it holds: for
/// each kind, how many usable values came after the first and were **another value**.
/// The same value twice is not counted.
///
/// This is a count and no finding. Nothing here says a sender may not carry two
/// identifiers or two positions in one payload, and nothing here reads the second one's
/// type. It is there so that a value that was dropped is not dropped unseen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unreported {
    pub aircraft_ids: u8,
    pub drone_positions: u8,
    pub operator_positions: u8,
    pub operator_ids: u8,
}

impl Unreported {
    /// Over all four kinds.
    pub fn total(&self) -> u32 {
        self.aircraft_ids as u32 + self.drone_positions as u32 + self.operator_positions as u32 + self.operator_ids as u32
    }
}

/// Layer 1: one Remote ID transport payload (a single message or a Message Pack, as in
/// `remoteid_decoder::Framed::payload`) becomes one Observation that merges every
/// message it carried. Messages that fail to decode are skipped. Where the payload
/// carries two values of one kind (two identifiers, two positions), the first is kept
/// and the other is not in the record; [`from_remote_id_payload_counted`] says how many
/// such there were. Returns `None` if nothing usable was carried.
///
/// Confidence is always `Low`: a Remote ID broadcast is an unauthenticated self-claim.
pub fn from_remote_id_payload(payload: &[u8], provenance: Provenance) -> Option<RfEvidence> {
    from_remote_id_payload_counted(payload, provenance).map(|(ev, _)| ev)
}

/// As [`from_remote_id_payload`], with the count of what the payload carried beside the
/// values the record holds.
pub fn from_remote_id_payload_counted(payload: &[u8], provenance: Provenance) -> Option<(RfEvidence, Unreported)> {
    let mut ev = RfEvidence::empty(Source::RemoteId, Stage::Observation, Confidence::Low, provenance);
    let mut beside = Unreported::default();
    for msg in remoteid_decoder::messages(payload).flatten() {
        ev.absorb(&msg, &mut beside);
    }
    ev.has_content().then_some((ev, beside))
}

/// The count alone, for a caller that has the record already. All zero for a payload
/// that carried nothing usable.
pub fn unreported_in_remote_id_payload(payload: &[u8]) -> Unreported {
    // no record leaves this function, so its time and sensor are never read
    let nowhere = Provenance { sensor_id: 0, rx_time_us: 0, time_uncertainty_us: 0 };
    from_remote_id_payload_counted(payload, nowhere).map_or(Unreported::default(), |(_, beside)| beside)
}

/// Layer 1: a single already-decoded Remote ID message becomes an Observation.
pub fn from_remote_id_message(msg: &Message, provenance: Provenance) -> Option<RfEvidence> {
    let mut ev = RfEvidence::empty(Source::RemoteId, Stage::Observation, Confidence::Low, provenance);
    ev.absorb(msg, &mut Unreported::default());
    if ev.has_content() {
        Some(ev)
    } else {
        None
    }
}

/// Layer 2: a decoded DJI DroneID frame becomes an Observation. Returns `None` for a
/// frame that fails the parser's plausibility gate: a frame whose CRC does not hold is
/// corrupt and never enters the evidence graph. A serial number that is not printable is
/// left out of the record, and a frame with no such number and no position gives none.
pub fn from_dji_droneid(frame: &DroneId, provenance: Provenance) -> Option<RfEvidence> {
    if !frame.is_plausible() {
        return None;
    }
    let mut ev = RfEvidence::empty(Source::DjiDroneId, Stage::Observation, Confidence::Low, provenance);
    ev.drone_position = frame.drone_position_e7().map(GeoE7::from_pair);
    ev.operator_position = frame.operator_position_e7().map(GeoE7::from_pair);
    ev.home_position = frame.home_position_e7().map(GeoE7::from_pair);
    ev.aircraft_id = if frame.serial_is_printable() { ClaimedId::new(frame.serial_bytes()) } else { None };
    let says_something = ev.aircraft_id.is_some() || ev.drone_position.is_some() || ev.operator_position.is_some() || ev.home_position.is_some();
    says_something.then_some(ev)
}

/// Layer 3: an ExpressLRS detection becomes a Detection record. It carries no position
/// and no identifier — only what kind of signal was seen.
pub fn from_elrs_detection(det: &Detection, provenance: Provenance) -> RfEvidence {
    let confidence = match det.confidence {
        elrs_detector::Confidence::Low => Confidence::Low,
        elrs_detector::Confidence::Medium => Confidence::Medium,
    };
    let mut ev = RfEvidence::empty(Source::ElrsSignature, Stage::Detection, confidence, provenance);
    ev.emitter = Some(Emitter {
        rule: RuleRef { name: elrs_detector::RULE_NAME, version: elrs_detector::RULE_VERSION },
        confidence_pct: core::cmp::min(det.confidence.pct(), elrs_detector::MAX_CONFIDENCE),
        protocol: "ExpressLRS",
        domain: det.domain.name,
        band_low_hz: det.domain.start_hz,
        band_high_hz: det.domain.stop_hz,
        domain_ambiguous: det.domain_ambiguous,
        interval_us: det.interval_us,
        hop_interval: det.hop_interval,
        rate_candidates: det.rate_candidates,
    });
    ev
}

/// Layer 3: a frequency hopper of unknown protocol becomes a Detection record. It
/// carries no position and no identifier, and it says nothing about what the emitter is.
pub fn from_hopper(hopper: &hop_detector::Hopper, provenance: Provenance) -> RfEvidence {
    let confidence = match hopper.confidence {
        hop_detector::Confidence::Low => Confidence::Low,
        hop_detector::Confidence::Medium => Confidence::Medium,
    };
    let mut ev = RfEvidence::empty(Source::UnknownHopper, Stage::Detection, confidence, provenance);
    ev.emitter = Some(Emitter {
        rule: RuleRef { name: hop_detector::RULE_NAME, version: hop_detector::RULE_VERSION },
        confidence_pct: core::cmp::min(hopper.confidence.pct(), hop_detector::MAX_CONFIDENCE),
        protocol: "unknown frequency hopper",
        domain: "",
        band_low_hz: hopper.low_hz,
        band_high_hz: hopper.high_hz,
        domain_ambiguous: false,
        interval_us: hopper.interval_us,
        hop_interval: 0,
        rate_candidates: 0,
    });
    ev
}

/// Layer 3: an emitter that stays on air on one frequency becomes a Detection record.
/// It carries no position and no identifier, and it says nothing about what the emitter
/// is. `domain` is the channel plan it was labelled with, if the caller supplied one;
/// the timing fields are zero, since nothing about packets was measured.
pub fn from_steady(found: &steady_detector::Steady, provenance: Provenance) -> RfEvidence {
    let confidence = match found.confidence {
        steady_detector::Confidence::Low => Confidence::Low,
        steady_detector::Confidence::Medium => Confidence::Medium,
    };
    let half = (found.width_hz / 2) as u64;
    let mut ev = RfEvidence::empty(Source::SteadyEmitter, Stage::Detection, confidence, provenance);
    ev.emitter = Some(Emitter {
        rule: RuleRef { name: steady_detector::RULE_NAME, version: steady_detector::RULE_VERSION },
        confidence_pct: core::cmp::min(found.confidence.pct(), steady_detector::MAX_CONFIDENCE),
        protocol: "unknown steady emitter",
        domain: match found.plan {
            Some(p) => p.plan,
            None => "",
        },
        band_low_hz: found.centre_hz.saturating_sub(half),
        band_high_hz: found.centre_hz.saturating_add(half),
        domain_ambiguous: false,
        interval_us: 0,
        hop_interval: 0,
        rate_candidates: 0,
    });
    ev
}

/// Layer 3: an emitter that switches on and off at a fixed period becomes a Detection
/// record. It carries no position and no identifier, and it says nothing about what the
/// emitter is. `interval_us` is the period measured; `domain` is the channel plan it was
/// labelled with, if the caller supplied one.
pub fn from_periodic(found: &steady_detector::Periodic, provenance: Provenance) -> RfEvidence {
    let confidence = match found.confidence {
        steady_detector::Confidence::Low => Confidence::Low,
        steady_detector::Confidence::Medium => Confidence::Medium,
    };
    let half = (found.width_hz / 2) as u64;
    let mut ev = RfEvidence::empty(Source::PeriodicEmitter, Stage::Detection, confidence, provenance);
    ev.emitter = Some(Emitter {
        rule: RuleRef { name: steady_detector::PERIODIC_RULE_NAME, version: steady_detector::PERIODIC_RULE_VERSION },
        confidence_pct: core::cmp::min(found.confidence_pct(), steady_detector::PERIODIC_MAX_CONFIDENCE),
        protocol: "unknown periodic emitter",
        domain: match found.plan {
            Some(p) => p.plan,
            None => "",
        },
        band_low_hz: found.centre_hz.saturating_sub(half),
        band_high_hz: found.centre_hz.saturating_add(half),
        domain_ambiguous: false,
        interval_us: found.period_us,
        hop_interval: 0,
        rate_candidates: 0,
    });
    ev
}

/// Layer 3: whatever [`hop_detector::classify`] found becomes one Detection record.
pub fn from_classification(found: &hop_detector::Classification, provenance: Provenance) -> RfEvidence {
    match found {
        hop_detector::Classification::ExpressLrs(det) => from_elrs_detection(det, provenance),
        hop_detector::Classification::UnknownHopper(h) => from_hopper(h, provenance),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{detect, sim, Burst, Config, DOMAINS, RATES};

    const PROV: Provenance = Provenance { sensor_id: 7, rx_time_us: 123_456, time_uncertainty_us: 500 };

    fn odid_header(t: u8) -> u8 {
        (t << 4) | 2
    }

    /// A Message Pack: Basic ID + Location + System + Operator ID.
    fn remote_id_pack() -> Vec<u8> {
        let mut basic = [0u8; 25];
        basic[0] = odid_header(0);
        basic[1] = (1 << 4) | 2;
        basic[2..8].copy_from_slice(b"SN1234");

        let mut loc = [0u8; 25];
        loc[0] = odid_header(1);
        loc[5..9].copy_from_slice(&471_234_567i32.to_le_bytes());
        loc[9..13].copy_from_slice(&287_654_321i32.to_le_bytes());

        let mut sys = [0u8; 25];
        sys[0] = odid_header(4);
        sys[2..6].copy_from_slice(&471_000_000i32.to_le_bytes());
        sys[6..10].copy_from_slice(&287_000_000i32.to_le_bytes());

        let mut op = [0u8; 25];
        op[0] = odid_header(5);
        op[2..10].copy_from_slice(b"OPERATOR");

        let mut pack = vec![odid_header(0xF), 25, 4];
        for m in [basic, loc, sys, op] {
            pack.extend_from_slice(&m);
        }
        pack
    }

    fn dji_payload() -> [u8; 91] {
        let mut b = [0u8; 91];
        b[0] = 88;
        b[1] = 16;
        b[2] = 2;
        b[7..23].copy_from_slice(b"1581F5FABC123456");
        let raw = |deg: f64| ((deg * 174_532.925_199_433) as i32).to_le_bytes(); // 1e-7 radian units
        b[23..27].copy_from_slice(&raw(28.0)); // lon
        b[27..31].copy_from_slice(&raw(47.0)); // lat
        b[51..55].copy_from_slice(&raw(45.5)); // app lat
        b[55..59].copy_from_slice(&raw(25.5)); // app lon
        b[59..63].copy_from_slice(&raw(25.6)); // home lon
        b[63..67].copy_from_slice(&raw(45.6)); // home lat
        b[68] = 19;
        let sum = dji_droneid_decoder::checksum(&b[..89]);
        b[89..91].copy_from_slice(&sum.to_le_bytes());
        b
    }

    #[test]
    fn remote_id_pack_merges_into_one_observation() {
        let ev = from_remote_id_payload(&remote_id_pack(), PROV).unwrap();
        assert_eq!(ev.source, Source::RemoteId);
        assert_eq!(ev.stage, Stage::Observation);
        assert_eq!(ev.confidence, Confidence::Low);
        assert_eq!(ev.provenance, PROV);
        assert_eq!(ev.drone_position, Some(GeoE7 { lat_e7: 471_234_567, lon_e7: 287_654_321 }));
        assert_eq!(ev.operator_position, Some(GeoE7 { lat_e7: 471_000_000, lon_e7: 287_000_000 }));
        assert_eq!(ev.aircraft_id.unwrap().as_bytes(), b"SN1234");
        assert_eq!(ev.operator_id.unwrap().as_bytes(), b"OPERATOR");
        assert!(ev.emitter.is_none());
        assert!(!ev.integrity_verified);
    }

    #[test]
    fn remote_id_through_the_bluetooth_transport() {
        // the full Layer-1 path: advertisement -> framed payload -> evidence
        let pack = remote_id_pack();
        let mut ad = vec![(4 + pack.len()) as u8, 0x16, 0xFA, 0xFF, 0x0D, 3];
        ad.extend_from_slice(&pack);
        let framed = remoteid_decoder::from_bt_service_data(&ad).unwrap();
        let ev = from_remote_id_payload(framed.payload, PROV).unwrap();
        assert!(ev.drone_position.is_some());
        assert!(ev.aircraft_id.is_some());
    }

    #[test]
    fn empty_or_undecodable_remote_id_yields_nothing() {
        assert!(from_remote_id_payload(&[0x60; 25], PROV).is_none()); // unknown type
        let mut self_id = [0u8; 25];
        self_id[0] = odid_header(3);
        assert!(from_remote_id_payload(&self_id, PROV).is_none()); // nothing we record
    }

    #[test]
    fn dji_frame_becomes_an_observation() {
        let frame = dji_droneid_decoder::decode(&dji_payload()).unwrap();
        let ev = from_dji_droneid(&frame, PROV).unwrap();
        assert_eq!(ev.source, Source::DjiDroneId);
        assert_eq!(ev.stage, Stage::Observation);
        let p = ev.drone_position.unwrap();
        assert!((p.lat_e7 - 470_000_000).abs() < 100);
        assert!((p.lon_e7 - 280_000_000).abs() < 100);
        assert!(ev.operator_position.is_some());
        assert!(ev.home_position.is_some());
        assert_eq!(ev.aircraft_id.unwrap().as_bytes(), b"1581F5FABC123456");
        assert!(!ev.integrity_verified);
    }

    #[test]
    fn implausible_dji_frame_never_becomes_evidence() {
        let mut b = dji_payload();
        b[27..31].copy_from_slice(&i32::MAX.to_le_bytes()); // latitude off the globe
        let summed = |mut b: [u8; 91]| {
            let sum = dji_droneid_decoder::checksum(&b[..89]);
            b[89..91].copy_from_slice(&sum.to_le_bytes());
            dji_droneid_decoder::decode(&b).unwrap()
        };
        assert!(from_dji_droneid(&summed(b), PROV).is_none());
        // one bit that is not the one that was sent
        let mut b = dji_payload();
        b[35] ^= 1;
        assert!(from_dji_droneid(&dji_droneid_decoder::decode(&b).unwrap(), PROV).is_none());
        // a serial number that cannot be printed is left out, and the rest is kept
        b[7] = 0x01;
        let ev = from_dji_droneid(&summed(b), PROV).unwrap();
        assert_eq!((ev.aircraft_id, ev.drone_position.is_some()), (None, true));
        // and with no position either there is nothing to keep
        b[23..31].fill(0);
        b[51..67].fill(0);
        assert!(from_dji_droneid(&summed(b), PROV).is_none());
        b[7] = b'1';
        assert!(from_dji_droneid(&summed(b), PROV).is_some());
    }

    #[test]
    fn elrs_detection_becomes_a_detection_record() {
        let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
        let rate = RATES.iter().find(|r| r.name == "LORA_2G4_250HZ").unwrap();
        let bursts: Vec<Burst> = (0..200u64)
            .map(|n| Burst {
                t_us: 1_000_000 + n * rate.interval_us as u64,
                freq_hz: dom.channel_hz(sim::hop_channel(0xABCD, n / rate.hop_interval as u64, dom.channels)),
            })
            .collect();

        let det = detect(&bursts, &Config::default()).unwrap();
        let ev = from_elrs_detection(&det, PROV);
        assert_eq!(ev.source, Source::ElrsSignature);
        assert_eq!(ev.stage, Stage::Detection);
        assert_eq!(ev.confidence, Confidence::Medium);
        let e = ev.emitter.unwrap();
        assert_eq!((e.protocol, e.domain, e.interval_us, e.hop_interval), ("ExpressLRS", "ISM2G4", 4000, 4));
        assert_eq!(e.rule, RuleRef { name: "expresslrs-fhss", version: 2 });
        assert_eq!(e.confidence_pct, 60);
        assert_eq!((e.band_low_hz, e.band_high_hz), (2_400_400_000, 2_479_400_000));
        assert!(ev.drone_position.is_none());
        assert!(!ev.contains_personal_data());
        // an emitter summary names a kind of signal, not one transmitter
        assert_eq!(ev.privacy_class(), PrivacyClass::PublicBroadcast);
    }

    #[test]
    fn an_unknown_hopper_becomes_a_low_ceiling_detection() {
        // 100 channels 260 kHz apart, a new channel every packet: no ExpressLRS plan
        let mut state = 7u64;
        let bursts: Vec<Burst> = (0..120u64)
            .map(|p| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                Burst { t_us: 1_000_000 + p * 6_667, freq_hz: 860_165_000 + ((state >> 33) % 100) * 260_000 }
            })
            .collect();
        let found = hop_detector::classify(&bursts, &Config::default(), &hop_detector::Config::default()).unwrap();
        let ev = from_classification(&found, PROV);
        assert_eq!((ev.source, ev.stage), (Source::UnknownHopper, Stage::Detection));
        let e = ev.emitter.unwrap();
        assert_eq!(e.rule, RuleRef { name: "unknown-frequency-hopper", version: 1 });
        assert!(e.confidence_pct <= hop_detector::MAX_CONFIDENCE && e.confidence_pct > 0);
        assert_eq!((e.protocol, e.domain, e.interval_us), ("unknown frequency hopper", "", 6_667));
        assert!(e.band_low_hz >= 860_165_000 && e.band_high_hz <= 885_905_000);
        assert_eq!(ev.privacy_class(), PrivacyClass::PublicBroadcast);
        assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity());
    }

    #[test]
    fn a_steady_emitter_becomes_a_detection_that_names_no_protocol() {
        let found = steady_detector::Steady {
            window_start_us: 1_200_000,
            first_seen_us: 0,
            centre_hz: 5_803_000_000,
            width_hz: 6_000_000,
            level_db10: 175,
            duty_pct: 100,
            steady_windows: 3,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let ev = from_steady(&found, PROV);
        assert_eq!((ev.source, ev.stage, ev.confidence), (Source::SteadyEmitter, Stage::Detection, Confidence::Low));
        let e = ev.emitter.unwrap();
        assert_eq!(e.rule, RuleRef { name: "steady-emitter", version: 1 });
        assert_eq!((e.confidence_pct, e.protocol, e.domain), (30, "unknown steady emitter", ""));
        assert_eq!((e.band_low_hz, e.band_high_hz), (5_800_000_000, 5_806_000_000));
        assert_eq!((e.interval_us, e.hop_interval, e.rate_candidates, e.domain_ambiguous), (0, 0, 0, false));
        assert_eq!(ev.privacy_class(), PrivacyClass::PublicBroadcast);
        assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.integrity_verified);
        assert!(ev.drone_position.is_none() && !ev.contains_personal_data());

        // the longest-standing emitter on a labelled channel still stops at the rule's ceiling
        let labelled = steady_detector::Steady {
            steady_windows: 500,
            confidence: steady_detector::Confidence::Medium,
            plan: Some(steady_detector::PlanMatch { plan: "site-plan", channel: 3 }),
            ..found
        };
        let ev = from_steady(&labelled, PROV);
        let e = ev.emitter.unwrap();
        assert_eq!((ev.confidence, e.confidence_pct, e.domain), (Confidence::Medium, steady_detector::MAX_CONFIDENCE, "site-plan"));
        assert!(e.confidence_pct <= 50);
    }

    #[test]
    fn a_periodic_emitter_becomes_a_detection_that_carries_its_period_and_names_no_protocol() {
        let found = steady_detector::Periodic {
            window_start_us: 1_200_000,
            first_seen_us: 0,
            centre_hz: 5_803_000_000,
            width_hz: 10_000_000,
            level_db10: 120,
            duty_pct: 60,
            period_us: 4_000,
            starts: 100,
            periodic_windows: 3,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let ev = from_periodic(&found, PROV);
        assert_eq!((ev.source, ev.stage, ev.confidence), (Source::PeriodicEmitter, Stage::Detection, Confidence::Low));
        let e = ev.emitter.unwrap();
        assert_eq!(e.rule, RuleRef { name: "periodic-emitter", version: 1 });
        assert_eq!((e.confidence_pct, e.protocol, e.domain, e.interval_us), (30, "unknown periodic emitter", "", 4_000));
        assert_eq!((e.band_low_hz, e.band_high_hz, e.hop_interval, e.rate_candidates), (5_798_000_000, 5_808_000_000, 0, 0));
        assert_eq!(ev.privacy_class(), PrivacyClass::PublicBroadcast);
        assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.integrity_verified);

        // however long it keeps its period, it stops at the rule's ceiling
        let long = steady_detector::Periodic { periodic_windows: 500, confidence: steady_detector::Confidence::Medium, ..found };
        let e = from_periodic(&long, PROV).emitter.unwrap();
        assert_eq!(e.confidence_pct, steady_detector::PERIODIC_MAX_CONFIDENCE);
        assert!(e.confidence_pct <= 40);
    }

    #[test]
    fn the_same_value_twice_is_not_counted_and_each_other_value_is() {
        // a pack of the same identifier message four times
        let pack = remote_id_pack();
        let id = &pack[3..28];
        let four = |messages: [&[u8]; 4]| [&[0xF2, 25, 4][..], messages[0], messages[1], messages[2], messages[3]].concat();
        let same = four([id; 4]);
        assert_eq!(from_remote_id_payload_counted(&same, PROV).unwrap().1, Unreported::default());
        // three other identifiers after it: each is counted, the third as well as the first
        let other = |tag: u8| {
            let mut m = id.to_vec();
            m[2] = tag;
            m
        };
        let (a, b) = (other(b'A'), other(b'B'));
        let (ev, beside) = from_remote_id_payload_counted(&four([id, &a, &b, &a]), PROV).unwrap();
        assert_eq!((beside.aircraft_ids, beside.total()), (3, 3));
        assert_eq!(ev.aircraft_id.unwrap().as_bytes(), b"SN1234", "and the first is the one kept");
        // a single message has nothing beside it
        assert_eq!(from_remote_id_payload_counted(id, PROV).unwrap().1, Unreported::default());
    }

    #[test]
    fn privacy_class_follows_what_the_record_holds() {
        let rid = from_remote_id_payload(&remote_id_pack(), PROV).unwrap();
        assert_eq!(rid.privacy_class(), PrivacyClass::DeviceIdentifier);
        assert_eq!(rid.minimised().privacy_class(), PrivacyClass::PublicBroadcast);
        assert_eq!(rid.provenance.time_uncertainty_us, 500);
    }

    #[test]
    fn a_payload_means_the_same_whether_it_comes_first_or_later() {
        // A pack with two identifiers and two positions. The record made from it keeps
        // the first of each. Reading the same pack into that record again must leave it
        // as it is, not swap in the second.
        let mut second_id = [0u8; 25];
        second_id[0] = odid_header(0);
        second_id[1] = (2 << 4) | 2;
        second_id[2..8].copy_from_slice(b"REG999");
        let mut second_loc = [0u8; 25];
        second_loc[0] = odid_header(1);
        second_loc[5..9].copy_from_slice(&100_000_000i32.to_le_bytes());
        second_loc[9..13].copy_from_slice(&200_000_000i32.to_le_bytes());
        let mut pack = remote_id_pack();
        pack[2] = 6;
        pack.extend_from_slice(&second_id);
        pack.extend_from_slice(&second_loc);

        let (first, beside) = from_remote_id_payload_counted(&pack, PROV).unwrap();
        assert_eq!(Some(first), from_remote_id_payload(&pack, PROV));
        // the second identifier and the second position are counted, and nothing else is
        assert_eq!(beside, Unreported { aircraft_ids: 1, drone_positions: 1, operator_positions: 0, operator_ids: 0 });
        assert_eq!(beside.total(), 2);
        assert_eq!(unreported_in_remote_id_payload(&pack), beside);
        assert_eq!(unreported_in_remote_id_payload(&[0u8; 3]), Unreported::default());
        assert_eq!(from_remote_id_payload_counted(&remote_id_pack(), PROV).unwrap().1, Unreported::default());
        assert_eq!(first.aircraft_id.unwrap().as_bytes(), b"SN1234");
        assert_eq!(first.drone_position, Some(GeoE7 { lat_e7: 471_234_567, lon_e7: 287_654_321 }));

        let later = Provenance { rx_time_us: PROV.rx_time_us + 1_000, ..PROV };
        let mut again = first;
        assert!(again.update_from_remote_id_payload(&pack, later));
        assert_eq!(again.provenance, later, "the time moves");
        assert_eq!(RfEvidence { provenance: PROV, ..again }, first, "and nothing else");

        // a record that began with another payload ends up holding the same values
        let mut other = from_remote_id_payload(&second_id, PROV).unwrap();
        assert_eq!(other.aircraft_id.unwrap().as_bytes(), b"REG999");
        assert!(other.update_from_remote_id_payload(&pack, later));
        assert_eq!(other, again);
    }

    #[test]
    fn update_only_applies_to_remote_id_records() {
        let later = Provenance { sensor_id: 7, rx_time_us: 999, time_uncertainty_us: 500 };
        let mut dji = from_dji_droneid(&dji_droneid_decoder::decode(&dji_payload()).unwrap(), PROV).unwrap();
        let before = dji;
        assert!(!dji.update_from_remote_id_payload(&remote_id_pack(), later));
        assert_eq!(dji, before);

        let mut rid = from_remote_id_payload(&remote_id_pack(), PROV).unwrap();
        assert!(rid.update_from_remote_id_payload(&remote_id_pack(), later));
        assert_eq!(rid.provenance, later);
        let mut self_id = [0u8; 25];
        self_id[0] = odid_header(3);
        assert!(!rid.update_from_remote_id_payload(&self_id, PROV), "nothing usable: nothing changes");
        assert_eq!(rid.provenance, later);
    }

    #[test]
    fn minimised_drops_personal_data_and_keeps_the_rest() {
        let ev = from_remote_id_payload(&remote_id_pack(), PROV).unwrap();
        assert!(ev.contains_personal_data());
        let min = ev.minimised();
        assert!(!min.contains_personal_data());
        assert_eq!(min.drone_position, ev.drone_position);
        assert_eq!(min.provenance, ev.provenance);
    }

    #[test]
    fn no_source_alerts_alone_or_establishes_identity() {
        let rid = from_remote_id_payload(&remote_id_pack(), PROV).unwrap();
        let dji = from_dji_droneid(&dji_droneid_decoder::decode(&dji_payload()).unwrap(), PROV).unwrap();
        for ev in [rid, dji] {
            assert!(!ev.raises_threat_alert_alone());
            assert!(!ev.establishes_identity());
            assert!(!ev.integrity_verified);
        }
    }

    #[test]
    fn each_piece_of_personal_data_alone_counts_and_none_is_left_when_minimised() {
        let empty = RfEvidence::empty(Source::DjiDroneId, Stage::Observation, Confidence::Low, PROV);
        let (place, id) = (Some(GeoE7 { lat_e7: 1, lon_e7: 2 }), ClaimedId::new(b"X"));
        for held in [
            RfEvidence { operator_position: place, ..empty },
            RfEvidence { home_position: place, ..empty },
            RfEvidence { aircraft_id: id, ..empty },
            RfEvidence { operator_id: id, ..empty },
        ] {
            assert!(held.contains_personal_data() && held.privacy_class() == PrivacyClass::DeviceIdentifier, "{held:?}");
            assert_eq!(held.minimised(), empty);
        }
        let aircraft = RfEvidence { drone_position: place, ..empty };
        assert!(!aircraft.contains_personal_data());
        assert_eq!(aircraft.minimised(), aircraft);
    }

    #[test]
    fn one_field_of_a_dji_frame_is_enough_for_a_record_and_none_gives_none() {
        // where the serial number and the three positions lie in the frame
        let fields = [7..23, 23..31, 51..59, 59..67];
        let only = |kept: Option<usize>| {
            let mut b = dji_payload();
            for (_, field) in fields.iter().enumerate().filter(|(n, _)| Some(*n) != kept) {
                b[field.clone()].fill(0);
            }
            let sum = dji_droneid_decoder::checksum(&b[..89]);
            b[89..91].copy_from_slice(&sum.to_le_bytes());
            from_dji_droneid(&dji_droneid_decoder::decode(&b).unwrap(), PROV)
                .map(|e| [e.aircraft_id.is_some(), e.drone_position.is_some(), e.operator_position.is_some(), e.home_position.is_some()])
        };
        assert_eq!(only(None), None);
        for kept in 0..4 {
            assert_eq!(only(Some(kept)), Some([0, 1, 2, 3].map(|n| n == kept)));
        }
    }

    #[test]
    fn a_single_message_gives_a_record_and_the_count_is_over_all_kinds() {
        let pack = remote_id_pack();
        let message = remoteid_decoder::messages(&pack).flatten().next().unwrap();
        let ev = from_remote_id_message(&message, PROV).unwrap();
        assert_eq!((ev.source, ev.provenance, ev.aircraft_id.unwrap().as_bytes()), (Source::RemoteId, PROV, &b"SN1234"[..]));
        assert_eq!(Unreported { aircraft_ids: 1, drone_positions: 20, operator_positions: 50, operator_ids: 200 }.total(), 271);
    }
}
