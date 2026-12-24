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
//!
//! ## Relation to the RF evidence schema
//!
//! `docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md` is a proposal, and the kernel owner
//! fixes the record formats (ADR 0089 D4). [`RfEvidence`] is an in-memory hand-off type
//! that follows the schema's rules. It is **not** the section 8 record: it carries no
//! schema version, record identifier, time uncertainty, privacy class, or rule identifier
//! and version, and its confidence is three steps, not 0 to 100.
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
//!   [`RfEvidence::establishes_identity`]. A matched hop sequence is a signal feature and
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
    pub protocol: &'static str,
    /// Channel plan the bursts fit.
    pub domain: &'static str,
    /// More than one channel plan fits.
    pub domain_ambiguous: bool,
    pub interval_us: u32,
    /// Hop interval in packet slots; 0 if the cadence was not confirmed.
    pub hop_interval: u8,
    /// Bitmask over `elrs_detector::RATES`.
    pub rate_candidates: u16,
    /// The hops followed the sequence of the seed that was tested.
    pub sequence_confirmed: bool,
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
    /// `false` — a claimed identifier is a claim, and a matched hop sequence identifies
    /// a radio configuration, not a person.
    pub const fn establishes_identity(&self) -> bool {
        false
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
    /// Grouping frames by transmitter is the caller's job; see the `rid-ingest` crate.
    pub fn update_from_remote_id_payload(&mut self, payload: &[u8], provenance: Provenance) -> bool {
        if self.source != Source::RemoteId {
            return false;
        }
        let mut written = false;
        for msg in remoteid_decoder::messages(payload).flatten() {
            written |= self.absorb(&msg, true);
        }
        if written {
            self.provenance = provenance;
        }
        written
    }

    /// Fold one message in. With `latest_wins`, a value the message carries replaces
    /// the one held; without it, only empty fields are filled. A message that carries
    /// no usable value never clears a field. Returns whether a field was written.
    fn absorb(&mut self, msg: &Message, latest_wins: bool) -> bool {
        fn put<T>(slot: &mut Option<T>, new: Option<T>, latest_wins: bool) -> bool {
            match new {
                Some(v) if latest_wins || slot.is_none() => {
                    *slot = Some(v);
                    true
                }
                _ => false,
            }
        }
        match msg {
            Message::BasicId(m) => put(&mut self.aircraft_id, ClaimedId::new(m.uas_id_bytes()), latest_wins),
            Message::Location(m) => put(&mut self.drone_position, m.position_e7().map(GeoE7::from_pair), latest_wins),
            Message::System(m) => {
                put(&mut self.operator_position, m.operator_position_e7().map(GeoE7::from_pair), latest_wins)
            }
            Message::OperatorId(m) => put(&mut self.operator_id, ClaimedId::new(m.operator_id_bytes()), latest_wins),
            Message::Auth(_) | Message::SelfId(_) | Message::MessagePack => false,
        }
    }
}

/// Layer 1: one Remote ID transport payload (a single message or a Message Pack, as in
/// `remoteid_decoder::Framed::payload`) becomes one Observation that merges every
/// message it carried. Messages that fail to decode are skipped. Returns `None` if
/// nothing usable was carried.
///
/// Confidence is always `Low`: a Remote ID broadcast is an unauthenticated self-claim.
pub fn from_remote_id_payload(payload: &[u8], provenance: Provenance) -> Option<RfEvidence> {
    let mut ev = RfEvidence::empty(Source::RemoteId, Stage::Observation, Confidence::Low, provenance);
    for msg in remoteid_decoder::messages(payload).flatten() {
        ev.absorb(&msg, false);
    }
    if ev.has_content() {
        Some(ev)
    } else {
        None
    }
}

/// Layer 1: a single already-decoded Remote ID message becomes an Observation.
pub fn from_remote_id_message(msg: &Message, provenance: Provenance) -> Option<RfEvidence> {
    let mut ev = RfEvidence::empty(Source::RemoteId, Stage::Observation, Confidence::Low, provenance);
    ev.absorb(msg, false);
    if ev.has_content() {
        Some(ev)
    } else {
        None
    }
}

/// Layer 2: a decoded DJI DroneID frame becomes an Observation. Returns `None` for a
/// frame that fails the parser's plausibility gate — with no CRC check available, an
/// implausible frame is treated as corrupt and never enters the evidence graph.
pub fn from_dji_droneid(frame: &DroneId, provenance: Provenance) -> Option<RfEvidence> {
    if !frame.is_plausible() {
        return None;
    }
    let mut ev = RfEvidence::empty(Source::DjiDroneId, Stage::Observation, Confidence::Low, provenance);
    ev.drone_position = frame.drone_position_e7().map(GeoE7::from_pair);
    ev.operator_position = frame.operator_position_e7().map(GeoE7::from_pair);
    ev.home_position = frame.home_position_e7().map(GeoE7::from_pair);
    ev.aircraft_id = ClaimedId::new(frame.serial_bytes());
    Some(ev)
}

/// Layer 3: an ExpressLRS detection becomes a Detection record. It carries no position
/// and no identifier — only what kind of signal was seen.
pub fn from_elrs_detection(det: &Detection, provenance: Provenance) -> RfEvidence {
    let confidence = match det.confidence {
        elrs_detector::Confidence::Low => Confidence::Low,
        elrs_detector::Confidence::Medium => Confidence::Medium,
        elrs_detector::Confidence::High => Confidence::High,
    };
    let mut ev = RfEvidence::empty(Source::ElrsSignature, Stage::Detection, confidence, provenance);
    ev.emitter = Some(Emitter {
        protocol: "ExpressLRS",
        domain: det.domain.name,
        domain_ambiguous: det.domain_ambiguous,
        interval_us: det.interval_us,
        hop_interval: det.hop_interval,
        rate_candidates: det.rate_candidates,
        sequence_confirmed: det.confidence == elrs_detector::Confidence::High,
    });
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{detect, Burst, Config, HopSequence, DOMAINS, RATES};

    const PROV: Provenance = Provenance { sensor_id: 7, rx_time_us: 123_456 };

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
        let raw = |deg: f64| ((deg * dji_droneid_decoder::RAW_PER_DEGREE) as i32).to_le_bytes();
        b[23..27].copy_from_slice(&raw(28.0)); // lon
        b[27..31].copy_from_slice(&raw(47.0)); // lat
        b[51..55].copy_from_slice(&raw(45.5)); // app lat
        b[55..59].copy_from_slice(&raw(25.5)); // app lon
        b[59..63].copy_from_slice(&raw(45.6)); // home lat
        b[63..67].copy_from_slice(&raw(25.6)); // home lon
        b[68] = 19;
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
        let frame = dji_droneid_decoder::decode(&b).unwrap();
        assert!(from_dji_droneid(&frame, PROV).is_none());
    }

    #[test]
    fn elrs_detection_becomes_a_detection_record() {
        let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
        let rate = RATES.iter().find(|r| r.name == "LORA_2G4_250HZ").unwrap();
        let seq = HopSequence::build(0xABCD, dom);
        let bursts: Vec<Burst> = (0..200u64)
            .map(|n| Burst {
                t_us: 1_000_000 + n * rate.interval_us as u64,
                freq_hz: dom.channel_hz(seq.channel_at((n / rate.hop_interval as u64) as usize)),
            })
            .collect();

        let with_seed = detect(&bursts, Some(0xABCD), &Config::default()).unwrap();
        let ev = from_elrs_detection(&with_seed, PROV);
        assert_eq!(ev.source, Source::ElrsSignature);
        assert_eq!(ev.stage, Stage::Detection);
        assert_eq!(ev.confidence, Confidence::High);
        let e = ev.emitter.unwrap();
        assert_eq!((e.protocol, e.domain, e.interval_us, e.hop_interval), ("ExpressLRS", "ISM2G4", 4000, 4));
        assert!(e.sequence_confirmed);
        assert!(ev.drone_position.is_none());
        assert!(!ev.contains_personal_data());

        let no_seed = detect(&bursts, None, &Config::default()).unwrap();
        let ev = from_elrs_detection(&no_seed, PROV);
        assert_eq!(ev.confidence, Confidence::Medium);
        assert!(!ev.emitter.unwrap().sequence_confirmed);
    }

    #[test]
    fn update_only_applies_to_remote_id_records() {
        let later = Provenance { sensor_id: 7, rx_time_us: 999 };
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
}
