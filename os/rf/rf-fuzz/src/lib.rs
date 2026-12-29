// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # rf-fuzz
//!
//! Checks for the code in this workspace that reads bytes an unknown sender chose: the
//! Remote ID decoder, the readers that lift a Remote ID payload out of a Bluetooth
//! report or a Wi-Fi frame, the ingest path behind them, the DJI DroneID decoder, the
//! count of what the scans see, the reader and table for records from a sensor unit,
//! the unit's reader of commands from its node, the reader of the lines a receiver of
//! ships' position broadcasts hands over, and the reader of the frames aircraft broadcast.
//! Two checks are for code a step further in: the sorter of a list of bursts and the two
//! detectors of hoppers behind it, on whatever times and frequencies a band holds; and
//! the whole path from spectra to events, on whatever levels a band holds at whatever
//! times a front end states. A third is for the stage that forms hypotheses, which takes
//! times from several clocks, each with a bound its caller states. And one is for the
//! step before all of them, which reads the samples of a recording in whatever format
//! and length its file has. The last is for the arithmetic that says where an emitter
//! is: it is held to the two promises that crate makes, on scenes worked out here from
//! a place the check knows.
//!
//! Each check takes any byte string, runs that code on it, and panics when something
//! that must hold for every input does not. "It did not crash" is the least of them;
//! the others are stated on each function. Nothing here is a parser of its own: where
//! a check re-reads the input, it does so at the offsets the code under test documents,
//! to see that what was handed back is what the input holds there.
//!
//! Two callers:
//!
//! - **A coverage-guided fuzzer.** `tools/fuzz/heqk-rf` has one libFuzzer target per
//!   check, run by `tools/fuzz/run.sh`.
//! - **This workspace's own tests** (`tests/checks.rs`), which run every seed, a fixed
//!   number of mutations of each seed, and random bytes through the same checks, so a
//!   change in `os/rf` is checked without the fuzzer.
//!
//! The seed corpus is not stored: `examples/seeds.rs` writes it, built from the fixed
//! replay sequence of `rid-ingest` and from frames laid out here. **Every seed is made
//! up.** None is a recording of a real controller, chip, aircraft or vessel.
//!
//! What a pass means: no input tried broke a stated property. It is not a proof, it
//! says nothing about inputs not tried, and it says nothing about whether a real
//! signal decodes correctly.
//!
//! `no_std`, no heap, no floating point. Not for a shipping image.

use dji_droneid_decoder::DroneId;
use remoteid_decoder::{
    Auth, AuthAssembler, AuthPush, Error, Message, MessageType, AUTH_MAX_DATA, AUTH_MAX_PAGES, MESSAGE_SIZE,
    PACK_MAX_MESSAGES,
};
use radio_environment::{estimate, own_name, Census, Class, Config as CountConfig, Environment, Event as Counted, Key, CLASSES, POSITIONS};
use rf_evidence::{Confidence, GeoE7, PrivacyClass, Provenance, RfEvidence, Source, Stage};
use rid_ingest::{escan, hci, nan, ExtStats, Ingest, Track};

/// A check: any bytes in, a panic if a property does not hold.
pub type Check = fn(&[u8]);

/// Every check with the name of its fuzz target.
pub const TARGETS: [(&str, Check); 37] = [
    ("rid_message", rid_message),
    ("rid_framing", rid_framing),
    ("rid_ingest", rid_ingest),
    ("dji_droneid", dji_droneid),
    ("radio_environment", radio_environment),
    ("sensor_ingest", sensor_ingest),
    ("sensor_command", sensor_command),
    ("sensor_detect", sensor_detect),
    ("ais_line", ais_line),
    ("adsb_frame", adsb_frame),
    ("burst_list", burst_list),
    ("spectra", spectra),
    ("correlate", correlate),
    ("iq_samples", iq_samples),
    ("emitter_area", emitter_area),
    ("update_store", update_store),
    ("track_pair", track_pair),
    ("clock_life", clock_life),
    ("airtime", airtime),
    ("airtime_meter", airtime_meter),
    ("graph_ledger", graph_ledger),
    ("band_lookup", band_lookup),
    ("node_exchange", node_exchange),
    ("heard_by_both", heard_by_both),
    ("peer_clock", peer_clock),
    ("two_nodes", two_nodes),
    ("node_restarts", node_restarts),
    ("station_peers", station_peers),
    ("channel_occupancy", channel_occupancy),
    ("channel_change", channel_change),
    ("tracks_several", tracks_several),
    ("aircraft_samples", aircraft_samples),
    ("ship_samples", ship_samples),
    ("channel_cut", channel_cut),
    ("droneid_levels", droneid_levels),
    ("droneid_samples", droneid_samples),
    ("navigation_health", navigation_health),
];

const SENSOR: u32 = 7;
const UNCERTAINTY_US: u32 = 50;
const PROV: Provenance = Provenance { sensor_id: SENSOR, rx_time_us: 1_000, time_uncertainty_us: UNCERTAINTY_US };

/// Where `inner` starts in `outer`. Panics if `inner` is not a part of `outer`: a
/// reader may only hand back bytes of the input it was given. `None` for an empty
/// slice, which has no bytes to be anywhere.
fn offset_in(outer: &[u8], inner: &[u8]) -> Option<usize> {
    if inner.is_empty() {
        return None;
    }
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    assert!(i >= o && i + inner.len() <= o + outer.len(), "a slice handed back lies outside the input");
    Some(i - o)
}

fn on_globe(p: GeoE7) {
    assert!((-900_000_000..=900_000_000).contains(&p.lat_e7), "latitude off the globe: {}", p.lat_e7);
    assert!((-1_800_000_000..=1_800_000_000).contains(&p.lon_e7), "longitude off the globe: {}", p.lon_e7);
    assert!((p.lat_e7, p.lon_e7) != (0, 0), "the null position was reported as a position");
}

fn pair_on_globe(p: Option<(i32, i32)>) {
    if let Some((lat_e7, lon_e7)) = p {
        on_globe(GeoE7 { lat_e7, lon_e7 });
    }
}

/// What every record made from a location broadcast must be: an unverified claim, with
/// something in it, positions on the globe, and identifiers that minimisation removes.
fn evidence_is_a_claim(ev: &RfEvidence, source: Source) {
    assert_eq!((ev.source, ev.stage, ev.confidence), (source, Stage::Observation, Confidence::Low));
    assert!(!ev.integrity_verified, "nothing here verifies a signature");
    assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity());
    assert!(ev.emitter.is_none(), "a location broadcast is not a signal classification");
    for p in [ev.drone_position, ev.operator_position, ev.home_position].into_iter().flatten() {
        on_globe(p);
    }
    for id in [ev.aircraft_id, ev.operator_id].iter().flatten() {
        assert!(!id.as_bytes().is_empty() && id.as_bytes().len() <= 20);
    }
    let personal =
        ev.operator_position.is_some() || ev.home_position.is_some() || ev.aircraft_id.is_some() || ev.operator_id.is_some();
    assert!(personal || ev.drone_position.is_some(), "a record with nothing in it was handed on");
    assert_eq!(ev.privacy_class() == PrivacyClass::DeviceIdentifier, personal);
    let min = ev.minimised();
    assert_eq!(min.privacy_class(), PrivacyClass::PublicBroadcast);
    assert_eq!((min.drone_position, min.provenance), (ev.drone_position, ev.provenance));
}

fn text_holds(text: &[u8], room: usize) {
    assert!(text.len() <= room);
    assert!(!text.contains(&0), "text runs past its terminator");
    assert!(text.last() != Some(&b' '), "padding was left on the text");
}

/// What one decoded Remote ID message must satisfy, whatever bytes it came from.
fn message_holds(m: &Message) {
    match m {
        Message::BasicId(b) => text_holds(b.uas_id_bytes(), remoteid_decoder::ID_SIZE),
        Message::Location(l) => {
            assert!(l.direction_deg().is_none_or(|d| d < 360));
            pair_on_globe(l.position_e7());
            assert!(l.speed_horizontal_cm_s() <= 255 * 75 + 6_375);
            assert!((-6_400..=6_350).contains(&l.speed_vertical_cm_s()));
            let _ = (l.altitude_baro_dm(), l.altitude_geo_dm(), l.height_dm(), l.timestamp_ds());
        }
        Message::System(s) => {
            pair_on_globe(s.operator_position_e7());
            let _ = (s.area_radius_m(), s.area_ceiling_dm(), s.area_floor_dm(), s.operator_altitude_geo_dm());
        }
        Message::OperatorId(o) => text_holds(o.operator_id_bytes(), remoteid_decoder::ID_SIZE),
        Message::SelfId(s) => text_holds(s.description_bytes(), 23),
        Message::Auth(a) => {
            assert!((a.data_page as usize) < AUTH_MAX_PAGES);
            let first = a.data_page == 0;
            assert_eq!(a.auth_data_len, if first { 17 } else { 23 });
            assert_eq!((a.last_page_index.is_some(), a.length.is_some(), a.timestamp.is_some()), (first, first, first));
            assert!(a.auth_data[a.auth_data_len as usize..].iter().all(|&b| b == 0), "bytes after the page's data");
        }
        Message::MessagePack => {}
    }
    match rf_evidence::from_remote_id_message(m, PROV) {
        Some(ev) => {
            evidence_is_a_claim(&ev, Source::RemoteId);
            assert_eq!(ev.provenance, PROV);
        }
        None => assert!(!matches!(m, Message::BasicId(b) if !b.uas_id_bytes().is_empty())),
    }
}

/// Add one page to a set and check the set: a refused or repeated page changes nothing,
/// and what the set says of itself agrees with what it hands out.
fn auth_page_holds(set: &mut AuthAssembler, page: &Auth) {
    let before = *set;
    match set.push(page) {
        Err(_) => assert!(*set == before, "a refused page changed the set"),
        Ok(what) => {
            if what == AuthPush::Duplicate {
                assert!(*set == before, "a repeated page changed the set");
            }
            let s = set.status().expect("a page is held");
            assert_eq!(s.auth_type, page.auth_type);
            assert!((1..=AUTH_MAX_PAGES as u8).contains(&s.pages_received));
            assert_eq!(s.complete, set.is_complete());
            assert!(!set.is_empty());
            match set.data() {
                Some(d) => {
                    assert!(s.complete && d.len() <= AUTH_MAX_DATA);
                    assert_eq!(s.length.map(usize::from), Some(d.len()));
                    if let Some(extra) = set.additional_data() {
                        assert!(!extra.is_empty() && d.len() + 1 + extra.len() <= AUTH_MAX_DATA);
                    }
                }
                None => assert!(!s.complete && set.additional_data().is_none()),
            }
        }
    }
}

/// What a Remote ID transport payload (one message or a message pack) must satisfy.
fn payload_holds(payload: &[u8]) {
    let mut n = 0;
    for m in remoteid_decoder::messages(payload).flatten() {
        n += 1;
        message_holds(&m);
    }
    assert!(n <= PACK_MAX_MESSAGES);
    let later = Provenance { rx_time_us: PROV.rx_time_us + 1, ..PROV };
    let counted = rf_evidence::from_remote_id_payload_counted(payload, PROV);
    assert_eq!(counted.map(|c| c.0), rf_evidence::from_remote_id_payload(payload, PROV), "the record is another when its payload is counted");
    assert_eq!(counted.map_or(rf_evidence::Unreported::default(), |c| c.1), rf_evidence::unreported_in_remote_id_payload(payload));
    if let Some((ev, beside)) = counted {
        // A second account, message by message: every usable value that is not the one
        // the record holds was carried beside it, and nothing else was.
        let mut want = rf_evidence::Unreported::default();
        for m in remoteid_decoder::messages(payload).flatten() {
            let Some(one) = rf_evidence::from_remote_id_message(&m, PROV) else { continue };
            want.aircraft_ids += (one.aircraft_id.is_some() && one.aircraft_id != ev.aircraft_id) as u8;
            want.drone_positions += (one.drone_position.is_some() && one.drone_position != ev.drone_position) as u8;
            want.operator_positions += (one.operator_position.is_some() && one.operator_position != ev.operator_position) as u8;
            want.operator_ids += (one.operator_id.is_some() && one.operator_id != ev.operator_id) as u8;
        }
        assert_eq!(beside, want, "a value a payload carried beside the one kept was not counted, or one was counted that was not there");
        assert!((beside.total() as usize) < n.max(1), "more values counted beside the first than there were messages after it");
    }
    match rf_evidence::from_remote_id_payload(payload, PROV) {
        Some(ev) => {
            evidence_is_a_claim(&ev, Source::RemoteId);
            assert_eq!(ev.provenance, PROV);
            // the same payload again says nothing new: only the time moves
            let mut again = ev;
            assert!(again.update_from_remote_id_payload(payload, later));
            assert_eq!(again.provenance, later);
            again.provenance = PROV;
            assert!(again == ev, "the same payload read a second time gave another record");
        }
        None => assert!(n == 0 || remoteid_decoder::messages(payload).flatten().all(|m| rf_evidence::from_remote_id_message(&m, PROV).is_none())),
    }
}

/// The Remote ID message decoder, on any bytes.
///
/// - A message needs 25 bytes; fewer is refused as too short, and bytes after the 25th
///   change nothing.
/// - The only other refusals are an unknown type, which names the type the first byte
///   holds, and a pack header that declares another message size or more than nine
///   messages, which is refused the same way wherever it is read.
/// - A message pack yields exactly the number of messages its header declares, at most
///   nine; each is the message at its place in the pack, or "too short" if the pack
///   ends before it.
/// - Walking a payload gives the pack's messages for a pack and the one message
///   otherwise.
/// - Every decoded message satisfies its own limits (text within its field and cut at
///   its terminator, a position on the globe or none, a direction under 360 degrees,
///   an authentication page with the length its page number gives).
/// - Authentication pages, taken in the order they stand in the input read as messages
///   laid end to end, never break a set of pages: a refused page changes nothing, and
///   joined data is given only for a complete set, with the length page 0 declared.
pub fn rid_message(data: &[u8]) {
    assert_eq!(remoteid_decoder::protocol_version(data).ok(), data.first().map(|b| b & 0x0F));
    let kind = remoteid_decoder::message_type(data);
    let one = remoteid_decoder::decode(data);
    if data.len() < MESSAGE_SIZE {
        assert_eq!(one, Err(Error::TooShort));
    } else {
        assert_eq!(one, remoteid_decoder::decode(&data[..MESSAGE_SIZE]), "bytes after the message changed it");
        match one {
            Ok(m) => {
                message_holds(&m);
                assert_eq!(matches!(m, Message::MessagePack), kind == Ok(MessageType::MessagePack));
            }
            Err(e) => match kind {
                Ok(MessageType::MessagePack) => assert_eq!(Some(e), remoteid_decoder::pack_messages(data).err()),
                other => assert_eq!((e, other.err()), (Error::UnknownType(data[0] >> 4), Some(e))),
            },
        }
    }

    let mut walked = remoteid_decoder::messages(data);
    match remoteid_decoder::pack_messages(data) {
        Ok(pack) => {
            assert_eq!(kind, Ok(MessageType::MessagePack));
            let declared = data[2] as usize;
            assert!(data[1] as usize == MESSAGE_SIZE && declared <= PACK_MAX_MESSAGES);
            let mut count = 0;
            for (k, item) in pack.enumerate() {
                count += 1;
                let at = 3 + k * MESSAGE_SIZE;
                match item {
                    Err(Error::TooShort) => assert!(at + MESSAGE_SIZE > data.len()),
                    other => assert_eq!(other, remoteid_decoder::decode(&data[at..at + MESSAGE_SIZE])),
                }
                assert_eq!(walked.next(), Some(item), "walking the payload and walking the pack disagree");
            }
            assert_eq!(count, declared);
            assert_eq!(walked.next(), None);
        }
        Err(e) => match kind {
            Ok(MessageType::MessagePack) => {
                assert_eq!(walked.next(), Some(Err(e)));
                assert_eq!(walked.next(), None);
            }
            Ok(_) => {
                assert_eq!(walked.next(), Some(one));
                assert_eq!(walked.next(), None);
            }
            Err(e) => {
                assert_eq!(walked.next(), Some(Err(e)));
                assert_eq!(walked.next(), None);
            }
        },
    }
    payload_holds(data);

    let mut set = AuthAssembler::new();
    for chunk in data.as_chunks::<MESSAGE_SIZE>().0 {
        if let Ok(Message::Auth(page)) = remoteid_decoder::decode(chunk) {
            auth_page_holds(&mut set, &page);
        }
    }
}

/// The readers that lift a Remote ID payload out of what a radio hands up, on any
/// bytes: a Bluetooth advertisement's data, a Wi-Fi beacon's elements, a NAN service
/// info field; and one level out, an HCI advertising-report event, a Wi-Fi scan result
/// and a NAN action frame. Every reader is run on the same input.
///
/// - Whatever a reader hands back is a part of the input, never bytes from elsewhere.
/// - A payload found in an advertisement or in a beacon sits behind the service
///   identifier, application code and counter the reader's documentation gives, in a
///   structure whose own length byte covers exactly that payload.
/// - The reports of an HCI event number no more than its count byte says and lie inside
///   the event's own parameter length, so bytes after it are never read.
/// - A fragment of an extended advertisement is never read as a payload.
/// - Every payload found satisfies what [`rid_message`] checks of a payload, and the
///   record made from it is an unverified claim; reading it a second time gives the same
///   record.
pub fn rid_framing(data: &[u8]) {
    if let Some(f) = remoteid_decoder::from_bt_service_data(data) {
        let at = offset_in(data, f.payload).expect("a payload");
        assert!(at >= 6 && f.payload.len() >= MESSAGE_SIZE);
        assert_eq!(data[at - 6] as usize, f.payload.len() + 5, "the structure's length is not the payload's");
        assert_eq!(data[at - 5], remoteid_decoder::AD_TYPE_SERVICE_DATA_16);
        assert_eq!(u16::from_le_bytes([data[at - 4], data[at - 3]]), remoteid_decoder::BT_SERVICE_UUID);
        assert_eq!((data[at - 2], data[at - 1]), (remoteid_decoder::ODID_APP_CODE, f.counter));
        payload_holds(f.payload);
    }
    if let Some(f) = remoteid_decoder::from_wifi_beacon_ies(data) {
        let at = offset_in(data, f.payload).expect("a payload");
        assert!(at >= 7 && f.payload.len() >= 3);
        assert_eq!(data[at - 7], remoteid_decoder::WIFI_IE_VENDOR);
        assert_eq!(data[at - 6] as usize, f.payload.len() + 5, "the element's length is not the payload's");
        assert_eq!(data[at - 5..at - 2], remoteid_decoder::WIFI_OUI);
        assert_eq!((data[at - 2], data[at - 1]), (remoteid_decoder::ODID_APP_CODE, f.counter));
        payload_holds(f.payload);
    }
    if let Some(f) = remoteid_decoder::from_nan_service_info(data) {
        assert!(data.len() >= 4 && f.counter == data[0] && f.payload == &data[1..]);
        payload_holds(f.payload);
    }

    let mut reports = 0u32;
    for r in hci::le_reports(data) {
        reports += 1;
        assert!(data[0] == hci::EV_LE_META && reports <= data[3] as u32);
        assert_eq!(r.extended, data[2] == hci::SUBEV_EXT_ADV_REPORT);
        if let Some(at) = offset_in(data, r.data) {
            assert!(at + r.data.len() <= 2 + data[1] as usize, "a report reaches past the event's own length");
        }
        assert!(r.extended || (r.is_complete() && r.sid.is_none() && !r.is_legacy_pdu()));
        if let Some(f) = rid_ingest::remote_id_from_adv(&r) {
            assert!(r.is_complete(), "a fragment was read as a payload");
            offset_in(r.data, f.payload);
            payload_holds(f.payload);
        }
    }

    for (bss, name, fixed) in [
        (escan::bss_from_escan_result(data), escan::name_from_escan_result(data), escan::ESCAN_FIXED),
        (escan::bss_from_bss_info(data), escan::name_from_bss_info(data), 0),
    ] {
        assert_eq!(bss.is_some(), name.is_some(), "a record has a name, if an empty one, exactly when it is taken");
        let (Some(bss), Some(name)) = (bss, name) else { continue };
        assert_eq!(bss.bssid, data[fixed + 8..fixed + 14]);
        offset_in(&data[fixed..], bss.ies);
        // the name: where the driver reads it, never more than 32 bytes
        assert_eq!(name.len(), (data[fixed + 18] as usize).min(32));
        assert_eq!(name, &data[fixed + 19..fixed + 19 + name.len()]);
        // and what a node that serves the name "x" from the address of all zeros makes
        // of the network
        let mut watch: own_name::Watch<1, 1> = own_name::Watch::new(own_name::Config { passes: 1, needed: 1 }, Key::new(1, 2), &[b"x"], &[[0; 6]]).expect("a watch that can work");
        let sighting = watch.on_network(name, &bss.bssid, bss.chanspec);
        let want = match (name == b"x", bss.bssid == [0; 6]) {
            (false, _) => own_name::Sighting::NotOurName,
            (true, true) => own_name::Sighting::Ours { name: 0 },
            (true, false) => own_name::Sighting::Outside { name: 0 },
        };
        assert_eq!(sighting, want);
        let mut said = 0;
        watch.close(|_| said += 1);
        assert_eq!(said, (want == own_name::Sighting::Outside { name: 0 }) as u32);
        if let Some(f) = rid_ingest::remote_id_from_bss(&bss) {
            offset_in(bss.ies, f.payload);
            payload_holds(f.payload);
        }
    }

    if let Some(f) = nan::action_frame(data) {
        assert!(data.len() >= nan::MGMT_HEADER && f.sa == data[10..16] && f.body == &data[nan::MGMT_HEADER..]);
    }
    match (nan::service_info(data), rid_ingest::remote_id_from_nan_body(data)) {
        (Some(info), found) => {
            offset_in(data, info);
            assert_eq!(found, remoteid_decoder::from_nan_service_info(info));
            if let Some(f) = found {
                payload_holds(f.payload);
            }
        }
        (None, found) => assert!(found.is_none()),
    }
}

/// One event of a [`rid_ingest()`] input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    /// 0: an HCI event. 1: a Wi-Fi scan result. 2: a NAN action frame. 3: no bytes are
    /// fed; transmitters not heard for longer than the time to live are forgotten.
    pub entry: u8,
    /// The receive time handed over with it, microseconds.
    pub now_us: u64,
    pub bytes: &'a [u8],
}

/// Walks a [`rid_ingest()`] input as a sequence of events.
///
/// Each event is `[kind][time step, 16 bits][length, 16 bits][bytes]`, the 16-bit
/// values least significant byte first. The low two bits of `kind` choose the entry
/// point (see [`Event::entry`]). The time step is in units of 100 µs; bit 2 of `kind`
/// makes that 100 ms, bit 3 makes the clock go back by the step instead of forward,
/// and bit 4 sets the clock that far before the end of its range. A length that runs
/// past the input takes what is left. Every byte string is some sequence of events.
#[derive(Debug, Clone)]
pub struct Events<'a> {
    rest: &'a [u8],
    now_us: u64,
}

/// See [`Events`].
pub fn events(data: &[u8]) -> Events<'_> {
    Events { rest: data, now_us: 0 }
}

impl<'a> Iterator for Events<'a> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Event<'a>> {
        let d = self.rest;
        if d.len() < 5 {
            return None;
        }
        let kind = d[0];
        let step = u16::from_le_bytes([d[1], d[2]]) as u64 * if kind & 0x04 != 0 { 100_000 } else { 100 };
        let len = core::cmp::min(u16::from_le_bytes([d[3], d[4]]) as usize, d.len() - 5);
        self.now_us = if kind & 0x10 != 0 {
            u64::MAX - step
        } else if kind & 0x08 != 0 {
            self.now_us.saturating_sub(step)
        } else {
            self.now_us.saturating_add(step)
        };
        self.rest = &d[5 + len..];
        Some(Event { entry: kind & 0x03, now_us: self.now_us, bytes: &d[5..5 + len] })
    }
}

const TTL_US: u64 = 2_000_000;

fn track_holds(t: &Track) {
    evidence_is_a_claim(&t.evidence, Source::RemoteId);
    assert!(t.frames >= 1);
    assert_eq!((t.evidence.provenance.sensor_id, t.evidence.provenance.time_uncertainty_us), (SENSOR, UNCERTAINTY_US));
    if let Some(a) = t.auth {
        assert!((1..=AUTH_MAX_PAGES as u8).contains(&a.pages_received));
    }
}

fn never_less(now: ExtStats, before: ExtStats) -> bool {
    now.joined >= before.joined
        && now.truncated >= before.truncated
        && now.too_long >= before.too_long
        && now.evicted >= before.evicted
        && now.timed_out >= before.timed_out
        && now.forgotten >= before.forgotten
}

fn drive<const N: usize>(data: &[u8]) {
    let mut ingest: Ingest<N> = Ingest::new(SENSOR, UNCERTAINTY_US, TTL_US);
    let mut latest = 0u64;
    for e in events(data) {
        latest = core::cmp::max(latest, e.now_us);
        let before = ingest.ext_stats();
        let mut handed = 0usize;
        let found = match e.entry {
            0 => ingest.on_hci_event(e.bytes, e.now_us, |t| {
                handed += 1;
                track_holds(t);
            }),
            1 => ingest.on_escan_result(e.bytes, e.now_us, |t| {
                handed += 1;
                track_holds(t);
            }),
            2 => ingest.on_nan_action_frame(e.bytes, e.now_us, |t| {
                handed += 1;
                track_holds(t);
            }),
            _ => {
                ingest.expire(e.now_us);
                0
            }
        };
        assert_eq!(found, handed, "the count returned is not the number of tracks handed on");
        let most = if e.entry == 0 { hci::le_reports(e.bytes).count() } else { 1 };
        assert!(found <= most, "more tracks than the event has reports");
        assert!(ingest.tracked() <= N);
        assert!(never_less(ingest.ext_stats(), before), "a counter went down");
        assert!(e.entry == 0 || ingest.ext_stats() == before, "a Wi-Fi event moved the Bluetooth joiner's counters");
    }
    // nobody is remembered past the time to live
    if let Some(after) = latest.checked_add(TTL_US + 1) {
        ingest.expire(after);
        assert_eq!((ingest.tracked(), ingest.waiting()), (0, 0));
    }
}

/// What a run of [`early_pages_under()`] came to: sets of pages that waited and were in
/// the first track of their sender, and the most senders waiting at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EarlyRun {
    pub joined: u32,
    pub joined_whole: u32,
    pub most_waiting: usize,
}

/// The payloads of whole frames in the sequence, straight into the table of `N`, beside
/// an account of the pages that came before anything else of their sender.
pub fn early_pages_under<const N: usize>(data: &[u8]) -> EarlyRun {
    use rid_ingest::{track::EARLY_SENDERS, Reassembler, TransmitterKey, Transport};
    let mut table: Reassembler<N> = Reassembler::new(TTL_US);
    // the check's account: sender, when a page last changed its set, the set
    let mut account: [Option<(TransmitterKey, u64, AuthAssembler)>; EARLY_SENDERS] = [None; EARLY_SENDERS];
    let mut run = EarlyRun::default();
    let pages_into = |set: &mut AuthAssembler, payload: &[u8]| {
        remoteid_decoder::messages(payload).flatten().fold(false, |changed, m| match m {
            Message::Auth(page) => matches!(set.push(&page), Ok(AuthPush::Stored | AuthPush::Restarted)) || changed,
            _ => changed,
        })
    };
    // Which of two sets last added to at one moment goes when room is needed is not
    // promised, so a run ends where that would decide.
    let mut undecided = false;
    let mut hear = |key: TransmitterKey, payload: &[u8], now: u64| {
        if undecided {
            return;
        }
        table.expire(now);
        account.iter_mut().for_each(|a| *a = a.take().filter(|(_, at, _)| now.saturating_sub(*at) <= TTL_US));
        let known = table.auth(&key).is_some();
        let entries = table.len();
        let heard = table.ingest(key, payload, Provenance { rx_time_us: now, ..PROV });
        let mine = account.iter().position(|a| a.is_some_and(|(k, ..)| k == key));
        assert!(!known || mine.is_none(), "a sender with an entry has pages waiting");
        if !known {
            let mut set = mine.and_then(|i| account[i]).map_or(AuthAssembler::new(), |(.., set)| set);
            let changed = pages_into(&mut set, payload);
            match heard {
                Some(t) => {
                    assert_eq!((t.auth, t.frames, t.first_seen_us), (set.status(), 1, now), "the first track does not hold the pages that waited");
                    assert_eq!(table.auth(&key), Some(&set));
                    if let Some(i) = mine {
                        account[i] = None;
                        run.joined += 1;
                        run.joined_whole += set.is_complete() as u32;
                    }
                }
                None => {
                    assert!(table.auth(&key).is_none() && table.len() == entries, "pages alone made an entry or cost one");
                    let times = || account.iter().flatten().map(|(_, at, _)| *at);
                    let oldest = times().min();
                    let at = mine.or(account.iter().position(Option::is_none)).or_else(|| {
                        undecided = changed && times().filter(|t| Some(*t) == oldest).count() > 1;
                        account.iter().position(|a| a.map(|(_, at, _)| at) == oldest)
                    });
                    if let (true, Some(at)) = (changed, at) {
                        account[at] = Some((key, now, set));
                    }
                }
            }
        }
        if !undecided {
            let waiting = account.iter().flatten().count();
            assert_eq!(table.waiting(), waiting, "more or fewer senders waiting than have sent pages alone");
            run.most_waiting = run.most_waiting.max(waiting);
        }
    };
    for e in events(data) {
        match e.entry {
            0 => {
                for r in hci::le_reports(e.bytes) {
                    if let Some(f) = rid_ingest::remote_id_from_adv(&r) {
                        hear(TransmitterKey { transport: Transport::Bluetooth, addr: r.addr }, f.payload, e.now_us);
                    }
                }
            }
            1 => {
                if let Some((bss, f)) = escan::bss_from_escan_result(e.bytes).and_then(|b| Some((b, rid_ingest::remote_id_from_bss(&b)?))) {
                    hear(TransmitterKey { transport: Transport::WifiBeacon, addr: bss.bssid }, f.payload, e.now_us);
                }
            }
            2 => {
                if let Some((frame, f)) = nan::action_frame(e.bytes).and_then(|a| Some((a, rid_ingest::remote_id_from_nan_body(a.body)?))) {
                    hear(TransmitterKey { transport: Transport::WifiNan, addr: frame.sa }, f.payload, e.now_us);
                }
            }
            _ => {}
        }
    }
    run
}

/// The whole Remote ID ingest path with its state, on any sequence of events (see
/// [`Events`] for how bytes are read as events): Bluetooth reports with their fragments
/// joined, Wi-Fi scan results and NAN frames, at times that may jump or go back.
///
/// - Every entry point returns the number of tracks it handed on, never more than the
///   event has reports.
/// - Every track handed on is an unverified claim with something in it, positions on
///   the globe, this sensor's provenance, and at least one frame counted.
/// - No more transmitters are followed than the table has room for. The check runs a
///   table of two, where one sender pushes another out all the time, and a table of
///   eight.
/// - The fragment joiner's counters never go down, and no Wi-Fi event moves them.
/// - After the time to live has passed with nothing heard, nobody is followed and no
///   signature page waits.
/// - Pages that come before anything else of their sender are in the first track that
///   sender gets, exactly as an account beside the table has them: byte for byte, no
///   other sender's, none after the time to live. They make no entry and cost nobody
///   one. (Whole frames only, handed to the table itself.)
pub fn rid_ingest(data: &[u8]) {
    drive::<2>(data);
    drive::<8>(data);
    early_pages_under::<2>(data);
    early_pages_under::<8>(data);
}

/// The frame's check as a long division of its bits, lowest first, with the start value
/// laid over the first sixteen.
fn dji_checksum(bytes: &[u8]) -> u16 {
    let bit = |n: usize| (n / 8 < bytes.len() && bytes[n / 8] >> (n % 8) & 1 == 1) as u16 ^ if n < 16 { 0x3692 >> n & 1 } else { 0 };
    // the remainder's highest power is its lowest bit
    let mut rest = 0u16;
    for n in 0..8 * bytes.len() + 16 {
        let out = rest & 1;
        rest = rest >> 1 | bit(n) << 15;
        if out == 1 {
            rest ^= 0x8408;
        }
    }
    rest
}

fn frame_holds(d: &DroneId, data: &[u8]) {
    assert_eq!(d.crc.is_some(), data.len() >= dji_droneid_decoder::FULL_PAYLOAD_LEN);
    assert_eq!(d.crc_holds, d.crc.map(|crc| dji_checksum(&data[..89]) == crc as u16));
    // the home point has its longitude first
    if let Some((lat, lon)) = d.home_position_e7() {
        let raw = |at: usize| i32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as i64;
        for (e7, raw) in [(lon, raw(59)), (lat, raw(63))] {
            assert!((e7 as i64 * 174_532_925 / 10_000_000_000 - raw).abs() <= 1, "{e7} from {raw}");
        }
    }
    assert_eq!((d.frame_len, d.msg_type, d.version), (data[0], data[1], data[2]));
    let (serial, uuid) = (d.serial_bytes(), d.uuid_bytes());
    assert!(serial.len() <= 16 && !serial.contains(&0));
    assert!(uuid.len() <= 19 && uuid.len() <= d.uuid_length as usize && !uuid.contains(&0));
    for p in [d.drone_position_e7(), d.operator_position_e7(), d.home_position_e7()] {
        pair_on_globe(p);
    }
    let _ = d.yaw_cdeg();
    if d.is_plausible() {
        assert!(d.is_known_version() && d.crc_holds != Some(false));
        assert!(d.crc_holds.is_some() || (!serial.is_empty() && serial.iter().all(|c| c.is_ascii_graphic())));
    }
    match rf_evidence::from_dji_droneid(d, PROV) {
        Some(ev) => {
            assert!(d.is_plausible(), "a frame that fails the plausibility gate became a record");
            evidence_is_a_claim(&ev, Source::DjiDroneId);
            assert_eq!(ev.provenance, PROV);
            let printable = !serial.is_empty() && serial.iter().all(|c| c.is_ascii_graphic());
            assert_eq!(ev.aircraft_id.map(|id| id.as_bytes() == serial), printable.then_some(true));
            assert_eq!(ev.drone_position.map(|p| (p.lat_e7, p.lon_e7)), d.drone_position_e7());
            assert_eq!(ev.operator_position.map(|p| (p.lat_e7, p.lon_e7)), d.operator_position_e7());
            assert_eq!(ev.home_position.map(|p| (p.lat_e7, p.lon_e7)), d.home_position_e7());
            assert!(ev.operator_id.is_none());
        }
        None => {
            let printable = !serial.is_empty() && serial.iter().all(|c| c.is_ascii_graphic());
            let place = [d.drone_position_e7(), d.operator_position_e7(), d.home_position_e7()].iter().any(Option::is_some);
            assert!(!d.is_plausible() || !(printable || place), "a frame that says something became no record");
        }
    }
}

/// The first 91 of these bytes with the CRC that belongs to them in its place.
pub fn dji_summed(data: &[u8]) -> Option<[u8; dji_droneid_decoder::FULL_PAYLOAD_LEN]> {
    let mut summed = *data.first_chunk()?;
    let sum = dji_checksum(&summed[..89]);
    summed[89..].copy_from_slice(&sum.to_le_bytes());
    Some(summed)
}

/// The DJI DroneID decoder, on any bytes.
///
/// - A frame needs 88 bytes; fewer is refused, and that is the only refusal.
/// - The trailing check word is given only when the 91 bytes that hold it are there,
///   and bytes after the 91st change nothing.
/// - Text is within its field and cut at its terminator; the identifier is no longer
///   than its declared length.
/// - Every position given is on the globe, and the null position is never given.
/// - A frame passes the plausibility gate only if its CRC holds, or, where it is too
///   short to have one, if its serial number is printable.
/// - A record is made from a frame exactly when it passes that gate and has a printable
///   serial number or a position, and then it is an unverified claim that carries those.
/// - All of that again with the CRC that belongs to the bytes put in its place.
pub fn dji_droneid(data: &[u8]) {
    let full = dji_droneid_decoder::FULL_PAYLOAD_LEN;
    match dji_droneid_decoder::decode(data) {
        Err(e) => {
            assert_eq!(e, dji_droneid_decoder::Error::TooShort);
            assert!(data.len() < dji_droneid_decoder::MIN_PAYLOAD_LEN);
        }
        Ok(d) => {
            assert!(data.len() >= dji_droneid_decoder::MIN_PAYLOAD_LEN);
            frame_holds(&d, data);
            if data.len() > full {
                assert!(dji_droneid_decoder::decode(&data[..full]) == Ok(d), "bytes after the frame changed it");
            }
            // the same bytes with the check word that belongs to them, so that a change
            // anywhere gets past it
            if let Some(summed) = dji_summed(data) {
                match dji_droneid_decoder::decode(&summed) {
                    Ok(d) => {
                        assert_eq!(d.crc_holds, Some(true));
                        frame_holds(&d, &summed);
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
        }
    }
}

/// A fixed key: the check must give the same result for the same input every time.
const COUNT_KEY: Key = Key::new(0x6865_716b_2d72_662d, 0x636f_756e_742d_6b65);

fn counts_under(data: &[u8], cfg: CountConfig) {
    let mut once = Environment::new(cfg, COUNT_KEY, SENSOR, UNCERTAINTY_US).expect("a configuration this check chose");
    let mut twice = once.clone();
    // what this pass was fed, counted here
    let (mut fed, mut uncounted, mut counted) = (0u32, 0u32, [0u32; CLASSES]);
    // the level last reported for each class
    let mut level: [Option<u16>; CLASSES] = [None; CLASSES];
    let mut last_close = 0u64;
    let full = estimate(POSITIONS);

    for e in events(data) {
        match e.entry {
            0 => {
                for r in hci::le_reports(e.bytes) {
                    once.on_advertising_report(&r);
                    twice.on_advertising_report(&r);
                    twice.on_advertising_report(&r);
                    fed += 1;
                    match Class::of_bluetooth(r.addr_type, &r.addr) {
                        Some(class) => counted[class.index()] += 1,
                        None => uncounted += 1,
                    }
                }
            }
            1 => {
                if let Some(bss) = escan::bss_from_escan_result(e.bytes) {
                    once.on_bss(&bss);
                    twice.on_bss(&bss);
                    twice.on_bss(&bss);
                    fed += 1;
                    counted[Class::of_wifi(bss.chanspec).index()] += 1;
                }
            }
            2 => {
                once.discard();
                twice.discard();
                (fed, uncounted, counted) = (0, 0, [0; CLASSES]);
            }
            _ => {
                let closing = once.windows();
                let (mut got, mut n) = ([None; CLASSES + 1], 0usize);
                once.close(last_close, e.now_us, |ev| {
                    assert!(n < CLASSES + 1, "more records than one per class and a census");
                    got[n] = Some(ev);
                    n += 1;
                });
                assert_eq!(once.windows(), closing + 1);

                // every report twice over is the same pass
                let mut m = 0usize;
                twice.close(last_close, e.now_us, |ev| {
                    let same = match (got.get(m).copied().flatten(), ev) {
                        (Some(Counted::Census(a)), Counted::Census(b)) => {
                            Census { reports: a.reports.saturating_mul(2), uncounted: a.uncounted.saturating_mul(2), ..a } == b
                        }
                        (Some(a), b) => a == b,
                        (None, _) => false,
                    };
                    assert!(same, "a report heard twice changed a record");
                    m += 1;
                });
                assert_eq!(n, m);

                let provenance = Provenance { sensor_id: SENSOR, rx_time_us: e.now_us, time_uncertainty_us: UNCERTAINTY_US };
                let baseline_due = closing + 1 == cfg.settle_windows as u64;
                let mut next_class = 0usize;
                for (i, ev) in got[..n].iter().flatten().enumerate() {
                    match ev {
                        Counted::Census(c) => {
                            assert_eq!(i, n - 1, "a record after the census");
                            assert_eq!((c.window_start_us, c.window_us), (last_close, e.now_us.saturating_sub(last_close)));
                            assert_eq!((c.reports, c.uncounted, c.provenance), (fed, uncounted, provenance));
                            for class in Class::ALL {
                                let (seen, reports) = (c.seen[class.index()], counted[class.index()]);
                                assert_eq!(seen.addresses == 0, reports == 0, "{}", class.name());
                                assert!(seen.addresses <= estimate(reports as usize), "more addresses than reports");
                                assert_eq!(seen.at_least, seen.addresses == full);
                            }
                            assert!(c.stage() == Stage::Observation && c.privacy_class() == PrivacyClass::PublicBroadcast);
                            assert!(!c.raises_threat_alert_alone() && !c.establishes_identity());
                        }
                        Counted::Baseline(b) => {
                            assert!(baseline_due, "a baseline at any other pass than the one that completes it");
                            assert!(b.class.index() >= next_class, "records out of the order of the classes");
                            next_class = b.class.index() + 1;
                            assert!(level[b.class.index()].replace(b.count.addresses).is_none(), "a second baseline");
                            assert!(b.count.addresses <= full && (b.window_start_us, b.provenance) == (last_close, provenance));
                            assert!(b.stage() == Stage::Observation && b.privacy_class() == PrivacyClass::PublicBroadcast);
                            assert!(!b.raises_threat_alert_alone() && !b.establishes_identity());
                        }
                        Counted::Change(c) => {
                            assert!(!baseline_due && c.class.index() >= next_class, "records out of the order of the classes");
                            next_class = c.class.index() + 1;
                            let before = level[c.class.index()].replace(c.now).expect("a change before a baseline");
                            assert_eq!(c.before, before, "a change that does not start where the last record left off");
                            let by = core::cmp::max(cfg.min_change as u32, before as u32 * cfg.min_change_pct as u32 / 100);
                            if c.class.addresses_rotate() {
                                assert!(c.appeared.is_none() && c.vanished.is_none());
                                assert!(c.now.abs_diff(before) as u32 >= by, "a change under the threshold");
                            } else {
                                let (appeared, vanished) = (c.appeared.expect("who appeared"), c.vanished.expect("who vanished"));
                                assert!(appeared as usize <= POSITIONS && vanished as usize <= POSITIONS);
                                assert!(appeared + vanished >= cfg.min_change, "a change under the threshold");
                                assert_eq!(c.at_least, c.now == full);
                            }
                            assert!(c.now <= full && (c.window_start_us, c.provenance) == (last_close, provenance));
                            assert!(c.stage() == Stage::Observation && c.privacy_class() == PrivacyClass::PublicBroadcast);
                            assert!(!c.raises_threat_alert_alone() && !c.establishes_identity());
                        }
                    }
                }
                assert!(matches!(got[n - 1], Some(Counted::Census(_))), "a pass that did not end with its census");
                assert!(!baseline_due || level.iter().all(Option::is_some), "a class without a baseline");
                last_close = e.now_us;
                (fed, uncounted, counted) = (0, 0, [0; CLASSES]);
            }
        }
    }
}

/// The count of what the scans see (`radio-environment`), on any sequence of events
/// (see [`Events`]): entry 0 is a Bluetooth event whose reports are counted, entry 1 a
/// Wi-Fi scan result, entry 2 gives up the pass in progress, entry 3 ends it.
///
/// - Every pass ends with one census, after at most one record per class, in the order
///   of the classes.
/// - The census counts the reports fed, and has no address in a class that got no
///   report and never more addresses than reports.
/// - Each class gets its baseline once, at the pass that completes it, and no change
///   before; every change starts at the level the last record left off and is at or
///   over the threshold.
/// - Every record is an Observation with this sensor's provenance, names nothing and
///   raises nothing.
/// - Hearing every report twice changes no record. A pass given up counts for nothing.
///
/// Run with changes that settle in two passes at a threshold of one, where nearly every
/// input reports something, and with the starting values.
pub fn radio_environment(data: &[u8]) {
    counts_under(data, CountConfig { settle_windows: 2, min_change: 1, min_change_pct: 0 });
    counts_under(data, CountConfig::default());
}

/// The key references of the two sensors a [`sensor_ingest()`] run enrols, slot 0 and
/// slot 1.
pub const SENSOR_KEYS: [u32; 2] = [0x005E_0001, 0x005E_0002];
/// The firmware measurement slot 0 is enrolled with. Slot 1 is enrolled with none.
pub const SENSOR_MEASUREMENT: [u8; sensor_ingest::MEASUREMENT_LEN] = [0x3C; sensor_ingest::MEASUREMENT_LEN];
/// The limits a [`sensor_ingest()`] run uses: made-up ones of an ordinary size, and ones
/// so wide that nearly every record that can be read reaches the replay rule.
pub const SENSOR_LIMITS: [sensor_ingest::Limits; 2] = [
    sensor_ingest::Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 },
    sensor_ingest::Limits { max_record: 512, rate_per_s: u16::MAX, burst: u16::MAX, heartbeat_limit_us: 1, max_time_uncertainty_us: 0 },
];

fn sensor_records_under(data: &[u8], limits: sensor_ingest::Limits) {
    use sensor_ingest::{decode, encode, Class, Op, OpSet, Refusal, Verdict, MAX_RECORD};
    const REMEMBERED: usize = 256;

    let mut table: sensor_ingest::Ingest<2> = sensor_ingest::Ingest::new(limits).expect("the limits are ones a table takes");
    assert!(table.enroll(0, SENSOR_KEYS[0], Some(SENSOR_MEASUREMENT), 0) && table.enroll(1, SENSOR_KEYS[1], None, 0));
    let mut offered = [0u64; 2];
    let mut taken = [[(0u32, 0u64); REMEMBERED]; 2];
    let mut n_taken = [0usize; 2];
    let mut latest_us = 0u64;

    for e in events(data) {
        latest_us = latest_us.max(e.now_us);
        match e.entry {
            0 | 1 => {
                let slot = e.entry as usize;
                // The reader alone: what it reads in the version it knows in full, the
                // writer writes back byte for byte.
                let read = decode(e.bytes);
                if let Ok(record) = &read {
                    if record.header.minor == sensor_ingest::MINOR {
                        let mut again = [0u8; MAX_RECORD];
                        let n = encode(record, &mut again).expect("what was read can be written");
                        assert_eq!(&again[..n], e.bytes, "a record that reads as another's bytes");
                    }
                }

                let before = table.stats(slot);
                let state = (table.boot(slot), table.conditions(slot), table.restart_reason(slot));
                offered[slot] += 1;
                match table.on_record(slot, e.bytes, e.now_us) {
                    Verdict::Accepted(a) => {
                        assert_eq!(read, Ok(a.record), "handed on is what the bytes hold");
                        let h = a.record.header;
                        assert_eq!(h.key_ref, SENSOR_KEYS[slot], "a record of another sensor was taken");
                        assert!(e.bytes.len() <= limits.max_record as usize);
                        let id = (h.boot, h.seq);
                        assert!(!taken[slot][..n_taken[slot].min(REMEMBERED)].contains(&id), "a record taken twice");
                        taken[slot][n_taken[slot] % REMEMBERED] = id;
                        n_taken[slot] += 1;
                        assert!(state.0.is_none_or(|boot| h.boot >= boot), "an older boot was taken");
                        assert_eq!(a.new_boot, state.0 != Some(h.boot));
                        assert_eq!(table.boot(slot), Some(h.boot));
                        let now = table.conditions(slot);
                        assert!(!now.contains(Op::Silent), "heard, and still silent");
                        for op in Op::ALL {
                            if a.raised.contains(op) {
                                assert!(op.is_event() || (now.contains(op) && !state.1.contains(op)), "{op:?} raised and not new");
                            }
                        }
                        assert_eq!(table.stats(slot).accepted, before.accepted + 1);
                    }
                    Verdict::Refused(why) => {
                        assert!(why != Refusal::NotEnrolled);
                        // A record that is refused changes nothing the table knows.
                        assert_eq!((table.boot(slot), table.conditions(slot), table.restart_reason(slot)), state, "{why:?}");
                        let s = table.stats(slot);
                        assert_eq!((s.accepted, s.missing, s.unit_dropped, s.restarts), (before.accepted, before.missing, before.unit_dropped, before.restarts));
                        match (why.class(), &read) {
                            // Within the limits and unreadable: the reader's reason is the one given.
                            (Class::Malformed, unread) => assert_eq!(*unread, Err(why)),
                            (Class::Identity | Class::Replay, read) => assert!(read.is_ok(), "{why:?} of a record that cannot be read"),
                            _ => {}
                        }
                    }
                }
                let s = table.stats(slot);
                assert_eq!(s.accepted + s.over_size + s.over_rate + s.malformed + s.wrong_sensor + s.replayed, offered[slot]);
            }
            2 => table.on_auth_failure(e.bytes.first().map_or(0, |b| (*b & 3) as usize)),
            _ => {
                let was = [table.conditions(0), table.conditions(1)];
                let mut said = OpSet::EMPTY;
                table.tick(e.now_us, |slot| {
                    assert!(slot < 2 && !was[slot].contains(Op::Silent), "said silent twice");
                    said = said.with(Op::ALL[slot]);
                });
                for (slot, was) in was.iter().enumerate() {
                    let now = table.conditions(slot);
                    assert_eq!(now.without(Op::Silent), was.without(Op::Silent), "time passing changed another condition");
                    assert_eq!(now.contains(Op::Silent), was.contains(Op::Silent) || said.contains(Op::ALL[slot]));
                }
            }
        }
        for slot in 0..2 {
            assert!(!table.conditions(slot).contains(Op::ReceptionDegraded), "a condition about the air, from a table of sensors");
        }
    }

    for (slot, offered) in offered.iter().enumerate() {
        // What got past the rate is the burst and the rate over the time that passed.
        let s = table.stats(slot);
        let passed = (offered - s.over_size - s.over_rate) as u128;
        let allowed = limits.burst as u128 + limits.rate_per_s as u128 * latest_us as u128 / 1_000_000;
        assert!(passed <= allowed, "{passed} records past a rate that allows {allowed}");
        // Happenings are read once, and only the three kinds that are happenings.
        let events = table.take_events(slot);
        for op in Op::ALL {
            assert!(!events.contains(op) || op.is_event());
        }
        assert_eq!(table.take_events(slot), OpSet::EMPTY);
    }
}

/// The reader and the table for records from a sensor unit (`sensor-ingest`), on any
/// sequence of events (see [`Events`]): entry 0 is a record through the channel of the
/// sensor in slot 0, entry 1 one through slot 1's, entry 2 a datagram a channel could
/// not open (its first byte names the slot, which may hold no sensor), entry 3 lets
/// time pass.
///
/// - A record read in the version the reader knows in full is written back byte for
///   byte.
/// - A record that is taken is what its bytes hold, names the sensor whose channel it
///   came through, is within the size limit, and was never taken before; an older boot
///   is never taken.
/// - A record that is refused changes nothing the table knows about the sensor: not its
///   boot, its conditions, or any count but the refusal's own. One that could not be
///   read is refused with the reader's reason.
/// - Every record offered is counted once, as taken or under one refusal.
/// - No more records get past the rate than the burst and the rate over the time that
///   passed allow.
/// - Time passing marks a sensor silent once and changes no other condition; a record
///   taken ends the silence. No condition about the radio environment is ever set.
///
/// Run under made-up limits of an ordinary size, and under limits so wide that nearly
/// every readable record reaches the replay rule.
pub fn sensor_ingest(data: &[u8]) {
    for limits in SENSOR_LIMITS {
        sensor_records_under(data, limits);
    }
}

/// The boot of the unit a [`sensor_command()`] run starts with. Its key reference is
/// [`SENSOR_KEYS`]`[0]`.
pub const COMMAND_BOOT: u32 = 6;
/// The version counter of the image that unit runs.
pub const COMMAND_RUNNING: u32 = 3;
/// The tables a [`sensor_command()`] run uses: made-up ones of an ordinary size, and
/// ones that let everything through that a table can.
pub const COMMAND_TABLES: [sensor_unit::Tables; 2] = [
    sensor_unit::Tables { band_plans: 4, gain_modes: 3, max_round_trip_us: 50_000, drift_ppm: 100 },
    sensor_unit::Tables { band_plans: u8::MAX, gain_modes: u8::MAX, max_round_trip_us: u32::MAX, drift_ppm: 999_999 },
];

/// Runs an input through a unit's command reader under `tables`, checks what must hold,
/// and hands each answer to `each`. See [`sensor_command()`] for how the input is read.
pub fn sensor_commands_under(data: &[u8], tables: &sensor_unit::Tables, each: &mut dyn FnMut(&Result<sensor_unit::Action, sensor_unit::CommandRefusal>)) {
    use sensor_command::{decode, encode, MAX_COMMAND};
    use sensor_ingest::{Reason, TimeSource, UnitTime, MAX_RECORD};
    use sensor_unit::{Action, CommandRefusal, Config, Firmware, Kind, Poll, Unit};

    let cfg = Config { key_ref: SENSOR_KEYS[0], max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: 1_000_000, health_period_us: 10_000_000, bursts_per_record: 1 };
    let firmware = Firmware { version: 0x0001_0000, version_counter: COMMAND_RUNNING, measurement: SENSOR_MEASUREMENT };
    let start = |boot: u32, reason: Reason, now_us: u64| {
        let mut unit: Unit<4> = Unit::new(cfg, firmware, boot, reason, now_us).expect("a configuration this check chose");
        unit.link_up();
        unit
    };
    let mut boot = COMMAND_BOOT;
    let mut unit = start(boot, Reason::PowerOn, 0);
    // The number and leaving time of the last heartbeat of this channel, as the check saw it leave.
    let mut heartbeat = None::<(u64, u64)>;
    let (mut taken, mut refused) = (0u32, 0u32);

    for e in events(data) {
        match e.entry {
            0 => {
                // The reader alone: what it reads in the version it knows in full, the
                // writer writes back byte for byte.
                let read = decode(e.bytes);
                if let Ok(command) = &read {
                    if command.header.minor == sensor_command::MINOR {
                        let mut again = [0u8; MAX_COMMAND];
                        let len = encode(command, &mut again).expect("what was read can be written");
                        assert_eq!(&again[..len], e.bytes, "a command read is not the bytes it came from");
                    }
                }
                let before = (unit.last_command(), unit.stats());
                let answer = unit.on_command(tables, e.bytes, e.now_us);
                let after = unit.stats();
                match &answer {
                    Ok(action) => {
                        taken += 1;
                        let command = read.expect("a command that was taken was read");
                        assert!(unit.linked(), "a command was taken with no channel");
                        assert_eq!((command.header.key_ref, command.header.boot), (SENSOR_KEYS[0], boot), "a command for another sensor or boot was taken");
                        assert!(before.0.is_none_or(|last| command.header.seq > last), "a number was taken that is not above the last");
                        assert_eq!(unit.last_command(), Some(command.header.seq));
                        match *action {
                            Action::SelectBandPlan(index) => assert!(index < tables.band_plans, "a band plan outside the table"),
                            Action::SelectGainMode(mode) => assert!(mode < tables.gain_modes, "a gain mode outside the table"),
                            Action::ConsiderUpdate { version_counter, length, .. } => {
                                assert!(version_counter >= COMMAND_RUNNING && length != 0, "an older or empty image was handed on")
                            }
                            Action::SetTime(fix) => {
                                let (seq, left_us) = heartbeat.take().expect("a time was taken that answers no heartbeat");
                                let sensor_command::Order::Time { echo_seq, wall_us, uncertainty_us, source } = command.order else {
                                    panic!("a time from a command that is not one")
                                };
                                assert_eq!(echo_seq, seq, "a time was taken that answers another record");
                                let round_trip = e.now_us.saturating_sub(left_us);
                                assert!(round_trip <= tables.max_round_trip_us as u64, "a time was taken that came too late");
                                assert_eq!((fix.mono_us, fix.round_trip_us as u64, fix.source), (e.now_us, round_trip, source));
                                assert!(source != TimeSource::None && fix.uncertainty_us != u32::MAX);
                                // The node's time and the node's time plus the round trip are both inside the bound.
                                let (low, high) = (fix.wall_us.saturating_sub(fix.uncertainty_us as u64), fix.wall_us.saturating_add(fix.uncertainty_us as u64));
                                assert!(low <= wall_us.saturating_sub(uncertainty_us as u64), "the bound leaves out the node's time");
                                assert!(wall_us.saturating_add(round_trip).saturating_add(uncertainty_us as u64) <= high, "the bound leaves out the end of the round trip");
                            }
                            Action::SelfTest | Action::Restart => {}
                        }
                        assert_eq!((after.commands_taken, after.commands_refused), (before.1.commands_taken + 1, before.1.commands_refused));
                    }
                    Err(why) => {
                        refused += 1;
                        assert_eq!(unit.last_command(), before.0, "a refused command changed the number");
                        assert_eq!((after.commands_taken, after.commands_refused), (before.1.commands_taken, before.1.commands_refused + 1));
                        if let CommandRefusal::Unreadable(unreadable) = why {
                            assert_eq!(read, Err(*unreadable));
                        }
                    }
                }
                each(&answer);
                if answer == Ok(Action::Restart) {
                    boot = boot.wrapping_add(1);
                    unit = start(boot, Reason::Commanded, e.now_us);
                    heartbeat = None;
                    (taken, refused) = (0, 0);
                }
            }
            1 => {
                // The unit sends what it has: a heartbeat among it is what a time may answer.
                let time = UnitTime { mono_us: e.now_us, wall_us: None, uncertainty_us: None, source: TimeSource::None };
                let mut buf = [0u8; MAX_RECORD];
                // Never more at once than the burst allows.
                for _ in 0..=cfg.burst {
                    match unit.poll(time, &mut buf) {
                        Poll::Record { len, kind, seq } => {
                            let record = sensor_ingest::decode(&buf[..len]).expect("the unit wrote a record the node reads");
                            assert_eq!((record.header.seq, record.header.boot), (seq, boot));
                            if kind == Kind::Heartbeat {
                                heartbeat = Some((seq, e.now_us));
                            }
                        }
                        Poll::Idle => break,
                        Poll::Unwritable => panic!("a record the unit could not write"),
                    }
                }
            }
            2 => {
                // The channel goes, or comes back: no heartbeat of the old one is answered on the new.
                if e.bytes.first().is_some_and(|b| b & 1 == 1) {
                    unit.link_up();
                } else {
                    unit.link_down();
                }
                heartbeat = None;
            }
            _ => {
                // The unit starts again on its own.
                boot = boot.wrapping_add(1);
                unit = start(boot, Reason::Watchdog, e.now_us);
                heartbeat = None;
                (taken, refused) = (0, 0);
            }
        }
        let s = unit.stats();
        assert_eq!((s.commands_taken, s.commands_refused), (taken, refused));
    }
}

/// A sensor unit's reader of commands from its node (`sensor-command`, and
/// `sensor-unit`'s `on_command`), on any sequence of datagrams. The input is read as
/// [`Events`]: entry 0 is one datagram for the unit; entry 1 lets the unit send what it
/// has, a heartbeat among it; entry 2 takes the channel away or, with the lowest bit of
/// its first byte set, brings it back; entry 3 starts the unit again. The unit starts
/// with a channel, as boot [`COMMAND_BOOT`] of sensor [`SENSOR_KEYS`]`[0]`.
///
/// For any input, under each of [`COMMAND_TABLES`]:
/// - No call panics, at any time, with times that jump or go back.
/// - A command read in the version known here is written back byte for byte.
/// - A command that is taken was readable, came while a channel was open, names this
///   sensor and this boot, and has a number above the last one taken in this boot.
/// - What the unit hands on is inside the tables: a band plan or gain mode the image
///   holds, an image not older than the running one.
/// - A time that is taken answers the last heartbeat sent on this channel, once, within
///   the round trip the tables allow; its bound holds the node's time and the node's
///   time plus the round trip, each with the node's own bound.
/// - A command that is refused changes nothing but the count of refusals.
///
/// The channel hands the unit only what its own node sealed. This check gives the
/// reader everything else as well.
pub fn sensor_command(data: &[u8]) {
    for tables in &COMMAND_TABLES {
        sensor_commands_under(data, tables, &mut |_| {});
    }
}

/// The two set-ups a [`sensor_detect()`] run uses, for the sensor [`SENSOR_KEYS`]`[0]`:
/// the crate's defaults with a frame of 64 µs and 100 ppm, which leave out what a
/// broadcast claims about a person; and windows of 50 ms that end at once, the widest
/// figures a set-up takes, and everything a broadcast claims kept. The first is run with
/// windows of up to 256 bursts, the second with windows of up to 4.
pub fn detect_configs() -> [sensor_detect::Config; 2] {
    let usual = sensor_detect::Config::new(SENSOR_KEYS[0], 64, 100);
    let wide = sensor_detect::Config {
        window_us: 50_000,
        linger_us: 0,
        measured_within_us: u32::MAX,
        drift_ppm: 100_000,
        keep_identifying: true,
        ..usual
    };
    [usual, wide]
}

/// Runs an input through the table and one sensor's path under `cfg`, with windows of at
/// most `M` bursts, checks what must hold, and hands each event to `each`. See
/// [`sensor_detect()`] for how the input is read.
pub fn sensor_events_under<const M: usize>(data: &[u8], cfg: &sensor_detect::Config, each: &mut dyn FnMut(&sensor_detect::Event)) {
    use sensor_detect::{Event as Found, Path, Stamp, UNBOUNDED};
    use sensor_ingest::{Body, Detail, Verdict};

    fn stamp_holds(s: &Stamp) {
        assert_eq!(s.wall_us.is_some(), s.uncertainty_us != UNBOUNDED, "an estimate without a bound, or a bound without an estimate");
        assert_eq!(s.wall_us.is_none(), s.source == sensor_detect::Source::None, "a time from no source, or a source and no time");
    }

    let mut table: sensor_ingest::Ingest<1> = sensor_ingest::Ingest::new(SENSOR_LIMITS[1]).expect("the limits are ones a table takes");
    assert!(table.enroll(0, cfg.key_ref, Some(SENSOR_MEASUREMENT), 0));
    let mut path: Path<M> = Path::new(*cfg).expect("a set-up this check chose");

    let (mut burst_records, mut in_windows, mut seen_windows, mut seen_firings) = (0u64, 0u64, 0u64, 0u64);
    let mut span_records = 0u64;
    let mut next_seq = 0u32;
    // the boot and the end of the last window, and the windows of firings not yet followed by their window
    let mut last = None::<(u32, u64)>;
    let mut awaiting = [None::<(sensor_detect::WindowRef, sensor_detect::Gaps)>; 8];
    // what the unit's heartbeats said it dropped: the boot and its count so far, and the sum over all boots
    let mut said_dropped = None::<(u32, u32)>;
    let (mut dropped_in_all, mut short_windows) = (0u64, 0u64);
    // record numbers: (boot, the number the count starts at, the number after the highest, records taken from the start on)
    let mut numbers = None::<(u32, u64, u128, u128)>;
    let (mut passed_over_before, mut jumps) = (0u128, 0u128);
    // spans passed on, of them not followed, and firings of the two rules for what stays on air
    let (mut seen_spans, mut seen_unfollowed, mut seen_steady, mut seen_periodic) = (0u64, 0u64, 0u64, 0u64);
    // the span last passed on: (record time, centre, width, windows in a row, followed)
    let mut last_span = None::<(u64, u64, u32, u16, bool)>;

    let mut found = |e: Found, record: Option<&sensor_ingest::Record<'_>>, jumps: u128| {
        match &e {
            Found::Detection(f) => {
                let (w, ev) = (f.detection.window, f.detection.evidence);
                stamp_holds(&f.stamp);
                assert!(f.stamp.mono_us >= w.start_us && f.stamp.mono_us - w.start_us <= w.length_us as u64, "a firing outside its window");
                assert_eq!(ev.stage, Stage::Detection);
                assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                let emitter = ev.emitter.expect("a firing names its rule");
                assert!(emitter.confidence_pct <= 50, "above every rule's declared most");
                assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us), (cfg.key_ref, f.stamp.mono_us));
                assert_eq!(ev.provenance.time_uncertainty_us as u64, f.stamp.uncertainty_us.min(u32::MAX as u64), "the bound in the record is not the bound");
                assert!(f.detection.group.bursts as usize <= M);
                *awaiting.iter_mut().find(|a| a.is_none()).expect("more firings than groups in a window") = Some((w, f.gaps));
                seen_firings += 1;
            }
            Found::Window(w) => {
                stamp_holds(&w.stamp);
                assert_eq!(w.window.seq, next_seq, "a window was skipped or counted twice");
                next_seq = next_seq.wrapping_add(1);
                assert!(w.bursts >= 1 && w.bursts as usize <= M, "a window of {} bursts", w.bursts);
                assert!(w.window.length_us <= cfg.window_us);
                assert!(w.window.length_us >= 1 || w.window.start_us == u64::MAX, "a window of no length");
                let end = w.window.start_us.saturating_add(w.window.length_us as u64);
                let stretch = cfg.window_us as u64;
                assert_eq!(w.window.start_us / stretch, end.saturating_sub(1).max(w.window.start_us) / stretch, "a window over two stretches of the grid");
                if let Some((boot, until)) = last {
                    assert!(w.boot > boot || (w.boot == boot && w.window.start_us >= until), "a window before the end of the one before it");
                }
                last = Some((w.boot, end));
                assert_eq!(awaiting.iter().flatten().count(), w.detections as usize, "firings do not match their window's count");
                assert!(awaiting.iter().flatten().all(|a| *a == (w.window, w.gaps)), "a firing of another window, or with another account of what is missing");
                awaiting = [None; 8];
                assert!(w.gaps.records_missing as u128 <= jumps, "more records missing than numbers were ever passed over");
                if w.gaps.unit_dropped {
                    assert!(said_dropped.is_some_and(|(boot, _)| boot == w.boot), "dropped observations no heartbeat of this boot spoke of");
                }
                short_windows += w.gaps.any() as u64;
                in_windows += w.bursts as u64;
                seen_windows += 1;
            }
            Found::Broadcast(b) => {
                stamp_holds(&b.stamp);
                let record = record.expect("a broadcast with no record behind it");
                let Body::Observation(o) = record.body else { panic!("a broadcast from a record that is no observation") };
                assert!(o.identifying() && b.centre_khz == o.centre_khz && b.boot == record.header.boot);
                assert_eq!((b.stamp.mono_us, b.evidence.provenance.sensor_id), (record.header.time.mono_us, cfg.key_ref));
                let ev = &b.evidence;
                assert!(matches!(ev.source, Source::RemoteId | Source::DjiDroneId) && ev.stage == Stage::Observation);
                if cfg.keep_identifying {
                    evidence_is_a_claim(ev, ev.source);
                } else {
                    assert!(!ev.contains_personal_data(), "what a broadcast claims about a person was passed on");
                    assert!(!ev.integrity_verified && !ev.raises_threat_alert_alone() && !ev.establishes_identity());
                    ev.drone_position.into_iter().for_each(on_globe);
                }
            }
            Found::Band(b) => {
                stamp_holds(&b.stamp);
                let record = record.expect("an aggregate with no record behind it");
                let Body::Observation(o) = record.body else { panic!("an aggregate from a record that is no observation") };
                assert_eq!(o.detail, Detail::Aggregate { peak_cdb: b.peak_cdb, occupancy_pm: b.occupancy_pm });
                assert_eq!((b.centre_khz, b.width_khz, b.window_us, b.mean_cdb), (o.centre_khz, o.width_khz, o.window_us, o.value_cdb));
                assert!(b.occupancy_pm <= 1_000 && b.stamp.mono_us == record.header.time.mono_us);
            }
            Found::Floor(f) => {
                stamp_holds(&f.stamp);
                let record = record.expect("a floor with no record behind it");
                let Body::Observation(o) = record.body else { panic!("a floor from a record that is no observation") };
                assert_eq!(o.detail, Detail::Floor { covered_pm: f.covered_pm });
                assert_eq!((f.centre_khz, f.width_khz, f.window_us, f.floor_cdb), (o.centre_khz, o.width_khz, o.window_us, o.value_cdb));
                assert_eq!((f.gain, f.unit, f.uncertainty_cdb, f.boot), (o.gain, o.unit, o.uncertainty_cdb, record.header.boot));
                assert!((1..=1_000).contains(&f.covered_pm) && f.stamp.mono_us == record.header.time.mono_us);
            }
            Found::Span(s) => {
                stamp_holds(&s.stamp);
                let record = record.expect("a span with no record behind it");
                let Body::Observation(o) = record.body else { panic!("a span from a record that is no observation") };
                let stated = sensor_detect::on_air::span_of(record.header.time.mono_us, &o).expect("a span from an observation of another kind");
                let m = &s.span;
                assert_eq!(
                    (m.window_start_us, m.centre_hz, m.width_hz, m.level_db10, m.duty_pct, m.clipped, m.starts, m.period_us),
                    (stated.window_start_us, stated.centre_hz, stated.width_hz, stated.level_db10, stated.duty_pct, stated.clipped, stated.starts, stated.period_us),
                    "the span passed on is not the one the record states"
                );
                assert!(m.windows >= 1 && m.duty_pct.is_none_or(|d| d <= 100));
                assert!(s.followed || m.windows == 1, "a span not followed, with a count of windows");
                assert_eq!((s.window_us, s.level_cdb, s.gain, s.unit, s.uncertainty_cdb, s.boot), (o.window_us, o.value_cdb, o.gain, o.unit, o.uncertainty_cdb, record.header.boot));
                assert_eq!(s.stamp.mono_us, record.header.time.mono_us);
                last_span = Some((m.window_start_us, m.centre_hz, m.width_hz, m.windows, s.followed));
                seen_spans += 1;
                seen_unfollowed += !s.followed as u64;
            }
            Found::Steady(f) => {
                stamp_holds(&f.stamp);
                let (d, ev) = (f.detection.found, f.detection.evidence);
                // a rule fires on the span just passed on, of the same record
                let record = record.expect("a firing with no record behind it");
                assert_eq!(last_span.take().map(|(t, c, w, ..)| (t, c, w)), Some((d.window_start_us, d.centre_hz, d.width_hz)), "a rule on a span that was not passed on");
                assert_eq!((f.boot, f.stamp.mono_us, d.window_start_us), (record.header.boot, record.header.time.mono_us, record.header.time.mono_us));
                assert!(d.steady_windows >= cfg.steady.min_windows && d.duty_pct >= cfg.steady.min_duty_pct && d.width_hz <= cfg.steady.max_width_hz);
                assert!(d.first_seen_us <= d.window_start_us, "first seen after it fired");
                assert!(ev.source == Source::SteadyEmitter && ev.stage == Stage::Detection);
                assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                assert!(ev.emitter.expect("a firing names its rule").confidence_pct <= 50, "above the rule's declared most");
                assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us), (cfg.key_ref, f.stamp.mono_us));
                seen_steady += 1;
            }
            Found::Periodic(f) => {
                stamp_holds(&f.stamp);
                let (d, ev) = (f.detection.found, f.detection.evidence);
                let record = record.expect("a firing with no record behind it");
                assert_eq!(last_span.take().map(|(t, c, w, ..)| (t, c, w)), Some((d.window_start_us, d.centre_hz, d.width_hz)), "a rule on a span that was not passed on");
                assert_eq!((f.boot, f.stamp.mono_us, d.window_start_us), (record.header.boot, record.header.time.mono_us, record.header.time.mono_us));
                assert!(d.periodic_windows >= cfg.steady.min_windows && d.width_hz <= cfg.steady.max_width_hz);
                assert!(d.duty_pct >= cfg.steady.periodic_min_duty_pct && d.duty_pct < cfg.steady.min_duty_pct);
                assert!(d.starts >= cfg.steady.min_starts && d.period_us > 0 && d.first_seen_us <= d.window_start_us);
                assert!(ev.source == Source::PeriodicEmitter && ev.stage == Stage::Detection);
                assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                assert!(ev.emitter.expect("a firing names its rule").confidence_pct <= 40, "above the rule's declared most");
                assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us), (cfg.key_ref, f.stamp.mono_us));
                seen_periodic += 1;
            }
            Found::Dropped(d) => {
                stamp_holds(&d.stamp);
                let record = record.expect("dropped observations with no record behind them");
                let Body::Heartbeat(h) = record.body else { panic!("dropped observations from a record that is no heartbeat") };
                assert_eq!((d.boot, d.until_us, d.stamp.mono_us), (record.header.boot, record.header.time.mono_us, record.header.time.mono_us));
                assert!(d.observations > 0 && d.from_us <= d.until_us);
                let so_far = said_dropped.filter(|(boot, _)| *boot == d.boot).map_or(0, |(_, n)| n);
                assert_eq!(so_far.checked_add(d.observations), Some(h.dropped), "the reports of one boot do not add up to its heartbeat's count");
                said_dropped = Some((d.boot, h.dropped));
                dropped_in_all += d.observations as u64;
            }
        }
        each(&e);
    };

    for e in events(data) {
        match e.entry {
            3 => path.finish(|f| found(f, None, jumps)),
            _ => {
                // through the one enrolled sensor's channel; what the table refuses never reaches the path
                let Verdict::Accepted(a) = table.on_record(0, e.bytes, e.now_us) else { continue };
                let before = path.stats();
                // a burst in a record of its own, or as many as a list holds
                burst_records += match a.record.body {
                    Body::Observation(o) => match o.detail {
                        Detail::Burst { .. } => 1,
                        Detail::Bursts(list) => list.len() as u64,
                        _ => 0,
                    },
                    _ => 0,
                };
                span_records += matches!(a.record.body, Body::Observation(o) if matches!(o.detail, Detail::Span { .. })) as u64;
                let lists_before = path.stats().lists;
                // The table takes a number once. A boot's numbers start at zero; the count
                // starts at the first record this path sees.
                let (boot, seq) = (a.record.header.boot, a.record.header.seq);
                let (_, first, next, taken) = match numbers {
                    Some(n) if n.0 == boot => n,
                    Some((_, first, next, taken)) => {
                        passed_over_before += next - first as u128 - taken;
                        (boot, 0, 0, 0)
                    }
                    None => (boot, seq, seq as u128, 0),
                };
                jumps += (seq as u128).saturating_sub(next);
                numbers = Some((boot, first, next.max(seq as u128 + 1), taken + (seq >= first) as u128));
                path.on_accepted(&a, |f| found(f, Some(&a.record), jumps));
                let after = path.stats();
                assert_eq!(after.bursts + after.late, burst_records, "a burst is in a window or late, never both and never neither");
                let list = matches!(a.record.body, Body::Observation(o) if matches!(o.detail, Detail::Bursts(_)));
                assert_eq!(after.lists, lists_before + list as u64);
                assert_eq!(after.spans + after.late_spans, span_records, "a span is passed on or late, never both and never neither");
                assert_eq!(after.other_sensor, 0, "the table hands on only this sensor's records");
                assert!(after.bursts >= before.bursts && after.late >= before.late && after.windows >= before.windows);
            }
        }
    }
    path.finish(|f| found(f, None, jumps));
    let s = path.stats();
    assert_eq!((s.unit_dropped, s.short_windows), (dropped_in_all, short_windows));
    let passed_over = passed_over_before + numbers.map_or(0, |(_, first, next, taken)| next - first as u128 - taken);
    if jumps < u64::MAX as u128 {
        // (past that the path's count stops at the most it can hold)
        assert_eq!(s.missing as u128, passed_over, "record numbers passed over and not seen since");
    }
    assert_eq!((path.pending(), in_windows), (0, s.bursts), "bursts taken that no window reported");
    assert_eq!((s.windows, s.detections), (seen_windows, seen_firings));
    assert_eq!((s.spans, s.unfollowed_spans, s.steady, s.periodic), (seen_spans, seen_unfollowed, seen_steady, seen_periodic));
}

/// The times and the ranges the check of [`sensor_detect()`] watches noise floors with:
/// a band at one gain state with a range 15 dB wide, held and cleared over 300 ms with
/// readings at most 150 ms apart and from at least half their window; and the same band
/// with a range of one value, no times at all, any gap and any share, beside a second
/// band nothing reports.
pub fn reception_setups() -> [(sensor_detect::reception::Config, [sensor_detect::reception::Range; 2]); 2] {
    use sensor_detect::reception::{Config, Range};
    let band = Range { centre_khz: 868_300, width_khz: 600, gain: 1, unit: sensor_detect::Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
    let other = Range { centre_khz: 2_441_750, width_khz: 83_500, ..band };
    [
        (Config { hold_us: 300_000, clear_us: 300_000, max_gap_us: 150_000, min_covered_pm: 500 }, [band, other]),
        (Config { hold_us: 0, clear_us: 0, max_gap_us: u64::MAX, min_covered_pm: 0 }, [Range { low_cdb: -10_000, high_cdb: -10_000, ..band }, other]),
    ]
}

/// [`sensor_events_under`], with every noise-floor reading the path passes on handed to
/// a watch of `setup` ([`reception_setups`]). Checks what must hold of the watch and
/// hands each change it reports to `each`.
pub fn reception_under<const M: usize>(
    data: &[u8],
    cfg: &sensor_detect::Config,
    setup: usize,
    each: &mut dyn FnMut(&sensor_detect::reception::Change),
) {
    use sensor_detect::reception::{Change, Side, Watch};
    let (times, ranges) = reception_setups()[setup];
    let mut watch: Watch<2> = Watch::new(times, &ranges).expect("a set-up this check chose");
    let mut floors = 0u64;
    // per range: whether reception is said to be degraded, and in which boot it was said
    let mut said = [None::<u32>; 2];
    let (mut degraded, mut restored) = (0u64, 0u64);
    sensor_events_under::<M>(data, cfg, &mut |e| {
        let sensor_detect::Event::Floor(f) = e else { return };
        floors += 1;
        let mut changes = 0;
        watch.on_floor(f, |c| {
            changes += 1;
            let (range, at) = match &c {
                Change::Degraded(d) => (d.range, d.at),
                Change::Restored(r) => (r.range, r.at),
            };
            let i = ranges.iter().position(|r| *r == range).expect("a change of a range the watch was not given");
            assert_eq!((range.centre_khz, range.width_khz, range.gain, range.unit), (f.centre_khz, f.width_khz, f.gain, f.unit), "a change from another band's reading");
            assert_eq!(at, f.stamp, "a change at another moment than its reading's");
            let (floor, by) = (f.floor_cdb as i32, f.uncertainty_cdb as i32);
            match c {
                Change::Degraded(d) => {
                    assert!(said[i].is_none(), "said to be degraded twice");
                    assert_eq!((d.boot, d.floor_cdb, d.uncertainty_cdb), (f.boot, f.floor_cdb, f.uncertainty_cdb));
                    match d.side {
                        Side::Above => assert!(floor - by > range.high_cdb as i32, "not shown above its range"),
                        Side::Below => assert!(floor + by < range.low_cdb as i32, "not shown below its range"),
                    }
                    let length = (f.stamp.mono_us.saturating_add(f.window_us as u64)).checked_sub(d.since.mono_us).expect("a stretch that starts after it ends");
                    assert!(length > times.hold_us, "said after {length} µs outside");
                    assert!(f.covered_pm >= times.min_covered_pm);
                    said[i] = Some(f.boot);
                    degraded += 1;
                }
                Change::Restored(r) => {
                    let boot = said[i].take().expect("said to be restored and never said to be degraded");
                    assert!(floor - by >= range.low_cdb as i32 && floor + by <= range.high_cdb as i32, "not shown inside its range");
                    let length = (f.stamp.mono_us.saturating_add(f.window_us as u64)).checked_sub(r.since.mono_us).expect("a stretch that starts after it ends");
                    assert!(length > times.clear_us, "said after {length} µs inside");
                    assert_eq!(r.lasted_us.is_some(), boot == f.boot, "a length across a restart, or none within a boot");
                    assert_eq!(r.boot, f.boot);
                    restored += 1;
                }
            }
            each(&c);
        });
        assert!(changes <= 1, "one reading changed what is said twice");
    });
    let s = watch.stats();
    assert_eq!((s.readings, s.degraded, s.restored), (floors, degraded, restored));
    assert!(s.no_range + s.thin + s.out_of_order <= s.readings);
    for (status, said) in watch.status().zip(said) {
        assert_eq!(status.degraded_since.map(|(boot, _)| boot), said, "what stands is not what was last said");
    }
}

/// The path from a sensor unit's records to events (`sensor-detect`), behind the table
/// that takes them, on anything a unit can send.
///
/// The input is read as [`Events`]: entries 0, 1 and 2 are a datagram through the channel
/// of the one enrolled sensor, and entry 3 ends the window in progress, as when a sensor
/// goes silent. For any input, under both of [`detect_configs`]:
///
/// - Nothing panics, whatever times, offsets and frequencies the records state.
/// - Every burst taken, in a record of its own or in a list, is in exactly one window or
///   counted as late. A window holds at
///   least one burst and at most its list, is no longer than the window length, lies in
///   one stretch of the grid, and never begins before the one before it ended in the same
///   boot. Windows are numbered without a gap.
/// - A firing lies in its window, is sent before that window's summary and is counted
///   in it, names its rule, claims no identity, cannot raise an alert alone, and carries
///   the sensor and the bound its stamp states.
/// - A stated time has an estimate exactly when it has a bound and a source.
/// - A broadcast is an unverified claim with positions on the globe; unless the set-up
///   keeps them, nothing it claims about a person is passed on.
/// - An aggregate is passed on as the record stated it.
/// - A report of dropped observations comes from a heartbeat, covers a stretch that ends
///   at that heartbeat's time, and the reports of one boot add up to the count the
///   heartbeat states. A window says the unit dropped observations only after a
///   heartbeat of its boot said so, and every firing says of what is missing what its
///   window says.
/// - The count of record numbers passed over is the count of numbers passed over and
///   not seen since, from the first record the path saw and from zero in each later
///   boot; no window claims more missing than were ever passed over.
/// - A noise-floor reading is passed on as the record stated it. Under both of
///   [`reception_setups`], a watch fed those readings says reception is degraded only on
///   a reading shown outside its range that ends a stretch longer than the set time, says
///   it is restored only after it said degraded and on a reading shown inside, never
///   says either twice in a row, and states a length only within one boot.
/// - A span that stays on air is passed on as the record stated it, or counted as late,
///   never both and never neither. A rule for what stays on air fires only on the span
///   just passed on, with that record's time, only past the set-up's own thresholds, and
///   is a detection that names no one and cannot raise an alert alone. The path's counts
///   of spans, of spans it had no place to follow, and of firings are the counts of
///   those events.
pub fn sensor_detect(data: &[u8]) {
    let [usual, wide] = detect_configs();
    reception_under::<256>(data, &usual, 0, &mut |_| {});
    reception_under::<4>(data, &wide, 1, &mut |_| {});
}

/// What must hold for one line read by `ais-decoder`, and the report in it.
fn ais_report(text: &[u8]) -> Option<(u32, ais_decoder::track::Place)> {
    use ais_decoder::{decode, parse, Course, Heading, LineError, Report, Speed, Stamp, Turn, MAX_PAYLOAD_CHARS, REPORT_BITS, REPORT_BITS_OVER};
    let line = match parse(text) {
        Ok(line) => line,
        Err(e) => {
            // a line with its end taken off is refused for the same reason (one end is
            // taken off, so a line that ends twice is another line)
            if let Some(bare) = text.strip_suffix(b"\r\n").filter(|bare| !matches!(bare.last(), Some(b'\r' | b'\n'))) {
                assert_eq!(parse(bare), Err(e), "the line's end changed the refusal");
            }
            if e == LineError::NoStart {
                assert_ne!(text.first(), Some(&b'!'));
            }
            return None;
        }
    };
    assert_eq!(text[0], b'!');
    assert!((1..=9).contains(&line.fragments) && (1..=line.fragments).contains(&line.fragment));
    assert!(line.sequence.is_none_or(|s| s <= 9));
    assert!(line.talker.iter().all(u8::is_ascii_uppercase));
    let p = line.payload;
    assert!((1..=MAX_PAYLOAD_CHARS * 6).contains(&p.bit_len()));
    // every bit asked for inside the payload is there, and none past it
    assert!(p.bits(p.bit_len() - 1, 1).is_some() && p.bits(p.bit_len(), 1).is_none());
    // one character of the body changed, and the checksum no longer holds
    let mut changed = [0u8; 128];
    if text.len() <= changed.len() {
        let changed = &mut changed[..text.len()];
        changed.copy_from_slice(text);
        changed[1] ^= 1;
        assert_eq!(parse(changed), Err(LineError::BadChecksum), "a changed character went unnoticed");
    }
    let (repeat, mmsi, fix, communication) = match decode(&line) {
        Ok(Report::ClassA(a)) => {
            assert!((1..=3).contains(&a.message_type) && a.status <= 15 && a.maneuver <= 3);
            assert!(!matches!(a.turn, Turn::Coded(t) if !(-126..=126).contains(&t)));
            (a.repeat, a.mmsi, a.fix, a.communication)
        }
        Ok(Report::ClassB(b)) => (b.repeat, b.mmsi, b.fix, b.communication),
        Ok(Report::Other { message_type }) => {
            assert!(message_type < 64 && !matches!(message_type, 1..=3 | 18));
            assert_eq!(p.message_type(), Some(message_type));
            assert_eq!(Report::Other { message_type }.sighting(0), None, "a message that is no position report was handed to the tracker");
            return None;
        }
        Err(ais_decoder::Error::Fragmented) => {
            assert!(line.fragments > 1);
            return None;
        }
        Err(ais_decoder::Error::Length { bits }) => {
            assert_eq!(bits, p.bit_len());
            assert!(!(REPORT_BITS..=REPORT_BITS + REPORT_BITS_OVER).contains(&bits));
            return None;
        }
    };
    // a report is one line of the stated length, and every field is inside its width
    assert!(line.fragments == 1 && (REPORT_BITS..=REPORT_BITS + REPORT_BITS_OVER).contains(&p.bit_len()));
    assert!(repeat <= 3 && mmsi < 1 << 30 && communication < 1 << 19);
    assert!(!matches!(fix.speed, Speed::Knots10(s) if s > 1_021));
    assert!(!matches!(fix.course, Course::Tenths(c) if c > 3_599) && !matches!(fix.course, Course::NotToBeUsed(c) if !(3_601..=4_095).contains(&c)));
    assert!(!matches!(fix.heading, Heading::Degrees(h) if h > 359) && !matches!(fix.heading, Heading::NoMeaning(h) if !(360..=510).contains(&h)));
    assert!(!matches!(fix.stamp, Stamp::Second(s) if s > 59));
    assert!((-(1 << 27)..1 << 27).contains(&fix.lon) && (-(1 << 26)..1 << 26).contains(&fix.lat));
    // a place is given exactly when it is on the globe, and "no position" is never one
    let place = fix.place();
    assert_eq!(place.is_some(), ais_decoder::track::Place { lat: fix.lat, lon: fix.lon }.is_on_globe());
    assert!(!(fix.says_no_position() && place.is_some()));
    // what the tracker is handed is this sender's number, this place and the time given, or nothing
    let handed = decode(&line).ok().and_then(|report| report.sighting(AIS_AT_MS));
    assert_eq!(handed, place.map(|place| ais_decoder::track::Sighting { key: mmsi, place, at_ms: AIS_AT_MS }), "the tracker was handed something else than the report says");
    place.map(|place| (mmsi, place))
}

/// A time for a report in [`ais_line`], to see that it is handed on as given.
const AIS_AT_MS: u64 = 0x0123_4567_89AB;
/// What the tracker in [`ais_line`] is held to: 60 knots, 10 m, 2 s on the clock, nobody
/// forgotten, steps within a minute together.
const AIS_SHIPS: ais_decoder::track::Setup =
    ais_decoder::track::Setup { limits: ais_decoder::track::Limits { max_knots10: 600, place_error_m: 10 }, time_slack_ms: 2_000, forget_after_ms: u64::MAX, together_ms: 60_000 };

/// **Lines from a receiver of ships' position broadcasts** (`ais-decoder`): the input is
/// lines of text, one after another.
///
/// - A line is read or refused, and never anything else: no panic, no bit past its end.
/// - A line read has the checksum it states; the same line with one character changed
///   is refused for its checksum.
/// - A report is read only from one line of the stated length, and every field of it is
///   inside its width. A message of another type is named and not read.
/// - A place is given exactly when it is on the globe.
/// - Two places in a row go to the track check: the distance is the same both ways, a
///   verdict is given whatever the time, and no time at all is no verdict.
/// - What the tracker of several senders is handed for a report is the sender's number,
///   its place and the time given, and nothing for any other line. Every report with a
///   place is ruled on against **the same sender's** last one, however many senders'
///   lines lie between, and there is one place in the tracker for every sender heard.
pub fn ais_line(data: &[u8]) {
    use ais_decoder::track::{metres_at_least, verdict, Limits, Sighting, Step, Tracker, Verdict};
    let mut before = None;
    // every sender has a place in the tracker, and a line here: where it was last, and when
    let mut tracker = Tracker::<64>::new(AIS_SHIPS).expect("a table with places");
    let mut last: [Option<(u32, ais_decoder::track::Place, u64)>; 64] = [None; 64];
    for (n, text) in data.split_inclusive(|c| *c == b'\n').take(64).enumerate() {
        let Some((mmsi, place)) = ais_report(text) else { continue };
        // the line's place among the lines is its time: a second a line
        let at_ms = n as u64 * 1_000;
        let step = tracker.report(&Sighting { key: mmsi, place, at_ms }).expect("a place on the globe, in order, was refused");
        let known = last.iter_mut().find(|l| l.is_none_or(|l| l.0 == mmsi)).expect("no more senders than lines");
        match (*known, step) {
            (None, Step::First) => {}
            (Some((_, was, then)), step) => {
                // the same sender's last place and this one, with the time between them and the clock's allowance
                let want = verdict(was, place, at_ms - then + AIS_SHIPS.time_slack_ms as u64, &AIS_SHIPS.limits);
                match (want, step) {
                    (Verdict::Possible { at_least_knots10: want }, Step::Possible { at_least_knots10 }) => assert_eq!(at_least_knots10, want),
                    (Verdict::ImplausibleTrack { at_least_knots10: want }, Step::Implausible { at_least_knots10, together }) => {
                        assert_eq!(at_least_knots10, want);
                        assert!(together >= 1 && together as usize <= tracker.senders());
                    }
                    (want, step) => panic!("a sender's report came to {step:?} where its last place and this one give {want:?}"),
                }
            }
            (None, step) => panic!("a sender's first report came to {step:?}"),
        }
        *known = Some((mmsi, place, at_ms));
        assert_eq!(tracker.senders(), last.iter().flatten().count(), "not one place in the tracker for every sender heard");
        if let Some(earlier) = before {
            let apart = metres_at_least(earlier, place);
            assert!(apart.is_some() && apart == metres_at_least(place, earlier));
            let limits = Limits { max_knots10: 600, place_error_m: 10 };
            // the time between them: taken from where the line stands, so that it varies
            let within_ms = (n as u64) * 1_000;
            match verdict(earlier, place, within_ms, &limits) {
                Verdict::ImplausibleTrack { at_least_knots10 } => assert!(at_least_knots10 > limits.max_knots10 && apart > Some(20)),
                Verdict::Possible { at_least_knots10 } => assert!(at_least_knots10 <= limits.max_knots10),
                Verdict::Unknown => unreachable!("two places on the globe and some time"),
            }
            assert_eq!(verdict(earlier, place, 0, &limits), Verdict::Unknown);
        }
        before = Some(place);
    }
}

/// What must hold of one position or velocity report read by `adsb-decoder`.
fn adsb_message(message: adsb_decoder::Message, me_first: u8) -> Option<adsb_decoder::cpr::Coded> {
    use adsb_decoder::{Airspeed, Altitude, Component, Difference, Message, Motion, VerticalRate};
    match message {
        Message::AirbornePosition(p) => {
            assert!(matches!(p.type_code, 9..=18 | 20..=22) && p.type_code == me_first >> 3 && p.surveillance <= 3);
            assert!(p.coded.lat < 1 << 17 && p.coded.lon < 1 << 17);
            match p.altitude {
                Altitude::Feet(feet) => assert!(p.type_code < 20 && (-1_000..=50_175).contains(&feet) && (feet + 1_000) % 25 == 0),
                Altitude::Coded100 { bits } => assert!(p.type_code < 20 && bits != 0 && bits < 1 << 12 && bits & 0x010 == 0),
                Altitude::NotAvailable => assert!(p.type_code < 20),
                Altitude::HeightMetres(metres) => assert!(p.type_code >= 20 && metres < 1 << 12),
            }
            Some(p.coded)
        }
        Message::AirborneVelocity(v) => {
            assert!(me_first >> 3 == 19 && (1..=4).contains(&v.subtype) && v.subtype == me_first & 0x07 && v.uncertainty <= 7);
            let (step, full) = if matches!(v.subtype, 2 | 4) { (4, 4_086) } else { (1, 1_021) };
            match v.motion {
                Motion::OverGround { east, north } => {
                    assert!(v.subtype <= 2);
                    for component in [east, north] {
                        match component {
                            Component::Knots(knots) => assert!(knots.unsigned_abs() <= 1_021 * step && knots % step as i16 == 0),
                            Component::MoreThan(knots) => assert_eq!(knots.unsigned_abs(), full),
                            Component::NotAvailable => {}
                        }
                    }
                    // a speed exactly when both components are measurements, and it is their root rounded down
                    match (east, north, v.motion.ground_speed_knots()) {
                        (Component::Knots(e), Component::Knots(n), Some(speed)) => {
                            let squares = e as i64 * e as i64 + n as i64 * n as i64;
                            assert!((speed as i64).pow(2) <= squares && squares < (speed as i64 + 1).pow(2));
                        }
                        (Component::Knots(_), Component::Knots(_), None) => panic!("two components and no speed"),
                        (_, _, speed) => assert_eq!(speed, None),
                    }
                }
                Motion::ThroughAir { heading, airspeed, .. } => {
                    assert!(v.subtype >= 3 && heading.is_none_or(|h| h < 1 << 10) && v.motion.ground_speed_knots().is_none());
                    match airspeed {
                        Airspeed::Knots(knots) => assert!(knots <= 1_021 * step && knots % step == 0),
                        Airspeed::MoreThan(knots) => assert_eq!(knots, full),
                        Airspeed::NotAvailable => {}
                    }
                }
            }
            match v.vertical_rate {
                VerticalRate::FeetPerMinute(rate) => assert!(rate.abs() <= 32_576 && rate % 64 == 0),
                VerticalRate::MoreThan(rate) => assert_eq!(rate.abs(), 32_608),
                VerticalRate::NotAvailable => {}
            }
            match v.height_difference {
                Difference::Feet(feet) => assert!(feet.abs() <= 3_125 && feet % 25 == 0),
                Difference::MoreThan(feet) => assert_eq!(feet.abs(), 3_137),
                Difference::NotAvailable => {}
            }
            None
        }
        Message::Other { type_code } => {
            assert!(type_code == me_first >> 3 && !matches!(type_code, 9..=18 | 20..=22));
            assert!(type_code != 19 || !(1..=4).contains(&(me_first & 0x07)));
            None
        }
    }
}

/// What the keeper in [`adsb_frame`] is held to: a pair within three frames' time, nobody forgotten.
const ADSB_KEEP: adsb_decoder::places::Setup = adsb_decoder::places::Setup { pair_within_ms: 3_000, forget_after_ms: u64::MAX };
/// And the tracker: 700 knots, 100 m, a second on the clock, nobody forgotten.
const ADSB_AIRCRAFT: adsb_decoder::track::Setup =
    adsb_decoder::track::Setup { limits: adsb_decoder::track::Limits { max_knots10: 7_000, place_error_m: 100 }, time_slack_ms: 1_000, forget_after_ms: u64::MAX, together_ms: 60_000 };

/// **Frames aircraft broadcast on 1090 MHz** (`adsb-decoder`): the input is frames of 14
/// bytes, one after another.
///
/// - A frame is read or refused, and never anything else. It is read only at 14 bytes,
///   in downlink format 17 or 18, with a parity that holds.
/// - A fuzzer cannot guess a parity of 24 bits, so each frame is also read with the
///   parity that is right for it put in. Read that way, one bit changed is refused.
/// - Every field of a position or a velocity report is inside its range, and "no
///   information" and a full field are never a measurement. Any other message is named
///   and not read.
/// - An even and an odd position report give a place on the globe or none. The later of
///   the two, read beside that place, gives that place again.
/// - Two places in a row go to the track check, as for ships.
/// - The keeper of several senders pairs **each position report with the same sender's
///   last of the other format and with no other sender's**, when that is no older than
///   the set time, and gives what the two give: a place, or none. A frame that is no
///   position report is not taken. A place goes to the tracker under the sender's key,
///   and a sender's first place, and no other, is its first.
pub fn adsb_frame(data: &[u8]) {
    use adsb_decoder::cpr::{self, Coded};
    use adsb_decoder::track::{metres_at_least, verdict, Limits, Place, Verdict};
    use adsb_decoder::{parity, read, remainder, FrameError, Sender, FRAME_BYTES};
    use adsb_decoder::places::{self, Keeper, Placed};
    use adsb_decoder::track::{Step, Tracker};
    let (mut even, mut odd): (Option<Coded>, Option<Coded>) = (None, None);
    let mut before: Option<Place> = None;
    // The keeper of every sender's last two reports, with a frame a second and a pair
    // within three, beside an account of its own: each sender's last even and last odd
    // report with its time, and whether it has had a place.
    let mut keeper = Keeper::<64>::new(ADSB_KEEP).expect("a table with places");
    let mut tracker = Tracker::<64>::new(ADSB_AIRCRAFT).expect("a table with places");
    /// A sender's key, its last even and last odd report with their times, and whether it has had a place.
    type Known = (u32, [Option<(Coded, u64)>; 2], bool);
    let mut known: [Option<Known>; 64] = [None; 64];
    // A keeper with two places that forgets after two seconds, beside the first: what it
    // forgets can cost a sender a place, and never gives one the first does not give.
    let mut small = Keeper::<2>::new(adsb_decoder::places::Setup { forget_after_ms: 2_000, ..ADSB_KEEP }).expect("a table with places");
    let mut counted = [0u64; 3];
    for (n, chunk) in data.chunks(FRAME_BYTES).take(64).enumerate() {
        let as_received = read(chunk);
        let Ok(mut frame) = <[u8; FRAME_BYTES]>::try_from(chunk) else {
            assert_eq!(as_received, Err(FrameError::Length { bytes: chunk.len() }));
            continue;
        };
        let (format, control) = (frame[0] >> 3, frame[0] & 0x07);
        let broadcast = matches!(format, 17 | 18);
        match as_received {
            Ok(_) => assert!(broadcast && remainder(&frame) == 0 && (format == 17 || control == 0)),
            Err(FrameError::Parity) => assert!(broadcast && remainder(&frame) != 0),
            Err(FrameError::NotRead { downlink_format, control: stated }) => {
                assert!(downlink_format == format && stated == control);
                assert!(!broadcast || (format == 18 && control != 0 && remainder(&frame) == 0));
            }
            Err(FrameError::Length { .. }) => panic!("14 bytes refused for their length"),
        }
        // the same frame with the parity that is right for it
        let right = parity(&frame[..11]);
        frame[11..].copy_from_slice(&right.to_be_bytes()[1..]);
        assert!(right < 1 << 24 && remainder(&frame) == 0);
        let squitter = match read(&frame) {
            Ok(squitter) => squitter,
            Err(refusal) => {
                assert_eq!(refusal, FrameError::NotRead { downlink_format: format, control });
                assert!(!broadcast || (format == 18 && control != 0));
                continue;
            }
        };
        assert_eq!(squitter.address, (frame[1] as u32) << 16 | (frame[2] as u32) << 8 | frame[3] as u32);
        assert_eq!(squitter.sender, if format == 17 { Sender::Transponder { capability: control } } else { Sender::Other });
        // one bit changed, which bit depending on the frame: refused
        let bit = (n * 37 + frame[5] as usize) % 112;
        let mut changed = frame;
        changed[bit / 8] ^= 0x80 >> (bit % 8);
        assert!(read(&changed).is_err(), "a changed bit went unnoticed");

        let at_ms = n as u64 * 1_000;
        let Some(coded) = adsb_message(squitter.message, frame[4]) else {
            assert_eq!(keeper.frame(&squitter, at_ms), None, "a frame that is no position report was taken");
            continue;
        };
        // the sender: its address, and apart from it the same address from what is no transponder
        let key = squitter.address | ((format == 18) as u32) << 24;
        assert_eq!(places::key(&squitter), key);
        let mine = known.iter_mut().find(|k| k.is_none_or(|k| k.0 == key)).expect("no more senders than frames");
        let (_, last, placed_before) = mine.get_or_insert((key, [None; 2], false));
        last[coded.odd as usize] = Some((coded, at_ms));
        // this report with the same sender's last of the other format, if that is no older than the time
        let want = match last[!coded.odd as usize] {
            Some((other, then)) if at_ms - then <= ADSB_KEEP.pair_within_ms => {
                let (e, o) = if coded.odd { (other, coded) } else { (coded, other) };
                cpr::global(e, o, coded.odd).map_or(Placed::NoPair, Placed::Place)
            }
            _ => Placed::Waiting,
        };
        assert_eq!(keeper.frame(&squitter, at_ms), Some(want), "a position report was not paired with the same sender's last of the other format");
        counted[match want {
            Placed::Place(_) => 0,
            Placed::Waiting => 1,
            Placed::NoPair => 2,
        }] += 1;
        match small.frame(&squitter, at_ms).expect("a position report was not taken") {
            Placed::Waiting => {}
            got => assert_eq!(got, want, "a keeper that forgets gave what one that forgets nothing does not"),
        }
        assert!(small.senders() <= 2);
        if let Placed::Place(place) = want {
            assert!(place.is_on_globe());
            let handed = places::sighting(&squitter, place, at_ms);
            assert_eq!((handed.key, handed.place, handed.at_ms), (key, place, at_ms));
            let step = tracker.report(&handed).expect("a place on the globe, in order, was refused");
            assert_eq!(step == Step::First, !*placed_before, "a sender's first place, and no other, is its first");
            *placed_before = true;
        }
        assert_eq!(keeper.senders(), known.iter().flatten().count(), "not one place in the keeper for every sender heard");
        if coded.odd {
            odd = Some(coded);
        } else {
            even = Some(coded);
        }
        // one report alone beside a place: a place on the globe or none
        if let Some(near) = before {
            assert!(cpr::local(coded, near).is_none_or(|place| place.is_on_globe()));
        }
        let (Some(e), Some(o)) = (even, odd) else { continue };
        // the wrong way round is no pair
        assert_eq!(cpr::global(o, e, coded.odd), None);
        let Some(place) = cpr::global(e, o, coded.odd) else { continue };
        assert!(place.is_on_globe());
        // the later report beside the place the pair gave is that place again
        let again = cpr::local(coded, place).expect("a report beside its own place");
        let around = (again.lon as i64 - place.lon as i64).rem_euclid(3_600_000_000);
        assert!((again.lat as i64 - place.lat as i64).abs() <= 1 && around.min(3_600_000_000 - around) <= 1, "{again:?} beside {place:?}");
        if let Some(earlier) = before {
            let apart = metres_at_least(earlier, place);
            assert!(apart.is_some() && apart == metres_at_least(place, earlier));
            let limits = Limits { max_knots10: 7_000, place_error_m: 100 };
            match verdict(earlier, place, (n as u64) * 500, &limits) {
                Verdict::ImplausibleTrack { at_least_knots10 } => assert!(at_least_knots10 > limits.max_knots10 && apart > Some(200)),
                Verdict::Possible { at_least_knots10 } => assert!(at_least_knots10 <= limits.max_knots10),
                Verdict::Unknown => unreachable!("two places on the globe and some time"),
            }
            assert_eq!(verdict(earlier, place, 0, &limits), Verdict::Unknown);
        }
        before = Some(place);
    }
    // the keeper's books say what every position report gave, and that nobody was wiped
    let books = keeper.stats();
    assert_eq!((books.places, books.waiting, books.no_pair), (counted[0], counted[1], counted[2]), "the books do not say what the position reports gave");
    assert_eq!((books.reports, books.out_of_order, books.forgotten, books.evicted), (counted.iter().sum(), 0, 0, 0));
    assert_eq!(small.stats().reports, books.reports);
}

/// The most bursts [`burst_list`] reads from one input: more than the sorter examines,
/// so that its limit is met.
pub const LIST_BURSTS: usize = 272;

/// The two set-ups [`burst_list`] sorts under: trains on one frequency first, and by
/// timing alone.
pub fn sorter_configs() -> [burst_sorter::Config; 2] {
    let trains_first = burst_sorter::Config::default();
    [trains_first, burst_sorter::Config { same_freq_hz: 0, ..trains_first }]
}

/// How [`burst_list`] reads bytes as a list of bursts, in order of time. Returns how
/// many of `out` were written.
///
/// The first byte is the set-up. Bits 0 and 1 say what a burst's frequency byte `n`
/// stands for: channel `n` of the ExpressLRS 2.4 GHz plan (taken modulo its channels),
/// 868 MHz and `n` steps of 100 kHz, 2 400 MHz and `n` steps of 50 kHz, or `n` steps of
/// 40 MHz from zero (several bands). Bit 2 puts the first burst two seconds before the
/// end of the time counter. Bit 3 makes the unit of time 16 µs, not 2 µs.
///
/// Then three bytes a burst: the time since the burst before it, 16 bits with the low
/// byte first, in that unit; and the frequency byte. A time that would pass the end of
/// the counter stays at its end.
pub fn bursts_of(data: &[u8], out: &mut [burst_sorter::Burst; LIST_BURSTS]) -> usize {
    let Some((setup, rest)) = data.split_first() else { return 0 };
    let unit = if setup & 0x08 != 0 { 16 } else { 2 };
    let mut t_us = if setup & 0x04 != 0 { u64::MAX - 2_000_000 } else { 0 };
    let plan = elrs_detector::DOMAINS.iter().find(|d| d.name == "ISM2G4");
    let mut n = 0;
    for (burst, slot) in rest.as_chunks::<3>().0.iter().zip(out.iter_mut()) {
        t_us = t_us.saturating_add(u16::from_le_bytes([burst[0], burst[1]]) as u64 * unit);
        let step = burst[2] as u64;
        let freq_hz = match (setup & 0x03, plan) {
            (0, Some(plan)) => plan.channel_hz(burst[2] % plan.channels),
            (1, _) => 868_000_000 + step * 100_000,
            (2, _) => 2_400_000_000 + step * 50_000,
            _ => step * 40_000_000,
        };
        *slot = burst_sorter::Burst { t_us, freq_hz };
        n += 1;
    }
    n
}

/// Sort `bursts` under `cfg` and check what must hold of the answer whatever the list.
fn sorted_and_checked(bursts: &[burst_sorter::Burst], cfg: &burst_sorter::Config) -> burst_sorter::Sorted {
    use burst_sorter::{MAX_BURSTS, MAX_GROUPS};
    let sorted = burst_sorter::sort(bursts, cfg);
    let examined = bursts.len().min(MAX_BURSTS);
    assert_eq!(sorted.examined(), examined);
    assert!(sorted.groups().len() <= MAX_GROUPS);
    // every burst examined is in one group or in none, and none beyond them is in any
    let mut held = [0usize; MAX_GROUPS];
    let (mut low, mut high) = ([u64::MAX; MAX_GROUPS], [0u64; MAX_GROUPS]);
    for (i, b) in bursts.iter().enumerate() {
        if let Some(g) = sorted.group_of(i) {
            assert!(i < examined && (g as usize) < sorted.groups().len());
            held[g as usize] += 1;
            low[g as usize] = low[g as usize].min(b.freq_hz);
            high[g as usize] = high[g as usize].max(b.freq_hz);
        }
    }
    assert_eq!(sorted.group_of(bursts.len()), None);
    assert_eq!(held.iter().sum::<usize>() + sorted.unassigned(), examined);
    // a group is as large and as full as the set-up asks, and says where its bursts are
    let mut out = [burst_sorter::Burst { t_us: 0, freq_hz: 0 }; MAX_BURSTS];
    for (g, group) in sorted.groups().iter().enumerate() {
        assert_eq!(group.bursts as usize, held[g]);
        assert!(group.bursts >= cfg.min_bursts && (cfg.min_fill_pct..=100).contains(&group.fill_pct));
        assert_eq!((group.low_hz, group.high_hz), (low[g], high[g]));
        assert!(group.interval_us > 0);
        // its bursts are handed over whole and in the order of the list
        let n = sorted.copy_group(bursts, g as u8, &mut out);
        assert_eq!(n, held[g]);
        let mut members = bursts.iter().enumerate().filter(|(i, _)| sorted.group_of(*i) == Some(g as u8)).map(|(_, b)| *b);
        assert!(out[..n].iter().all(|b| members.next() == Some(*b)));
        assert_eq!(sorted.copy_group(bursts, g as u8, &mut out[..n / 2]), n / 2);
    }
    assert_eq!(sorted.copy_group(bursts, sorted.groups().len() as u8, &mut out), 0);
    sorted
}

/// **A list of bursts** (`burst-sorter`, `hop-detector`, `elrs-detector`): the input is
/// read as times and frequencies ([`bursts_of`]), and sorted under two set-ups
/// ([`sorter_configs`]).
///
/// - No list makes the sorter or a detector fault: not one at the end of the time
///   counter, not one longer than the sorter examines, not one with every burst at the
///   same moment.
/// - Every burst examined is in one group or in none; a group holds the bursts it
///   counts, at least as many and in slots at least as full as the set-up asks, and
///   states the lowest and highest frequency among them.
/// - The same list sorts the same way twice, and the same way when every burst is half
///   a second later or 3 MHz higher: nothing depends on where the list stands, only on
///   how its bursts lie to each other.
/// - A group whose bursts are all on one frequency is no hopper, to either detector.
/// - What a detector says of a group is within what the group holds: no more bursts
///   used than it has, no fewer channels than the rule asks, a band inside the group's.
pub fn burst_list(data: &[u8]) {
    use burst_sorter::{Burst, MAX_BURSTS};
    use hop_detector::Classification;
    let mut list = [Burst { t_us: 0, freq_hz: 0 }; LIST_BURSTS];
    let n = bursts_of(data, &mut list);
    let bursts = &list[..n];
    let (elrs_cfg, hop_cfg) = (elrs_detector::Config::default(), hop_detector::Config::default());

    for cfg in sorter_configs() {
        let sorted = sorted_and_checked(bursts, &cfg);
        let again = burst_sorter::sort(bursts, &cfg);
        assert_eq!(sorted.groups(), again.groups());
        assert!((0..n).all(|i| sorted.group_of(i) == again.group_of(i)));

        // later, and higher: the same groups of the same bursts
        const LATER_US: u64 = 500_000;
        const HIGHER_HZ: u64 = 3_000_000;
        if bursts.last().is_some_and(|b| b.t_us < u64::MAX - LATER_US) {
            let mut moved = list;
            for b in moved[..n].iter_mut() {
                *b = Burst { t_us: b.t_us + LATER_US, freq_hz: b.freq_hz + HIGHER_HZ };
            }
            let there = burst_sorter::sort(&moved[..n], &cfg);
            assert!((0..n).all(|i| sorted.group_of(i) == there.group_of(i)));
            assert_eq!(sorted.groups().len(), there.groups().len());
            for (a, b) in sorted.groups().iter().zip(there.groups()) {
                assert_eq!((a.bursts, a.interval_us, a.fill_pct, a.low_hz + HIGHER_HZ, a.high_hz + HIGHER_HZ), (b.bursts, b.interval_us, b.fill_pct, b.low_hz, b.high_hz));
            }
        }

        // each group before the two detectors
        let mut out = [Burst { t_us: 0, freq_hz: 0 }; MAX_BURSTS];
        let mut recognised = 0;
        for (g, group) in sorted.groups().iter().enumerate() {
            let held = sorted.copy_group(bursts, g as u8, &mut out);
            let found = hop_detector::classify(&out[..held], &elrs_cfg, &hop_cfg);
            recognised += found.is_some() as usize;
            match found {
                None => {}
                Some(_) if group.high_hz - group.low_hz <= hop_cfg.freq_tol_hz as u64 => panic!("a group on one frequency is no hopper"),
                Some(Classification::UnknownHopper(h)) => {
                    assert!(h.bursts_used as usize <= held && held >= hop_cfg.min_bursts);
                    assert!(h.distinct_channels >= hop_cfg.min_channels && h.channel_changes + 1 >= h.distinct_channels);
                    assert!(group.low_hz <= h.low_hz && h.low_hz <= h.high_hz && h.high_hz <= group.high_hz);
                    assert!(h.interval_us > 0 && h.interval_fit_pct <= 100);
                }
                Some(Classification::ExpressLrs(d)) => {
                    assert!(d.bursts_used as usize <= held && d.bursts_used as usize >= elrs_cfg.min_bursts);
                    assert!(d.distinct_channels >= 3 && d.distinct_channels <= d.domain.channels);
                    assert!(d.interval_us > 0 && d.interval_unit_pct <= 100 && d.cadence_pct <= 100);
                }
            }
        }
        let mut told = 0;
        let counted = burst_sorter::classify_all(bursts, &cfg, &elrs_cfg, &hop_cfg, |group, _| {
            assert!(sorted.groups().contains(group));
            told += 1;
        });
        assert_eq!((counted, told), (recognised, recognised));
    }

    // and the list as it stands, unsorted, before each detector: an answer or none
    let whole = &bursts[..n.min(MAX_BURSTS)];
    if let Some(h) = hop_detector::detect_hopper(whole, &hop_cfg) {
        assert!(h.bursts_used as usize <= whole.len() && h.distinct_channels >= hop_cfg.min_channels && h.low_hz <= h.high_hz);
    }
    if let Some(d) = elrs_detector::detect(whole, &elrs_cfg) {
        assert!(d.bursts_used as usize <= whole.len() && d.distinct_channels >= 3);
    }
}

/// Bins in each spectrum of the [`spectra`] check.
pub const SPECTRA_BINS: usize = 64;
/// Frames one input may describe. What is written after them is not read.
pub const SPECTRA_FRAMES: u32 = 3_000;
/// Time from one frame to the next, microseconds, where nothing is odd about it.
pub const SPECTRA_FRAME_US: u32 = 250;
/// The level of a bin with nothing on it, tenths of a decibel, before its noise.
pub const SPECTRA_QUIET_DB10: i16 = -900;
/// Bursts a window of the pipeline under the check holds.
pub const SPECTRA_WINDOW_BURSTS: usize = 128;
/// The calibrated range of the floor, where the set-up asks for one.
pub const SPECTRA_FLOOR_RANGE_DB10: (i16, i16) = (-930, -870);

/// The pipeline [`spectra`] runs, from an input's first byte.
///
/// Bit 0 chooses the band: clear, 64 bins of 1 MHz from 2 400.4 MHz, each one channel of
/// the ExpressLRS 2.4 GHz plan; set, 64 bins of 105 kHz from 863.065 MHz, where every
/// fifth bin from the third is a channel of the 868 MHz plan. Bit 1 gives the floor a
/// calibrated range, so that reception events can come. Windows are 100 ms, for the
/// bursts and for what stays on air alike.
pub fn spectra_config(setup: u8) -> spectrum_ingest::Config {
    let (first_bin_hz, bin_hz) = if setup & 0x01 == 0 { (2_400_400_000, 1_000_000) } else { (863_065_000, 105_000) };
    let spectrum = burst_extract::Config::new(first_bin_hz, bin_hz, SPECTRA_FRAME_US);
    let mut cfg = spectrum_ingest::Config::new(spectrum, SENSOR, UNCERTAINTY_US);
    cfg.window_us = 100_000;
    if let Some(steady) = cfg.steady.as_mut() {
        steady.window_frames = 400;
        if setup & 0x01 != 0 {
            // eight bins are 840 kHz: narrower spans than the default's megahertz count
            (steady.min_width_hz, steady.merge_hz) = (300_000, 105_000);
        }
    }
    if setup & 0x02 != 0 {
        cfg.floor_range_db10 = Some(SPECTRA_FLOOR_RANGE_DB10);
        cfg.degraded_after_us = 150_000;
    }
    cfg
}

/// How [`spectra`] reads bytes as frames of spectra. Calls `each` with the time and the
/// levels of every frame, in the order written, and returns how many there were.
///
/// The first byte is the set-up ([`spectra_config`] reads bits 0 and 1; bit 2 puts the
/// first frame two seconds before the end of the time counter; bit 3 raises every level
/// by 5 dB after the first 1 000 frames, as a floor that moves). Then a list of steps:
///
/// - a byte under 0x40: that many frames and one more go by;
/// - a byte from 0x40 to 0x7F: eight times that many (8 to 512);
/// - a byte from 0x80, with two more: one of four emitters is set. Bits 4 and 5 say
///   which. The second byte gives its first bin (low six bits) and its level over the
///   quiet level (15, 20, 30 or 6 dB, the last under every threshold). The third gives
///   its width (low three bits, 1 to 8 bins) and for how many frames it stays on (1 to
///   31, or 32 for "until it is set again"). Bits 2 and 3 say how many frames go by
///   after it (0, 2, 8 or 16), and bits 0 and 1 what is odd about the time of the next
///   frame: nothing, the same time as the frame before, 300 ms later, or 2.5 ms earlier.
///
/// Every bin has noise of ±1.5 dB that depends on the frame's number and the bin's and
/// on nothing else. A time past the end of the counter stays at its end.
pub fn frames_of(data: &[u8], each: &mut dyn FnMut(u64, &[i16; SPECTRA_BINS])) -> u32 {
    #[derive(Clone, Copy)]
    struct Emitter {
        first: usize,
        width: usize,
        level: i16,
        left: u16,
    }
    let Some((&setup, steps)) = data.split_first() else { return 0 };
    let mut t_us = if setup & 0x04 != 0 { u64::MAX - 2_000_000 } else { 10_000_000 };
    let mut emitters = [Emitter { first: 0, width: 0, level: 0, left: 0 }; 4];
    let (mut frames, mut odd, mut i) = (0u32, 0u8, 0usize);
    while i < steps.len() && frames < SPECTRA_FRAMES {
        let b = steps[i];
        i += 1;
        let go_by = match b {
            0..=0x3F => b as u32 + 1,
            0x40..=0x7F => ((b & 0x3F) as u32 + 1) * 8,
            _ => {
                let (Some(&p), Some(&q)) = (steps.get(i), steps.get(i + 1)) else { break };
                i += 2;
                odd = b & 0x03;
                emitters[(b >> 4 & 0x03) as usize] = Emitter {
                    first: (p & 0x3F) as usize,
                    width: (q & 0x07) as usize + 1,
                    level: [150, 200, 300, 60][(p >> 6) as usize],
                    left: if q >> 3 == 31 { u16::MAX } else { (q >> 3) as u16 + 1 },
                };
                [0, 2, 8, 16][(b >> 2 & 0x03) as usize]
            }
        };
        for _ in 0..go_by.min(SPECTRA_FRAMES - frames) {
            if frames > 0 {
                t_us = match core::mem::take(&mut odd) {
                    1 => t_us,
                    2 => t_us.saturating_add(300_000),
                    3 => t_us.saturating_sub(2_500),
                    _ => t_us.saturating_add(SPECTRA_FRAME_US as u64),
                };
            }
            let raised = if setup & 0x08 != 0 && frames >= 1_000 { 50 } else { 0 };
            let mut bins = [0i16; SPECTRA_BINS];
            for (bin, level) in bins.iter_mut().enumerate() {
                let mut h = frames.wrapping_mul(0x9E37_79B1) ^ (bin as u32).wrapping_mul(0x85EB_CA6B);
                h ^= h >> 15;
                h = h.wrapping_mul(0x2C1B_3C6D);
                h ^= h >> 12;
                *level = SPECTRA_QUIET_DB10 + raised + (h % 31) as i16 - 15;
            }
            for e in emitters.iter_mut().filter(|e| e.left > 0) {
                for level in bins.iter_mut().skip(e.first).take(e.width) {
                    *level += e.level;
                }
                if e.left != u16::MAX {
                    e.left -= 1;
                }
            }
            each(t_us, &bins);
            frames += 1;
        }
    }
    frames
}

/// What one run of the pipeline came to, with times and levels taken back to where
/// they would be had the input not been moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpectraRun {
    pub frames: u32,
    pub windows: u32,
    pub bursts: u64,
    /// Firings on a group of bursts: as ExpressLRS, as a hopper of unknown protocol.
    pub links: u32,
    pub hoppers: u32,
    pub spans: u32,
    pub steady: u32,
    pub periodic: u32,
    pub degraded: u32,
    pub restored: u32,
    /// Every field of every event, folded together in order.
    pub digest: u64,
}

/// Run the pipeline of `data`'s set-up on its frames, each `later_us` later and
/// `higher_db10` higher than written, and check what must hold of every event.
pub fn spectra_under(data: &[u8], later_us: u64, higher_db10: i16) -> SpectraRun {
    use spectrum_ingest::{Event, Ingest, Reception, WindowRef};
    let setup = data.first().copied().unwrap_or(0);
    let mut cfg = spectra_config(setup);
    if let Some((low, high)) = cfg.floor_range_db10.as_mut() {
        (*low, *high) = (*low + higher_db10, *high + higher_db10);
    }
    let steady = cfg.steady.expect("the check runs the steady detector");
    let (bin_hz, first_hz) = (cfg.spectrum.bin_hz as u64, cfg.spectrum.first_bin_hz);
    let band = (first_hz - bin_hz / 2, first_hz + (SPECTRA_BINS as u64 - 1) * bin_hz + bin_hz / 2);
    let mut ingest = Ingest::<SPECTRA_BINS, SPECTRA_WINDOW_BURSTS>::new(cfg).expect("a set-up of the check's own was refused");

    let mut run = SpectraRun { frames: 0, windows: 0, bursts: 0, links: 0, hoppers: 0, spans: 0, steady: 0, periodic: 0, degraded: 0, restored: 0, digest: 0xCBF2_9CE4_8422_2325 };
    let fold = |digest: &mut u64, values: &[u64]| {
        for v in values {
            *digest = (*digest ^ v).wrapping_mul(0x0000_0100_0000_01B3);
        }
    };
    // what was fed: its lowest and highest level, whether a time went back, and the
    // counts the reports must add up to
    let (mut lowest, mut highest) = (i16::MAX, i16::MIN);
    let (mut in_order, mut even, mut last_t) = (true, true, None::<u64>);
    let mut reported_frames = 0u64;
    // since the last window's report
    let (mut detections, mut spans, mut steadies, mut periodics, mut grouped) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut open: Option<WindowRef> = None;
    let mut last_report: Option<WindowRef> = None;
    let mut last_span: Option<(u64, u64, u32)> = None;
    let mut is_degraded = false;

    let mut on_event = |e: Event, lowest: i16, highest: i16, (in_order, even): (bool, bool), run: &mut SpectraRun| {
        let back = |t: u64| t.wrapping_sub(later_us);
        match e {
            Event::Detection(d) => {
                // every firing of a window names the same window, and the report that follows names it too
                assert!(open.is_none_or(|w| w == d.window), "two windows' firings with no report between them");
                open = Some(d.window);
                detections += 1;
                grouped += d.group.bursts as u32;
                let ev = d.evidence;
                let em = ev.emitter.expect("a firing names its rule");
                assert!(ev.stage == Stage::Detection && !ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                assert!(ev.drone_position.is_none() && ev.aircraft_id.is_none() && !ev.integrity_verified);
                assert_eq!((ev.provenance.sensor_id, ev.provenance.time_uncertainty_us), (SENSOR, UNCERTAINTY_US + SPECTRA_FRAME_US));
                assert!(d.group.bursts as usize >= cfg.sorter.min_bursts as usize && d.group.bursts as usize <= SPECTRA_WINDOW_BURSTS);
                assert!(band.0 <= d.group.low_hz && d.group.low_hz <= d.group.high_hz && d.group.high_hz <= band.1, "a group outside the band the spectra cover");
                assert!(d.group.fill_pct <= 100 && d.group.interval_us > 0);
                match ev.source {
                    Source::ElrsSignature => {
                        run.links += 1;
                        assert!(em.confidence_pct <= elrs_detector::MAX_CONFIDENCE && em.interval_us > 0 && !em.domain.is_empty());
                    }
                    Source::UnknownHopper => {
                        run.hoppers += 1;
                        assert!(em.confidence_pct <= hop_detector::MAX_CONFIDENCE && em.interval_us > 0 && em.domain.is_empty());
                        assert!(d.group.low_hz <= em.band_low_hz && em.band_low_hz < em.band_high_hz && em.band_high_hz <= d.group.high_hz, "a hopper outside its group");
                    }
                    other => panic!("a group of bursts fired as {other:?}"),
                }
                if even {
                    // the time is that of the group's first burst, which may have begun
                    // before the window did and ended in it: by no more than a burst may last
                    let end = d.window.start_us.saturating_add(d.window.length_us as u64);
                    let reach = cfg.spectrum.max_duration_us as u64 + (cfg.spectrum.max_gap_frames as u64 + 1) * SPECTRA_FRAME_US as u64;
                    assert!(d.window.start_us <= ev.provenance.rx_time_us.saturating_add(reach) && ev.provenance.rx_time_us <= end, "a firing timed outside its window");
                }
                fold(&mut run.digest, &[1, d.window.seq as u64, back(d.window.start_us), d.window.length_us as u64, d.group.bursts as u64, d.group.interval_us as u64, d.group.fill_pct as u64, d.group.low_hz, d.group.high_hz]);
                fold(&mut run.digest, &[ev.source as u64, em.confidence_pct as u64, em.band_low_hz, em.band_high_hz, em.interval_us as u64, em.hop_interval as u64, em.rate_candidates as u64, back(ev.provenance.rx_time_us)]);
            }
            Event::Span(s) => {
                spans += 1;
                run.spans += 1;
                let half = (s.width_hz / 2) as u64;
                assert!(s.width_hz as u64 >= bin_hz && s.width_hz as u64 <= SPECTRA_BINS as u64 * bin_hz, "a span narrower than a bin or wider than the band");
                assert!(band.0 <= s.centre_hz - half && s.centre_hz + half <= band.1, "a span outside the band");
                assert!(s.windows >= 1 && s.duty_pct.is_none_or(|d| d <= 100) && s.period_us.is_none_or(|p| p > 0));
                assert!(s.duty_pct.is_some() || (s.starts == 0 && s.period_us.is_none()), "starts counted where the time on air is not known");
                last_span = Some((s.window_start_us, s.centre_hz, s.width_hz));
                fold(&mut run.digest, &[2, back(s.window_start_us), s.centre_hz, s.width_hz as u64, s.level_db10 as u64, s.duty_pct.map_or(u64::MAX, u64::from), s.clipped as u64, s.windows as u64, s.starts as u64, s.period_us.map_or(u64::MAX, u64::from)]);
            }
            Event::Steady(f) => {
                steadies += 1;
                run.steady += 1;
                let (d, ev) = (f.found, f.evidence);
                assert_eq!(last_span.take(), Some((d.window_start_us, d.centre_hz, d.width_hz)), "a rule on a span that was not reported just before");
                assert!(d.steady_windows >= steady.min_windows && d.duty_pct >= steady.min_duty_pct && d.duty_pct <= 100 && d.width_hz <= steady.max_width_hz);
                assert!(!in_order || d.first_seen_us <= d.window_start_us, "first seen after it fired");
                assert!(ev.source == Source::SteadyEmitter && ev.stage == Stage::Detection);
                assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                assert!(ev.emitter.expect("a firing names its rule").confidence_pct <= steady_detector::MAX_CONFIDENCE);
                assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us), (SENSOR, d.window_start_us));
                fold(&mut run.digest, &[3, back(d.window_start_us), back(d.first_seen_us), d.centre_hz, d.width_hz as u64, d.level_db10 as u64, d.duty_pct as u64, d.steady_windows as u64, d.confidence.pct() as u64]);
            }
            Event::Periodic(f) => {
                periodics += 1;
                run.periodic += 1;
                let (d, ev) = (f.found, f.evidence);
                assert_eq!(last_span.take(), Some((d.window_start_us, d.centre_hz, d.width_hz)), "a rule on a span that was not reported just before");
                assert!(d.periodic_windows >= steady.min_windows && d.width_hz <= steady.max_width_hz);
                assert!(d.duty_pct >= steady.periodic_min_duty_pct && d.duty_pct < steady.min_duty_pct);
                assert!(d.starts >= steady.min_starts && d.period_us > 0 && (!in_order || d.first_seen_us <= d.window_start_us));
                assert!(ev.source == Source::PeriodicEmitter && ev.stage == Stage::Detection);
                assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity() && !ev.contains_personal_data());
                assert!(ev.emitter.expect("a firing names its rule").confidence_pct <= steady_detector::PERIODIC_MAX_CONFIDENCE);
                assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us), (SENSOR, d.window_start_us));
                fold(&mut run.digest, &[4, back(d.window_start_us), back(d.first_seen_us), d.centre_hz, d.width_hz as u64, d.level_db10 as u64, d.duty_pct as u64, d.period_us as u64, d.starts as u64, d.periodic_windows as u64, d.confidence_pct() as u64]);
            }
            Event::Window(w) => {
                assert!(open.take().is_none_or(|named| named == w.window), "a report for another window than its firings named");
                assert_eq!(w.window.seq, run.windows, "windows are numbered in order from 0");
                if let (Some(before), true) = (last_report, in_order) {
                    let ended = before.start_us.saturating_add(before.length_us as u64);
                    assert!(w.window.start_us.saturating_add(SPECTRA_FRAME_US as u64) >= ended, "a window that begins before the one before it ended");
                }
                last_report = Some(w.window);
                run.windows += 1;
                run.bursts += w.bursts as u64;
                reported_frames += w.frames as u64;
                // the counts of a report are the events sent since the report before
                assert_eq!((w.detections as u32, w.occupied_spans as u32, w.steady as u32, w.periodic as u32), (detections, spans, steadies, periodics));
                assert!(w.frames >= 1 && w.bursts as usize <= SPECTRA_WINDOW_BURSTS && w.groups as usize <= burst_sorter::MAX_GROUPS);
                assert!(w.detections <= w.groups && w.unassigned <= w.bursts && w.set_aside <= w.bursts && grouped <= (w.bursts - w.unassigned) as u32);
                assert!(steadies + periodics <= spans, "more firings on spans than spans");
                assert!(lowest <= w.mean_level_db10 && w.mean_level_db10 <= highest, "a mean level outside what was fed");
                assert!(lowest <= w.floor_db10 && w.floor_db10 <= highest, "a floor outside what was fed");
                (detections, spans, steadies, periodics, grouped) = (0, 0, 0, 0, 0);
                last_span = None;
                fold(&mut run.digest, &[5, w.window.seq as u64, back(w.window.start_us), w.window.length_us as u64, w.frames as u64, (w.mean_level_db10 - higher_db10) as u64, (w.floor_db10 - higher_db10) as u64]);
                fold(&mut run.digest, &[w.bursts as u64, w.groups as u64, w.unassigned as u64, w.detections as u64, w.too_short as u64, w.carriers as u64, w.lost as u64, w.set_aside as u64, w.occupied_spans as u64, w.steady as u64, w.periodic as u64]);
            }
            Event::ReceptionDegraded(r) | Event::ReceptionRestored(r) => {
                let now_degraded = matches!(e, Event::ReceptionDegraded(_));
                let (low, high) = cfg.floor_range_db10.expect("a reception event with no calibrated range");
                assert_ne!(now_degraded, is_degraded, "degraded twice, or restored with nothing degraded");
                is_degraded = now_degraded;
                let Reception { low_hz, high_hz, floor_db10, since_us, at_us } = r;
                assert_eq!((low_hz, high_hz), band);
                assert_eq!(floor_db10 < low || floor_db10 > high, now_degraded, "the floor a reception event states is on the wrong side of the range");
                // it is established by the window just reported
                let w = last_report.expect("a reception event before any window");
                assert!(open.is_none(), "a reception event between a window's firings and its report");
                assert!(!in_order || (w.start_us <= at_us && since_us <= at_us), "a reception event from before its window, or one that began after it was established");
                if now_degraded {
                    run.degraded += 1;
                    assert!(!in_order || at_us - since_us >= cfg.degraded_after_us as u64, "degraded before the time it must last");
                } else {
                    run.restored += 1;
                }
                fold(&mut run.digest, &[6 + now_degraded as u64, (floor_db10 - higher_db10) as u64, back(since_us), back(at_us)]);
            }
        }
    };

    run.frames = frames_of(data, &mut |t_us, bins| {
        let t_us = t_us.saturating_add(later_us);
        let mut moved = *bins;
        for level in moved.iter_mut() {
            *level += higher_db10;
            (lowest, highest) = (lowest.min(*level), highest.max(*level));
        }
        in_order &= last_t.is_none_or(|last| t_us >= last);
        even &= last_t.is_none_or(|last| t_us.checked_sub(last) == Some(SPECTRA_FRAME_US as u64));
        last_t = Some(t_us);
        let pushed = ingest.push_frame(t_us, &moved, |e| on_event(e, lowest, highest, (in_order, even), &mut run));
        assert_eq!(pushed, Ok(()), "a frame of the right length was refused");
    });
    ingest.finish(|e| on_event(e, lowest, highest, (in_order, even), &mut run));
    // a frame of another length is refused and changes nothing
    assert!(ingest.push_frame(last_t.unwrap_or(0), &[0; SPECTRA_BINS - 1], |_| panic!("an event from a refused frame")).is_err());
    ingest.finish(|_| panic!("an event after the end, with no frame since"));

    assert_eq!(reported_frames, run.frames as u64, "the windows' frames do not add up to the frames fed");
    assert!((detections, spans, steadies, periodics) == (0, 0, 0, 0) && open.is_none(), "events after the last report");
    assert_eq!(run.windows == 0, run.frames == 0);
    assert!(run.restored <= run.degraded && run.degraded <= run.restored + 1);
    run
}

/// The whole path from spectra to events (`spectrum-ingest`, with `burst-extract`,
/// `burst-sorter`, the two detectors of hoppers and `steady-detector` inside it), on
/// whatever levels a band holds at whatever times a front end states. [`frames_of`]
/// says how bytes are read as frames, [`spectra_config`] how the pipeline is set up.
///
/// - Every frame of the right length is taken, whatever its time: the same as the one
///   before, far later, or earlier. Nothing stops.
/// - The reports' frames add up to the frames fed, windows are numbered from 0, and a
///   report's counts are the events sent since the report before, all naming its window.
/// - A firing on a group of bursts is as ExpressLRS or as a hopper of unknown protocol,
///   a Detection that is never an identity and never an alert alone, under its rule's
///   most, of a group inside the band the spectra cover; a hopper lies inside its group.
/// - A span lies inside the band; a rule for what stays on air fires only on the span
///   reported just before it, inside that rule's thresholds.
/// - Mean level and floor lie between the lowest and highest level fed.
/// - Reception events come only with a calibrated range, in turn, after the report of
///   the window that establishes them, with a floor on the side of the range they say.
/// - While no time goes back: a window does not begin before the one before it ended,
///   and nothing is first seen after it fired. While every frame is one frame period
///   after the last: a firing is timed inside its window, or before it by no more than
///   a burst may last (its first burst may have begun in the window before).
/// - The same frames give the same events twice; one second later they give the same
///   events one second later; 40 dB higher, with the calibrated range moved as far,
///   they give the same events with every absolute level 40 dB higher.
pub fn spectra(data: &[u8]) {
    let run = spectra_under(data, 0, 0);
    assert_eq!(run, spectra_under(data, 0, 0), "the same frames, other events");
    assert_eq!(run, spectra_under(data, 0, 400), "40 dB higher, other events");
    if data.first().is_some_and(|setup| setup & 0x04 == 0) {
        assert_eq!(run, spectra_under(data, 1_000_000, 0), "a second later, other events");
    }
}

/// The most steps a [`correlate()`] run takes.
pub const CORRELATE_STEPS: usize = 300;
/// Activities the correlator of a [`correlate()`] run can follow at once.
pub const CORRELATE_SLOTS: usize = 8;
/// Where a run's time begins, unless its set-up puts it at the end of the counter.
pub const CORRELATE_T0_US: u64 = 100_000_000;
/// How far a time may be from the truth, by a step's code. No larger than
/// [`CORRELATE_T0_US`], so that no time less its bound is cut off at zero.
pub const CORRELATE_BOUNDS_US: [u64; 8] = [0, 500, 2_000, 20_000, 100_000, 1_000_000, 3_000_000, 5_000_000];

/// The two set-ups a [`correlate()`] run uses: the correlator's own, and one that
/// decides sooner, so that a short input reaches every hypothesis.
pub fn correlate_configs() -> [rf_correlate::Config; 2] {
    let quick = rf_correlate::Config {
        emitter_gap_us: 1_500_000,
        broadcast_gap_us: 3_000_000,
        min_firings: 2,
        min_broadcasts: 1,
        min_overlap_us: 400_000,
        no_broadcast_after_us: 2_000_000,
        interval_tol_us: 50,
        onset_guard_us: 500_000,
        onset_tol_us: 1_000_000,
    };
    [rf_correlate::Config::default(), quick]
}

/// What one run of the correlator came to, with times taken back to where they would
/// be had the input not been moved, and receivers to the numbers the input gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelateRun {
    pub steps: u32,
    /// Hypotheses formed, by candidate in the order the crate declares them.
    pub formed: [u32; 6],
    /// Activities followed when the input ended, and inputs that found no slot.
    pub live: u32,
    pub dropped: u32,
    /// Every field of every hypothesis, folded together in order.
    pub digest: u64,
}

fn stir(digest: &mut u64, values: &[u64]) {
    for v in values {
        *digest = (*digest ^ v).wrapping_mul(0x0000_0100_0000_01B3).rotate_left(29) ^ 0x9E37_79B9_7F4A_7C15;
    }
}

/// Pairs already seen: `put` is false for one that was. Past its room it remembers no
/// more and calls every pair new.
struct Pairs<const K: usize> {
    keys: [[u32; 4]; K],
    n: usize,
}

impl<const K: usize> Pairs<K> {
    fn put(&mut self, key: [u32; 4]) -> bool {
        if self.keys[..self.n].contains(&key) {
            return false;
        }
        if self.n < K {
            self.keys[self.n] = key;
            self.n += 1;
        }
        true
    }
}

const CORRELATE_ELRS: [&elrs_detector::Domain; 2] = [&elrs_detector::DOMAINS[9], &elrs_detector::DOMAINS[2]];
const CORRELATE_INTERVALS_US: [u32; 4] = [4_000, 4_020, 2_000, 6_667];
const CORRELATE_PERIODS_US: [u32; 4] = [2_500, 2_530, 40_000, 2_500];

/// Run the correlator of `data`'s set-up on its steps, every time `later_us` later and
/// receivers 1 and 2 under each other's numbers if `renamed`, checking every
/// hypothesis as it is formed. What it returns is the same whatever the two are.
///
/// `data[0]` is the set-up: bit 0 chooses the set-up of [`correlate_configs`]; bit 1
/// begins a minute before the end of the time counter and turns the two widest bounds
/// into half the counter and all of it. Three bytes a step follow, at most
/// [`CORRELATE_STEPS`]:
///
/// - byte 3 is how much later than the step before, in units of 20 ms;
/// - byte 1, bits 0 to 2, is what is told: a firing of the ExpressLRS rule (0) or of
///   the rule for a hopper of unknown protocol (1), the firing before it once more (2),
///   a frame of a location broadcast (3), the rule for a steady emitter (4) or for a
///   periodic one (5) on a span, nothing but the time (6), or nothing, with the time
///   set back by byte 2 in units of 10 ms (7). Bits 3 and 4 are the receiver; bits 5 to
///   7 the bound of its times, from [`CORRELATE_BOUNDS_US`];
/// - byte 2 says which: for a firing, one of four packet intervals, one of two bands
///   and one of four window lengths; for a frame, the transmitter's handle, which of
///   the two broadcasts, and with bit 3 a source that is no broadcast; for a span, one
///   of four places in the band, how long before now it was first seen, the run of its
///   receiver's clock, since when that receiver's reports are whole, and for a periodic
///   one its period.
pub fn correlate_under(data: &[u8], later_us: u64, renamed: bool) -> CorrelateRun {
    use rf_correlate::{Candidate, Correlator, Hypothesis, Placed, SteadyPlaced, Support};
    use spectrum_ingest::{Detection, Group, PeriodicDetection, SteadyDetection, WindowRef};

    let setup = data.first().copied().unwrap_or(0);
    let cfg = correlate_configs()[(setup & 1) as usize];
    let extreme = setup & 2 != 0;
    let t0 = if extreme { u64::MAX - 60_000_000 } else { CORRELATE_T0_US.saturating_add(later_us) };
    let name = |r: u8| if renamed { [0, 2, 1, 3][r as usize & 3] } else { r };
    let Some(mut c) = Correlator::<CORRELATE_SLOTS>::new(cfg) else { unreachable!("eight slots") };

    let mut run = CorrelateRun { steps: 0, formed: [0; 6], live: 0, dropped: 0, digest: 0 };
    let mut continuing = Pairs::<512> { keys: [[0; 4]; 512], n: 0 };
    let mut pairs = Pairs::<512> { keys: [[0; 4]; 512], n: 0 };

    // how long two supports were surely on air together, by the times and bounds they state
    let sure = |a: &Support, b: &Support| {
        let last = core::cmp::min(a.last_seen_us.saturating_sub(a.last_bound_us), b.last_seen_us.saturating_sub(b.last_bound_us));
        last.saturating_sub(core::cmp::max(a.first_seen_us.saturating_add(a.first_bound_us), b.first_seen_us.saturating_add(b.first_bound_us)))
    };
    let mut check = |h: Hypothesis| {
        assert!(!h.may_open_alert() && !h.establishes_identity(), "{h:?}");
        assert_eq!(h.method, rf_evidence::RuleRef { name: rf_correlate::METHOD_NAME, version: rf_correlate::METHOD_VERSION });
        assert!(h.confidence_pct <= h.candidate.max_confidence() && h.candidate.max_confidence() <= rf_correlate::MAX_CONTINUING, "{h:?}");
        assert!(!h.alternatives.is_empty() && h.alternatives == h.candidate.alternatives(), "{h:?}");
        let e = h.emitter;
        // it rests on firings of a rule for hoppers, in enough windows, and on what its kind names
        assert!(matches!(e.source, Source::ElrsSignature | Source::UnknownHopper) && e.rule.is_some() && e.handle.is_none(), "{h:?}");
        assert!(e.sightings >= cfg.min_firings && e.first_window <= e.last_window && h.receivers >= 1 && h.concurrent >= 1, "{h:?}");
        let kind = match h.candidate {
            Candidate::ContinuingEmitter => 0,
            Candidate::BroadcastWithControlLink => 1,
            Candidate::ControlLinkWithoutBroadcast => 2,
            Candidate::ControlLinkWithSteadyEmitter => 3,
            Candidate::ControlLinkWithPeriodicEmitter => 4,
            Candidate::EmitterAtTwoReceivers => 5,
        };
        assert_eq!([h.broadcast.is_some(), h.steady.is_some(), h.periodic.is_some(), h.elsewhere.is_some()], [kind == 1, kind == 3, kind == 4, kind == 5], "{h:?}");
        if (1..=4).contains(&kind) {
            assert_eq!(e.source, Source::ElrsSignature, "only that rule is a control link: {h:?}");
        }
        let other = h.broadcast.or(h.steady).or(h.periodic).or(h.elsewhere);
        if let Some(o) = other {
            assert!(sure(&e, &o) >= cfg.min_overlap_us, "not surely on air together for long enough: {h:?}");
        }
        match (kind, other) {
            (0, _) => assert!(continuing.put([e.receiver as u32, e.first_window, 0, 0]), "said twice of one activity: {h:?}"),
            (1, Some(b)) => {
                assert!(matches!(b.source, Source::RemoteId | Source::DjiDroneId) && b.handle.is_some() && b.rule.is_none() && b.sightings >= cfg.min_broadcasts, "{h:?}")
            }
            (2, _) => assert!(e.last_seen_us.saturating_sub(e.last_bound_us).saturating_sub(e.first_seen_us.saturating_add(e.first_bound_us)) >= cfg.no_broadcast_after_us, "{h:?}"),
            (3, Some(s)) => assert!(s.source == Source::SteadyEmitter && s.rule.is_some() && s.handle.is_none(), "{h:?}"),
            (4, Some(p)) => assert!(p.source == Source::PeriodicEmitter && p.rule.is_some() && p.handle.is_none(), "{h:?}"),
            (5, Some(o)) => {
                assert!(o.receiver != e.receiver && o.source == e.source && o.rule == e.rule && o.sightings >= cfg.min_firings, "{h:?}");
                assert!(e.source == Source::ElrsSignature || h.confidence_pct <= rf_correlate::MAX_AT_TWO_RECEIVERS / 2, "{h:?}");
                // an activity is known by its receiver and the window it began in, which
                // no two of a run share; a pair is proposed once, from whichever side
                let (mine, theirs) = ([e.receiver as u32, e.first_window], [o.receiver as u32, o.first_window]);
                let (low, high) = if mine <= theirs { (mine, theirs) } else { (theirs, mine) };
                assert!(pairs.put([low[0], low[1], high[0], high[1]]), "one pair proposed twice: {h:?}");
            }
            _ => unreachable!("{h:?}"),
        }
        run.formed[kind] += 1;
        stir(&mut run.digest, &[kind as u64, h.confidence_pct as u64, h.concurrent as u64, h.receivers as u64, h.at_us.wrapping_sub(later_us)]);
        for s in [Some(e), other].into_iter().flatten() {
            stir(
                &mut run.digest,
                &[
                    s.source as u64,
                    s.rule.map_or(0, |r| r.version as u64 + r.name.len() as u64 * 65_536),
                    s.handle.map_or(u64::MAX, |x| x as u64),
                    name(s.receiver) as u64,
                    s.first_seen_us.wrapping_sub(later_us),
                    s.last_seen_us.wrapping_sub(later_us),
                    s.first_bound_us,
                    s.last_bound_us,
                    s.sightings as u64,
                    s.first_window as u64,
                    s.last_window as u64,
                ],
            );
        }
    };

    // The firings of a rule for hoppers that were followed after the step before, known
    // by their receiver and first window. A transmitter's frames and a span have no
    // such name: either can stop and begin again under the same one within a step.
    let known = |s: &Support| matches!(s.source, Source::ElrsSignature | Source::UnknownHopper).then_some([s.receiver as u32, s.first_window]);
    let mut followed: [Option<([u32; 2], Support)>; CORRELATE_SLOTS] = [None; CORRELATE_SLOTS];

    let mut now = t0;
    let mut again: Option<(Detection, Placed)> = None;
    for (n, step) in data.get(1..).unwrap_or(&[]).as_chunks::<3>().0.iter().take(CORRELATE_STEPS).enumerate() {
        let (what, which) = (step[0], step[1]);
        now = now.saturating_add(step[2] as u64 * 20_000);
        let receiver = name((what >> 3) & 3);
        let bound_us = match (extreme, what >> 5) {
            (true, 6) => u64::MAX / 2,
            (true, 7) => u64::MAX,
            (_, code) => CORRELATE_BOUNDS_US[code as usize],
        };
        let provenance = Provenance { sensor_id: SENSOR, rx_time_us: now, time_uncertainty_us: UNCERTAINTY_US };
        match what & 7 {
            rule @ (0 | 1) => {
                let interval_us = CORRELATE_INTERVALS_US[(which & 3) as usize];
                let evidence = if rule == 0 {
                    let found = elrs_detector::Detection {
                        domain: CORRELATE_ELRS[((which >> 2) & 1) as usize],
                        domain_ambiguous: false,
                        interval_us,
                        hop_interval: 4,
                        rate_candidates: 1,
                        bursts_used: 100,
                        distinct_channels: 13,
                        interval_unit_pct: 100,
                        cadence_pct: 100,
                        confidence: elrs_detector::Confidence::Medium,
                    };
                    rf_evidence::from_elrs_detection(&found, provenance)
                } else {
                    let low_hz = if which & 4 == 0 { 2_402_000_000 } else { 863_000_000 };
                    let found = hop_detector::Hopper {
                        low_hz,
                        high_hz: low_hz + 7_000_000,
                        distinct_channels: 20,
                        channel_changes: 50,
                        bursts_used: 60,
                        interval_us,
                        interval_fit_pct: 100,
                        spacing_hz: None,
                        confidence: hop_detector::Confidence::Medium,
                    };
                    rf_evidence::from_hopper(&found, provenance)
                };
                let length_us = [400_000, 100_000, 1_000_000, 0][((which >> 3) & 3) as usize];
                // every firing of a run has a window number of its own, the step's
                let window = WindowRef { seq: n as u32, start_us: now, length_us };
                let group = Group { bursts: 100, interval_us, fill_pct: 100, low_hz: 0, high_hz: 0 };
                let told = (Detection { window, group, evidence }, Placed { receiver, at_us: now, bound_us });
                c.detection_placed(&told.0, told.1, &mut check);
                again = Some(told);
            }
            2 => {
                // a second firing with the same settings in the same window, at the same time
                if let Some((d, placed)) = again {
                    c.detection_placed(&d, placed, &mut check);
                }
            }
            3 => {
                let source = if which & 8 != 0 {
                    Source::SteadyEmitter
                } else if which & 4 != 0 {
                    Source::DjiDroneId
                } else {
                    Source::RemoteId
                };
                c.broadcast_placed(source, (which & 3) as u16, Placed { receiver, at_us: now, bound_us }, &mut check);
            }
            rule @ (4 | 5) => {
                let centre_hz = 2_410_000_000 + (which & 3) as u64 * 20_000_000;
                let first_seen_us = core::cmp::max(t0, now.saturating_sub(((which >> 2) & 3) as u64 * 1_000_000));
                let whole_since_us = match (which >> 5) & 3 {
                    0 => None,
                    1 => Some(t0),
                    2 => Some(core::cmp::max(t0, now.saturating_sub(2_000_000))),
                    _ => Some(now),
                };
                let placed = SteadyPlaced { receiver, clock_run: ((which >> 4) & 1) as u32, first_seen_us, first_bound_us: bound_us, at_us: now, bound_us, whole_since_us };
                let (level_db10, width_hz) = (200, 6_000_000);
                if rule == 4 {
                    let confidence = steady_detector::Confidence::Low;
                    let found = steady_detector::Steady { window_start_us: now, first_seen_us, centre_hz, width_hz, level_db10, duty_pct: 100, steady_windows: 3, confidence, plan: None };
                    let s = SteadyDetection { found, evidence: rf_evidence::from_steady(&found, provenance) };
                    // receiver 0 is the node itself, whose spans come in as they stand
                    match receiver {
                        0 => c.steady(&s, &mut check),
                        _ => c.steady_placed(&s, placed, &mut check),
                    }
                } else {
                    let (period_us, confidence) = (CORRELATE_PERIODS_US[(which >> 6) as usize], steady_detector::Confidence::Low);
                    let found = steady_detector::Periodic {
                        window_start_us: now,
                        first_seen_us,
                        centre_hz,
                        width_hz,
                        level_db10,
                        duty_pct: 60,
                        period_us,
                        starts: 100,
                        periodic_windows: 3,
                        confidence,
                        plan: None,
                    };
                    let p = PeriodicDetection { found, evidence: rf_evidence::from_periodic(&found, provenance) };
                    match receiver {
                        0 => c.periodic(&p, &mut check),
                        _ => c.periodic_placed(&p, placed, &mut check),
                    }
                }
            }
            6 => c.tick(now, &mut check),
            _ => now = core::cmp::max(t0, now.saturating_sub(which as u64 * 10_000)),
        }
        run.steps += 1;
        assert!(c.live() <= CORRELATE_SLOTS && c.activities().count() == c.live());
        // what is followed is only added to
        let mut next = [None; CORRELATE_SLOTS];
        for (slot, s) in next.iter_mut().zip(c.activities()) {
            let Some(key) = known(&s) else { continue };
            if let Some((_, was)) = followed.iter().flatten().find(|(k, _)| *k == key) {
                assert!(
                    (s.first_seen_us, s.first_bound_us, s.first_window) == (was.first_seen_us, was.first_bound_us, was.first_window) && s.last_seen_us >= was.last_seen_us && s.sightings >= was.sightings,
                    "{was:?} became {s:?}"
                );
            }
            *slot = Some((key, s));
        }
        followed = next;
    }
    run.live = c.live() as u32;
    run.dropped = c.dropped();
    stir(&mut run.digest, &[run.live as u64, run.dropped as u64]);
    run
}

/// Fuzz target `correlate`: the stage that forms hypotheses, on any order of firings,
/// broadcast frames and spans from four receivers, at any times with any bounds.
///
/// What must hold, whatever the input:
///
/// - Nothing stops it: not a time at the end of the counter, not a bound as wide as the
///   counter, not a time that goes back, not a table that is full.
/// - Every hypothesis is `Inferred`: it may open no alert and establishes no identity,
///   its confidence is no higher than its kind's most, it names its method and at least
///   one alternative, and it rests on firings of a rule for hoppers in at least
///   [`rf_correlate::Config::min_firings`] windows, and on exactly what its kind names.
/// - Only a firing of the ExpressLRS rule is taken for a control link.
/// - Whatever a hypothesis pairs was, by the times and bounds it states itself, surely
///   on air together for [`rf_correlate::Config::min_overlap_us`]; "no broadcast" is said
///   only of a link surely on air for the time set.
/// - That one emitter stayed on air is said once of an activity, and that two
///   receivers heard one transmitter once of a pair, between two receivers.
/// - What is followed is only added to: while the firings of a rule for hoppers are
///   followed, their first sighting stays what it was, their last never goes back, and
///   their count never falls.
/// - The same steps give the same hypotheses twice; with receivers 1 and 2 under each
///   other's numbers they give the same hypotheses under those numbers; and, unless the
///   run is at the end of the counter, a thousand seconds later they give the same
///   hypotheses a thousand seconds later.
pub fn correlate(data: &[u8]) {
    let run = correlate_under(data, 0, false);
    assert_eq!(run, correlate_under(data, 0, false), "the same steps, other hypotheses");
    assert_eq!(run, correlate_under(data, 0, true), "two receivers renamed, other hypotheses");
    if data.first().is_some_and(|setup| setup & 2 == 0) {
        assert_eq!(run, correlate_under(data, 1_000_000_007, false), "a thousand seconds later, other hypotheses");
    }
}

/// Samples in a frame of an [`iq_samples()`] run, and bursts its windows hold.
pub const IQ_BINS: usize = 16;
pub const IQ_WINDOW_BURSTS: usize = 64;
/// Where a recording is stated to begin, unless its set-up puts it at the end of the
/// time counter.
pub const IQ_START_US: u64 = 10_000_000;
/// The sample rates a set-up chooses from.
pub const IQ_RATES_HZ: [u32; 4] = [8_000_000, 2_000_000, 1_000_000, 250_000];

/// How the recording of an [`iq_samples()`] run is to be read, from its set-up byte:
/// bits 0 and 1 are the format (unsigned bytes, signed bytes, 16-bit integers, 32-bit
/// floating point); bit 2 overlaps frames by half; bit 3 leaves the window out; bit 4
/// states that the recording began 300 µs before the end of the time counter; bits 5
/// and 6 choose one of [`IQ_RATES_HZ`]. A window of the pipeline is 64 frames and one of
/// its steady detector 16, and a span may be one bin wide: a recording of four
/// thousand bytes is then long enough for a tone to be measured and ruled on.
pub fn iq_settings(setup: u8) -> capture_replay::Settings {
    use capture_replay::{Capture, Format, Settings, Window};
    let format = [Format::U8, Format::I8, Format::I16Le, Format::F32Le][(setup & 3) as usize];
    let start_us = if setup & 0x10 != 0 { u64::MAX - 300 } else { IQ_START_US };
    let capture = Capture { format, centre_hz: 2_440_000_000, sample_rate_hz: IQ_RATES_HZ[((setup >> 5) & 3) as usize], start_us };
    let (hop, window) = (if setup & 4 != 0 { IQ_BINS / 2 } else { IQ_BINS }, if setup & 8 != 0 { Window::Rectangular } else { Window::Hann });
    let Ok(mut settings) = Settings::framed::<IQ_BINS>(capture, SENSOR, hop, window) else { unreachable!("a set-up of the check's own was refused") };
    settings.pipeline.window_us = 64 * settings.pipeline.spectrum.frame_us;
    if let Some(steady) = settings.pipeline.steady.as_mut() {
        (steady.window_frames, steady.min_width_hz) = (16, settings.pipeline.spectrum.bin_hz);
    }
    settings
}

/// What one replay of a recording came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IqRun {
    pub report: capture_replay::Report,
    pub events: u32,
    /// Every field of every event as it prints, folded together in order.
    pub digest: u64,
}

struct Folded(u64);

impl core::fmt::Write for Folded {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
        Ok(())
    }
}

/// Replay `data[1..]` as the recording `data[0]` describes, handed over in pieces of
/// `piece` bytes (all at once if 0, and never more than 64 pieces of a changing length
/// if `piece` is 1: their lengths are then taken from the recording's own bytes).
pub fn iq_replay(data: &[u8], piece: usize) -> IqRun {
    iq_run(data, piece, None)
}

/// The same recording all at once, with `correction` taken out of every sample before
/// it is transformed.
pub fn iq_replay_corrected(data: &[u8], correction: capture_replay::Correction) -> IqRun {
    iq_run(data, 0, Some(correction))
}

fn iq_run(data: &[u8], piece: usize, correction: Option<capture_replay::Correction>) -> IqRun {
    use core::fmt::Write;
    let settings = capture_replay::Settings { correction, ..iq_settings(data.first().copied().unwrap_or(0)) };
    let recording = data.get(1..).unwrap_or(&[]);
    let Ok(mut replay) = capture_replay::Replay::<IQ_BINS, IQ_WINDOW_BURSTS>::new(settings) else { unreachable!("a set-up of the check's own was refused") };
    let (mut events, mut digest) = (0u32, Folded(0xCBF2_9CE4_8422_2325));
    let mut seen = |e: spectrum_ingest::Event| {
        events += 1;
        let _ = write!(digest, "{e:?};");
    };
    match piece {
        0 => replay.push_bytes(recording, &mut seen),
        1 => {
            let mut rest = recording;
            for n in 0..64 {
                let cut = (rest.first().copied().unwrap_or(0) as usize % 23 + n % 3).min(rest.len());
                replay.push_bytes(&rest[..cut], &mut seen);
                rest = &rest[cut..];
            }
            replay.push_bytes(rest, &mut seen);
        }
        size => recording.chunks(size).for_each(|bytes| replay.push_bytes(bytes, &mut seen)),
    }
    let report = replay.finish(&mut seen);
    assert_eq!(replay.duration_us(), (report.samples as u128 * 1_000_000 / settings.capture.sample_rate_hz as u128) as u64);
    IqRun { report, events, digest: digest.0 }
}

/// The least a branch must have in it, as the mean square of a sample about the mean,
/// for [`iq_samples()`] to hold a correction to its result: with 64 counts of spread,
/// rounding a corrected sample to a whole count moves a power by under a fiftieth.
pub const IQ_ENOUGH: i128 = 4_096;

/// The longest recording, in samples, that [`iq_samples()`] corrects itself and reads
/// again: a seed is at most 4096 bytes.
pub const IQ_CORRECTED: usize = 2_048;

/// What [`iq_samples()`] holds a correction to. `whole` is the run with none.
fn iq_corrections(data: &[u8], whole: &IqRun) {
    use capture_replay::{Correction, Format, ONE_Q16};
    let settings = iq_settings(data.first().copied().unwrap_or(0));
    let recording = data.get(1..).unwrap_or(&[]);
    let (r, format) = (whole.report, settings.capture.format);
    assert_eq!(*whole, iq_replay_corrected(data, Correction::NONE), "a correction of nothing changed something");

    // the check's own reading of the samples, where they are whole numbers
    let read = |raw: &[u8]| match format {
        Format::U8 => Some([raw[0] as i16 - 128, raw[1] as i16 - 128]),
        Format::I8 => Some([raw[0] as i8 as i16, raw[1] as i8 as i16]),
        Format::I16Le => Some([i16::from_le_bytes([raw[0], raw[1]]), i16::from_le_bytes([raw[2], raw[3]])]),
        Format::F32Le => None,
    };
    let samples = || recording.chunks_exact(format.sample_bytes()).filter_map(read);
    // n, the sums of I and Q, of their squares and of their product
    let sums = |of: &mut dyn Iterator<Item = [i16; 2]>| {
        of.fold((0i128, 0i128, 0i128, 0i128, 0i128, 0i128), |t, [i, q]| {
            let (i, q) = (i as i128, q as i128);
            (t.0 + 1, t.1 + i, t.2 + q, t.3 + i * i, t.4 + q * q, t.5 + i * q)
        })
    };
    if format != Format::F32Le {
        assert_eq!(sums(&mut samples()), (r.samples as i128, r.sum_i as i128, r.sum_q as i128, r.sum_i2 as i128, r.sum_q2 as i128, r.sum_iq), "{r:?}");
    }

    let Some(c) = r.correction() else { return };
    assert!(r.samples >= 3 && Some(c.dc_milli) == r.dc_milli(), "{c:?} from {r:?}");
    assert!((ONE_Q16 / 8..=ONE_Q16 * 8).contains(&c.gain_q16) && c.leak_q16.unsigned_abs() <= 2 * ONE_Q16, "{c:?}");
    let again = iq_replay_corrected(data, c).report;
    assert_eq!((again.samples, again.trailing_bytes, again.frames, again.frames_refused, again.not_numbers, again.at_full_scale), (r.samples, r.trailing_bytes, r.frames, 0, r.not_numbers, r.at_full_scale), "{again:?}");
    assert_eq!((again.sum_i, again.sum_q, again.sum_i2, again.sum_q2, again.sum_iq), (r.sum_i, r.sum_q, r.sum_i2, r.sum_q2, r.sum_iq), "{again:?}");
    assert!(again.corrected_held <= again.samples, "{again:?}");
    if format == Format::F32Le {
        return;
    }
    // each sample worked out again, in thousandths of a count: what comes out is the
    // whole number nearest to it, or the edge of 16 bits where it lies past that
    for [i, q] in samples() {
        let one = ONE_Q16 as i128;
        let about = [i as i128 * 1_000 - c.dc_milli.0 as i128, q as i128 * 1_000 - c.dc_milli.1 as i128];
        let wanted = [about[0], (about[1] * one - c.leak_q16 as i128 * about[0]) * c.gain_q16 as i128 / (one * one)];
        let ([i_out, q_out], held) = c.apply(i, q);
        for (out, wanted) in [(i_out, wanted[0]), (q_out, wanted[1])] {
            let inside = wanted.clamp(i16::MIN as i128 * 1_000, i16::MAX as i128 * 1_000);
            assert!((out as i128 * 1_000 - inside).abs() <= 501, "{c:?} makes {out} of ({i}, {q}), where {wanted} thousandths are wanted");
            assert!(held || (inside - wanted).abs() <= 501, "{c:?} moves ({i}, {q}) out of range and does not say so");
        }
    }
    let held = samples().filter(|[i, q]| c.apply(*i, *q).1).count() as u64;
    assert_eq!(again.corrected_held, held, "{c:?}");
    // The reader's second run is a first run over the samples as the check corrects
    // them itself, written out as a 16-bit recording: the same events, every field.
    let mut written = [0u8; 1 + 4 * IQ_CORRECTED];
    if r.samples as usize <= IQ_CORRECTED {
        // (the same set-up, with the format of 16-bit samples)
        written[0] = (data[0] & !3) | 2;
        for (place, [i, q]) in written[1..].as_chunks_mut::<4>().0.iter_mut().zip(samples()) {
            let [[i0, i1], [q0, q1]] = c.apply(i, q).0.map(i16::to_le_bytes);
            *place = [i0, i1, q0, q1];
        }
        let outside = iq_replay(&written[..1 + 4 * r.samples as usize], 0);
        let inside = iq_replay_corrected(data, c);
        assert_eq!((inside.events, inside.digest), (outside.events, outside.digest), "{c:?}: the reader's corrected run is not a run over corrected samples");
    }
    let (n, si, sq, sii, sqq, siq) = sums(&mut samples().map(|[i, q]| c.apply(i, q).0));
    let (ii, qq, iq) = (n * sii - si * si, n * sqq - sq * sq, n * siq - si * sq);
    if held == 0 && ii >= IQ_ENOUGH * n * n {
        assert!((ii - qq).abs() * 20 <= ii, "{c:?} leaves I at {ii} and Q at {qq} (times {n} squared)");
        // (all three made small enough for the products to fit; they keep their ratios)
        let spare = (128 - ii.max(qq).leading_zeros()).saturating_sub(50);
        let (ii, qq, iq) = (ii >> spare, qq >> spare, iq >> spare);
        assert!(iq * iq * 100 <= ii * qq, "{c:?} leaves {iq} in common between {ii} and {qq}");
    }
}

/// Fuzz target `iq_samples`: the bytes of a recording of complex samples, in each of
/// the four formats, through `capture-replay` and `iq-spectrum` into the pipeline.
///
/// What must hold, whatever the bytes:
///
/// - Nothing stops it: not a sample at either end of its range in every place, not a
///   floating-point value that is no number or is infinite, not a recording stated to
///   begin at the end of the time counter, not a file that ends inside a sample.
/// - The report's books are right: whole samples read and bytes left over add up to the
///   bytes given; frames are what that many samples make at the frame length and hop
///   set, and none is refused; only a floating-point recording has values that are not
///   numbers, at most two a sample; no more samples are at full scale than there are;
///   the mean of each branch is inside the format's range, and the level is no higher
///   than both branches at full scale give. Nothing but zeros has no level.
/// - However the bytes are cut into pieces, the events and the report are the same.
/// - With I and Q exchanged in every sample, the books are the same the other way
///   round: as many samples, as many at full scale, each branch's sums under the other's
///   name, the same level, and the power of one branch against the other with its sign
///   turned.
/// - A correction of nothing changes no event and no figure. The correction the report
///   works out is stated only with three samples or more, takes off the means the report
///   gives, and is inside what a correction is for. A second run with it stops at
///   nothing and has the same books of what was read; each corrected sample is the whole
///   number nearest to what the check works out for it in thousandths of a count, or
///   the edge of 16 bits where that lies past it; it counts as moved out of range
///   exactly the samples the check's own account of the correction moves out. Where it
///   moves none and I has enough in it, **the two branches come out alike**: the same
///   power within a twentieth, and no more than a tenth of one in the other. And the
///   events of that second run are, field for field, those of a first run over the
///   samples as the check corrects them itself. (The check reads the samples itself
///   for this, in the three whole-number formats, and its sums are the report's.)
/// - Read as 16-bit samples by `iq-spectrum` alone: a frame's time is the stated start
///   plus the time its first sample lies into the recording, and never before the frame
///   before it; every level is between nothing and both branches at full scale in one
///   bin; a frame with enough in it has its strongest bin no higher than all of the
///   frame's energy in one bin and, with no window, no lower than that energy spread
///   evenly; a frame of nothing but zeros is flat; and a tone on the tuned frequency, a
///   quarter of the rate above it, a quarter below it and at half the rate is strongest
///   in the bin of that frequency, at whatever level the data sets.
pub fn iq_samples(data: &[u8]) {
    let settings = iq_settings(data.first().copied().unwrap_or(0));
    let recording = data.get(1..).unwrap_or(&[]);
    let whole = iq_replay(data, 0);
    assert_eq!(whole, iq_replay(data, 0), "the same recording, other events");
    for piece in [1, 3, 64] {
        assert_eq!(whole, iq_replay(data, piece), "cut another way (pieces of {piece}), other events or another report");
    }

    let (r, format, hop) = (whole.report, settings.capture.format, settings.hop as u64);
    let size = format.sample_bytes();
    assert_eq!((r.samples, r.trailing_bytes as usize), ((recording.len() / size) as u64, recording.len() % size), "{r:?}");
    let frames = if r.samples >= IQ_BINS as u64 { (r.samples - IQ_BINS as u64) / hop + 1 } else { 0 };
    assert_eq!((r.frames, r.frames_refused, r.full_scale), (frames, 0, format.full_scale()), "{r:?}");
    assert!(r.not_numbers <= 2 * r.samples && (format == capture_replay::Format::F32Le || r.not_numbers == 0), "{r:?}");
    assert!(r.at_full_scale <= r.samples && r.at_full_scale_ppm().is_none_or(|ppm| ppm <= 1_000_000), "{r:?}");
    assert_eq!(r.at_full_scale_ppm().is_some(), r.samples > 0);
    let most = (format.full_scale() as i64 + 1) * 1_000;
    assert!(r.dc_milli().is_none_or(|(i, q)| i.abs() <= most && q.abs() <= most), "{r:?}");
    // both branches at full scale are 3.0 dB over a tone at full scale; a signed byte's
    // lowest value is a little more, and the figure is good to three tenths
    assert!(r.level_dbfs10().is_none_or(|level| level <= 35), "{r:?}");
    assert_eq!(r.level_dbfs10().is_some(), r.sum_i2 + r.sum_q2 > 0, "{r:?}");
    assert_eq!(r.firings.iter().map(|n| *n as u64).sum::<u64>() + r.spans as u64 + r.windows as u64 + r.reception_degraded as u64 + r.reception_restored as u64, whole.events as u64, "{r:?}");

    // the two branches the other way round
    let Ok(mut other) = capture_replay::Replay::<IQ_BINS, IQ_WINDOW_BURSTS>::new(settings) else { unreachable!("a set-up of the check's own was refused") };
    let (samples, rest) = recording.split_at(recording.len() - recording.len() % size);
    for sample in samples.chunks_exact(size) {
        other.push_bytes(&sample[size / 2..], |_| {});
        other.push_bytes(&sample[..size / 2], |_| {});
    }
    other.push_bytes(rest, |_| {});
    let o = other.finish(|_| {});
    assert_eq!((o.samples, o.trailing_bytes, o.frames, o.not_numbers, o.at_full_scale), (r.samples, r.trailing_bytes, r.frames, r.not_numbers, r.at_full_scale), "{o:?}");
    assert_eq!((o.sum_i, o.sum_q, o.sum_i2, o.sum_q2), (r.sum_q, r.sum_i, r.sum_q2, r.sum_i2), "{o:?}");
    assert_eq!((o.level_dbfs10(), o.i_over_q_db10()), (r.level_dbfs10(), r.i_over_q_db10().map(|d| -d)), "{o:?}");
    assert_eq!((o.sum_iq, o.corrected_held, r.corrected_held), (r.sum_iq, 0, 0), "{o:?}");
    iq_corrections(data, &whole);

    // iq-spectrum alone, on the same bytes as 16-bit samples
    let cfg = iq_spectrum::Config { centre_hz: settings.capture.centre_hz, sample_rate_hz: settings.capture.sample_rate_hz, hop: settings.hop, window: settings.window, start_us: settings.capture.start_us };
    let Ok(mut spectrum) = iq_spectrum::Spectrum::<IQ_BINS>::new(cfg) else { unreachable!("a set-up of the check's own was refused") };
    // 100 log10 of 2 (16 x 32768)^2 is 1174.0; the conversion is good to a tenth or two
    const MOST_DB10: i16 = 1_176;
    let (mut count, mut last, mut held, mut filled) = (0u64, 0u64, [[0i16; 2]; 64], 0usize);
    let (rate, start_us) = (cfg.sample_rate_hz as u128, cfg.start_us);
    let (samples, _) = recording.as_chunks::<4>();
    let read = |raw: &[u8; 4]| [i16::from_le_bytes([raw[0], raw[1]]), i16::from_le_bytes([raw[2], raw[3]])];
    // 100 log10 of a number too large for the extractor's conversion
    let db10_of = |x: u64| {
        let extra = (64 - x.leading_zeros()).saturating_sub(32);
        burst_extract::power_to_db10((x >> extra) as u32) as i32 + (extra as i32 * 30_103 + 500) / 1_000
    };
    let mut frame = |t_us: u64, levels: &[i16; IQ_BINS]| {
        let into = (count as u128 * hop as u128 * 1_000_000 / rate) as u64;
        assert_eq!(t_us, start_us.saturating_add(into), "frame {count}");
        assert!(t_us >= last, "frame {count} before the one before it");
        assert!(levels.iter().all(|l| (0..=MOST_DB10).contains(l)), "frame {count}: {levels:?}");
        // The powers of all bins add up to the frame length times the energy of its
        // samples, so the strongest holds at most all of that and at least its share.
        // (Only for a frame with enough in it that rounding inside the transform is
        // far below a tenth of a decibel; a window takes energy away.)
        let first = (count * hop) as usize;
        let energy: u64 = samples[first..first + IQ_BINS].iter().map(&read).map(|[i, q]| (i as i64 * i as i64 + q as i64 * q as i64) as u64).sum();
        let strongest = levels.iter().copied().max().unwrap_or(0) as i32;
        if energy >= 1 << 20 {
            assert!(strongest <= db10_of(energy * IQ_BINS as u64) + 3, "frame {count}: {strongest} from an energy of {energy}");
            assert!(cfg.window != iq_spectrum::Window::Rectangular || strongest >= db10_of(energy) - 3, "frame {count}: {strongest} from an energy of {energy}");
        }
        (count, last) = (count + 1, t_us);
    };
    for raw in samples {
        held[filled] = read(raw);
        filled += 1;
        if filled == held.len() {
            spectrum.push(&held, &mut frame);
            filled = 0;
        }
    }
    spectrum.push(&held[..filled], &mut frame);
    let expected = if samples.len() >= IQ_BINS { (samples.len() - IQ_BINS) as u64 / hop + 1 } else { 0 };
    assert_eq!((spectrum.frames(), count), (expected, expected));
    let flat = *spectrum.transform(&[[0; 2]; IQ_BINS]);
    assert!(flat.iter().all(|l| *l == flat[0]), "nothing but zeros: {flat:?}");
    // a tone that turns by `quarters` quarter turns a sample: on the tuned frequency, a
    // quarter of the rate above it, at half the rate, and a quarter below
    let amplitude = 64 + data.get(1).copied().unwrap_or(0) as i16 * 100;
    for (quarters, bin) in [(0, IQ_BINS / 2), (1, 3 * IQ_BINS / 4), (2, 0), (3, IQ_BINS / 4)] {
        let mut tone = [[0i16; 2]; IQ_BINS];
        for (n, sample) in tone.iter_mut().enumerate() {
            *sample = [[amplitude, 0], [0, amplitude], [-amplitude, 0], [0, -amplitude]][quarters * n % 4];
        }
        let levels = *spectrum.transform(&tone);
        assert!((0..IQ_BINS).all(|i| i == bin || levels[i] < levels[bin]), "{quarters} quarter turns a sample, amplitude {amplitude}: {levels:?}");
    }
}

/// Bursts an [`emitter_area()`] run sends at most, and the room for their arrivals.
pub const AREA_BURSTS: usize = 8;
pub const AREA_ARRIVALS: usize = AREA_BURSTS * emitter_position::MAX_RECEIVERS;
/// Millimetres to one count of a coordinate, by two bits of the set-up.
pub const AREA_UNITS_MM: [i64; 4] = [1, 1_000, 10_000, 100_000];
/// How much slower than light a signal may be said to travel, by two bits of the set-up.
pub const AREA_SLOWER_PPM: [u32; 4] = [0, 300, 10_000, emitter_position::MAX_SLOWER_PPM];
/// How far off a receiver's clock may be, nanoseconds, by two bits of a burst.
pub const AREA_CLOCK_BOUNDS_NS: [u64; 4] = [0, 10, 1_000, 100_000];
/// The channels a burst is on, by two bits of a burst.
pub const AREA_CHANNELS_HZ: [u64; 4] = [2_402_000_000, 2_440_000_000, 868_100_000, 5_800_000_000];
/// When the first burst can be sent.
pub const AREA_T0_NS: u64 = 1_000_000_000;
/// Where everything is moved to, and by how much later, in the run that must give the
/// same answer from another origin.
pub const AREA_MOVED_MM: (i64, i64, i64) = (1_234_567, -7_654_321, 4_321);
pub const AREA_MOVED_NS: u64 = 1_000_000_007;

/// What one [`emitter_area()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AreaRun {
    pub stations: u32,
    pub bursts: u32,
    pub arrivals: u32,
    /// What became of the arrivals: groups given, arrivals in them, arrivals in knots
    /// that left a choice, arrivals alone.
    pub paired: (u32, u32, u32, u32),
    /// Bursts, each located from its own arrivals: an area given; none for too few
    /// receivers, for reaching the edge and for being too wide; and no place that fits.
    pub within: u32,
    pub too_few: u32,
    pub reaches_edge: u32,
    pub too_wide: u32,
    pub inconsistent: u32,
    /// Every group and every answer folded together, places as before any move.
    pub digest: u64,
}

/// Run `data` as stations, a searched area and bursts through `emitter-position`: the
/// arrivals through `pair`, and each burst's own arrivals and each group through
/// `locate`. With `moved`, every place is [`AREA_MOVED_MM`] away and every time
/// [`AREA_MOVED_NS`] later; with `turned`, the stations are handed in in the other
/// order.
///
/// The form: byte 0 is the set-up (bits 0–2 the number of stations less one, bits 3–4
/// one of [`AREA_UNITS_MM`], bits 5–6 one of [`AREA_SLOWER_PPM`], bit 7 the searched
/// area reaches twice as far north and south as east and west); byte 1 how far it
/// reaches east and west of the origin, in steps of 128 counts; byte 2 how far above and below zero
/// an emitter may be, counts; byte 3 the deepest cut (taken modulo 25); byte 4 the
/// smallest cell, the widest area given and how far apart two receivers may state one
/// burst's centre. Then six bytes a station: x and y as 16-bit counts, z as an 8-bit
/// count, and how far the antenna may be from there in quarter counts. Then eight bytes
/// a burst, at most [`AREA_BURSTS`]: where its emitter is (x, y, z as for a station),
/// when it was sent (bits 0–5, in steps of 50 µs) with one of [`AREA_CLOCK_BOUNDS_NS`]
/// for the stations of odd number (bits 6–7), which stations heard it (a bit each), and
/// a byte of flags: bits 0–1 one of [`AREA_CLOCK_BOUNDS_NS`] for the stations of even
/// number; bit 2 the signal travels as much
/// slower than light as is allowed; bit 3 every antenna is as far from its stated place
/// as it may be; bits 4–5 one of [`AREA_CHANNELS_HZ`]; bit 6 each receiver states the
/// centre 300 Hz further up than the one before; bit 7 the times are made up, 3 µs
/// apart from station to station, and come from no place.
pub fn area_under(data: &[u8], moved: bool, turned: bool) -> AreaRun {
    use emitter_position::pair::{pair, travel_at_most_ns, Arrival, Group, Rule, Station};
    use emitter_position::{locate, Limits, Outcome, Scene, Why, LIGHT_M_PER_S, MAX_DEPTH, MAX_RECEIVERS};

    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let word = |at: usize| i16::from_le_bytes([byte(at), byte(at + 1)]) as i64;
    let setup = byte(0);
    let n = (setup & 7) as usize + 1;
    let unit = AREA_UNITS_MM[((setup >> 3) & 3) as usize];
    let slower_ppm = AREA_SLOWER_PPM[((setup >> 5) & 3) as usize];
    let (dx, dy, dz, dt) = if moved { (AREA_MOVED_MM.0, AREA_MOVED_MM.1, AREA_MOVED_MM.2, AREA_MOVED_NS) } else { (0, 0, 0, 0) };
    let half = (byte(1) as i64 + 1) * 128 * unit;
    let half_north = if setup & 0x80 != 0 { 2 * half } else { half };
    let high = byte(2) as i64 * unit;
    let limits = Limits { max_depth: byte(3) % (MAX_DEPTH + 1), min_cell_mm: [0, 1, 1_000, 100_000][(byte(4) & 3) as usize], max_extent_mm: [u64::MAX, 1_000_000, 100_000, 1_000][((byte(4) >> 2) & 3) as usize] };
    let rule = Rule { slower_ppm, max_offset_hz: [0, 1_000, 50_000, u64::MAX][((byte(4) >> 4) & 3) as usize] };
    let scene = Scene { x_min_mm: dx - half, x_max_mm: dx + half, y_min_mm: dy - half_north, y_max_mm: dy + half_north, z_min_mm: dz - high, z_max_mm: dz + high, slower_ppm };

    // a station's place in the list handed in
    let slot = |i: usize| if turned { n - 1 - i } else { i };
    let mut stations = [Station { x_mm: 0, y_mm: 0, z_mm: 0, position_bound_mm: 0 }; MAX_RECEIVERS];
    for i in 0..n {
        let at = 5 + 6 * i;
        stations[slot(i)] = Station { x_mm: word(at) * unit + dx, y_mm: word(at + 2) * unit + dy, z_mm: byte(at + 4) as i8 as i64 * unit + dz, position_bound_mm: (byte(at + 5) as i64 * unit / 4) as u32 };
    }
    let stations = &stations[..n];

    /// A burst as it was sent: where from, whether its arrivals follow from that place
    /// within every stated bound, and which arrivals are its own.
    #[derive(Clone, Copy)]
    struct Sent {
        x_mm: i64,
        y_mm: i64,
        inside: bool,
        sound: bool,
        /// The widest two of its receivers state its centre apart, Hz.
        spread_hz: u64,
        members: [Option<u16>; MAX_RECEIVERS],
    }
    let mut sent = [Sent { x_mm: 0, y_mm: 0, inside: false, sound: false, spread_hz: 0, members: [None; MAX_RECEIVERS] }; AREA_BURSTS];
    let mut arrivals = [Arrival { station: 0, earliest_ns: 0, latest_ns: 0, centre_hz: 0 }; AREA_ARRIVALS];
    let (mut bursts, mut count) = (0usize, 0usize);
    let (records, _) = data.get(5 + 6 * n..).unwrap_or(&[]).as_chunks::<8>();
    for (burst, raw) in sent.iter_mut().zip(records) {
        let (x, y, z) = (i16::from_le_bytes([raw[0], raw[1]]) as i64 * unit, i16::from_le_bytes([raw[2], raw[3]]) as i64 * unit, raw[4] as i8 as i64 * unit);
        let (t0, heard, flags) = (AREA_T0_NS + (raw[5] & 63) as u64 * 50_000, raw[6], raw[7]);
        let bounds_ns = [AREA_CLOCK_BOUNDS_NS[(flags & 3) as usize], AREA_CLOCK_BOUNDS_NS[(raw[5] >> 6) as usize]];
        let (slowest, off_its_place, stated_apart, made_up) = (flags & 4 != 0, flags & 8 != 0, flags & 0x40 != 0, flags & 0x80 != 0);
        *burst = Sent { x_mm: x + dx, y_mm: y + dy, inside: x.abs() <= half && y.abs() <= half_north && z.abs() <= high, sound: !made_up, spread_hz: 0, members: [None; MAX_RECEIVERS] };
        let bound_ns = |i: usize| bounds_ns[i % 2];
        let (mut lowest, mut highest) = (u64::MAX, 0u64);
        for i in (0..n).filter(|i| heard & (1 << i) != 0) {
            let station = &stations[slot(i)];
            // where the antenna really is: at its stated place, or as far east of it as it may be
            let antenna_x = station.x_mm - dx + if off_its_place { station.position_bound_mm as i64 } else { 0 };
            let square = |p: i64, q: i64| (p.abs_diff(q) as u128).pow(2);
            let apart2 = square(antenna_x, x) + square(station.y_mm - dy, y) + square(station.z_mm - dz, z);
            let (least_mm, most_mm) = (apart2.isqrt(), apart2.isqrt() + (apart2.isqrt().pow(2) < apart2) as u128);
            // the time the signal takes, rounded down and up: millimetres over the speed, in nanoseconds
            let per = LIGHT_M_PER_S as u128 * (1_000_000 - if slowest { slower_ppm } else { 0 } as u128);
            let (soonest, latest) = if made_up { (i as u64 * 3_000, i as u64 * 3_000) } else { ((least_mm * 1_000_000_000_000 / per) as u64, (most_mm * 1_000_000_000_000).div_ceil(per) as u64) };
            let centre_hz = AREA_CHANNELS_HZ[((flags >> 4) & 3) as usize] + if stated_apart { i as u64 * 300 } else { 0 };
            (lowest, highest) = (lowest.min(centre_hz), highest.max(centre_hz));
            arrivals[count] = Arrival { station: slot(i) as u8, earliest_ns: t0 + soonest - bound_ns(i) + dt, latest_ns: t0 + latest + bound_ns(i) + dt, centre_hz };
            burst.members[slot(i)] = Some(count as u16);
            count += 1;
        }
        burst.spread_hz = highest.saturating_sub(lowest);
        bursts += 1;
    }
    let (sent, arrivals) = (&sent[..bursts], &arrivals[..count]);

    let mut run = AreaRun { stations: n as u32, bursts: bursts as u32, arrivals: count as u32, paired: (0, 0, 0, 0), within: 0, too_few: 0, reaches_edge: 0, too_wide: 0, inconsistent: 0, digest: 0xCBF2_9CE4_8422_2325 };
    let fold = |digest: &mut u64, values: &[u64]| {
        for v in values {
            *digest = (*digest ^ v).wrapping_mul(0x0000_0100_0000_01B3);
        }
    };

    // ---- which arrivals can be one burst ----
    let mut groups = [Group { members: [None; MAX_RECEIVERS] }; AREA_ARRIVALS / 2];
    let mut given = 0usize;
    let Ok(summary) = pair::<AREA_ARRIVALS>(stations, arrivals, &rule, |g| {
        assert!(given < groups.len(), "more groups than half the arrivals");
        groups[given] = g;
        given += 1;
    }) else {
        unreachable!("arrivals of the check's own were refused")
    };
    run.paired = (summary.groups, summary.grouped, summary.unclear, summary.alone);
    assert_eq!((summary.groups as usize, summary.grouped + summary.unclear + summary.alone), (given, count as u32), "{summary:?}");
    let mut in_a_group = 0u64;
    for g in &groups[..given] {
        assert!(g.stations() >= 2, "a group of one: {g:?}");
        for (s, at) in g.members.iter().enumerate().filter_map(|(s, m)| m.map(|at| (s, at as usize))) {
            assert!(at < count && arrivals[at].station as usize == s, "{g:?}");
            assert!(in_a_group & (1 << at) == 0, "arrival {at} in two groups");
            in_a_group |= 1 << at;
            // every two of a group can be one burst, by the rule as the crate states it
            for other in g.members.iter().flatten().map(|o| &arrivals[*o as usize]).filter(|o| o.station as usize != s) {
                let a = &arrivals[at];
                let travel_ns = travel_at_most_ns(&stations[s], &stations[other.station as usize], rule.slower_ppm);
                assert!(a.earliest_ns <= other.latest_ns.saturating_add(travel_ns) && other.earliest_ns <= a.latest_ns.saturating_add(travel_ns), "{a:?} and {other:?} cannot be one burst");
                assert!(a.centre_hz.abs_diff(other.centre_hz) <= rule.max_offset_hz, "{a:?} and {other:?} are further apart in frequency than allowed");
            }
        }
        // The promise: a burst whose arrivals follow from one place within every stated
        // bound, and whose centres are stated no further apart than allowed, is never split.
        for burst in sent.iter().filter(|b| b.sound && b.spread_hz <= rule.max_offset_hz) {
            let held = (0..n).filter(|s| burst.members[*s].is_some() && burst.members[*s] == g.members[*s]).count();
            assert!(held == 0 || held == burst.members.iter().flatten().count(), "a burst was split: {burst_members:?} in {g:?}", burst_members = burst.members);
        }
        // as the stations were numbered before any turning
        let mut members = [u64::MAX; MAX_RECEIVERS];
        for i in 0..n {
            members[i] = g.members[slot(i)].map_or(u64::MAX, u64::from);
        }
        fold(&mut run.digest, &members);
    }
    assert_eq!(in_a_group.count_ones(), summary.grouped);
    // The promise again, for a burst split into single arrivals, which no group shows:
    // only an arrival that is its burst's one, or whose burst promises nothing, can be alone.
    let may_be_alone: u32 = sent.iter().map(|b| (b.members.iter().flatten().count() as u32, b.sound && b.spread_hz <= rule.max_offset_hz)).map(|(heard, kept_whole)| if kept_whole && heard > 1 { 0 } else { heard }).sum();
    assert!(summary.alone <= may_be_alone, "{summary:?}: more arrivals alone than the {may_be_alone} that can be");
    fold(&mut run.digest, &[summary.groups as u64, summary.grouped as u64, summary.unclear as u64, summary.alone as u64]);

    // ---- where each burst's emitter is, and each group's ----
    let answer = |members: [Option<u16>; MAX_RECEIVERS], truth: Option<&Sent>, run: &mut AreaRun| {
        let (receivers, heard) = Group { members }.receivers(stations, arrivals);
        let receivers = &receivers[..heard];
        let (Ok(coarse), Ok(fine)) = (locate::<16>(receivers, &scene, &limits), locate::<64>(receivers, &scene, &limits)) else { unreachable!("a scene of the check's own was refused") };
        for (outcome, room) in [(coarse, 16u32), (fine, 64)] {
            assert_eq!(matches!(outcome, Outcome::NoBound(Why::TooFewReceivers)), heard < 3, "{outcome:?} from {heard} receivers");
            match outcome {
                Outcome::Within(a) => {
                    assert!(scene.x_min_mm <= a.x_min_mm && a.x_min_mm < a.x_max_mm && a.x_max_mm <= scene.x_max_mm && scene.y_min_mm <= a.y_min_mm && a.y_min_mm < a.y_max_mm && a.y_max_mm <= scene.y_max_mm, "{a:?} in {scene:?}");
                    // a cell at the first or second cut touches the edge
                    assert!((2..=limits.max_depth).contains(&a.depth) && (1..=room).contains(&a.cells), "{a:?}");
                    assert!(a.x_extent_mm() <= limits.max_extent_mm && a.y_extent_mm() <= limits.max_extent_mm, "{a:?} is wider than {limits:?}");
                    // no cell of it is at the edge: it keeps clear by a cell's side, rounded down
                    let (clear_x, clear_y) = (((2 * half) >> a.depth), ((2 * half_north) >> a.depth));
                    assert!(scene.x_min_mm + clear_x <= a.x_min_mm && a.x_max_mm <= scene.x_max_mm - clear_x && scene.y_min_mm + clear_y <= a.y_min_mm && a.y_max_mm <= scene.y_max_mm - clear_y, "{a:?} reaches the edge of {scene:?}");
                    // The promise: if every stated bound holds and the emitter is in the
                    // searched area and height range, it is in the area given.
                    assert!(truth.is_none_or(|t| !(t.sound && t.inside) || a.contains(t.x_mm, t.y_mm)), "{a:?} does not hold the emitter");
                }
                Outcome::NoBound(Why::TooWide { x_extent_mm, y_extent_mm }) => assert!(x_extent_mm.max(y_extent_mm) > limits.max_extent_mm, "{outcome:?} under {limits:?}"),
                Outcome::NoBound(_) => {}
                Outcome::Inconsistent => assert!(truth.is_none_or(|t| !(t.sound && t.inside)), "times that follow from a place in the area were called inconsistent"),
            }
        }
        // more room gives a tighter area or finds that no place fits, never another promise
        match (coarse, fine) {
            (Outcome::Within(wide), Outcome::Within(tight)) => assert!(wide.x_min_mm <= tight.x_min_mm && tight.x_max_mm <= wide.x_max_mm && wide.y_min_mm <= tight.y_min_mm && tight.y_max_mm <= wide.y_max_mm && wide.depth <= tight.depth, "{wide:?} then {tight:?}"),
            (Outcome::Within(_), other) => assert_eq!(other, Outcome::Inconsistent, "an area with room for 16 cells, and with room for 64"),
            (Outcome::Inconsistent, other) => assert_eq!(other, Outcome::Inconsistent, "no place with room for 16 cells, and with room for 64"),
            _ => {}
        }
        if truth.is_some() {
            match coarse {
                Outcome::Within(_) => run.within += 1,
                Outcome::NoBound(Why::TooFewReceivers) => run.too_few += 1,
                Outcome::NoBound(Why::ReachesEdge) => run.reaches_edge += 1,
                Outcome::NoBound(Why::TooWide { .. }) => run.too_wide += 1,
                Outcome::Inconsistent => run.inconsistent += 1,
            }
        }
        for outcome in [coarse, fine] {
            match outcome {
                Outcome::Within(a) => fold(&mut run.digest, &[1, (a.x_min_mm - dx) as u64, (a.x_max_mm - dx) as u64, (a.y_min_mm - dy) as u64, (a.y_max_mm - dy) as u64, a.depth as u64, a.cells as u64]),
                Outcome::NoBound(Why::TooFewReceivers) => fold(&mut run.digest, &[2]),
                Outcome::NoBound(Why::ReachesEdge) => fold(&mut run.digest, &[3]),
                Outcome::NoBound(Why::TooWide { x_extent_mm, y_extent_mm }) => fold(&mut run.digest, &[4, x_extent_mm, y_extent_mm]),
                Outcome::Inconsistent => fold(&mut run.digest, &[5]),
            }
        }
    };
    for burst in sent {
        answer(burst.members, Some(burst), &mut run);
    }
    for g in &groups[..given] {
        answer(g.members, None, &mut run);
    }
    run
}

/// Fuzz target `emitter_area`: stations, a searched area and bursts through
/// `emitter-position`, which says which arrivals can be one burst and in what area the
/// emitter of a burst lies.
///
/// The arrivals are worked out here from a place the check knows, with whole numbers:
/// the distance rounded down and up, the time light or the slowest signal allowed takes
/// for it, and the receiver's clock bound either side. So the conditions the crate's
/// promises rest on hold by construction, and the promises can be held to:
///
/// - Nothing stops it, whatever the places, bounds and times.
/// - `pair`: the books add up; a group has at least two arrivals, one a station, each
///   in no other group, and every two of them can be one burst by the rule as stated;
///   and **a burst whose centres are stated no further apart than allowed is never
///   split**: no group holds some of its arrivals and not all, and none of them is left
///   alone while another was handed in.
/// - `locate`: fewer than three receivers give no area and say so, and only they; an
///   area given lies in the searched area and clear of its edge, is no wider than the
///   limit, was cut at least twice and no deeper than allowed, and has no more cells than there was room for;
///   "too wide" is wider than the limit; **if the emitter is in the searched area and
///   height range, the answer is never "inconsistent", and an area given holds it**;
///   and with room for 64 cells in place of 16 the area is inside the first, or no
///   place fits, never anything else.
/// - The same stations handed in in the other order, and everything moved to another
///   origin and a later time, give the same groups and the same areas.
pub fn emitter_area(data: &[u8]) {
    let run = area_under(data, false, false);
    assert_eq!(run, area_under(data, false, false), "the same scene, another answer");
    assert_eq!(run, area_under(data, true, false), "moved to another origin and a later time, another answer");
    assert_eq!(run, area_under(data, false, true), "the stations in the other order, another answer");
}

/// Steps an [`update_store()`] run takes at most.
pub const UPDATE_STEPS: usize = 300;
/// The version counter a unit leaves the factory with in an [`update_store()`] run.
pub const UPDATE_FIRST_VERSION: u32 = 100;
/// The number of the last write its store then holds, by one bit of the set-up: an
/// ordinary one, or one three writes before the store is spent.
pub const UPDATE_FIRST_WRITES: [u32; 2] = [2, u32::MAX - 4];

/// What one [`update_store()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateRun {
    pub steps: u32,
    /// Starts: of an image not on trial, of an image on trial, of the recovery image.
    pub kept_starts: u32,
    pub trial_starts: u32,
    pub recovery_starts: u32,
    /// Images staged, kept after their trial, and given up by their own report.
    pub staged: u32,
    pub kept: u32,
    pub given_up: u32,
    /// Offers refused.
    pub refused: u32,
    /// Writes to the store that were whole, that were cut short, and that it refused
    /// for being spent.
    pub writes: u32,
    pub cut: u32,
    pub spent: u32,
    /// The floor at the end, if the store can be read.
    pub floor: Option<u32>,
    /// Every decision, state and status folded together.
    pub digest: u64,
}

/// How a write to the store ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrote {
    Whole,
    /// Cut short, and whether the store holds the new state all the same.
    Cut { holds_new: bool },
    /// The store took no write: it is spent, or holds a contradiction.
    Not,
}

/// One sensor unit as an [`update_store()`] run follows it.
struct Unit {
    copies: [[u8; sensor_update::store::COPY_LEN]; 2],
    /// What the verifier finds in each slot.
    slots: [sensor_update::Found; 2],
    /// Nothing was written to the slot since it left the factory, or what it holds was
    /// kept after a trial.
    proven: [bool; 2],
    running: sensor_update::Start,
    /// The store was given as found, not written by this code alone.
    as_found: bool,
    /// The highest floor any read of the store has shown, and the highest version
    /// counter of an image that was kept.
    highest_floor: u32,
    kept_version: u32,
    /// Starts the image on trial has had, of how many it was given.
    trial_starts: u32,
    trial_allowed: u32,
    /// The next write is cut after this many bytes.
    cut_at: Option<usize>,
    run: UpdateRun,
}

impl Unit {
    fn fold(&mut self, values: &[u64]) {
        for v in values {
            self.run.digest = (self.run.digest ^ v).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }

    fn fold_state(&mut self, s: &sensor_update::Stored) {
        self.fold(&[s.active as u64, s.floor as u64, s.unproven as u64, s.trial.map_or(u64::MAX, |t| (t.slot as u64) << 40 | (t.starts_left as u64) << 32 | t.offered as u64)]);
    }

    /// What the store holds. A copy is whole only as the one form its state has; the
    /// floor only rises; and this code's own writes leave no contradiction and never
    /// nothing.
    fn read(&mut self) -> sensor_update::store::Read {
        use sensor_update::store::{decode, encode, load, Read, COPY_LEN};
        for copy in &self.copies {
            if let Some((number, stored)) = decode(copy) {
                assert!(number != 0 && number != u32::MAX && stored.readable(), "a whole copy with the number {number} and {stored:?}");
                // a kept slot that is there, and a trial only in the other one
                assert!(stored.active < 2 && stored.trial.is_none_or(|t| t.slot == 1 - stored.active && stored.unproven), "a whole copy with {stored:?}");
                assert_eq!(encode(number, &stored), Some(*copy), "a whole copy that is not the one form of its state");
            }
            assert_eq!(decode(&copy[..COPY_LEN - 1]), None, "a copy a byte short was read");
        }
        let held = load([&self.copies[0], &self.copies[1]]);
        // Two whole copies are taken only as this code would have left them: numbers
        // that are neighbours, and the newer floor not the lower. One whole copy is
        // taken; none is nothing.
        match (decode(&self.copies[0]), decode(&self.copies[1])) {
            (Some(first), Some(second)) => {
                let (newer, older) = if first.0 > second.0 { (first, second) } else { (second, first) };
                assert_eq!(matches!(held, Read::Loaded(_)), newer.0 - older.0 == 1 && newer.1.floor >= older.1.floor, "{first:?} and {second:?} read as {held:?}");
                assert!(matches!(held, Read::Loaded(l) if (l.seq, l.stored) == newer) || held == Read::Contradiction, "{held:?}");
            }
            (None, None) => assert_eq!(held, Read::Nothing),
            _ => assert!(matches!(held, Read::Loaded(l) if !l.settled), "{held:?}"),
        }
        match held {
            Read::Loaded(l) => {
                assert_eq!(decode(&self.copies[l.copy as usize]), Some((l.seq, l.stored)), "{l:?}");
                assert_eq!(l.settled, decode(&self.copies[1 - l.copy as usize]).is_some_and(|(_, other)| other == l.stored), "{l:?}");
                assert!(l.stored.floor >= self.highest_floor, "the floor fell from {}: {l:?}", self.highest_floor);
                self.highest_floor = l.stored.floor;
            }
            Read::Contradiction | Read::Nothing => assert!(self.as_found, "this code's own writes left {held:?}"),
        }
        held
    }

    /// Store `state` after what the store holds: whole, or cut short if a cut is due.
    fn write(&mut self, state: &sensor_update::Stored) -> Wrote {
        use sensor_update::store::{decode, next, Read, Refusal, COPY_LEN};
        let before = self.read();
        // what the store takes no write of: a state it could not read back, and a floor
        // below the one it holds
        assert_eq!(next(&before, &sensor_update::Stored { active: 2, ..*state }), Err(Refusal::NotReadable));
        if let Read::Loaded(held) = before {
            if let Some(lower) = held.stored.floor.checked_sub(1) {
                assert_eq!(next(&before, &sensor_update::Stored { floor: lower, ..held.stored }), Err(Refusal::FloorWouldFall), "{held:?}");
            }
        }
        let named = match next(&before, state) {
            Ok(named) => named,
            Err(Refusal::Spent) => {
                self.run.spent += 1;
                return Wrote::Not;
            }
            Err(Refusal::Contradiction) => {
                assert_eq!(before, Read::Contradiction);
                return Wrote::Not;
            }
            Err(refusal) => panic!("a state the rules gave was refused: {refusal:?} for {state:?} after {before:?}"),
        };
        // to the copy that does not hold the newest state, with the next number; to the
        // first copy of a store that holds nothing
        assert!(named.copy < 2 && !matches!(before, Read::Loaded(l) if l.copy == named.copy) && (before != Read::Nothing || named.copy == 0), "{named:?} after {before:?}");
        let number = match before {
            Read::Loaded(l) => l.seq + 1,
            _ => 1,
        };
        assert_eq!(decode(&named.bytes), Some((number, *state)), "{named:?}");
        // What is promised of a cut write is promised over a whole copy or an erased one.
        // A copy that is neither (cut before, or found so) is erased first, as a store
        // that has to be erased before it is written would be; it was not whole, so
        // nothing is lost with it.
        let at = named.copy as usize;
        if decode(&self.copies[at]).is_none() && self.copies[at] != [0; COPY_LEN] {
            self.copies[at] = [0xFF; COPY_LEN];
            assert_eq!(self.read(), before, "erasing a copy that was not whole changed what the store holds");
        }
        let upto = self.cut_at.take().unwrap_or(COPY_LEN);
        self.copies[at][..upto].copy_from_slice(&named.bytes[..upto]);
        let after = self.read();
        let holds = |r: &Read, s: &sensor_update::Stored| matches!(r, Read::Loaded(l) if l.stored == *s);
        if upto == COPY_LEN {
            self.run.writes += 1;
            assert!(matches!(after, Read::Loaded(l) if l.stored == *state && l.copy == named.copy && l.seq == number), "a whole write is not what the store holds: {after:?}");
            return Wrote::Whole;
        }
        self.run.cut += 1;
        // The promise: after a write cut at any byte the store holds the state before the
        // write, from the copy it was in, or the state being written.
        let as_before = match (&before, &after) {
            (Read::Loaded(b), Read::Loaded(a)) => (a.stored, a.seq, a.copy) == (b.stored, b.seq, b.copy),
            (b, a) => b == a,
        };
        let as_written = matches!(after, Read::Loaded(l) if l.stored == *state && l.copy == named.copy && l.seq == number);
        assert!(as_before || as_written, "a write cut after {upto} bytes left {after:?}: neither {before:?} nor {state:?}");
        Wrote::Cut { holds_new: holds(&after, state) }
    }

    /// The unit starts: the store is read, the decision made and stored, the image run.
    /// A write cut short is power lost, and the unit starts again.
    fn start(&mut self) {
        use sensor_ingest::UpdateState;
        use sensor_update::store::Read;
        use sensor_update::{at_start, Found, Start};
        // a cut is used up by the write it cuts, so the second pass is whole
        for _ in 0..3 {
            let Read::Loaded(loaded) = self.read() else {
                // nothing that can be read: the recovery image
                self.running = Start::Recovery;
                self.run.recovery_starts += 1;
                self.fold(&[10]);
                return;
            };
            let (stored, slots) = (loaded.stored, self.slots);
            let decision = at_start(stored, slots);
            assert!(decision.stored.readable() && decision.stored.floor == stored.floor, "{decision:?} from {stored:?}");
            let runnable = |slot: u8| matches!(slots[slot as usize], Found::Verified { version_counter } if version_counter >= stored.floor);
            match decision.start {
                Start::Slot { slot, version_counter, on_trial } => {
                    // Nothing starts that the verifier refused, nothing below the floor,
                    // and nothing older than an image that was kept.
                    assert_eq!(slots.get(slot as usize), Some(&Found::Verified { version_counter }), "{decision:?} with {slots:?}");
                    assert!(version_counter >= stored.floor && version_counter >= self.kept_version, "{decision:?} under the floor {} or the kept version {}", stored.floor, self.kept_version);
                    if on_trial {
                        let Some(trial) = stored.trial else { panic!("{decision:?} on trial, and none was stored") };
                        assert!(trial.slot == slot && slot != stored.active && trial.starts_left > 0, "{decision:?} from {stored:?}");
                        assert_eq!(decision.stored, sensor_update::Stored { trial: Some(sensor_update::Trial { starts_left: trial.starts_left - 1, ..trial }), ..stored });
                        assert_eq!(decision.report.map(|r| (r.state, r.slot, r.version_counter)), Some((UpdateState::Trial, slot, version_counter)));
                    } else {
                        // a trial is over once another image starts; the image started is the kept one
                        assert!(decision.stored.trial.is_none() && decision.stored.active == slot, "{decision:?}");
                        // and is not the one whose trial ends at this start
                        assert!(stored.trial.is_none_or(|t| t.slot != slot), "the image whose trial just ended was started: {decision:?} from {stored:?}");
                        assert!(slot == stored.active || !runnable(stored.active), "the kept image could run and was passed over: {decision:?}");
                    }
                }
                Start::Recovery => {
                    // only when the kept image cannot run, and the other cannot or was offered and never kept
                    let other = 1 - stored.active;
                    assert!(!runnable(stored.active) && (!runnable(other) || !self.proven[other as usize]), "recovery with an image that could run: {stored:?} {slots:?}");
                    assert!(decision.stored.trial.is_none(), "{decision:?}");
                }
            }
            // what the store says of the other slot is what this unit knows of it, and no start changes it
            assert_eq!((stored.unproven, decision.stored.unproven), (!self.proven[1 - stored.active as usize], !self.proven[1 - decision.stored.active as usize]), "{decision:?} from {stored:?}");
            // A trial that ends without a start says why: its image is refused, is below
            // the floor, or has had its starts. With no trial there is nothing to say.
            if !matches!(decision.start, Start::Slot { on_trial: true, .. }) {
                let why = stored.trial.map(|t| match slots[t.slot as usize] {
                    Found::Refused => (UpdateState::RefusedSignature, t.slot, t.offered),
                    Found::Verified { version_counter } if version_counter < stored.floor => (UpdateState::RefusedVersion, t.slot, version_counter),
                    Found::Verified { version_counter } => {
                        assert_eq!(t.starts_left, 0, "a trial with starts left and an image that can run did not start: {decision:?}");
                        (UpdateState::ReturnedToPrevious, t.slot, version_counter)
                    }
                });
                assert_eq!(decision.report.map(|r| (r.state, r.slot, r.version_counter)), why, "{decision:?} from {stored:?} with {slots:?}");
            }
            // "To be stored before the image is started."
            let wrote = if decision.stored == stored { Wrote::Whole } else { self.write(&decision.stored) };
            self.running = match (wrote, decision.start) {
                (Wrote::Cut { .. }, _) => continue,
                // a store that takes no write cannot count a trial's starts down: no trial runs from it
                (Wrote::Not, Start::Slot { on_trial: true, .. }) => Start::Recovery,
                (_, start) => start,
            };
            match self.running {
                Start::Slot { on_trial: true, .. } => {
                    self.run.trial_starts += 1;
                    self.trial_starts += 1;
                    // An image on trial starts no more often than it was given starts.
                    assert!(self.trial_starts <= self.trial_allowed, "an image on trial was started {} times of {}", self.trial_starts, self.trial_allowed);
                }
                Start::Slot { slot, .. } => {
                    self.run.kept_starts += 1;
                    // An image is started off trial only if it left the factory in its
                    // slot or was kept: never one that was offered and not kept.
                    assert!(self.proven[slot as usize], "an image that was never kept was started off trial, from {stored:?}");
                }
                Start::Recovery => self.run.recovery_starts += 1,
            }
            let started = match self.running {
                Start::Slot { slot, version_counter, on_trial } => (slot as u64) << 40 | (on_trial as u64) << 32 | version_counter as u64,
                Start::Recovery => u64::MAX,
            };
            self.fold(&[0, started, decision.report.map_or(u64::MAX, |r| (r.state as u64) << 40 | (r.slot as u64) << 32 | r.version_counter as u64)]);
            self.fold_state(&decision.stored);
            return;
        }
        unreachable!("three starts in a row were cut short by one cut");
    }
}

fn unit_as_found(setup: u8) -> bool {
    setup & 1 != 0
}

/// Run `data` as the life of one sensor unit through `sensor-update`: the rules for
/// which image starts, and the store of two copies their state is kept in.
///
/// The form: byte 0 is the set-up. Bit 0 clear, the unit is as it left the factory:
/// slot 0 holds an image with the version counter [`UPDATE_FIRST_VERSION`], slot 1
/// nothing, and the store holds that state in both copies (bit 1 chooses one of
/// [`UPDATE_FIRST_WRITES`]). Bit 0 set, the store holds the 48 bytes that follow,
/// whatever they are, and both slots hold an image of the factory's version. The unit
/// starts. Then two bytes a step, at most [`UPDATE_STEPS`]: what happens (the first
/// byte modulo 8) and with what.
///
/// 0. The unit starts again.
/// 1. An image is offered and, if the offer is taken, the store is told that the slot
///    named holds nothing proven, the image is written there, and it is staged. The second byte gives the version counter it is offered with (bits 0–3:
///    the factory's less 3 to plus 12), how many starts it gets (bits 4–5), whether
///    what was written is something the verifier refuses (bit 6), and whether the
///    image's own counter is one below the one it was offered with (bit 7).
/// 2. The running image reports its handshake (bit 0) and its self-test (bit 1).
/// 3. The running image fails its self-test and gives its trial up; the unit then
///    starts again.
/// 4. The next write to the store is cut short after as many bytes as the second byte
///    says, modulo 25 (24 is a whole write): power is lost there, and the unit starts
///    again.
/// 5. The image in the slot the second byte names is damaged.
/// 6. The state the store holds is written once more, to settle it. A store that holds
///    nothing is written for the first time, with the state a unit leaves the factory
///    with, and the unit starts.
/// 7. Nothing.
///
/// The unit here is a careful one: it reads the store back after every write, erases a
/// copy that is neither whole nor erased before it writes there, starts its recovery
/// image from a store it cannot read, and starts no trial from a store that takes no
/// write, since the count of its starts could not be kept.
pub fn update_under(data: &[u8]) -> UpdateRun {
    use sensor_ingest::UpdateState;
    use sensor_update::store::{encode, Read, COPY_LEN};
    use sensor_update::{abandon, confirm, offer, receive, stage, Found, OfferRefusal, Start, Stored};

    let setup = data.first().copied().unwrap_or(0);
    let mut unit = Unit {
        copies: [[0; COPY_LEN]; 2],
        slots: [Found::Verified { version_counter: UPDATE_FIRST_VERSION }, Found::Refused],
        proven: [true, true],
        running: Start::Recovery,
        as_found: unit_as_found(setup),
        highest_floor: 0,
        kept_version: 0,
        trial_starts: 0,
        trial_allowed: 0,
        cut_at: None,
        run: UpdateRun { steps: 0, kept_starts: 0, trial_starts: 0, recovery_starts: 0, staged: 0, kept: 0, given_up: 0, refused: 0, writes: 0, cut: 0, spent: 0, floor: None, digest: 0xCBF2_9CE4_8422_2325 },
    };
    let mut steps = data.get(1..).unwrap_or(&[]);
    if unit.as_found {
        for (at, byte) in steps.iter().take(2 * COPY_LEN).enumerate() {
            unit.copies[at / COPY_LEN][at % COPY_LEN] = *byte;
        }
        steps = steps.get(2 * COPY_LEN..).unwrap_or(&[]);
        unit.slots[1] = unit.slots[0];
        if let Read::Loaded(found) = unit.read() {
            unit.trial_allowed = found.stored.trial.map_or(0, |t| t.starts_left as u32);
            // a store found with the mark says the other slot's image is not a proven one
            unit.proven[1 - found.stored.active as usize] = !found.stored.unproven;
        }
    } else {
        unit.kept_version = UPDATE_FIRST_VERSION;
        let first = Stored::first(UPDATE_FIRST_VERSION);
        let last = UPDATE_FIRST_WRITES[((setup >> 1) & 1) as usize];
        let (Some(older), Some(newer)) = (encode(last - 1, &first), encode(last, &first)) else { unreachable!("the factory's state cannot be stored") };
        unit.copies = [older, newer];
    }
    unit.start();

    let (pairs, _) = steps.as_chunks::<2>();
    for &[what, with] in pairs.iter().take(UPDATE_STEPS) {
        unit.run.steps += 1;
        // the state the running image sees, where one is needed
        let read = match what % 8 {
            1 | 2 | 3 | 6 => Some(unit.read()),
            _ => None,
        };
        let held = match read {
            Some(Read::Loaded(loaded)) => Some(loaded.stored),
            _ => None,
        };
        match (what % 8, held) {
            (0, _) => unit.start(),
            (1, Some(stored)) => {
                let offered = UPDATE_FIRST_VERSION - 3 + (with & 15) as u32;
                let starts = (with >> 4) & 3;
                match offer(&stored, offered) {
                    Ok(slot) => {
                        // never the kept slot, never while a trial runs, never below the floor
                        assert!(slot == 1 - stored.active && stored.trial.is_none() && offered >= stored.floor, "an offer of {offered} taken into slot {slot}: {stored:?}");
                        // Before the first byte of the image is written, the store is told
                        // that the slot holds nothing proven. Power lost in that write, or a
                        // store that takes none, and no image is written.
                        assert_eq!(receive(stored, offered), Ok((Stored { unproven: true, ..stored }, slot)));
                        let before_the_mark = stored;
                        let stored = Stored { unproven: true, ..stored };
                        match if held == Some(stored) { Wrote::Whole } else { unit.write(&stored) } {
                            Wrote::Whole => {}
                            Wrote::Cut { holds_new } => {
                                unit.proven[slot as usize] &= !holds_new;
                                unit.start();
                                continue;
                            }
                            Wrote::Not => continue,
                        }
                        unit.slots[slot as usize] = if with & 0x40 != 0 { Found::Refused } else { Found::Verified { version_counter: offered - (with >> 7) as u32 } };
                        unit.proven[slot as usize] = false;
                        let Some((staged, status)) = stage(stored, offered, starts) else {
                            assert_eq!(starts, 0, "an offer that was taken could not be staged");
                            continue;
                        };
                        assert!(starts > 0, "a trial with no start was staged");
                        assert_eq!(staged, Stored { trial: Some(sensor_update::Trial { slot, starts_left: starts, offered }), unproven: true, ..stored });
                        assert_eq!((status.state, status.slot, status.version_counter), (UpdateState::Verifying, slot, offered));
                        // staging marks the slot by itself, for a caller that left the mark out;
                        // and a trial of an image that counts as proven is no state of this code's
                        assert_eq!(stage(before_the_mark, offered, starts), Some((staged, status)), "staged from before the mark");
                        assert_eq!(offer(&Stored { unproven: false, ..staged }, offered), Err(OfferRefusal::Unreadable), "a trial of a proven image was read");
                        let wrote = unit.write(&staged);
                        if matches!(wrote, Wrote::Whole | Wrote::Cut { holds_new: true }) {
                            unit.run.staged += 1;
                            (unit.trial_starts, unit.trial_allowed) = (0, starts as u32);
                            unit.fold(&[1, slot as u64, offered as u64, starts as u64]);
                        }
                        if matches!(wrote, Wrote::Cut { .. }) {
                            unit.start();
                        }
                    }
                    Err(refusal) => {
                        unit.run.refused += 1;
                        assert_eq!(stage(stored, offered, starts), None, "an offer that was refused was staged");
                        assert_eq!(receive(stored, offered), Err(refusal), "an offer that was refused was received");
                        match refusal {
                            OfferRefusal::OnTrial => assert!(stored.trial.is_some()),
                            OfferRefusal::BelowFloor { offered: o, floor } => assert!(stored.trial.is_none() && (o, floor) == (offered, stored.floor) && offered < floor, "{refusal:?} for {stored:?}"),
                            OfferRefusal::Unreadable => panic!("a state read from the store is not readable: {stored:?}"),
                        }
                        unit.fold(&[2, offered as u64]);
                    }
                }
            }
            (2 | 3, Some(stored)) => {
                let (keeping, handshake, self_test) = (what % 8 == 2, with & 1 != 0, with & 2 != 0);
                let running = unit.running;
                // a report from the slot that is not the one on trial changes nothing
                if let Some(trial) = stored.trial {
                    let not_it = Start::Slot { slot: 1 - trial.slot, version_counter: trial.offered, on_trial: true };
                    assert_eq!((confirm(stored, not_it, true, true), abandon(stored, not_it)), ((stored, None), (stored, None)), "{stored:?}");
                }
                let (after, status) = if keeping { confirm(stored, running, handshake, self_test) } else { abandon(stored, running) };
                let on_trial = matches!((running, stored.trial), (Start::Slot { slot, on_trial: true, .. }, Some(t)) if t.slot == slot);
                let Some(status) = status else {
                    assert_eq!(after, stored, "nothing was reported and the state changed");
                    assert!(!on_trial || (keeping && !(handshake && self_test)), "an image on trial did all it was asked and nothing happened");
                    continue;
                };
                let Start::Slot { slot, version_counter, on_trial: true } = running else { panic!("{status:?} for an image that is not on trial: {running:?}") };
                assert!(on_trial && (status.slot, status.version_counter) == (slot, version_counter), "{status:?} for {running:?}");
                if keeping {
                    // kept only after both; its slot is the kept one and the floor rises to its counter
                    assert!(handshake && self_test && status.state == UpdateState::Kept, "{status:?}");
                    // the other slot now holds the image kept before this one: proven
                    assert_eq!(after, Stored { active: slot, floor: stored.floor.max(version_counter), trial: None, unproven: false });
                } else {
                    assert_eq!((status.state, after), (UpdateState::ReturnedToPrevious, Stored { trial: None, ..stored }));
                }
                let wrote = unit.write(&after);
                if matches!(wrote, Wrote::Whole | Wrote::Cut { holds_new: true }) {
                    if keeping {
                        unit.run.kept += 1;
                        unit.proven[slot as usize] = true;
                        unit.kept_version = unit.kept_version.max(version_counter);
                        unit.running = Start::Slot { slot, version_counter, on_trial: false };
                    } else {
                        unit.run.given_up += 1;
                    }
                    unit.fold(&[3, status.state as u64, slot as u64, version_counter as u64]);
                    unit.fold_state(&after);
                }
                // power lost in the write, or an image that gave its trial up: the unit starts again
                if matches!(wrote, Wrote::Cut { .. }) || (!keeping && wrote == Wrote::Whole) {
                    unit.start();
                }
            }
            (4, _) => unit.cut_at = Some(with as usize % (COPY_LEN + 1)),
            (5, _) => unit.slots[(with & 1) as usize] = Found::Refused,
            (6, Some(stored)) => {
                if matches!(unit.write(&stored), Wrote::Cut { .. }) {
                    unit.start();
                }
            }
            // a store with nothing in it is written for the first time, as at the factory
            (6, None) if read == Some(Read::Nothing) => {
                let wrote = unit.write(&Stored::first(UPDATE_FIRST_VERSION));
                if wrote != Wrote::Not {
                    unit.start();
                }
            }
            _ => {}
        }
    }
    unit.run.floor = match unit.read() {
        Read::Loaded(l) => Some(l.stored.floor),
        _ => None,
    };
    let floor = unit.run.floor.map_or(u64::MAX, u64::from);
    unit.fold(&[floor]);
    unit.run
}

/// Fuzz target `update_store`: the life of one sensor unit through `sensor-update`,
/// with images offered, staged, kept, given up and damaged, the unit started again and
/// again, and writes to its store cut short at any byte.
///
/// What must hold, whatever the steps:
///
/// - Nothing stops it.
/// - **Nothing starts that the verifier refused, nothing below the floor, and nothing
///   older than an image that was kept.** The floor the store shows never falls.
/// - An image on trial starts no more often than it was given starts, and only from a
///   store that took the count; it is kept only after its handshake and its self-test,
///   and the floor then rises to its counter. An offer is never taken into the kept
///   slot, while a trial runs, or below the floor.
/// - The recovery image starts only when the kept image cannot run and the other
///   cannot either, or was offered and never kept; and what the store says of the
///   other slot is what the unit knows of it.
/// - The store: a copy is whole only as the one form its state has; a whole write is
///   what the store then holds, in the copy that did not hold the newest state, under
///   the next number; it takes no state it could not read back and none with a lower
///   floor; two whole copies are taken only when their numbers are neighbours and the
///   newer floor is not the lower; **after a write cut at any byte it holds the state before the
///   write or the state being written**; erasing a copy that is not whole changes
///   nothing; and this code's own writes never leave a contradiction or nothing to
///   read.
/// - A trial that ends without a start says why: its image is refused, is below the
///   floor, or has had its starts.
/// - **An image is started off trial only if it left the factory in its slot or was
///   kept.** When the kept image cannot run, the other slot's is started only if it is
///   such a one; an image that was offered and never kept is not, whatever became of
///   its trial and wherever power was lost.
/// - The same steps give the same life twice.
pub fn update_store(data: &[u8]) {
    assert_eq!(update_under(data), update_under(data), "the same steps, another life");
}

/// Steps to the degree in a [`track_pair()`] run: a place is a whole number of
/// thousandths of a degree each way, which both units used here write exactly.
pub const TRACK_STEPS_PER_DEGREE: i64 = 1_000;
/// The error allowed for each place in a [`track_pair()`] run, metres, by two bits of
/// the set-up.
pub const TRACK_ERRORS_M: [u32; 4] = [0, 10, 100, 1_852];
/// The speed that is not passed, tenths of a knot, by two bits of the set-up: a ship's
/// 50 knots, 100 knots, an airliner's 600 and 3 000.
pub const TRACK_MAX_KNOTS10: [u32; 4] = [500, 1_000, 6_000, 30_000];

/// What one [`track_pair()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackRun {
    /// The two places, thousandths of a degree north and east.
    pub from: (i32, i32),
    pub to: (i32, i32),
    /// The distance they are at least apart, metres; `None` off the globe.
    pub metres: Option<u64>,
    pub verdict: track_check::Verdict,
}

/// π in thousand-millionths, rounded down; one more is above it.
const TRACK_PI_E9: u128 = 3_141_592_653;
const TRACK_E9: u128 = 1_000_000_000;

/// Run `data` as two position reports of one sender through `track-check`.
///
/// The form: byte 0 is the set-up. Bit 0, the second place is given as a step or two
/// from the first, not as a place of its own; bits 1–2, one of [`TRACK_ERRORS_M`];
/// bits 3–4, one of [`TRACK_MAX_KNOTS10`]; bit 5, the time is in seconds, not
/// milliseconds. Bytes 1–4, the first place: north and east, 16 bits each, in steps of
/// 3 and of 6 thousandths of a degree from 98.304° south and 196.608° west, so that
/// some places are off the globe. Bytes 5–8, the second place the same way, or two
/// signed bytes of thousandths of a degree from the first. Bytes 9–12, the longest the
/// time between the two reports can have been. What is not there is zero.
pub fn track_under(data: &[u8]) -> TrackRun {
    use track_check::{metres_at_least, verdict, Limits, Place, Verdict, RADIUS_LOW_M};
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let word = |at: usize| u16::from_le_bytes([byte(at), byte(at + 1)]) as i32 - 32_768;
    let setup = byte(0);
    let from = (word(1) * 3, word(3) * 6);
    let to = if setup & 1 != 0 { (from.0 + byte(5) as i8 as i32, from.1 + byte(6) as i8 as i32) } else { (word(5) * 3, word(7) * 6) };
    let at_most_ms = u32::from_le_bytes([byte(9), byte(10), byte(11), byte(12)]) as u64 * [1, 1_000][(setup >> 5 & 1) as usize];
    let limits = Limits { place_error_m: TRACK_ERRORS_M[(setup >> 1 & 3) as usize], max_knots10: TRACK_MAX_KNOTS10[(setup >> 3 & 3) as usize] };

    // the two units the decoders here carry: degrees × 10⁷, and ten-thousandths of a minute
    let fine = |p: (i32, i32)| Place::<10_000_000> { lat: p.0 * 10_000, lon: p.1 * 10_000 };
    let coarse = |p: (i32, i32)| Place::<600_000> { lat: p.0 * 600, lon: p.1 * 600 };
    let on_globe = |p: (i32, i32)| p.0.abs() <= 90_000 && p.1.abs() <= 180_000;
    let apart = |a: (i32, i32), b: (i32, i32)| metres_at_least(fine(a), fine(b));
    for p in [from, to] {
        assert_eq!((fine(p).is_on_globe(), coarse(p).is_on_globe()), (on_globe(p), on_globe(p)), "{p:?}");
    }
    let metres = apart(from, to);
    // a distance for two places on the globe, and for no others
    assert_eq!(metres.is_some(), on_globe(from) && on_globe(to), "{from:?} {to:?}");
    // the same either way round, and the same in either unit
    assert_eq!(apart(to, from), metres, "{from:?} {to:?}");
    assert_eq!(metres_at_least(coarse(from), coarse(to)), metres, "{from:?} {to:?}: another distance in another unit");

    if let Some(metres) = metres {
        // an angle of so many steps as a length on the low sphere, rounded up; and the
        // same less its cube over 24, which twice the sine of half of it is never under
        let length_up = |steps: u128| (steps * (TRACK_PI_E9 + 1) * RADIUS_LOW_M as u128).div_ceil(180 * TRACK_STEPS_PER_DEGREE as u128 * TRACK_E9);
        let chord_low = |steps: u128| {
            let y = steps * TRACK_PI_E9 / (180 * TRACK_STEPS_PER_DEGREE as u128);
            let cube = (y * y).div_ceil(TRACK_E9) * y;
            (y.saturating_sub(cube.div_ceil(TRACK_E9 * 24) + 1) * RADIUS_LOW_M as u128 / TRACK_E9) as u64
        };
        let north = (from.0 - to.0).unsigned_abs() as u128;
        let around = (from.1 - to.1).unsigned_abs() as u128;
        let east = around.min(360_000 - around);
        let higher = from.0.abs().max(to.0.abs()) as u128;
        if from == to {
            assert_eq!(metres, 0, "{from:?} is apart from itself");
        }
        // Never above a way between the two, since none is shorter than the shortest:
        // along a meridian and then along the parallel nearer a pole, or over either
        // pole. The cosine of that parallel's latitude is at most
        // 1 − x²/2 + x⁴/24 − x⁶/720 + x⁸/40320.
        let x = higher * TRACK_PI_E9 / (180 * TRACK_STEPS_PER_DEGREE as u128);
        let x2 = x * x / TRACK_E9;
        let x4 = (x2 + 1) * (x2 + 1) / TRACK_E9 + 1;
        let (x6, x8) = (x2 * x2 / TRACK_E9 * x2 / TRACK_E9, x4 * x4 / TRACK_E9 + 1);
        // (the terms that add first: up to a quarter turn the sum stays above nothing)
        let cosine_up = TRACK_E9 + x4.div_ceil(24) + x8.div_ceil(40_320) + 1 - x2 / 2 - x6 / 720;
        let along = (length_up(east) * cosine_up).div_ceil(TRACK_E9);
        let over_a_pole = |sign: i32| length_up((90_000 - sign * from.0) as u128 + (90_000 - sign * to.0) as u128);
        let way = (length_up(north) + along).min(over_a_pole(1)).min(over_a_pole(-1)) + 1;
        assert!(metres as u128 <= way, "{from:?} and {to:?} are said to be {metres} m apart, more than the {way} m of a way between them");
        // never above half the way round
        assert!(metres as u128 <= length_up(180_000), "{metres} m is further than anything is");
        // On one meridian, and on the equator, the answer is known: the chord of the
        // angle between the two, which lies between the angle less its cube over 24
        // and that with its fifth power over 1920 added. It is within rounding of the
        // first and not above the second.
        let chord_up = |steps: u128| {
            let y = (steps * (TRACK_PI_E9 + 1)).div_ceil(180 * TRACK_STEPS_PER_DEGREE as u128);
            let (cube, fifth) = (y * y / TRACK_E9 * y / TRACK_E9, (y * y).div_ceil(TRACK_E9) * (y * y).div_ceil(TRACK_E9) / TRACK_E9 * y / TRACK_E9 + 1);
            ((y + fifth.div_ceil(1_920) - cube / 24) * RADIUS_LOW_M as u128).div_ceil(TRACK_E9) as u64
        };
        for (angle, what) in [(north, east == 0), (east, from.0 == 0 && to.0 == 0)] {
            if what {
                assert!(metres + 3 >= chord_low(angle) && metres <= chord_up(angle) + 3, "{from:?} and {to:?}: {metres} m, outside {} m to {} m", chord_low(angle), chord_up(angle));
            }
        }
        // On one meridian a place a step further away is no nearer, up to 160° apart
        // (past that the lower bound of a sine used here falls, and the answer with it).
        let (nearer, step) = ((to.0, from.1), if to.0 >= from.0 { 1 } else { -1 });
        let further = (to.0 + step, from.1);
        if on_globe(further) && north < 160_000 {
            assert!(apart(from, further) >= apart(from, nearer), "{from:?}: {further:?} is nearer than {nearer:?}");
        }
    }

    let said = verdict(fine(from), fine(to), at_most_ms, &limits);
    assert_eq!(verdict(coarse(to), coarse(from), at_most_ms, &limits), said, "another verdict the other way round in the other unit");
    match (metres, said) {
        // no verdict without two places on the globe and a time that can have passed
        (None, v) => assert_eq!(v, Verdict::Unknown),
        (Some(_), Verdict::Unknown) => assert_eq!(at_most_ms, 0, "no verdict on {from:?} {to:?}"),
        (Some(metres), Verdict::Possible { at_least_knots10 } | Verdict::ImplausibleTrack { at_least_knots10 }) => {
            assert!(at_most_ms > 0);
            // The speed is the distance less both errors over the time, rounded down:
            // tenths of a knot, a knot being 1852 m an hour.
            let moved = metres.saturating_sub(2 * limits.place_error_m as u64) as u128 * 36_000_000;
            let hour = at_most_ms as u128 * 1_852;
            assert!(at_least_knots10 as u128 * hour <= moved, "{at_least_knots10} tenths of a knot is more than {metres} m in {at_most_ms} ms");
            assert!(at_least_knots10 == u32::MAX || (at_least_knots10 as u128 + 1) * hour > moved, "{at_least_knots10} tenths of a knot is less than {metres} m in {at_most_ms} ms");
            // implausible when over the limit and only then
            assert_eq!(matches!(said, Verdict::ImplausibleTrack { .. }), at_least_knots10 > limits.max_knots10, "{said:?} at a limit of {}", limits.max_knots10);
            // more time, or more room for error, never makes it faster
            let speed = |v: Verdict| match v {
                Verdict::Possible { at_least_knots10 } | Verdict::ImplausibleTrack { at_least_knots10 } => at_least_knots10,
                Verdict::Unknown => panic!("a verdict was lost"),
            };
            assert!(speed(verdict(fine(from), fine(to), at_most_ms + 1, &limits)) <= at_least_knots10);
            assert!(speed(verdict(fine(from), fine(to), at_most_ms, &Limits { place_error_m: limits.place_error_m + 1, ..limits })) <= at_least_knots10);
            // and at a limit of its own speed it is possible
            assert_eq!(verdict(fine(from), fine(to), at_most_ms, &Limits { max_knots10: at_least_knots10, ..limits }), Verdict::Possible { at_least_knots10 });
        }
    }
    TrackRun { from, to, metres, verdict: said }
}

/// Fuzz target `track_pair`: two position reports of one sender through `track-check`,
/// which says how far apart they are at least and whether joining them needs a speed
/// no sender makes.
///
/// What must hold, whatever the bytes:
///
/// - Nothing stops it. There is a distance for two places on the globe and for no
///   others, the same either way round and the same in both units a place is carried
///   in; a place is no distance from itself.
/// - **The distance is never above a way between the two places** on the low sphere:
///   along a meridian and then along the parallel nearer a pole, or over either pole;
///   and never above half the way round. So a track is not called implausible by
///   arithmetic alone.
/// - It is not far under either: on one meridian and on the equator it is the chord of
///   the angle between the two, within rounding of a lower bound of it and not above an
///   upper one; and on one meridian a place a step further away is no nearer.
/// - The verdict: none without two places on the globe and a time that can have passed;
///   the speed is the distance less both errors over the time, rounded down; it is an
///   implausible track when that is over the limit and only then; more time or more
///   room for error never makes it faster.
pub fn track_pair(data: &[u8]) {
    let _ = track_under(data);
}

// ---- the clock evidence is timed by ---------------------------------------------------

/// The most a life's oscillator drifts, parts per million, by two bits of the set-up: a
/// very good one, a crystal's order, a poor one, and the most a configuration may state.
pub const CLOCK_DRIFT_PPM: [u32; 4] = [1, 100, 5_000, evidence_time::MAX_DRIFT_PPM];
/// The largest step a synchronised clock takes, µs: none, a millisecond, an hour, any.
pub const CLOCK_MAX_STEP_US: [u64; 4] = [0, 1_000, 3_600_000_000, evidence_time::UNBOUNDED];
/// The bound above which the clock reports itself too uncertain, µs.
pub const CLOCK_LIMIT_US: [u64; 2] = [250_000, 60_000_000];
/// Where a life starts, as the oscillator's count and the common time, µs: late in 2026
/// from a count of nothing and of ten seconds; five microseconds after the epoch on an
/// oscillator that has counted long; and some two years before the last time there is.
pub const CLOCK_STARTS: [(u64, u64); 4] = [(0, 1_798_200_000_000_000), (10_000_000, 1_798_200_000_000_000), (1 << 40, 5), (5, u64::MAX - (1 << 46))];
/// What the oscillator counts in one step of time passing, µs: up to a year.
pub const CLOCK_ADVANCE_US: [u64; 8] = [0, 1, 999, 1_000_000, 60_000_000, 3_600_000_000, 86_400_000_000, 31_536_000_000_000];
/// What a reading states it is true to within, µs.
pub const CLOCK_WITHIN_US: [u64; 8] = [0, 1, 500, 20_000, 2_000_000, 3_600_000_000, 1 << 50, u64::MAX - 1];
/// How far beyond what it states a false reading is off, µs.
pub const CLOCK_FALSE_BY_US: [u64; 4] = [1, 1_000, 3_600_000_001, 1 << 52];
/// How closely an event is timed on the sensor's own clock, µs.
pub const CLOCK_MEASURED_US: [u32; 4] = [0, 1, 10_000, u32::MAX];
/// The steps of one life.
pub const CLOCK_STEPS: usize = 200;
/// The moments kept to ask the clock about: the newest of the life.
const CLOCK_MOMENTS: usize = 8;

/// What one [`clock_life()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockRun {
    pub steps: u32,
    /// Readings taken with a bound; taken with none; and, of the first, those found
    /// too far from the clock for both to be true.
    pub taken: u32,
    pub provisional: u32,
    pub disagreements: u32,
    /// Readings refused: no source, not authenticated, too large a step, no better.
    pub refused: [u32; 4],
    pub state: evidence_time::State,
    /// Whether the clock's bounds hold at the end: the last reading it took with a
    /// bound was true, or was found apart from a clock whose bounds held.
    pub sound: bool,
    /// The bound at the end, at the oscillator's last count. `u64::MAX` for none.
    pub bound_us: u64,
    /// Every answer to a reading and the stamp after it, folded together.
    pub digest: u64,
}

/// One life of one sensor's clock through `evidence-time`, in a world this check keeps:
/// the oscillator's count and the common time, which the clock is never told.
///
/// Byte 0 is the set-up: bits 0 and 1 the stated drift ([`CLOCK_DRIFT_PPM`]), bits 2
/// and 3 the largest step ([`CLOCK_MAX_STEP_US`]), bit 4 the limit ([`CLOCK_LIMIT_US`]),
/// bits 5 and 6 where the life starts ([`CLOCK_STARTS`]). Then two bytes a step, up to
/// [`CLOCK_STEPS`]; the first byte, modulo 4, says what happens and the second how:
///
/// 0. Time passes. The oscillator counts [`CLOCK_ADVANCE_US`] (bits 0 to 2) while
///    running true, as slow as the stated drift allows (bits 3 and 4 are 1) or as fast
///    (2). The moment is kept; the life ends where a time would not fit.
/// 1. A reading that is true: off by no more than it states ([`CLOCK_WITHIN_US`], bits
///    0 to 2), early by all of it, exact, late by all of it or by half (bits 3 and 4),
///    from one of four sources (bits 5 and 6), authenticated unless bit 7 is set.
/// 2. A reading that is off by more than it states ([`CLOCK_FALSE_BY_US`], bits 3 and
///    4; early with bit 5), stating no bound with bit 6, authenticated with bit 7.
/// 3. A reading that names no source.
///
/// After every step the clock is asked for the stamp of each kept moment, timed exactly
/// and early and late by each of [`CLOCK_MEASURED_US`], and each pair of moments is
/// compared. Panics where a property in [`clock_life`] does not hold.
pub fn clock_under(data: &[u8]) -> ClockRun {
    use evidence_time::{
        relate, Clock, Condition, Config as ClockConfig, Overlap, Reading as TimeReading, Refusal as TimeRefusal, Relation, Source as TimeSource, Span as TimeSpan,
        SpanOverlap, Stamp, State as ClockState, Stats as ClockStats, Taken, UNBOUNDED,
    };
    fn fold(digest: &mut u64, value: u64) {
        for byte in value.to_le_bytes() {
            *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    let setup = data.first().copied().unwrap_or(0);
    let cfg = ClockConfig {
        drift_ppm: CLOCK_DRIFT_PPM[(setup & 3) as usize],
        max_resync_step_us: CLOCK_MAX_STEP_US[((setup >> 2) & 3) as usize],
        limit_us: CLOCK_LIMIT_US[((setup >> 4) & 1) as usize],
    };
    let mut clock = Clock::new(cfg).expect("a configuration that states a drift and a limit");
    assert_eq!(clock.config(), cfg);
    // The world. The clock is handed the count and the readings, never the common time.
    let (mut mono, mut truth) = CLOCK_STARTS[((setup >> 5) & 3) as usize];
    let mut moments = [(mono, truth); CLOCK_MOMENTS];
    let mut known = 1usize;
    // What this check knows of the clock without asking it: whether it was set, whether
    // its bounds hold, and when, how closely and from where it was last set.
    let (mut state, mut sound, mut set_at, mut set_within, mut set_from) = (ClockState::Never, true, mono, UNBOUNDED, TimeSource::None);
    let mut tally = ClockStats::default();
    let mut run = ClockRun { steps: 0, taken: 0, provisional: 0, disagreements: 0, refused: [0; 4], state, sound, bound_us: UNBOUNDED, digest: 0xcbf2_9ce4_8422_2325 };

    for &[what, with] in data.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(CLOCK_STEPS) {
        let what = what % 4;
        run.steps += 1;
        if what == 0 {
            let counted = CLOCK_ADVANCE_US[(with & 7) as usize];
            let (ppm, million) = (cfg.drift_ppm as u128, 1_000_000u128);
            // a slow oscillator counts less than has passed, a fast one more: never by
            // more than the drift the configuration states
            let passed = match (with >> 3) & 3 {
                1 => counted as u128 * million / (million - ppm),
                2 => (counted as u128 * million).div_ceil(million + ppm),
                _ => counted as u128,
            };
            let (Some(count), Some(time)) = (mono.checked_add(counted), u64::try_from(passed).ok().and_then(|passed| truth.checked_add(passed))) else { break };
            (mono, truth) = (count, time);
            if known == CLOCK_MOMENTS {
                moments.rotate_left(1);
                known -= 1;
            }
            moments[known] = (mono, truth);
            known += 1;
        } else {
            let within = if what == 2 && with & 0x40 != 0 { UNBOUNDED } else { CLOCK_WITHIN_US[(with & 7) as usize] };
            let (wall, authenticated, source) = match what {
                1 => {
                    let wall = match (with >> 3) & 3 {
                        0 => truth.saturating_sub(within),
                        1 => truth,
                        2 => truth.saturating_add(within),
                        _ => truth.saturating_add(within / 2),
                    };
                    (wall, with & 0x80 == 0, [TimeSource::Sntp, TimeSource::Ptp, TimeSource::Gnss, TimeSource::Rtc][((with >> 5) & 3) as usize])
                }
                2 => {
                    let by = within.saturating_add(CLOCK_FALSE_BY_US[((with >> 3) & 3) as usize]);
                    (if with & 0x20 != 0 { truth.saturating_sub(by) } else { truth.saturating_add(by) }, with & 0x80 != 0, TimeSource::Sntp)
                }
                _ => (truth, with & 1 != 0, TimeSource::None),
            };
            // what the reading claims, and whether the claim is true in this world
            let bounded = authenticated && within != UNBOUNDED;
            let is_true = bounded && wall.abs_diff(truth) <= within;
            let now = clock.stamp(mono, 0);
            let step_us = now.wall_us.map(|estimate| (wall as i128 - estimate as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64);
            let got = clock.offer(mono, TimeReading { wall_us: wall, uncertainty_us: within, source, authenticated });
            let expected = if source == TimeSource::None {
                tally.refused_no_source += 1;
                Err(TimeRefusal::NoSource)
            } else if !bounded {
                if state == ClockState::Synchronised {
                    // nothing without a bound moves a clock that has one
                    tally.refused_not_authenticated += 1;
                    Err(TimeRefusal::NotAuthenticated)
                } else {
                    tally.taken_provisional += 1;
                    (state, set_at, set_within, set_from) = (ClockState::Provisional, mono, UNBOUNDED, source);
                    Ok(Taken { step_us, provisional: true, disagreed: false })
                }
            } else if state != ClockState::Synchronised {
                // the first reading with a bound is taken whatever it says
                tally.taken += 1;
                (state, sound, set_at, set_within, set_from) = (ClockState::Synchronised, is_true, mono, within, source);
                Ok(Taken { step_us, provisional: false, disagreed: false })
            } else {
                let step = step_us.expect("a clock that was set has an estimate");
                let moved = step.unsigned_abs();
                if moved > cfg.max_resync_step_us {
                    tally.refused_step += 1;
                    Err(TimeRefusal::StepTooLarge { step_us: step })
                } else if moved > now.uncertainty_us.saturating_add(within) {
                    // A clock whose bound holds and a reading that is true are never
                    // found apart. And found apart, the clock is right afterwards if
                    // either was: its new bound holds both.
                    assert!(!(sound && is_true), "a true reading {wall} within {within} and a true clock {now:?} were found apart at {truth}");
                    tally.taken += 1;
                    tally.disagreements += 1;
                    (sound, set_at, set_within, set_from) = (sound || is_true, mono, within.max(moved.saturating_add(now.uncertainty_us)), source);
                    Ok(Taken { step_us, provisional: false, disagreed: true })
                } else if within >= now.uncertainty_us {
                    tally.refused_not_better += 1;
                    Err(TimeRefusal::NotBetter)
                } else {
                    // only a reading that states less than the clock's bound narrows it
                    tally.taken += 1;
                    (sound, set_at, set_within, set_from) = (is_true, mono, within, source);
                    Ok(Taken { step_us, provisional: false, disagreed: false })
                }
            };
            assert_eq!(got, expected, "a reading of {wall} within {within} from {source:?}, authenticated {authenticated}, to a clock at {now:?}");
            // a reading taken is what the clock then says of that moment; one refused leaves it as it was
            let after = clock.stamp(mono, 0);
            match got {
                Ok(_) => assert_eq!(after, Stamp { mono_us: mono, wall_us: Some(wall), uncertainty_us: set_within, source }),
                Err(_) => assert_eq!(after, now, "a refused reading changed the clock"),
            }
            fold(&mut run.digest, match got {
                Ok(taken) => 1 + taken.provisional as u64 + 2 * taken.disagreed as u64,
                Err(TimeRefusal::NoSource) => 5,
                Err(TimeRefusal::NotAuthenticated) => 6,
                Err(TimeRefusal::StepTooLarge { .. }) => 7,
                Err(TimeRefusal::NotBetter) => 8,
            });
            fold(&mut run.digest, after.wall_us.unwrap_or(u64::MAX));
            fold(&mut run.digest, after.uncertainty_us);
        }
        assert_eq!((clock.state(), clock.stats()), (state, tally));
        let synchronised = state == ClockState::Synchronised;

        // Each kept moment, timed exactly, early and late.
        for &(count, time) in &moments[..known] {
            for measured in CLOCK_MEASURED_US {
                for timed in [Some(count), count.checked_sub(measured as u64), count.checked_add(measured as u64)].into_iter().flatten() {
                    let stamp = clock.stamp(timed, measured);
                    assert_eq!(stamp, clock.stamp_of(&Provenance { sensor_id: SENSOR, rx_time_us: timed, time_uncertainty_us: measured }));
                    assert_eq!((stamp.mono_us, stamp.source, stamp.wall_us.is_some()), (timed, set_from, state != ClockState::Never));
                    // never narrower than when the clock was set, nor than the timing
                    assert!(stamp.uncertainty_us >= set_within.saturating_add(measured as u64), "{stamp:?} is narrower than the clock was set to, {set_within}");
                    match stamp.interval() {
                        None => assert_eq!(stamp.uncertainty_us, UNBOUNDED, "a stamp with a bound and no interval"),
                        Some(interval) => {
                            assert!(synchronised && stamp.uncertainty_us != UNBOUNDED, "an interval from a clock with no bound");
                            // THE promise: if the drift is within what was stated and
                            // the readings were true, the moment is in the interval.
                            assert!(
                                !sound || (interval.earliest_us <= time && time <= interval.latest_us),
                                "the moment {time} at count {count}, timed as {timed} within {measured}, is outside {interval:?} of {stamp:?}"
                            );
                        }
                    }
                }
            }
        }

        // Each pair of kept moments.
        for a in 0..known {
            for b in 0..known {
                let ((count_a, time_a), (count_b, time_b)) = (moments[a], moments[b]);
                // on one clock, the time between two counts, set or not
                let (gap, off_by) = cfg.gap(count_a, count_b);
                assert!(gap == count_a.abs_diff(count_b) && time_a.abs_diff(time_b).abs_diff(gap) <= off_by, "between {count_a} and {count_b} passed {}, not {gap} within {off_by}", time_a.abs_diff(time_b));
                let (stamp_a, stamp_b) = (clock.stamp(count_a, 0), clock.stamp(count_b, 0));
                // D2: the further from when the clock was set, the wider
                assert!(count_a.abs_diff(set_at) > count_b.abs_diff(set_at) || stamp_a.uncertainty_us <= stamp_b.uncertainty_us, "{stamp_a:?} is wider than {stamp_b:?}, further from {set_at}");
                // D3: in order only if the bounds say so, and then truly in order
                let (ab, ba) = (relate(&stamp_a, &stamp_b), relate(&stamp_b, &stamp_a));
                assert_eq!(ab == Relation::Unknown, stamp_a.interval().is_none() || stamp_b.interval().is_none());
                match ab {
                    Relation::Unknown => assert_eq!(ba, Relation::Unknown),
                    Relation::Before => assert!(ba == Relation::After && (!sound || time_a < time_b), "{stamp_a:?} is not before {stamp_b:?}"),
                    Relation::After => assert!(ba == Relation::Before && (!sound || time_a > time_b), "{stamp_a:?} is not after {stamp_b:?}"),
                    Relation::Overlapping(o) => {
                        assert!(o.from_us <= o.until_us && (o.a_uncertainty_us, o.b_uncertainty_us) == (stamp_a.uncertainty_us, stamp_b.uncertainty_us), "{o:?}");
                        // the stretch is all that the two intervals share, and no more
                        let (Some(ia), Some(ib)) = (stamp_a.interval(), stamp_b.interval()) else { panic!("an overlap of a stamp with no interval") };
                        assert_eq!((o.from_us, o.until_us), (ia.earliest_us.max(ib.earliest_us), ia.latest_us.min(ib.latest_us)), "{o:?} of {ia:?} and {ib:?}");
                        assert_eq!(ba, Relation::Overlapping(Overlap { a_uncertainty_us: o.b_uncertainty_us, b_uncertainty_us: o.a_uncertainty_us, ..o }));
                        // if the two were one moment, it is in the stretch given
                        assert!(!sound || time_a != time_b || (o.from_us <= time_a && time_a <= o.until_us), "{time_a} is outside {o:?}");
                    }
                }
                // two things that lasted from one kept moment to the next
                if a + 1 < known && b + 1 < known {
                    let ((_, end_a), (_, end_b)) = (moments[a + 1], moments[b + 1]);
                    let span_a = TimeSpan::new(&stamp_a, &clock.stamp(moments[a + 1].0, 0));
                    let span_b = TimeSpan::new(&stamp_b, &clock.stamp(moments[b + 1].0, 0));
                    assert_eq!(span_a.is_none(), stamp_a.interval().is_none() || clock.stamp(moments[a + 1].0, 0).interval().is_none());
                    if let (Some(span_a), Some(span_b)) = (span_a, span_b) {
                        let both = span_a.overlap(&span_b);
                        let truly = end_a.min(end_b).saturating_sub(time_a.max(time_b));
                        assert_eq!(both, span_b.overlap(&span_a));
                        assert!(both.certain_us <= both.possible_us && (!sound || (both.certain_us <= truly && truly <= both.possible_us)), "{truly} is outside {both:?}");
                        // two things were not both there for longer than either can have
                        // lasted; and a thing is there with itself for as long as it lasted
                        let longest = |span: &TimeSpan| span.end.latest_us.saturating_sub(span.start.earliest_us);
                        assert!(both.possible_us <= longest(&span_a).min(longest(&span_b)), "{both:?} is longer than {span_a:?} or {span_b:?}");
                        if a == b {
                            assert_eq!(both, SpanOverlap { certain_us: span_a.end.earliest_us.saturating_sub(span_a.start.latest_us), possible_us: longest(&span_a) });
                        }
                    }
                }
            }
        }

        // OP-04: unsynchronised, or above the limit with the bound it has now
        let bound = clock.stamp(mono, 0).uncertainty_us;
        let condition = if !synchronised {
            Some(Condition::Unsynchronised)
        } else {
            (bound > cfg.limit_us).then_some(Condition::AboveLimit { uncertainty_us: bound })
        };
        assert_eq!(clock.condition(mono), condition);
    }

    run.taken = tally.taken;
    run.provisional = tally.taken_provisional;
    run.disagreements = tally.disagreements;
    run.refused = [tally.refused_no_source, tally.refused_not_authenticated, tally.refused_step, tally.refused_not_better];
    (run.state, run.sound, run.bound_us) = (state, sound, clock.stamp(mono, 0).uncertainty_us);
    run
}

/// A sensor's clock as `evidence-time` keeps it, held to what that crate says a stamp's
/// bound rests on. What must hold, for any life [`clock_under`] can read:
///
/// - **A stamp holds its moment.** While the oscillator drifts no more than stated and
///   the last reading taken with a bound was true, the common time of every moment is
///   inside its stamp's interval: timed exactly, or early or late by as much as the
///   caller says it may be; before the clock was set or after; near the epoch and near
///   the last time there is.
/// - **Found apart, the clock is right if either was.** A true reading and a clock whose
///   bound holds are never found apart; a reading found apart is taken with a bound that
///   holds what the clock said as well.
/// - **The bound only widens** away from where the clock was set, and is never under
///   what the reading stated or what the timing adds. Only a reading with a bound that
///   states less narrows it; nothing without one moves a clock that has one; a reading
///   that is refused changes nothing.
/// - **Order is said only where the bounds say it**, and is then the true order; the
///   other way round gives the mirror answer; one moment seen twice lies in the stretch
///   given; two things that lasted overlapped for no less than is called certain and no
///   more than is called possible.
/// - Between two counts of one oscillator, the time that passed is the difference to
///   within the drift over it, whether or not the clock was ever set.
/// - OP-04 is reported exactly when the clock is not synchronised or its bound is above
///   the limit; the counts are of what happened; and the same bytes give the same life.
pub fn clock_life(data: &[u8]) {
    let first = clock_under(data);
    assert_eq!(first, clock_under(data), "the same life came out differently");
}

// ---- time on air in a slice within an hour --------------------------------------------

/// The slices of a life: three of the plan's that state a limit for one device, at 1,
/// 0.1 and 10 per cent, as `slice-airtime`'s own tests name them.
pub const AIRTIME_SLICES: [slice_airtime::Slice; 3] = [
    slice_airtime::Slice { low_hz: 868_600_000, high_hz: 868_700_000, limit_pm: 10 },
    slice_airtime::Slice { low_hz: 869_250_000, high_hz: 869_300_000, limit_pm: 1 },
    slice_airtime::Slice { low_hz: 869_650_000, high_hz: 869_700_000, limit_pm: 100 },
];
/// How many times one device's limit is reported, by two bits of the set-up.
pub const AIRTIME_FACTORS: [u16; 4] = [1, 2, 5, 9];
/// What is truly on air in every slice of a life, by two bits of the set-up: on for the
/// first so many microseconds of every so many. A thousandth of the time, a tenth, half
/// of it in stretches of 3.5 s, and all of it.
pub const AIRTIME_ON_AIR_US: [(u64, u64); 4] = [(1_000, 1_000_000), (100_000, 1_000_000), (3_500_000, 7_000_000), (1, 1)];
/// The lengths of a window, µs. One is not a whole number of milliseconds, one is a
/// microsecond longer than a part and one is none.
pub const AIRTIME_WINDOW_US: [u32; 8] = [1_999, 100_000, 1_000_000, 10_000_000, 30_000_000, 60_000_000, 60_000_001, 0];
/// The time between the end of one window and the start of the next, µs.
pub const AIRTIME_GAP_US: [u64; 4] = [0, 1, 60_000_000, 1_200_000_000];
/// The time that passes with no reading, µs: up to two hours.
pub const AIRTIME_TICK_US: [u64; 4] = [60_000_000, 600_000_000, 3_540_000_000, 7_200_000_000];
/// How long ago a window began that is reported late, µs: up to 61 minutes.
pub const AIRTIME_LATE_US: [u64; 4] = [120_000_000, 1_800_000_000, 3_480_000_000, 3_660_000_000];
/// The steps of one life.
pub const AIRTIME_STEPS: usize = 200;

/// What one [`airtime()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirtimeRun {
    pub steps: u32,
    /// Windows counted, and of the readings those that named a window already counted.
    pub counted: u32,
    pub again: u32,
    /// Readings that counted for nothing: of a span in no slice; of a window of no
    /// length, too long, or with a share above the whole; of an older boot or of a
    /// window that began before the last one ended; of a window older than the hour;
    /// with no share measured.
    pub dropped: [u64; 5],
    pub restarts: u64,
    /// Times a slice's sum went above the factor times its limit, and came back.
    pub above: u64,
    pub no_longer: u64,
    /// Each slice's sum at the end, µs.
    pub on_air_us: [u64; 3],
    /// Every change reported, folded together.
    pub digest: u64,
}

/// What is truly on air from `from_us` to `until_us` on a unit's clock, µs: on for the
/// first `on.0` of every `on.1`.
fn airtime_truly(on: (u64, u64), from_us: u64, until_us: u64) -> u64 {
    let up_to = |t: u64| (t / on.1) * on.0 + (t % on.1).min(on.0);
    up_to(until_us) - up_to(from_us)
}

/// One life of one receiver's slices through `slice-airtime`'s tally, in a world this
/// check keeps: what is truly on air, which the tally is never told. Every reading it
/// is handed is a true measurement of its window or states less.
///
/// Byte 0 is the set-up: bits 0 and 1 the factor ([`AIRTIME_FACTORS`]), bits 2 and 3
/// what is on air ([`AIRTIME_ON_AIR_US`]). Then two bytes a step, up to
/// [`AIRTIME_STEPS`]. The first byte names the slice (bits 3 and up, modulo 3) and,
/// modulo 8, what happens; the second says how:
///
/// 0. A window that begins now is measured: its length ([`AIRTIME_WINDOW_US`], bits 0
///    to 2); the share stated, which is the true one, cut to a whole per cent, a
///    thousandth less, or none (bits 3 and 4), or not measured (bit 5); and the time
///    to the next window ([`AIRTIME_GAP_US`], bits 6 and 7).
/// 1. The window last reported for the slice is reported again, over another length
///    or with another share: another span of the slice, or the slice as a whole.
/// 2. A window that began a microsecond after that one did.
/// 3. Time passes with no reading ([`AIRTIME_TICK_US`], bits 0 and 1) and the tally is
///    told the time; with bit 2, the time of a boot that is not the unit's.
/// 4. The unit starts again: a new boot, and its clock near nothing.
/// 5. A reading from the boot before.
/// 6. A reading that should count for nothing: a span that reaches over the slice's
///    edge, a span in no slice, or a share above the whole; or (bits 0 and 1 are 3)
///    the whole slice as a sensor unit reports it, which counts.
/// 7. A window reported late: it began [`AIRTIME_LATE_US`] ago (bits 6 and 7).
///
/// Panics where a property in [`airtime`] does not hold.
pub fn airtime_under(data: &[u8]) -> AirtimeRun {
    use slice_airtime::{Above, Change, Config as AirConfig, NoLonger, Reading as AirReading, Stats as AirStats, Tally, PARTS, PART_US, PERIOD_US};
    /// What this check keeps of one slice, worked out its own way: every window
    /// counted, with its start, not a ring of parts.
    #[derive(Clone, Copy)]
    struct Kept {
        boot: Option<u32>,
        newest: u64,
        /// The last window counted: its start, its end, its time on air.
        last: Option<(u64, u64, u32)>,
        above: bool,
        windows: [(u64, u32); AIRTIME_STEPS],
        count: usize,
        /// The start of the window last reported for the slice, counted or not.
        reported: Option<u64>,
    }
    impl Kept {
        fn sum(&self) -> u64 {
            self.windows[..self.count].iter().filter(|w| self.newest.saturating_sub(w.0 / PART_US) < PARTS as u64).map(|w| w.1 as u64).sum()
        }
        fn begins_us(&self) -> u64 {
            self.newest.saturating_sub(PARTS as u64 - 1) * PART_US
        }
    }
    fn fold(digest: &mut u64, value: u64) {
        for byte in value.to_le_bytes() {
            *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    /// What the tally should now say of a slice, if anything changed.
    fn say(kept: &mut Kept, slice: slice_airtime::Slice, factor: u16, boot: u32, at_us: u64, tally: &mut AirStats) -> Option<Change> {
        let (on_air_us, limit_us) = (kept.sum(), slice.limit_us());
        if !kept.above && on_air_us > limit_us * factor as u64 {
            kept.above = true;
            tally.above += 1;
            Some(Change::Above(Above { slice, boot, on_air_us, limit_us, from_us: kept.begins_us(), until_us: kept.last.map_or(at_us, |l| l.1) }))
        } else if kept.above && on_air_us <= limit_us {
            kept.above = false;
            tally.no_longer += 1;
            Some(Change::NoLonger(NoLonger { slice, boot, on_air_us, at_us, restarted: false }))
        } else {
            None
        }
    }

    let setup = data.first().copied().unwrap_or(0);
    let factor = AIRTIME_FACTORS[(setup & 3) as usize];
    let on = AIRTIME_ON_AIR_US[((setup >> 2) & 3) as usize];
    // what a tally will not be made of
    assert!(Tally::<3>::new(AirConfig { factor: 0 }, &AIRTIME_SLICES).is_none() && Tally::<3>::new(AirConfig { factor }, &[]).is_none());
    assert!(Tally::<2>::new(AirConfig { factor }, &AIRTIME_SLICES).is_none() && Tally::<3>::new(AirConfig { factor: 10 }, &AIRTIME_SLICES).is_none());
    assert!(Tally::<3>::new(AirConfig { factor }, &[AIRTIME_SLICES[0], AIRTIME_SLICES[0]]).is_none());
    assert!(AIRTIME_SLICES.iter().all(|s| slice_airtime::slices().any(|of_the_plan| of_the_plan == *s)), "a slice that is not the plan's");
    let mut tally = Tally::<3>::new(AirConfig { factor }, &AIRTIME_SLICES).expect("three slices of the plan and a factor that can be reached");
    assert_eq!(tally.config(), AirConfig { factor });

    let (mut boot, mut now) = (1u32, 0u64);
    let mut kept = [Kept { boot: None, newest: 0, last: None, above: false, windows: [(0, 0); AIRTIME_STEPS], count: 0, reported: None }; 3];
    let mut counts = AirStats::default();
    let mut run = AirtimeRun { steps: 0, counted: 0, again: 0, dropped: [0; 5], restarts: 0, above: 0, no_longer: 0, on_air_us: [0; 3], digest: 0xcbf2_9ce4_8422_2325 };

    for &[what, with] in data.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(AIRTIME_STEPS) {
        run.steps += 1;
        let at = (what >> 3) as usize % 3;
        let slice = AIRTIME_SLICES[at];
        let middle = (slice.low_hz + slice.high_hz) / 2;
        // what the tally says, and what it should
        let (mut said, mut says) = ([None; 3], 0usize);
        let (mut expected, mut expects) = ([None; 3], 0usize);
        // a true measurement of a window, with the share the second byte asks for
        let measure = |start_us: u64, window_us: u32, cut: u8| {
            let truly = airtime_truly(on, start_us, start_us + window_us as u64);
            let share = if window_us == 0 { 0 } else { (truly * 1_000 / window_us as u64) as u16 };
            match cut & 3 {
                0 => share,
                1 => share / 10 * 10,
                2 => share.saturating_sub(1),
                _ => 0,
            }
        };
        let reading = match what % 8 {
            3 => {
                now += AIRTIME_TICK_US[(with & 3) as usize];
                let told = if with & 4 != 0 { boot + 1 } else { boot };
                tally.on_time(told, now, |change| {
                    said[says.min(2)] = Some(change);
                    says += 1;
                });
                for (kept, slice) in kept.iter_mut().zip(AIRTIME_SLICES).filter(|(kept, _)| kept.boot == Some(told)) {
                    kept.newest = kept.newest.max(now / PART_US);
                    if let Some(change) = say(kept, slice, factor, told, now, &mut counts) {
                        expected[expects] = Some(change);
                        expects += 1;
                    }
                }
                None
            }
            4 => {
                (boot, now) = (boot + 1, AIRTIME_GAP_US[(with & 3) as usize]);
                kept.iter_mut().for_each(|kept| kept.reported = None);
                None
            }
            5 => Some(AirReading { boot: boot - 1, start_us: now, window_us: 1_000_000, centre_hz: middle, width_hz: 25_000, on_air_pm: Some(measure(now, 1_000_000, 0)) }),
            6 => Some(match with & 3 {
                0 => AirReading { boot, start_us: now, window_us: 1_000_000, centre_hz: slice.high_hz, width_hz: 25_000, on_air_pm: Some(measure(now, 1_000_000, 0)) },
                1 => AirReading { boot, start_us: now, window_us: 1_000_000, centre_hz: 1_000_000_000, width_hz: 25_000, on_air_pm: Some(measure(now, 1_000_000, 0)) },
                2 => AirReading { boot, start_us: now, window_us: 1_000_000, centre_hz: middle, width_hz: 25_000, on_air_pm: Some(1_001) },
                _ => {
                    let whole = AirReading::of_aggregate(boot, now, 1_000_000, (middle / 1_000) as u32, ((slice.high_hz - slice.low_hz) / 1_000) as u32, measure(now, 1_000_000, 0));
                    // a band in whole kilohertz is that band in hertz: the slice, edge to edge
                    assert_eq!((whole.centre_hz - whole.width_hz as u64 / 2, whole.centre_hz + whole.width_hz as u64 / 2), (slice.low_hz, slice.high_hz), "{whole:?}");
                    assert_eq!((whole.boot, whole.start_us, whole.window_us), (boot, now, 1_000_000));
                    kept[at].reported = Some(now);
                    now += 1_000_000;
                    whole
                }
            }),
            kind => {
                let window_us = AIRTIME_WINDOW_US[(with & 7) as usize];
                let start_us = match kind {
                    1 => kept[at].reported.unwrap_or(now),
                    2 => kept[at].reported.map_or(now, |start| start + 1),
                    7 => now.saturating_sub(AIRTIME_LATE_US[((with >> 6) & 3) as usize]),
                    _ => now,
                };
                let on_air_pm = (with & 0x20 == 0).then(|| measure(start_us, window_us, with >> 3));
                if kind == 0 {
                    now += window_us as u64 + AIRTIME_GAP_US[((with >> 6) & 3) as usize];
                }
                if kind == 0 || kind == 7 {
                    kept[at].reported = Some(start_us);
                }
                Some(AirReading { boot, start_us, window_us, centre_hz: middle, width_hz: 25_000, on_air_pm })
            }
        };

        if let Some(r) = reading {
            tally.on_reading(&r, |change| {
                said[says.min(2)] = Some(change);
                says += 1;
            });
            // The same reading through the rules as the crate states them, with the
            // windows kept one by one.
            counts.readings += 1;
            let low = r.centre_hz.saturating_sub(r.width_hz as u64 / 2);
            let high = low.saturating_add(r.width_hz as u64);
            let within = AIRTIME_SLICES.iter().position(|s| s.low_hz <= low && high <= s.high_hz);
            'rules: {
                let Some(at) = within else {
                    counts.outside += 1;
                    break 'rules;
                };
                let (kept, slice) = (&mut kept[at], AIRTIME_SLICES[at]);
                if r.window_us == 0 || r.window_us as u64 > PART_US || r.on_air_pm.is_some_and(|pm| pm > 1_000) {
                    counts.refused += 1;
                    break 'rules;
                }
                match kept.boot {
                    Some(counted_in) if r.boot < counted_in => {
                        counts.out_of_order += 1;
                        break 'rules;
                    }
                    Some(counted_in) if r.boot > counted_in => {
                        // a new clock: nothing counted on the old one can be set beside it
                        counts.restarts += 1;
                        if kept.above {
                            counts.no_longer += 1;
                            expected[expects] = Some(Change::NoLonger(NoLonger { slice, boot: r.boot, on_air_us: 0, at_us: r.start_us, restarted: true }));
                            expects += 1;
                        }
                        (kept.newest, kept.last, kept.above, kept.count) = (0, None, false, 0);
                    }
                    _ => {}
                }
                kept.boot = Some(r.boot);
                let again = kept.last.filter(|last| last.0 == r.start_us);
                if again.is_none() && kept.last.is_some_and(|last| r.start_us < last.1) {
                    counts.out_of_order += 1;
                    break 'rules;
                }
                let part = r.start_us / PART_US;
                if kept.newest.saturating_sub(part) >= PARTS as u64 {
                    counts.too_old += 1;
                    break 'rules;
                }
                kept.newest = kept.newest.max(part);
                match r.on_air_pm {
                    None => counts.not_measured += 1,
                    Some(share) => {
                        let on_air_us = (r.window_us as u64 * share as u64 / 1_000) as u32;
                        let end_us = r.start_us + r.window_us as u64;
                        match again {
                            // two readings of one window count once, by the larger
                            Some(last) => {
                                run.again += 1;
                                kept.windows[kept.count - 1].1 = on_air_us.max(last.2);
                                kept.last = Some((r.start_us, end_us.max(last.1), on_air_us.max(last.2)));
                            }
                            None => {
                                run.counted += 1;
                                kept.windows[kept.count] = (r.start_us, on_air_us);
                                kept.count += 1;
                                kept.last = Some((r.start_us, end_us, on_air_us));
                            }
                        }
                    }
                }
                if let Some(change) = say(kept, slice, factor, r.boot, r.start_us, &mut counts) {
                    expected[expects] = Some(change);
                    expects += 1;
                }
            }
        }

        assert_eq!((says, said), (expects, expected), "after {reading:?} at {now} in boot {boot}");
        assert_eq!(tally.stats(), counts);
        for change in said.iter().flatten() {
            match change {
                Change::Above(above) => {
                    // THE promise: that much was truly on air, inside one continuous hour
                    let truly = airtime_truly(on, above.from_us, above.until_us.max(above.from_us));
                    assert!(above.on_air_us <= truly && above.until_us.saturating_sub(above.from_us) <= PERIOD_US, "{above:?}, and {truly} was on air");
                    assert!(above.on_air_us > above.limit_us * factor as u64 && above.limit_us == PERIOD_US / 1_000 * above.slice.limit_pm as u64, "{above:?}");
                    fold(&mut run.digest, 1 + above.on_air_us);
                }
                Change::NoLonger(no_longer) => {
                    assert!(no_longer.on_air_us <= no_longer.slice.limit_us() && (!no_longer.restarted || no_longer.on_air_us == 0), "{no_longer:?}");
                    fold(&mut run.digest, no_longer.on_air_us << 1 | no_longer.restarted as u64);
                }
            }
        }
        // What the tally knows of each slice.
        let mut slices = 0;
        for (status, (kept, slice)) in tally.status().zip(kept.iter().zip(AIRTIME_SLICES)) {
            slices += 1;
            assert_eq!(
                (status.slice, status.boot, status.on_air_us, status.limit_us, status.from_us, status.last_end_us),
                (slice, kept.boot, kept.sum(), slice.limit_us(), kept.begins_us(), kept.last.map(|last| last.1)),
                "the slice at {}",
                slice.low_hz
            );
            assert_eq!(status.above_since_us.is_some(), kept.above);
            // THE promise again, of the sum as it stands: never more than was truly on
            // air from where the sum begins to the end of the last window counted, and
            // that stretch is never longer than the hour.
            let until_us = status.last_end_us.unwrap_or(0).max(status.from_us);
            let truly = airtime_truly(on, status.from_us, until_us);
            assert!(status.on_air_us <= truly && until_us - status.from_us <= PERIOD_US, "{status:?} says more than the {truly} that was on air");
            // while it stands above, it is above one device's limit
            assert!(!kept.above || status.on_air_us > slice.limit_us(), "{status:?}");
        }
        assert_eq!(slices, 3);
    }

    (run.dropped, run.restarts, run.above, run.no_longer) = ([counts.outside, counts.refused, counts.out_of_order, counts.too_old, counts.not_measured], counts.restarts, counts.above, counts.no_longer);
    run.on_air_us = [kept[0].sum(), kept[1].sum(), kept[2].sum()];
    run
}

/// The time something was on air in a slice within an hour, as `slice-airtime` adds it
/// up, held to that crate's promise that the sum is never too high. What must hold,
/// for any life [`airtime_under`] can read:
///
/// - **The sum is never more than was truly on air** from where it begins to the end
///   of the last window counted, and that stretch is never longer than the hour:
///   whatever the windows' lengths and order, with windows reported twice, late, from
///   another boot or overlapping, with time passing unreported, and across restarts.
///   The same holds of every report that a sum is above.
/// - **The sum is what a second count gives**, kept window by window and not in parts
///   of the hour: so it is not too low either, by this crate's own rules.
/// - **What is said changes only when it should**: above when the sum passes the
///   factor times one device's limit, no longer when it is back at or under the limit
///   or the unit started again, each once; and the counts are of what happened.
/// - A reading of a span in no slice, of a window of no length or longer than a part,
///   with a share above the whole, from an older boot, of a window that began before
///   the last one ended or older than the hour, counts for nothing.
/// - The same bytes give the same life.
pub fn airtime(data: &[u8]) {
    let first = airtime_under(data);
    assert_eq!(first, airtime_under(data), "the same life came out differently");
}

// ---- the share of a window something was on air in a slice, counted from spectra ------

/// The spectra a meter is made for, by two bits of the set-up: the centre of bin 0 in
/// hertz, the spacing, and how many bins. In the first, bins end on the slices' edges
/// and every slice is watched whole (four, two and two bins). In the second they are
/// half a bin off (three, one and one). In the third one bin fits the widest slice and
/// none the two others. In the fourth the edges lie on half hertz.
pub const METER_GEOMETRY: [(u64, u32, usize); 4] = [(868_012_500, 25_000, 80), (868_000_000, 25_000, 80), (868_050_000, 60_000, 30), (868_000_000, 33_333, 60)];
/// How far above the floor is on air, tenths of a decibel, by two bits of the set-up.
/// The last is reached only by a level near the highest there is, and by none when the
/// floor is above zero.
pub const METER_THRESHOLD_DB10: [i16; 4] = [60, 150, 0, i16::MAX];
/// The frames of a window, by two bits of the set-up.
pub const METER_WINDOW_FRAMES: [u32; 4] = [1, 3, 8, 40];
/// The floor a window's report states, tenths of a decibel.
pub const METER_FLOOR_DB10: [i16; 4] = [-900, -895, -600, i16::MAX];
/// The level of what is on air in a frame, against the limit: at it, a tenth of a
/// decibel under it, 30 dB over it, and as high as a level goes.
pub const METER_LEVEL_DB10: [i32; 4] = [0, -1, 300, 70_000];
/// From one frame to the next, µs.
pub const METER_FRAME_US: u32 = 10_000;
/// The windows of one life: with a minute between each they stay inside one hour.
pub const METER_WINDOWS: usize = 40;

/// What one [`airtime_meter`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeterRun {
    pub windows: u32,
    /// Slices that hold a whole bin.
    pub watched: u32,
    /// Windows that gave a share, and those that gave none: for want of a floor, for
    /// a floor that moved, for frames that were not the ones the detector counted.
    pub measured: u32,
    pub unmeasured: [u32; 3],
    /// Frames in measured windows in which a bin wholly in the slice was on air, and
    /// those in which anything in the slice was.
    pub on_frames: [u32; 3],
    pub true_frames: [u32; 3],
    /// What a tally fed with the readings holds for each slice at the end, µs.
    pub on_air_us: [u64; 3],
    /// Every share reported, folded together.
    pub digest: u64,
}

/// One life of `slice-airtime`'s meter, which counts from the spectra themselves the
/// share of a window in which anything was on air in a slice, over spectra this check
/// makes: it knows in which frames something was on air in each slice, and where.
///
/// Byte 0 is the set-up: bits 0 and 1 the spectra ([`METER_GEOMETRY`]), 2 and 3 the
/// threshold ([`METER_THRESHOLD_DB10`]), 4 and 5 the frames of a window
/// ([`METER_WINDOW_FRAMES`]). Then, up to [`METER_WINDOWS`] times, one byte for a
/// window and one for each of its frames.
///
/// A window's byte: bits 0 and 1 the floor its report states ([`METER_FLOOR_DB10`]);
/// bit 2, the floor moved; bit 3, the report counts one frame more than there were;
/// bit 5, the meter is not given the last frame (with bit 3: it is given none, and the
/// report counts none); bit 4, the meter is also handed two spectra of another length,
/// loud in every bin; bit 6, a minute passes after the window; bit 7, the unit starts
/// again after it.
///
/// A frame's byte: two bits for each slice (off; on in the lowest bin that lies wholly
/// in the slice; on in the highest; on in the bin below the lowest, which reaches over
/// the slice's edge or lies outside it), and bits 6 and 7 the level of whatever is on
/// ([`METER_LEVEL_DB10`]). Every other bin is 2 dB under the limit.
///
/// Panics where a property in [`airtime_meter`] does not hold.
pub fn meter_under(data: &[u8]) -> MeterRun {
    use slice_airtime::meter::{Meter, Watched};
    use slice_airtime::{Config as AirConfig, Slice, Tally};
    use steady_detector::{Config as SteadyConfig, WindowReport};
    fn fold(digest: &mut u64, value: u64) {
        for byte in value.to_le_bytes() {
            *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    let level = |db10: i32| db10.clamp(i16::MIN as i32, i16::MAX as i32) as i16;

    let setup = data.first().copied().unwrap_or(0);
    let (first_bin_hz, bin_hz, bins) = METER_GEOMETRY[(setup & 3) as usize];
    let threshold = METER_THRESHOLD_DB10[((setup >> 2) & 3) as usize];
    let frames = METER_WINDOW_FRAMES[((setup >> 4) & 3) as usize];
    let window_us = frames * METER_FRAME_US;
    let cfg = SteadyConfig { peak_threshold_db10: threshold, ..SteadyConfig::narrow(first_bin_hz, bin_hz, METER_FRAME_US) };

    // Where the bins lie, worked out here from their centres, in half hertz.
    let edges2 = |bin: usize| {
        let centre2 = 2 * (first_bin_hz + bin as u64 * bin_hz as u64);
        (centre2 - bin_hz as u64, centre2 + bin_hz as u64)
    };
    // the lowest and the highest bin that lie wholly in a slice
    let whole = |s: &Slice| {
        let inside = |bin: &usize| 2 * s.low_hz <= edges2(*bin).0 && edges2(*bin).1 <= 2 * s.high_hz;
        Some(((0..bins).find(inside)?, (0..bins).rfind(inside)?))
    };
    let placed: [Option<(usize, usize)>; 3] = [whole(&AIRTIME_SLICES[0]), whole(&AIRTIME_SLICES[1]), whole(&AIRTIME_SLICES[2])];
    let watched = placed.iter().flatten().count();

    // what a meter is not made of
    let far = Slice { low_hz: 1_000_000_000, high_hz: 1_000_100_000, limit_pm: 10 };
    let no_width = SteadyConfig { bin_hz: 0, first_bin_hz: 868_650_000, ..cfg };
    assert!(Meter::<3>::new(&no_width, bins, &AIRTIME_SLICES).is_none() && Meter::<2>::new(&cfg, bins, &AIRTIME_SLICES).is_none());
    assert!(Meter::<3>::new(&cfg, 0, &AIRTIME_SLICES).is_none() && Meter::<3>::new(&cfg, bins, &[]).is_none() && Meter::<3>::new(&cfg, bins, &[far]).is_none());
    let (backwards, too_wide) = (Slice { low_hz: 868_700_000, high_hz: 868_600_000, limit_pm: 10 }, Slice { low_hz: 868_600_000, high_hz: 868_600_000 + (1 << 32), limit_pm: 10 });
    assert!(Meter::<3>::new(&cfg, bins, &[AIRTIME_SLICES[0], backwards]).is_none() && Meter::<3>::new(&cfg, bins, &[AIRTIME_SLICES[0], too_wide]).is_none());
    // a bin that only reaches into a slice is not one in it
    let (first, _) = placed[0].expect("every set of spectra here has a bin in the widest slice");
    assert!(Meter::<3>::new(&cfg, first, &AIRTIME_SLICES[..1]).is_none() && Meter::<3>::new(&cfg, first + 1, &AIRTIME_SLICES[..1]).is_some());

    let mut meter = Meter::<3>::new(&cfg, bins, &AIRTIME_SLICES).expect("a slice that holds a whole bin");
    // The part of each slice it says it watches is the bins that lie wholly in it.
    let mut says = meter.metered();
    for (slice, (first, last)) in AIRTIME_SLICES.iter().zip(placed).filter_map(|(slice, bins)| Some((slice, bins?))) {
        assert_eq!(says.next(), Some(Watched { slice: *slice, low_hz: edges2(first).0 / 2, high_hz: edges2(last).1 / 2 }));
    }
    assert_eq!(says.next(), None);
    drop(says);
    // the order the slices are given in decides nothing: one that holds no whole bin does
    // not hide those after it
    let mut turned = AIRTIME_SLICES;
    turned.reverse();
    let turned = Meter::<3>::new(&cfg, bins, &turned).expect("the same slices");
    assert_eq!(turned.metered().count(), watched);
    assert!(turned.metered().all(|w| meter.metered().any(|of_the_first| of_the_first == w)));

    let mut tally = Tally::<3>::new(AirConfig { factor: 1 }, &AIRTIME_SLICES).expect("three slices of the plan");
    let (mut boot, mut now, mut floor) = (1u32, 0u64, None::<i16>);
    // what this boot's windows came to, by this check's own count
    let (mut counted_us, mut truly_us) = ([0u64; 3], [0u64; 3]);
    let (mut readings, mut not_measured, mut restarts, mut restarted) = (0u64, 0u64, 0u64, false);
    let mut run = MeterRun { windows: 0, watched: watched as u32, measured: 0, unmeasured: [0; 3], on_frames: [0; 3], true_frames: [0; 3], on_air_us: [0; 3], digest: 0xcbf2_9ce4_8422_2325 };
    let mut spectrum = [0i16; 81];

    for window in data.get(1..).unwrap_or(&[]).chunks_exact(1 + frames as usize).take(METER_WINDOWS) {
        run.windows += 1;
        let about = window[0];
        // on air is at or above the floor of the window before and the threshold
        let limit = floor.map(|floor| floor as i32 + threshold as i32);
        let (one_more, one_less) = (about & 0x08 != 0, about & 0x20 != 0);
        let given = match (one_more, one_less) {
            (true, true) => 0,
            (false, true) => frames - 1,
            _ => frames,
        };
        let (mut inside_on, mut truly_on) = ([0u32; 3], [0u32; 3]);
        for (at, frame) in window[1..].iter().take(given as usize).enumerate() {
            let quiet = level(limit.unwrap_or(-840) - 20);
            let loud = level(limit.unwrap_or(-840) + METER_LEVEL_DB10[(frame >> 6) as usize]);
            spectrum[..bins].fill(quiet);
            for (slice, (which, placed)) in AIRTIME_SLICES.iter().zip(placed.iter().enumerate()) {
                let on_air = limit.is_some_and(|limit| loud as i32 >= limit);
                let position = (frame >> (2 * which)) & 3;
                let bin = match (position, placed) {
                    (0, _) => continue,
                    (1, Some((first, _))) => *first,
                    (2, Some((_, last))) => *last,
                    (_, Some((first, _))) => first - 1,
                    // no whole bin in the slice: the bin its lower edge is in
                    (_, None) => ((2 * slice.low_hz - edges2(0).0) / (2 * bin_hz as u64)) as usize,
                };
                spectrum[bin] = loud;
                // the bin below the lowest reaches into the slice unless it ends on its edge
                let in_the_slice = position != 3 || edges2(bin).1 > 2 * slice.low_hz;
                inside_on[which] += (on_air && position != 3 && placed.is_some()) as u32;
                truly_on[which] += (on_air && in_the_slice) as u32;
            }
            assert!(meter.push_frame(&spectrum[..bins]));
            if about & 0x10 != 0 && at == 0 {
                // spectra of another length are not counted, as frames or as on air
                spectrum.fill(i16::MAX);
                assert!(!meter.push_frame(&spectrum[..bins - 1]) && !meter.push_frame(&spectrum[..bins + 1]) && !meter.push_frame(&[]));
            }
        }

        let report = WindowReport { start_us: now, frames: if one_more && !one_less { frames + 1 } else if one_more { 0 } else { frames }, floor_db10: METER_FLOOR_DB10[(about & 3) as usize], floor_moved: about & 4 != 0, spans: 0, detections: 0, lost: 0 };
        let why_not = if floor.is_none() {
            Some(0)
        } else if report.floor_moved {
            Some(1)
        } else if given != report.frames || given == 0 {
            Some(2)
        } else {
            None
        };
        match why_not {
            Some(why) => run.unmeasured[why] += 1,
            None => run.measured += 1,
        }
        let (mut out, mut count) = ([None; 3], 0usize);
        meter.close(boot, &report, window_us, |reading| {
            out[count.min(2)] = Some(reading);
            count += 1;
        });
        // One reading for each slice watched, in the slices' order, and none for another.
        assert_eq!(count, watched, "{out:?}");
        let mut out = out.iter().flatten();
        for (which, slice) in AIRTIME_SLICES.iter().enumerate().filter(|(which, _)| placed[*which].is_some()) {
            let reading = *out.next().expect("as many readings as slices watched");
            // it is of the slice, edge to edge, and of this window
            assert_eq!((reading.centre_hz - reading.width_hz as u64 / 2, reading.centre_hz - reading.width_hz as u64 / 2 + reading.width_hz as u64), (slice.low_hz, slice.high_hz), "{reading:?}");
            assert_eq!((reading.boot, reading.start_us, reading.window_us), (boot, now, window_us), "{reading:?}");
            // The share is the frames in which a bin wholly in the slice was at or above
            // the limit, of the frames given, cut to a whole thousandth: or none.
            let share = why_not.is_none().then(|| (inside_on[which] as u64 * 1_000 / given.max(1) as u64) as u16);
            assert_eq!(reading.on_air_pm, share, "{reading:?} with {} of {given} frames on air in window {}", inside_on[which], run.windows);
            readings += 1;
            match share {
                None => not_measured += 1,
                Some(share) => {
                    // THE promise: never more than was truly on air in the slice
                    assert!(share as u64 * given as u64 <= truly_on[which] as u64 * 1_000, "{reading:?} and {} frames were on air", truly_on[which]);
                    run.on_frames[which] += inside_on[which];
                    run.true_frames[which] += truly_on[which];
                    counted_us[which] += window_us as u64 * share as u64 / 1_000;
                    truly_us[which] += truly_on[which] as u64 * METER_FRAME_US as u64;
                }
            }
            fold(&mut run.digest, (which as u64) << 32 | share.map_or(0xFFFF, u64::from));
            tally.on_reading(&reading, |_| ());
        }
        restarts += if restarted { watched as u64 } else { 0 };
        restarted = false;
        // A tally takes every one of them as a reading of its slice, and its sum is the
        // shares' and never more than was truly on air.
        let stats = tally.stats();
        assert_eq!((stats.readings, stats.not_measured, stats.restarts), (readings, not_measured, restarts));
        assert_eq!((stats.outside, stats.refused, stats.out_of_order, stats.too_old), (0, 0, 0, 0), "{stats:?}");
        for (which, status) in tally.status().enumerate() {
            assert_eq!(status.on_air_us, counted_us[which], "{status:?}");
            assert!(status.on_air_us <= truly_us[which], "{status:?} says more than the {} that was on air", truly_us[which]);
            assert_eq!(status.boot, placed[which].map(|_| boot));
        }

        floor = Some(report.floor_db10);
        now += window_us as u64 + if about & 0x40 != 0 { 60_000_000 } else { 0 };
        if about & 0x80 != 0 {
            (boot, now, restarted) = (boot + 1, 0, true);
            (counted_us, truly_us) = ([0; 3], [0; 3]);
        }
    }
    let mut sums = tally.status().map(|status| status.on_air_us);
    run.on_air_us = [sums.next().unwrap_or(0), sums.next().unwrap_or(0), sums.next().unwrap_or(0)];
    run
}

/// The share of a window in which anything was on air in a slice, as `slice-airtime`'s
/// meter counts it from the spectra themselves. What must hold, for any life
/// [`meter_under`] can read:
///
/// - **The share is never more than was truly on air in the slice**, and it is exactly
///   the frames in which a bin that lies wholly in the slice was at or above the limit,
///   of the frames given, cut to a whole thousandth. A bin that reaches over the
///   slice's edge is not counted, whatever is in it; a level a tenth of a decibel
///   under the limit is not on air and one at the limit is.
/// - **The limit is the floor of the window before**, not of the one being counted;
///   there is no share before a first floor, when the floor moved, or when the meter
///   was not given exactly the frames the detector counted, or none.
/// - A spectrum of another length is refused and counts for nothing.
/// - There is one reading for each slice that holds a whole bin, of the slice edge to
///   edge and of the window as given, and the part the meter says it watches is those
///   bins. A meter is not made of a bin of no width, of more slices than it has room
///   for, of a slice that is no span, or when no slice holds a whole bin.
/// - **A tally takes every reading as one of its slice**, counts none as outside,
///   refused or out of order, and its sum is the shares' and never more than was truly
///   on air.
/// - The same bytes give the same life.
pub fn airtime_meter(data: &[u8]) {
    let first = meter_under(data);
    assert_eq!(first, meter_under(data), "the same life came out differently");
}

// ---- what records would cost the evidence graph: the ledger's rules -------------------

/// The storage of a life, by two bits of the set-up: places for nodes and for edges. With
/// 16 places there are two buckets or two sets, so every entry is within reach of every
/// other and "the least recently seen" can be checked against all of them.
pub const LEDGER_PLACES: [(usize, usize); 4] = [(16, 16), (16, 64), (64, 16), (64, 64)];
/// The most a writer may hold, nodes and edges. Bits 2 and 3 of the set-up say which one
/// the first writer has; the next writer has the next.
pub const LEDGER_QUOTA: [(u16, u16); 4] = [(64, 64), (4, 64), (64, 3), (6, 5)];
/// The window after which an entry not seen is gone, seconds, by bits 4 and 5.
pub const LEDGER_WINDOW_S: [u32; 4] = [1, 100, 3_600, rf_graph_cost::A2_WINDOW_S];
/// The writers of a life.
pub const LEDGER_OWNERS: [u8; 4] = [1, 2, 3, 255];
/// The steps of one life.
pub const LEDGER_STEPS: usize = 160;

/// What one [`graph_ledger`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerRun {
    pub steps: u32,
    /// Writes that stored an edge, that found it there, and that stored nothing: for the
    /// writer's node quota, for want of a place for a node, for its edge quota.
    pub stored: u32,
    pub seen: u32,
    pub refused: [u32; 3],
    /// Edges that made room for another: a writer's own at its quota, and the least
    /// recently seen of two full sets; of those, the ones still inside the window.
    pub replaced: u32,
    pub evicted: u32,
    pub premature: u32,
    /// Edges gone because they were not seen for the window.
    pub expired: u32,
    /// Nodes and edges held at the end.
    pub nodes: u32,
    pub edges: u32,
    /// What the ledger held at the end, folded together.
    pub digest: u64,
}

/// One life of `rf-graph-cost`'s ledger: records turned into graph writes by its `plan`
/// and stored under the rules it states, beside a second account kept here of who is
/// charged for what.
///
/// Byte 0 is the set-up: bits 0 and 1 the storage ([`LEDGER_PLACES`]), 2 and 3 the quotas
/// ([`LEDGER_QUOTA`]), 4 and 5 the window ([`LEDGER_WINDOW_S`]). Then three bytes a step,
/// up to [`LEDGER_STEPS`]. The first: bits 0 and 1 the writer ([`LEDGER_OWNERS`]), bits 2
/// to 4 the record, bits 5 to 7 the time since the step before (none, a second, half a
/// window, a second less than a window, a window, a second more). The two others name
/// sensors, bands, windows and ids, few of each so that they meet again. The records: an
/// aggregate stored every window, an aggregate stored on use, a change, a Remote ID
/// sender, a detection on up to three aggregates, a hypothesis on two supports, an
/// operational condition with or without its aggregate; and last, by the third byte, a
/// sweep or an edge of one of two kinds between two nodes that stand for what others
/// hold, which may be one node twice.
///
/// Time does not run backwards. Panics where a property in [`graph_ledger`] does not hold.
pub fn ledger_under(data: &[u8]) -> LedgerRun {
    use rf_graph_cost::{plan, EdgeKind, EdgeSlot, EdgeView, Form, Item, Ledger, NodeKind, NodeRef, NodeSlot, Outcome, Quota, Reason, Support, Window, Write, ENTRY_BYTES};
    const PLACES: usize = 64;
    type Edges = [Option<EdgeView>; PLACES];
    /// A node as this check accounts for it: who is charged for it, and since when.
    #[derive(Clone, Copy)]
    struct Charged {
        node: NodeRef,
        by: u8,
        first_s: u32,
    }
    fn list(ledger: &Ledger<'_>) -> Edges {
        let mut out = [None; PLACES];
        let mut held = ledger.edges();
        for place in out.iter_mut() {
            *place = held.next();
        }
        assert!(held.next().is_none(), "more edges than places");
        out
    }
    fn find(edges: &Edges, w: &Write) -> Option<EdgeView> {
        edges.iter().flatten().find(|e| e.kind == w.kind && e.from == w.from && e.to == w.to).copied()
    }
    let touches = |edges: &Edges, node: NodeRef| edges.iter().flatten().any(|e| e.from == node || e.to == node);
    fn fold(digest: &mut u64, value: u64) {
        for byte in value.to_le_bytes() {
            *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }

    let setup = data.first().copied().unwrap_or(0);
    let (node_places, edge_places) = LEDGER_PLACES[(setup & 3) as usize];
    let window_s = LEDGER_WINDOW_S[((setup >> 4) & 3) as usize];
    let quota = |at: usize| {
        let (nodes, edges) = LEDGER_QUOTA[(at + (setup >> 2) as usize) & 3];
        Quota { nodes, edges }
    };
    let (mut node_store, mut edge_store) = ([NodeSlot::EMPTY; PLACES], [EdgeSlot::EMPTY; PLACES]);
    // what a ledger is not made over
    assert!(Ledger::new(&mut node_store[..8], &mut edge_store, window_s).is_none() && Ledger::new(&mut node_store, &mut edge_store[..20], window_s).is_none());
    assert!(Ledger::new(&mut node_store, &mut edge_store, 0).is_none());
    let mut ledger = Ledger::new(&mut node_store[..node_places], &mut edge_store[..edge_places], window_s).expect("whole buckets and sets");
    for (at, owner) in LEDGER_OWNERS.iter().enumerate() {
        ledger.set_quota(*owner, quota(at));
    }

    let mut run = LedgerRun { steps: 0, stored: 0, seen: 0, refused: [0; 3], replaced: 0, evicted: 0, premature: 0, expired: 0, nodes: 0, edges: 0, digest: 0xcbf2_9ce4_8422_2325 };
    let mut charged: [Option<Charged>; PLACES] = [None; PLACES];
    let mut refused_of = [0u32; 4];
    let mut created = 0u64;
    let mut now = 0u32;

    for &[what, a, b] in data.get(1..).unwrap_or(&[]).as_chunks::<3>().0.iter().take(LEDGER_STEPS) {
        run.steps += 1;
        let at = (what & 3) as usize;
        let owner = LEDGER_OWNERS[at];
        now += [0, 0, 1, 1, window_s / 2, window_s - 1, window_s, window_s + 1][(what >> 5) as usize];
        let window_of = |a: u8, b: u8| Window { sensor: (a & 3) as u32, band: ((a >> 2) & 3) as u32, window: (b & 15) as u64 };
        let form = if b & 0x80 != 0 { Form::OnUse } else { Form::EveryWindow };
        let on = [window_of(a, b), window_of(a, b.wrapping_add(1)), window_of(a.wrapping_add(4), b)];
        let supports = [Support::Detection((b & 7) as u64), Support::RemoteId((a & 7) as u64)];
        let record = (what >> 2) & 7;
        let item = match record {
            0 | 1 => Some(Item::Aggregate(on[0])),
            2 => Some(Item::Change(on[0])),
            3 => Some(Item::RemoteId { sensor: (a & 3) as u32, key: (b & 7) as u64 }),
            4 => Some(Item::Detection { id: ((a >> 4) & 7) as u64, on: &on[..1 + (b >> 4 & 3) as usize % 3] }),
            5 => Some(Item::Hypothesis { id: ((a >> 4) & 7) as u64, rests_on: &supports }),
            6 => Some(Item::Operational { sensor: (a & 3) as u32, condition: 1 + ((a >> 2) & 7), since_s: (b & 3) as u32, on: (b & 0x40 != 0).then_some(on[0]) }),
            _ => None,
        };
        let form = match record {
            0 => Form::EveryWindow,
            1 => Form::OnUse,
            _ => form,
        };
        // The writes the record causes: as many as stated, and only of the kinds stated.
        let (mut writes, mut count) = ([None; 8], 0usize);
        if let Some(item) = &item {
            let said = plan(item, form, |w| {
                writes[count.min(7)] = Some(w);
                count += 1;
            });
            let expected = match (*item, form) {
                (Item::Change(_), Form::OnUse) => 2,
                (Item::Aggregate(_) | Item::Change(_) | Item::RemoteId { .. }, _) => 1,
                (Item::Detection { on, .. }, _) => 2 * on.len(),
                (Item::Hypothesis { rests_on, .. }, _) => rests_on.len(),
                (Item::Operational { on, .. }, _) => if on.is_some() { 3 } else { 1 },
            };
            assert_eq!((said, count), (expected, expected), "{item:?}");
            for w in writes.iter().flatten() {
                let kinds = matches!(
                    (w.kind, w.from.kind, w.to.kind),
                    (EdgeKind::ObservedBy, NodeKind::Observation | NodeKind::Band | NodeKind::RemoteId, NodeKind::Sensor)
                        | (EdgeKind::FiredOn, NodeKind::Detection, NodeKind::Observation)
                        | (EdgeKind::RestsOn, NodeKind::Explanation, NodeKind::Detection | NodeKind::RemoteId)
                        | (EdgeKind::About, NodeKind::OperationalAlert, NodeKind::Sensor | NodeKind::Observation)
                );
                assert!(kinds, "{w:?}");
            }
            // an aggregate nothing refers to is a node of its own only in the first form
            if let Item::Aggregate(_) = item {
                assert_eq!(writes[0].map(|w| w.from.kind), Some(if form == Form::OnUse { NodeKind::Band } else { NodeKind::Observation }));
            }
        } else if b & 1 != 0 {
            let kind = if b & 2 != 0 { EdgeKind::RestsOn } else { EdgeKind::Other };
            writes[0] = Some(Write { kind, from: NodeRef::other((a & 15) as u64), to: NodeRef::other((a >> 4) as u64) });
        } else {
            // A sweep takes every edge not seen for the window and nothing else.
            let before = list(&ledger);
            ledger.sweep(now);
            let after = list(&ledger);
            let mut left = before.iter().flatten().filter(|e| now - e.last_s < window_s);
            for e in after.iter().flatten() {
                assert_eq!(left.next(), Some(e));
            }
            assert!(left.next().is_none(), "a sweep took an edge inside the window");
            run.expired += (before.iter().flatten().count() - after.iter().flatten().count()) as u32;
            for place in charged.iter_mut() {
                if place.is_some_and(|c| !touches(&after, c.node)) {
                    *place = None;
                }
            }
        }

        for w in writes.iter().flatten() {
            let before = list(&ledger);
            let counters = ledger.counters();
            let outcome = ledger.write(owner, *w, now);
            let after = list(&ledger);
            let there = find(&before, w);
            let stale = there.is_some_and(|e| now - e.last_s >= window_s);
            // What stands once an entry of the same name that was not seen for a window is gone.
            let mut standing = before;
            if stale {
                run.expired += 1;
                for place in standing.iter_mut() {
                    if place.is_some_and(|e| e.kind == w.kind && e.from == w.from && e.to == w.to) {
                        *place = None;
                    }
                }
                for place in charged.iter_mut() {
                    if place.is_some_and(|c| !touches(&standing, c.node)) {
                        *place = None;
                    }
                }
            }
            let is_charged = |node: NodeRef| charged.iter().flatten().any(|c| c.node == node);
            let held_nodes = charged.iter().flatten().count();
            let own_nodes = charged.iter().flatten().filter(|c| c.by == owner).count();
            let own_edges = standing.iter().flatten().filter(|e| e.by == owner).count();
            let needed = !is_charged(w.from) as usize + (w.to != w.from && !is_charged(w.to)) as usize;
            // Of the edges that stood, which went; the rest are as they were.
            let mut gone: Option<EdgeView> = None;
            for e in standing.iter().flatten() {
                let key = Write { kind: e.kind, from: e.from, to: e.to };
                match find(&after, &key) {
                    None => {
                        assert!(gone.is_none(), "one write took two edges: {gone:?} and {e:?}");
                        gone = Some(*e);
                    }
                    Some(now_is) => assert!(now_is == *e || key == *w, "{w:?} changed {e:?} to {now_is:?}"),
                }
            }
            let now_there = find(&after, w);
            match outcome {
                Outcome::Seen => {
                    let was = there.filter(|_| !stale).expect("seen, and it was not there");
                    assert_eq!(now_there, Some(EdgeView { count: was.count.saturating_add(1), last_s: now, ..was }));
                    assert!(gone.is_none());
                    run.seen += 1;
                }
                Outcome::Stored => {
                    assert!(there.is_none() || stale, "{w:?} was there");
                    assert_eq!(now_there, Some(EdgeView { kind: w.kind, from: w.from, to: w.to, by: owner, class: w.kind.class(), count: 1, last_s: now, first_h: (now / 3_600) as u16 }));
                    let at_quota = own_edges >= quota(at).edges as usize;
                    match gone {
                        None => assert!(!at_quota, "{w:?} was stored above the quota"),
                        Some(e) if at_quota => {
                            assert_eq!(e.by, owner, "at its quota a writer took another's edge");
                            run.replaced += 1;
                        }
                        Some(e) => {
                            assert!(standing.iter().flatten().count() >= 16, "an edge was pushed out of a set that had room");
                            run.evicted += 1;
                            run.premature += (now - e.last_s < window_s) as u32;
                        }
                    }
                    // with two sets every edge is in reach, and the one that went was the oldest
                    if let Some(e) = gone.filter(|_| edge_places == 16) {
                        assert!(standing.iter().flatten().filter(|o| !at_quota || o.by == owner).all(|o| o.last_s >= e.last_s), "{e:?} went and was not the least recently seen");
                    }
                    run.stored += 1;
                }
                Outcome::Refused(why) => {
                    // A refused write stores nothing, and takes nothing from anyone.
                    assert!(there.is_none() || stale);
                    assert!(now_there.is_none() && gone.is_none(), "{w:?} was refused ({why:?}) and {gone:?} went for it");
                    let over = own_nodes + needed > quota(at).nodes as usize;
                    match why {
                        Reason::NodeQuota => assert!(needed > 0 && over),
                        Reason::Bucket => assert!(needed > 0 && !over && held_nodes + needed > 16),
                        // the last of the three: only when there was a place for a node
                        Reason::EdgeQuota => assert!(own_edges >= quota(at).edges as usize && edge_places > 16 && !(needed > 0 && (over || node_places == 16 && held_nodes == 16))),
                    }
                    run.refused[why as usize] += 1;
                    refused_of[at] += 1;
                }
            }
            if !matches!(outcome, Outcome::Refused(_)) && !matches!(outcome, Outcome::Seen) {
                assert!(needed == 0 || own_nodes + needed <= quota(at).nodes as usize, "{w:?} was stored above the node quota");
            }
            // Who is charged: a node that was there stays with the writer that brought it; one
            // that was not is charged to this one; one without an edge is gone.
            for place in charged.iter_mut() {
                if place.is_some_and(|c| !touches(&after, c.node)) {
                    *place = None;
                }
            }
            for node in [w.from, w.to] {
                if touches(&after, node) && !charged.iter().flatten().any(|c| c.node == node) {
                    let free = charged.iter_mut().find(|c| c.is_none()).expect("no more nodes than places");
                    *free = Some(Charged { node, by: owner, first_s: now });
                    created += 1;
                }
            }
            let c = ledger.counters();
            assert_eq!((c.nodes_created, c.edges_created), (created, run.stored as u64), "after {w:?}: {outcome:?}");
            assert_eq!((c.quota_replacements, c.evictions, c.premature), (run.replaced as u64, run.evicted as u64, run.premature as u64), "after {w:?}: {outcome:?}, before {counters:?}");
            assert_eq!([c.node_quota_drop, c.bucket_drop, c.edge_quota_drop], run.refused.map(u64::from));
            assert_eq!(ledger.has(w.from), touches(&after, w.from));
            assert_eq!(ledger.has(w.to), touches(&after, w.to));
        }

        // The ledger's own account against the one kept here.
        let held = list(&ledger);
        let edges = held.iter().flatten().count();
        let nodes = charged.iter().flatten().count();
        assert_eq!((ledger.nodes_held() as usize, ledger.edges_held() as usize), (nodes, edges));
        assert_eq!(ledger.bytes_held(), ((nodes + edges) * ENTRY_BYTES) as u64);
        for c in charged.iter().flatten() {
            assert!(touches(&held, c.node) && ledger.has(c.node), "{:?} is held and no edge points at it", c.node);
            assert_eq!(ledger.first_seen(c.node), Some(c.first_s), "{:?}", c.node);
        }
        for e in held.iter().flatten() {
            assert!(charged.iter().flatten().any(|c| c.node == e.from) && charged.iter().flatten().any(|c| c.node == e.to), "{e:?} points at a node that is not held");
            assert_eq!(e.class, e.kind.class());
        }
        for (at, owner) in LEDGER_OWNERS.iter().enumerate() {
            let is = Quota { nodes: charged.iter().flatten().filter(|c| c.by == *owner).count() as u16, edges: held.iter().flatten().filter(|e| e.by == *owner).count() as u16 };
            assert_eq!(ledger.held(*owner), is, "writer {owner}");
            // THE promise: no writer holds more than its quota
            assert!(is.nodes <= quota(at).nodes && is.edges <= quota(at).edges, "writer {owner} holds {is:?} and may hold {:?}", quota(at));
            assert_eq!(ledger.refused(*owner), refused_of[at]);
        }
        for kind in [NodeKind::Sensor, NodeKind::Band, NodeKind::Observation, NodeKind::RemoteId, NodeKind::Detection, NodeKind::Explanation, NodeKind::OperationalAlert, NodeKind::Other] {
            assert_eq!(ledger.count_nodes(kind) as usize, charged.iter().flatten().filter(|c| c.node.kind == kind).count());
        }
        for kind in [EdgeKind::ObservedBy, EdgeKind::FiredOn, EdgeKind::RestsOn, EdgeKind::About, EdgeKind::Other] {
            assert_eq!(ledger.count_edges(kind) as usize, held.iter().flatten().filter(|e| e.kind == kind).count());
        }
    }

    // A writer that was given no quota stores nothing.
    let last = Write { kind: EdgeKind::Other, from: NodeRef::other(1_000), to: NodeRef::other(1_001) };
    assert_eq!((ledger.write(9, last, now), ledger.held(9), ledger.refused(9)), (Outcome::Refused(Reason::NodeQuota), Quota::default(), 1));

    (run.nodes, run.edges) = (ledger.nodes_held(), ledger.edges_held());
    for e in ledger.edges() {
        fold(&mut run.digest, (e.kind as u64) << 56 | (e.by as u64) << 48 | (e.count as u64) << 32 | e.last_s as u64);
        fold(&mut run.digest, e.from.id ^ e.to.id.rotate_left(32));
    }
    run
}

/// Records as writes to an evidence graph, and the ledger that stores them under the
/// graph's rules, as `rf-graph-cost` models them. What must hold, for any life
/// [`ledger_under`] can read:
///
/// - **No writer ever holds more than its quota**, of nodes or of edges, and what the
///   ledger says a writer holds is what a second account gives.
/// - **A node lives only while an edge points at it**, stays charged to the writer that
///   brought it, with the time it was first written, until its last edge is gone; and no
///   edge points at a node that is not held.
/// - **A write that is refused stores nothing and takes nothing**: no edge goes to make
///   room for one that is not stored. A write that is stored takes at most one edge: the
///   writer's own when it is at its quota, and otherwise one of at least sixteen. Where
///   every edge is in reach it is the least recently seen of them.
/// - A repeated edge adds one to its count and renews its time and nothing else; one not
///   seen for a window counts as gone and is stored as new. No other edge is changed.
/// - A sweep takes every edge not seen for the window and nothing else.
/// - Every refusal has the reason stated for it, and the counters are of what happened.
/// - A record causes as many writes as stated, of the kinds stated. None is of the kinds
///   that stand for what others hold.
/// - The same bytes give the same life.
pub fn graph_ledger(data: &[u8]) {
    let first = ledger_under(data);
    assert_eq!(first, ledger_under(data), "the same life came out differently");
}

// ---- where a span lies in the band plan -----------------------------------------------

/// How far from a band's edge a span's edge is put, Hz.
pub const SPAN_OFF_HZ: [i64; 8] = [0, -1, 1, 0, -12_500, 12_500, -40_000_000, 300_000_000];
/// The spans of one input.
pub const SPAN_STEPS: usize = 64;

/// What one [`band_lookup`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanRun {
    pub spans: u32,
    /// Bands that hold a span whole, bands a span reaches into, and stated frequencies a
    /// span covers.
    pub contained: u32,
    pub met: u32,
    pub covered: u32,
    /// Spans whose lower edge would lie below zero.
    pub clipped: u32,
    /// Every answer, folded together.
    pub digest: u64,
}

/// Spans looked up in `band-plan`, four bytes each, up to [`SPAN_STEPS`]. The first byte,
/// modulo 4, says how the three others are read:
///
/// 0. From an edge of one band to an edge of another: the second and the third byte name
///    the bands, bits 2 and 3 of the first which edges, and the fourth how far from each
///    ([`SPAN_OFF_HZ`]). A name with its highest bit set is a stated frequency instead.
/// 1. One frequency: that first edge.
/// 2. A centre that is an edge of a band and a width of a power of two, from 1 Hz to the
///    widest there is.
/// 3. A low or a very high centre: a power of two, with a width of another.
///
/// Panics where a property in [`band_lookup`] does not hold.
pub fn spans_under(data: &[u8]) -> SpanRun {
    use band_plan::{containing, covering, meeting, Mhz, BANDS, CENTRES};
    use core::fmt::Write as _;
    fn fold(digest: &mut u64, value: u64) {
        for byte in value.to_le_bytes() {
            *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    /// Text of a frequency: twenty digits and a point at the most.
    struct Text {
        bytes: [u8; 24],
        len: usize,
    }
    impl core::fmt::Write for Text {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for b in s.bytes() {
                *self.bytes.get_mut(self.len).ok_or(core::fmt::Error)? = b;
                self.len += 1;
            }
            Ok(())
        }
    }
    let edge = |name: u8, upper: bool, off: u8| {
        let band = &BANDS[name as usize % BANDS.len()];
        let hz = match (name & 0x80 != 0, upper) {
            (true, _) => CENTRES[(name & 0x7F) as usize % CENTRES.len()].hz,
            (false, true) => band.high_hz,
            (false, false) => band.low_hz,
        };
        hz.saturating_add_signed(SPAN_OFF_HZ[(off & 7) as usize])
    };

    let mut run = SpanRun { spans: 0, contained: 0, met: 0, covered: 0, clipped: 0, digest: 0xcbf2_9ce4_8422_2325 };
    for &[how, a, b, c] in data.as_chunks::<4>().0.iter().take(SPAN_STEPS) {
        run.spans += 1;
        let one = edge(a, how & 4 != 0, c);
        let (centre_hz, width_hz) = match how & 3 {
            0 => {
                let other = edge(b, how & 8 != 0, c >> 3);
                let (low, high) = (one.min(other), one.max(other));
                (low + (high - low) / 2, high - low)
            }
            1 => (one, 0),
            2 => (one, u64::MAX >> (b & 63)),
            _ => (u64::MAX >> (a & 63), u64::MAX >> (b & 63)),
        };
        // The span as stated: half its width below its centre and the rest above. Worked
        // out in 128 bits, where neither edge can run into an end.
        let low = centre_hz as i128 - (width_hz / 2) as i128;
        let high = low + width_hz as i128;
        run.clipped += (low < 0) as u32;
        let holds = |b: &band_plan::Band| b.low_hz as i128 <= low && high <= b.high_hz as i128;
        let meets = |b: &band_plan::Band| if width_hz == 0 { holds(b) } else { (b.low_hz as i128) < high && low < b.high_hz as i128 };

        // Every band that holds the whole span, once each, the narrowest first and two of
        // one width in the table's order; and then no more, however often one asks.
        let mut found = containing(centre_hz, width_hz);
        let (mut count, mut last) = (0usize, None::<(u64, usize)>);
        for _ in 0..BANDS.len() {
            let Some(band) = found.next() else { break };
            let place = BANDS.iter().position(|b| b == band).expect("a band of the table");
            assert!(holds(band), "{centre_hz} Hz, {width_hz} Hz wide, is not in {band:?}");
            let key = (band.high_hz - band.low_hz, place);
            assert!(last.is_none_or(|last| last < key), "{band:?} after a wider one, or twice");
            last = Some(key);
            count += 1;
            fold(&mut run.digest, place as u64);
        }
        assert_eq!(count, BANDS.iter().filter(|b| holds(b)).count(), "{centre_hz} Hz, {width_hz} Hz wide");
        assert!((0..3).all(|_| found.next().is_none()));
        run.contained += count as u32;

        // Every band it reaches into, in the table's order.
        assert!(meeting(centre_hz, width_hz).eq(BANDS.iter().filter(|b| meets(b))), "{centre_hz} Hz, {width_hz} Hz wide, runs from {low} to {high}");
        assert!(containing(centre_hz, width_hz).all(|held| meeting(centre_hz, width_hz).any(|met| held == met)));
        run.met += meeting(centre_hz, width_hz).count() as u32;
        // Every stated frequency it covers, lowest first.
        assert!(covering(centre_hz, width_hz).eq(CENTRES.iter().filter(|c| low <= c.hz as i128 && c.hz as i128 <= high)), "{centre_hz} Hz, {width_hz} Hz wide, runs from {low} to {high}");
        run.covered += covering(centre_hz, width_hz).count() as u32;
        fold(&mut run.digest, (run.met as u64) << 32 | run.covered as u64);

        // A slice of `slice-airtime` holds a span when the band it was made from does.
        if let Ok(width) = u32::try_from(width_hz) {
            for slice in slice_airtime::slices() {
                assert_eq!(slice.holds(centre_hz, width), slice.low_hz as i128 <= low && high <= slice.high_hz as i128, "{slice:?}");
            }
        }

        // A frequency printed in megahertz reads back as itself, with no decimal it does
        // not need.
        for hz in [centre_hz, width_hz] {
            let mut text = Text { bytes: [0; 24], len: 0 };
            assert!(write!(text, "{}", Mhz(hz)).is_ok(), "{hz} takes more than 24 characters");
            let text = &text.bytes[..text.len];
            let point = text.iter().position(|b| *b == b'.').unwrap_or(text.len());
            let digits = |s: &[u8]| s.iter().fold(0u128, |n, d| {
                assert!(d.is_ascii_digit());
                n * 10 + (d - b'0') as u128
            });
            let part = text.get(point + 1..).unwrap_or(&[]);
            assert!(part.len() <= 6 && part.last() != Some(&b'0') && (part.is_empty() == (point == text.len())));
            assert_eq!(digits(&text[..point]) * 1_000_000 + digits(part) * 10u128.pow(6 - part.len() as u32), hz as u128);
        }
    }
    run
}

/// Where a span lies, as `band-plan` looks it up. What must hold, for any span a centre
/// and a width of 64 bits can state:
///
/// - **`containing` gives every band that holds the whole span** and no other, once each,
///   the narrowest first, and ends.
/// - **`meeting` gives every band the span reaches into**, in the table's order, and
///   **`covering` every stated frequency in it**, lowest first: also for a span whose lower
///   edge would lie below zero, which reaches no higher for that.
/// - A band that holds a span is one it meets.
/// - `slice-airtime`'s slices hold the spans their bands hold.
/// - A frequency printed in megahertz reads back as itself.
///
/// A label is where a frequency lies in a published plan. Nothing here says what was
/// transmitting.
pub fn band_lookup(data: &[u8]) {
    let first = spans_under(data);
    assert_eq!(first, spans_under(data), "the same spans came out differently");
}

// ---- two nodes and the link between them ----------------------------------------------

/// The steps of one life of two nodes.
pub const EXCHANGE_STEPS: usize = 256;
/// The waits of the sending node, by bits 2 and 3 of the set-up, microseconds.
pub const EXCHANGE_WAITS_US: [(u64, u64); 4] = [(1_000_000, 300_000_000), (1_000_000, 1_000_000), (500_000, 8_000_000), (2_000_000, 7_000_000)];
/// How long a step lets pass, microseconds.
pub const EXCHANGE_PASS_US: [u64; 8] = [1_000, 499_999, 500_000, 1_000_000, 2_000_000, 60_000_000, 300_000_000, 3_600_000_000];
/// Numbers a peer that lies gives its records.
pub const EXCHANGE_NUMBERS: [u64; 8] = [0, 1, 2, 3, 9, 1 << 40, u64::MAX - 1, u64::MAX];
/// How far off the times of a record are said to be; the limit is the third.
const EXCHANGE_OFF_US: [u32; 4] = [0, 5_000, 100_000, 100_001];
const EXCHANGE_ORIGIN: u32 = 0x51;
const EXCHANGE_LIAR: u32 = 0x52;

/// What one [`node_exchange()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExchangeRun {
    /// Records the first node measured, and frames it sent for them; waits that ran out
    /// and records overwritten, over all its lives.
    pub measured: u32,
    pub frames: u32,
    pub waits_out: u32,
    pub overwritten: u32,
    /// Of the first node's: taken, set aside, missing, repeated, early, over the rate, and
    /// starts the second node saw.
    pub taken: u32,
    pub set_aside: u32,
    pub missing: u32,
    pub repeated: u32,
    pub early: u32,
    pub over_rate: u32,
    pub restarts: u32,
    /// Taken from the peer that lies.
    pub lies: u32,
    /// Everything taken and everything said missing, folded together.
    pub digest: u64,
}

/// The receiving side for one peer, kept a second time.
#[derive(Clone, Copy)]
struct ExchangeModel {
    key_ref: u32,
    at: Option<node_exchange::Position>,
    /// What the peer has used of its allowance, in records times microseconds a second.
    used: u128,
    heard_us: u64,
    gap: u128,
    first: bool,
    restarted: bool,
    stats: node_exchange::Received,
}

impl ExchangeModel {
    fn new(key_ref: u32, at: Option<node_exchange::Position>, now_us: u64) -> Self {
        let owed = at.map(|at| at.owed).unwrap_or_default();
        ExchangeModel { key_ref, at, used: 0, heard_us: now_us, gap: owed.missing as u128, first: false, restarted: owed.restarted, stats: Default::default() }
    }

    /// Hands `bytes` to the table and holds the answer to what it must be. Gives the
    /// answer, and the numbers this datagram showed can never arrive.
    fn hand<const P: usize>(&mut self, peers: &mut node_exchange::Peers<P>, slot: usize, bytes: &[u8], now_us: u64, common: Option<node_exchange::Common>, limits: node_exchange::Limits) -> (node_exchange::Answer, core::ops::Range<u64>) {
        use node_exchange::{body, encode, head, Ack, Aside, Detail, Position, Refusal, Verdict};
        let answer = peers.on_record(slot, bytes, now_us, common);
        self.used = self.used.saturating_sub((now_us - self.heard_us) as u128 * limits.rate_per_s as u128);
        self.heard_us = now_us;
        let mut lost = 0..0;
        let (expected, ack) = 'said: {
            if self.used + 1_000_000 > limits.burst as u128 * 1_000_000 {
                self.stats.over_rate += 1;
                break 'said (Some(Refusal::OverRate), None);
            }
            self.used += 1_000_000;
            let Some(h) = head(bytes) else {
                assert!(bytes.len() != node_exchange::RECORD_LEN || bytes[0] != 0 || bytes[16..24] == [0xFF; 8] || u64::from_le_bytes(bytes[24..32].try_into().unwrap()) > u64::from_le_bytes(bytes[16..24].try_into().unwrap()));
                self.stats.unreadable += 1;
                break 'said (Some(Refusal::Unreadable), None);
            };
            assert!(h.oldest <= h.number && h.number < u64::MAX && bytes.len() == node_exchange::RECORD_LEN && bytes[0] == 0);
            if h.origin != self.key_ref {
                self.stats.wrong_origin += 1;
                break 'said (Some(Refusal::WrongOrigin { named: h.origin }), None);
            }
            let begins = match self.at {
                Some(at) if h.epoch < at.epoch => {
                    self.stats.old_epoch += 1;
                    break 'said (Some(Refusal::OldEpoch { epoch: h.epoch }), None);
                }
                Some(at) if h.epoch == at.epoch => at.next,
                Some(_) => {
                    self.restarted = true;
                    self.stats.restarts += 1;
                    0
                }
                None if h.number != h.oldest => {
                    self.stats.early += 1;
                    let ack = Ack { origin: h.origin, epoch: h.epoch, next: h.oldest };
                    break 'said (Some(Refusal::Early { expected: h.oldest }), Some(ack));
                }
                None => {
                    self.first = true;
                    h.oldest
                }
            };
            let waits_for = begins.max(h.oldest);
            lost = begins..waits_for;
            self.gap += (waits_for - begins) as u128;
            self.stats.missing = self.stats.missing.saturating_add(waits_for - begins);
            let its_turn = h.number == waits_for;
            let next = waits_for + its_turn as u64;
            self.at = Some(Position { epoch: h.epoch, next, owed: Default::default() });
            let ack = Some(Ack { origin: h.origin, epoch: h.epoch, next });
            if !its_turn {
                let early = h.number > waits_for;
                *(if early { &mut self.stats.early } else { &mut self.stats.repeated }) += 1;
                break 'said (Some(if early { Refusal::Early { expected: waits_for } } else { Refusal::Repeated }), ack);
            }
            let aside = match body(bytes) {
                Err(field) => Some(Aside::Field(field)),
                Ok(s) => {
                    // one form for one record, and no field that cannot be
                    assert_eq!(encode(&h, &s), bytes);
                    assert!(s.window_us > 0 && s.centre_khz > 0 && s.width_khz > 0);
                    let ends = s.start_us as u128 + s.window_us as u128;
                    assert!(ends <= u64::MAX as u128 && s.steady_us as u128 + s.window_us as u128 <= u64::MAX as u128);
                    assert!(match s.detail {
                        Detail::Occupancy { occupancy_pm, .. } => occupancy_pm <= 1_000,
                        Detail::Floor { covered_pm } => covered_pm != 0 && covered_pm <= 1_000,
                        Detail::Span { on_air_pm, .. } => on_air_pm.unwrap_or(0) <= 1_000,
                    });
                    if s.source == sensor_ingest::TimeSource::None {
                        assert_eq!((s.start_us, s.uncertainty_us), (0, 0));
                        None
                    } else if s.uncertainty_us > limits.max_uncertainty_us {
                        Some(Aside::Uncertain)
                    } else if common.is_some_and(|own| ends > own.now_us as u128 + own.uncertainty_us as u128 + s.uncertainty_us as u128) {
                        Some(Aside::Future)
                    } else {
                        None
                    }
                }
            };
            if let Some(why) = aside {
                self.stats.set_aside += 1;
                break 'said (Some(Refusal::SetAside(why)), ack);
            }
            self.stats.taken += 1;
            (None, ack)
        };
        assert_eq!(answer.ack, ack);
        match (answer.verdict, expected) {
            (Verdict::Refused(why), Some(expected)) => assert_eq!(why, expected),
            (Verdict::Taken(d), None) => {
                let h = head(bytes).expect("it was taken");
                assert_eq!((d.peer, d.epoch, d.number, d.received_us), (self.key_ref, h.epoch, h.number, now_us));
                assert_eq!((d.missing_before as u128, d.first, d.restarted), (self.gap.min(u64::MAX as u128), self.first, self.restarted));
                assert_eq!((d.time_checked, Ok(d.summary)), (common.is_some() && d.summary.source != sensor_ingest::TimeSource::None, body(bytes)));
                (self.gap, self.first, self.restarted) = (0, false, false);
            }
            (verdict, expected) => panic!("{verdict:?} where {expected:?} was due"),
        }
        let owed = node_exchange::Owed { missing: self.gap.min(u64::MAX as u128) as u64, restarted: self.restarted };
        assert_eq!((peers.stats(slot), peers.position(slot)), (Some(self.stats), self.at.map(|at| node_exchange::Position { owed, ..at })));
        (answer, lost)
    }
}

/// The sending side, kept a second time: one life of it.
struct ExchangeSender<const N: usize> {
    outbox: node_exchange::Outbox<N>,
    epoch: u32,
    waits: (u64, u64),
    count: u64,
    oldest: u64,
    acked: u64,
    /// The next number to go out, and one past the highest that ever did.
    cursor: u64,
    reached: u64,
    overwritten: u64,
    frames: u64,
    waits_out: u64,
    /// Waits that ran out since anything new was heard.
    unheard: u32,
    due_us: Option<u64>,
}

impl<const N: usize> ExchangeSender<N> {
    fn new(epoch: u32, waits: (u64, u64)) -> Self {
        let outbox = node_exchange::Outbox::new(EXCHANGE_ORIGIN, epoch, node_exchange::Waits { first_us: waits.0, most_us: waits.1 }).expect("waits that can be");
        ExchangeSender { outbox, epoch, waits, count: 0, oldest: 0, acked: 0, cursor: 0, reached: 0, overwritten: 0, frames: 0, waits_out: 0, unheard: 0, due_us: None }
    }

    fn holds(&self) {
        assert_eq!(self.outbox.waiting(), self.count - self.oldest);
        assert_eq!(self.outbox.stats(), node_exchange::Sent { frames: self.frames, waits_out: self.waits_out, overwritten: self.overwritten });
        assert_eq!(self.outbox.due_us(), self.due_us);
    }

    fn push(&mut self, summary: node_exchange::Summary) {
        assert_eq!(self.outbox.push(summary), Ok(self.count));
        self.count += 1;
        if self.count - self.oldest > N as u64 {
            self.oldest += 1;
            self.cursor = self.cursor.max(self.oldest);
            self.overwritten += 1;
        }
        self.holds();
    }

    /// Every frame due, each held to what it must be, to `out`.
    fn send(&mut self, now_us: u64, mut out: impl FnMut(u64, [u8; node_exchange::RECORD_LEN])) {
        let ran_out = self.due_us.is_some_and(|due| due <= now_us);
        if ran_out {
            self.waits_out += 1;
            self.unheard += 1;
            self.due_us = None;
            self.cursor = self.oldest;
        }
        let mut sent = 0;
        while let Some(bytes) = self.outbox.poll(now_us) {
            let head = node_exchange::head(&bytes).expect("a frame that can be read");
            assert_eq!((head.origin, head.epoch, head.oldest), (EXCHANGE_ORIGIN, self.epoch, self.oldest));
            assert!(self.oldest <= head.number && head.number < self.count, "{} is not held", head.number);
            assert!(head.number - self.oldest < node_exchange::IN_FLIGHT);
            assert_eq!(head.number, self.cursor, "not the next in order");
            if self.due_us.is_none() {
                let wait = (self.waits.0 as u128) << self.unheard.min(64);
                self.due_us = Some(now_us + wait.min(self.waits.1 as u128) as u64);
            }
            self.cursor += 1;
            sent += 1;
            self.frames += 1;
            self.reached = self.reached.max(head.number + 1);
            out(head.number, bytes);
        }
        // a peer that does not answer gets one frame a wait
        assert!(self.unheard == 0 || sent <= 1, "{sent} frames to a peer that does not answer");
        // one that does gets all there is, up to the most on their way at once
        assert!(self.unheard > 0 || self.cursor == self.count.min(self.oldest + node_exchange::IN_FLIGHT), "a peer that answers is kept waiting");
        // and nothing waits for ever
        assert!(self.count == self.oldest || self.due_us.is_some(), "records wait and nothing will send them");
        self.holds();
    }

    fn hear(&mut self, ack: &node_exchange::Ack, now_us: u64) -> node_exchange::Heard {
        use node_exchange::Heard;
        let expected = if ack.origin != EXCHANGE_ORIGIN || ack.epoch != self.epoch {
            Heard::NotOurs
        } else if ack.next > self.reached {
            Heard::NeverSent
        } else if ack.next <= self.acked {
            Heard::Nothing
        } else {
            Heard::Advanced(ack.next - self.acked)
        };
        let heard = self.outbox.on_ack(ack, now_us);
        assert_eq!(heard, expected);
        if let Heard::Advanced(_) = heard {
            self.acked = ack.next;
            self.oldest = self.oldest.max(ack.next);
            self.unheard = 0;
            self.cursor = self.cursor.max(self.oldest);
            // what is still on its way gets a new wait, the first one again
            self.due_us = (self.cursor > self.oldest).then_some(now_us + self.waits.0);
        }
        self.holds();
        heard
    }
}

/// Folds a value into a digest (FNV-1a over its bytes).
fn fold(digest: &mut u64, value: u64) {
    for byte in value.to_le_bytes() {
        *digest = (*digest ^ byte as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
}

/// The life of two nodes. The first byte is the set-up: bits 0 and 1 how many records the
/// first node can hold (1, 4, 8 or 16), bits 2 and 3 its waits ([`EXCHANGE_WAITS_US`]),
/// bit 4 whether a peer may send two records at once and one a second, or a thousand. Then
/// steps of two bytes, up to [`EXCHANGE_STEPS`]: the first, modulo 16, says what happens,
/// and the second how.
///
/// 0, 1. The first node measures something. 2. Time passes ([`EXCHANGE_PASS_US`]).
/// 3. It sends what is due. 4, 5. A frame arrives, the first on its way or any; bit 7
/// leaves a copy on its way. 6. Every frame on its way is lost. 7, 8. An answer arrives,
/// likewise. 9. Every answer is lost. 10. All of it once with nothing lost. 11. The first
/// node starts again. 12. The second does, with or without where it stood, and with or
/// without common time of its own. 13. A peer that lies sends a record. 14. It sends the
/// same with one bit turned. 15. It sends the first node's own, cut, whole or too long, or
/// tells a sender of its own what it has.
///
/// Panics where a property in [`node_exchange()`] does not hold.
pub fn exchange_under(data: &[u8]) -> ExchangeRun {
    match data.first().unwrap_or(&0) & 3 {
        0 => exchange_life::<1>(data),
        1 => exchange_life::<4>(data),
        2 => exchange_life::<8>(data),
        _ => exchange_life::<16>(data),
    }
}

/// What became of one record, as the second node knows it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Became {
    Open,
    Taken,
    Aside,
    Missing,
}

fn exchange_life<const N: usize>(data: &[u8]) -> ExchangeRun {
    use node_exchange::{encode, head, Ack, Aside, Common, Detail, Head, Heard, Limits, Peers, Refusal, Summary, Verdict, ACK_LEN};
    use sensor_ingest::{TimeSource, Unit};
    const WIRE: usize = 24;
    let setup = data.first().copied().unwrap_or(0);
    let waits = EXCHANGE_WAITS_US[(setup >> 2 & 3) as usize];
    let slow = setup & 0x10 != 0;
    let limits = Limits { rate_per_s: if slow { 1 } else { 1_000 }, burst: if slow { 2 } else { 1_000 }, max_uncertainty_us: EXCHANGE_OFF_US[2] };

    // The one true time. The nodes' own clocks count from elsewhere, and their estimates of
    // common time are off by no more than they say.
    let mut t: u64 = 10_000_000_000;
    let theirs = |t: u64| t + 77_000_000;
    let mut own: Option<(i64, u32)> = None;
    let common = |own: Option<(i64, u32)>, t: u64| own.map(|(off, bound)| Common { now_us: t.saturating_add_signed(off), uncertainty_us: bound });

    let mut a = ExchangeSender::<N>::new(1, waits);
    let mut b = Peers::<2>::new(limits).expect("limits that can be");
    let mut models = [ExchangeModel::new(EXCHANGE_ORIGIN, None, theirs(t)), ExchangeModel::new(EXCHANGE_LIAR, None, theirs(t))];
    assert!(b.enroll(0, EXCHANGE_ORIGIN, None, theirs(t)) && b.enroll(1, EXCHANGE_LIAR, None, theirs(t)) && !b.enroll(2, 0, None, 0));

    let nothing = Summary { receiver: 0, start_us: 0, uncertainty_us: 0, source: TimeSource::Rtc, steady_us: 0, steady_within_us: 0, window_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 1 } };
    let mut measured = [nothing; EXCHANGE_STEPS];
    let mut became = [Became::Open; EXCHANGE_STEPS];
    // where the numbers of this life of the first node begin in `measured`
    let mut base = 0usize;
    let mut total = 0usize;
    // whether the second node has known this life from its first number on
    let mut whole = false;
    let mut held_at_the_end = 0;
    let mut receipts = 0u64;
    let mut wire: [Option<[u8; node_exchange::RECORD_LEN]>; WIRE] = [None; WIRE];
    let mut back: [Option<[u8; ACK_LEN]>; WIRE] = [None; WIRE];
    let mut lie = encode(&Head { origin: EXCHANGE_LIAR, epoch: 0, number: 0, oldest: 0 }, &nothing);
    let mut lied_to = ExchangeSender::<2>::new(9, waits);

    let mut run = ExchangeRun { measured: 0, frames: 0, waits_out: 0, overwritten: 0, taken: 0, set_aside: 0, missing: 0, repeated: 0, early: 0, over_rate: 0, restarts: 0, lies: 0, digest: 0xcbf2_9ce4_8422_2325 };
    let mut finished = models[0].stats;
    let steps = data.get(1..).unwrap_or(&[]).as_chunks::<2>().0;
    let steps = &steps[..steps.len().min(EXCHANGE_STEPS)];
    // After the steps the link is whole again and quiet: 2 N + 4 rounds, a longest wait apart.
    let clean = (0..2 * N + 4).map(|_| [0xFFu8, 0xFF]);
    for (at, [what, how]) in steps.iter().copied().chain(clean).enumerate() {
        let last = at >= steps.len();
        if at == steps.len() {
            (wire, back) = ([None; WIRE], [None; WIRE]);
            held_at_the_end = a.count - a.oldest;
        }
        let op = if last { 10 } else { what & 15 };
        if last {
            t += waits.1;
        }
        match op {
            0 | 1 => {
                let window_us = 1_000_000 * (1 + (how & 3) as u32);
                let bound = EXCHANGE_OFF_US[(how >> 2 & 3) as usize];
                let off = if how & 0x10 != 0 { bound as i64 } else { -(bound as i64) };
                let detail = match how >> 5 {
                    0 => Detail::Floor { covered_pm: 1 },
                    1 => Detail::Floor { covered_pm: 1_000 },
                    2 => Detail::Occupancy { peak_cdb: -1, occupancy_pm: 0 },
                    3 => Detail::Occupancy { peak_cdb: i16::MIN, occupancy_pm: 1_000 },
                    4 => Detail::Span { above_floor_cdb: 0, on_air_pm: None, clipped: true },
                    5 => Detail::Span { above_floor_cdb: u16::MAX, on_air_pm: Some(1_000), clipped: false },
                    6 => Detail::Span { above_floor_cdb: 1, on_air_pm: Some(0), clipped: true },
                    _ => Detail::Span { above_floor_cdb: 2, on_air_pm: None, clipped: false },
                };
                // the window has just ended
                let s = Summary {
                    receiver: total as u16,
                    start_us: (t - window_us as u64).saturating_add_signed(off),
                    uncertainty_us: bound,
                    source: [TimeSource::Rtc, TimeSource::Sntp, TimeSource::Ptp, TimeSource::Gnss][total & 3],
                    steady_us: t.wrapping_mul(3) >> 8,
                    steady_within_us: !bound,
                    window_us,
                    centre_khz: 868_000 + total as u32,
                    width_khz: u32::MAX - total as u32,
                    value_cdb: -9_000 - total as i16,
                    uncertainty_cdb: 0x0102,
                    unit: if total & 4 == 0 { Unit::CentiDbm } else { Unit::CentiDbfs },
                    detail,
                };
                measured[total] = s;
                total += 1;
                a.push(s);
            }
            2 => t += EXCHANGE_PASS_US[(how & 7) as usize],
            6 => wire = [None; WIRE],
            9 => back = [None; WIRE],
            11 => {
                run.frames += a.frames as u32;
                run.waits_out += a.waits_out as u32;
                run.overwritten += a.overwritten as u32;
                a = ExchangeSender::new(a.epoch + 1 + (how & 3) as u32, waits);
                base = total;
                whole = models[0].at.is_some();
            }
            12 => {
                own = match how >> 1 & 3 {
                    0 => None,
                    1 => Some((0, 0)),
                    2 => Some((-1_000, 1_000)),
                    _ => Some((1_000, 1_000)),
                };
                let kept = if how & 1 == 0 { b.position(0) } else { None };
                if how & 1 == 1 {
                    // it knows nothing any more, not even what it had
                    became = [Became::Open; EXCHANGE_STEPS];
                    whole = false;
                    // and the new channel opens nothing that was sent before
                    (wire, back) = ([None; WIRE], [None; WIRE]);
                }
                let s = models[0].stats;
                finished.taken += s.taken;
                finished.set_aside += s.set_aside;
                finished.missing += s.missing;
                finished.repeated += s.repeated;
                finished.early += s.early;
                finished.over_rate += s.over_rate;
                finished.restarts += s.restarts;
                b.withdraw(0);
                assert_eq!((b.position(0), b.stats(0)), (None, None));
                b.enroll(0, EXCHANGE_ORIGIN, kept, theirs(t));
                models[0] = ExchangeModel::new(EXCHANGE_ORIGIN, kept, theirs(t));
            }
            13 | 14 => {
                if op == 13 {
                    let number = EXCHANGE_NUMBERS[(how >> 2 & 7) as usize];
                    let oldest = number.saturating_sub(EXCHANGE_NUMBERS[(how >> 5) as usize]);
                    let start_us = [t - 1, t + 999, t + 1_000, u64::MAX - (how & 1) as u64][(number & 3) as usize];
                    // a liar's fourth epoch began at the end of its steady clock
                    let steady_us = if how & 3 == 3 { u64::MAX - (number & 1) } else { 0 };
                    let s = Summary { start_us, steady_us, ..nothing };
                    lie = encode(&Head { origin: EXCHANGE_LIAR, epoch: (how & 3) as u32, number, oldest }, &s);
                } else {
                    lie[(how & 63) as usize] ^= 1 << (how >> 6 << 1);
                }
                let (answer, _) = models[1].hand(&mut b, 1, &lie, theirs(t), common(own, t), limits);
                if let Verdict::Taken(d) = answer.verdict {
                    assert_eq!(d.receipt, receipts);
                    receipts += 1;
                    run.lies += 1;
                }
            }
            15 if how & 0x80 == 0 => {
                // the first node's own frame through the other peer's channel, whole, cut or
                // with zeros after it
                let frame = wire.iter().flatten().next().copied().unwrap_or(lie);
                let mut long = [0; 128];
                long[..frame.len()].copy_from_slice(&frame);
                let (answer, _) = models[1].hand(&mut b, 1, &long[..how as usize + 1], theirs(t), common(own, t), limits);
                if let Verdict::Taken(_) = answer.verdict {
                    assert_eq!(head(&frame).map(|h| h.origin), Some(EXCHANGE_LIAR));
                    receipts += 1;
                    run.lies += 1;
                }
            }
            15 => {
                // a peer that claims to have what it was not sent, or takes it back
                lied_to.push(nothing);
                lied_to.send(t, |_, _| ());
                let said = Ack { origin: EXCHANGE_ORIGIN + (how >> 6 & 1) as u32, epoch: 9, next: (how & 63) as u64 };
                lied_to.hear(&said, t);
            }
            _ => {}
        }

        // what the first node sends
        if op == 3 || op == 10 {
            let (measured, epoch) = (&measured[base..total], a.epoch);
            a.send(t, |number, bytes| {
                let h = Head { origin: EXCHANGE_ORIGIN, epoch, number, oldest: head(&bytes).map_or(0, |h| h.oldest) };
                assert_eq!(bytes, encode(&h, &measured[number as usize]), "not what was measured");
                if let Some(free) = wire.iter_mut().find(|w| w.is_none()) {
                    *free = Some(bytes);
                }
            });
        }
        // what arrives at the second
        let first = wire.iter().position(Option::is_some);
        for (place, slot) in wire.iter_mut().enumerate() {
            let chosen = match op {
                10 => true,
                4 => first == Some(place),
                5 => place == how as usize % WIRE,
                _ => false,
            };
            let Some(bytes) = slot.filter(|_| chosen) else { continue };
            if op == 10 || how & 0x80 == 0 {
                *slot = None;
            }
            let h = head(&bytes).expect("a frame that can be read");
            let current = h.epoch == a.epoch;
            let unknown = models[0].at.is_none();
            let (answer, lost) = models[0].hand(&mut b, 0, &bytes, theirs(t), common(own, t), limits);
            if unknown && models[0].at.is_some() {
                // known from here on: from the first number, or from the next life on
                whole = h.oldest == 0 || !current;
            }
            if current {
                for number in lost.clone() {
                    // never one that came, and never one that still can
                    let seen = &mut became[base + number as usize];
                    assert!(*seen == Became::Open && number < a.oldest, "{number} is said to be missing");
                    *seen = Became::Missing;
                }
                if !lost.is_empty() {
                    fold(&mut run.digest, lost.end << 32 | lost.start);
                }
            }
            match answer.verdict {
                Verdict::Taken(d) => {
                    assert_eq!(d.receipt, receipts);
                    receipts += 1;
                    fold(&mut run.digest, (d.epoch as u64) << 32 | d.number << 8 | d.restarted as u64);
                    fold(&mut run.digest, d.summary.receiver as u64 | d.missing_before << 32);
                    if current {
                        let seen = &mut became[base + d.number as usize];
                        assert!(*seen == Became::Open, "{} was taken before", d.number);
                        *seen = Became::Taken;
                        assert_eq!(d.summary, measured[base + d.number as usize]);
                    }
                }
                Verdict::Refused(Refusal::SetAside(why)) => {
                    // an honest record's window is over, whatever the clocks say of it
                    assert_eq!(why, Aside::Uncertain);
                    if current {
                        became[base + h.number as usize] = Became::Aside;
                    }
                }
                Verdict::Refused(_) => {}
            }
            if let (Some(ack), Some(free)) = (answer.ack, back.iter_mut().find(|w| w.is_none())) {
                *free = Some(ack.encode());
            }
        }
        // what arrives back at the first
        let first = back.iter().position(Option::is_some);
        for (place, slot) in back.iter_mut().enumerate() {
            let chosen = match op {
                10 => true,
                7 => first == Some(place),
                8 => place == how as usize % WIRE,
                _ => false,
            };
            let Some(bytes) = slot.filter(|_| chosen) else { continue };
            if op == 10 || how & 0x80 == 0 {
                *slot = None;
            }
            let ack = Ack::decode(&bytes).expect("an answer that can be read");
            let heard = a.hear(&ack, t);
            assert!(heard != Heard::NeverSent, "a peer that does not lie has what was never sent");
        }
    }

    // The link has been whole for long enough: everything held has arrived, and the second
    // node can say of every number what became of it.
    assert_eq!((a.count, a.oldest), ((total - base) as u64, a.count), "records still wait");
    if whole && a.count > 0 || held_at_the_end > 0 {
        assert_eq!(b.position(0).map(|at| (at.epoch, at.next)), Some((a.epoch, a.count)));
        if whole {
            let missing = became[base..total].iter().filter(|b| **b == Became::Missing).count() as u64;
            let open = became[base..total].iter().filter(|b| **b == Became::Open).count();
            assert!(open == 0 && missing <= a.overwritten, "{open} unaccounted for, {missing} missing, {} overwritten", a.overwritten);
        }
    }
    let s = models[0].stats;
    run.measured = total as u32;
    run.frames += a.frames as u32;
    run.waits_out += a.waits_out as u32;
    run.overwritten += a.overwritten as u32;
    run.taken = (finished.taken + s.taken) as u32;
    run.set_aside = (finished.set_aside + s.set_aside) as u32;
    run.missing = (finished.missing + s.missing) as u32;
    run.repeated = (finished.repeated + s.repeated) as u32;
    run.early = (finished.early + s.early) as u32;
    run.over_rate = (finished.over_rate + s.over_rate) as u32;
    run.restarts = (finished.restarts + s.restarts) as u32;
    run
}

/// Two nodes that tell each other what they measured, through `node-exchange`, over a
/// link that loses, repeats, holds back and reorders, while either starts again, beside a
/// peer that lies. What must hold:
///
/// - **Nothing arrives twice or changed.** What is taken is what the first node measured
///   under that number, and no number is taken again, also after the second node started
///   again, if it kept where it stood.
/// - **What is said to be missing is.** Never a record that came, and never one the first
///   node still holds. Once the link has been whole for a while, everything held has
///   arrived and every number is taken, set aside or missing.
/// - **Nothing waits for ever, and a silent peer is not flooded**: one frame each time the
///   wait runs out, and the waits double up to the longest.
/// - An honest record is not set aside as one from the future while both nodes' clocks are
///   off by no more than they say.
/// - A peer that lies moves only its own place, its own counts and its own allowance, and
///   gets nothing taken in another's name. An answer that names what was never sent moves
///   nothing.
/// - Every verdict, count, answer and wait is the one a second account comes to.
///
/// Two nodes and a link that are made up here. No channel is in it, and that a datagram
/// came from the peer it is said to come from is the caller's word.
pub fn node_exchange(data: &[u8]) {
    let first = exchange_under(data);
    assert_eq!(first, exchange_under(data), "the same life came out differently");
}

// ---- what two nodes measured at once --------------------------------------------------

/// The steps of one [`heard_by_both`] run, and the ticks of 10 ms its world has.
pub const BOTH_STEPS: usize = 64;
const BOTH_TICKS: usize = 16_384;
const BOTH_TICK_US: u64 = 10_000;
/// Windows, and the time between one and the next, in ticks.
pub const BOTH_WINDOWS: [u16; 4] = [50, 100, 200, 250];
pub const BOTH_PAUSES: [u16; 4] = [0, 1, 30, 400];
/// How many of a hundred ticks an emitter is on air.
pub const BOTH_DUTY: [u16; 8] = [100, 100, 99, 90, 70, 50, 10, 0];
/// How far off a node's clock may be, microseconds.
pub const BOTH_OFF_US: [u32; 4] = [0, 2_000, 100_000, 600_000];

/// What one [`heard_by_both`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BothRun {
    /// Spans of the node and of its peer.
    pub own: u32,
    pub declared: u32,
    pub pairs: u32,
    pub proposals: u32,
    pub late: u32,
    pub crowded_out: u32,
    /// Every proposal and count, folded together.
    pub digest: u64,
}

/// One span as it was: its summary, the ticks of its window, and when it was on air.
#[derive(Clone, Copy)]
struct BothSpan {
    summary: node_exchange::Summary,
    number: u64,
    from: u16,
    len: u16,
    duty: u16,
    phase: u16,
}

impl BothSpan {
    fn on(&self, tick: u16) -> bool {
        (self.from..self.from + self.len).contains(&tick) && (tick + self.phase) % 100 < self.duty
    }

    /// The edges in kHz, doubled.
    fn edges(&self) -> (i64, i64) {
        let (c, w) = (2 * self.summary.centre_khz as i64, self.summary.width_khz as i64);
        (c - w, c + w)
    }
}

/// Whether two spans have more than half of the wider in common.
fn both_match(a: (i64, i64), b: (i64, i64)) -> bool {
    2 * (a.1.min(b.1) - a.0.max(b.0)) > (a.1 - a.0).max(b.1 - b.0)
}

/// A series, kept a second time.
#[derive(Clone, Copy)]
struct BothSeries {
    receivers: (u16, u16),
    extents: ((i64, i64), (i64, i64)),
    pairs: u32,
    least_us: u64,
    most_us: u64,
    from_us: u64,
    to_us: u64,
    given: bool,
}

/// Two nodes measure the same air. The first byte is the set-up: bits 0 and 1 what a
/// proposal needs, bits 2 and 3 how far the peer's frequencies lie from the node's, bits 4
/// and 5 how far off the peer's clock may be ([`BOTH_OFF_US`]), bit 6 whether little is
/// kept (3 spans a side and 2 series) or more (16 and 4), bit 7 whether the windows are told
/// by the nodes' steady clocks, with a common time that is of no use. Then windows of three bytes, up
/// to [`BOTH_STEPS`]:
///
/// - the first: bit 0 whose window, bit 1 which of its two receivers, bits 2 and 3 what is
///   in it (the lower span, the upper, both, or one as wide as the two), bits 4 and 5 how
///   long it is, bits 6 and 7 how long after that receiver's last one it begins;
/// - the second: bits 0 to 2 how much of the time the emitter is on air ([`BOTH_DUTY`]),
///   bits 3 to 5 its phase, bits 6 and 7 how far inward its edges are measured, or that
///   everything in the window lies 6 MHz higher;
/// - the third: bits 0 and 1 the clock's error, as thirds of what it may be to either side,
///   bits 2 and 3 how the share on air is rounded, or that it was not measured, bits 4 and
///   5 how far off the node's own clock may be, bit 6 whether it is a noise floor instead.
///
/// Panics where a property in [`heard_by_both()`] does not hold.
pub fn both_under(data: &[u8]) -> BothRun {
    if data.first().unwrap_or(&0) & 0x40 != 0 { both_world::<3, 2>(data) } else { both_world::<16, 4>(data) }
}

fn both_world<const K: usize, const N: usize>(data: &[u8]) -> BothRun {
    use node_exchange::together::{on_air_together, windows_overlap, Bounds, Config, HeardByBoth, Together, Window};
    use node_exchange::{encode, Detail, Head, Limits, Peers, Summary, Verdict};
    use sensor_ingest::{TimeSource, Unit};
    const PEER: u32 = 0x77;
    const BASE_US: u64 = 5_000_000_000;

    let setup = data.first().copied().unwrap_or(0);
    let cfg = [
        Config { min_together_us: 1, min_pairs: 1, gap_us: 0 },
        // what two windows of 2 s with nothing but on air in them come to
        Config { min_together_us: 1_996_000, min_pairs: 1, gap_us: 1_000_000 },
        Config { min_together_us: 1_400_000, min_pairs: 3, gap_us: 5_000_000 },
        Config { min_together_us: 5_000_000, min_pairs: 2, gap_us: u64::MAX },
    ][(setup & 3) as usize];
    let shift_khz = [0u32, 400, 3_000, 4_999][(setup >> 2 & 3) as usize];
    let peer_off = BOTH_OFF_US[(setup >> 4 & 3) as usize];

    let steady = setup & 0x80 != 0;
    let by = |s: &Summary| if steady { Window::steady(s) } else { Window::common(s).expect("a common time") };
    let mut both = Together::<K, N>::new(cfg).expect("a set-up that can be");
    let mut peers = Peers::<1>::new(Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: u32::MAX }).expect("limits that can be");
    peers.enroll(0, PEER, None, 0);

    // every span told, of the node and of its peer, two a window at the most
    let mut told: [[Option<BothSpan>; 2 * BOTH_STEPS]; 2] = [[None; 2 * BOTH_STEPS]; 2];
    let mut count = [0usize; 2];
    let mut cursor = [[0usize; 2]; 2];
    let mut series: [Option<BothSeries>; N] = [None; N];
    let mut model = node_exchange::together::Stats::default();
    let mut digest = 0xcbf2_9ce4_8422_2325;
    let mut number = 0u64;

    for &[a, b, c] in data.get(1..).unwrap_or(&[]).as_chunks::<3>().0.iter().take(BOTH_STEPS) {
        let side = (a & 1) as usize;
        let receiver = (a >> 1 & 1) as usize;
        let len = BOTH_WINDOWS[(a >> 4 & 3) as usize];
        let from = cursor[side][receiver] + BOTH_PAUSES[(a >> 6) as usize] as usize;
        if from + len as usize > BOTH_TICKS {
            continue;
        }
        cursor[side][receiver] = from + len as usize;
        let (duty, phase) = (BOTH_DUTY[(b & 7) as usize], (b >> 3 & 7) as u16 * 25);
        let within = if side == 0 { BOTH_OFF_US[(c >> 4 & 3) as usize] } else { peer_off };
        let off = within as i64 * [-3i64, -1, 1, 3][(c & 3) as usize] / 3;
        let on = (from as u16..from as u16 + len).filter(|t| (t + phase) % 100 < duty).count() as u32;
        let share = match c >> 2 & 3 {
            0 => Some(on * 1_000 / len as u32),
            1 => Some((on * 1_000).div_ceil(len as u32)),
            2 => Some((on * 1_000 + len as u32 / 2) / len as u32),
            _ => None,
        };
        // the lower and the upper span lie edge to edge, and measured edges only move inward
        let (inward, slip) = [(0u32, 0u32), (20, 0), (2_000, 0), (0, 6_000)][(b >> 6) as usize];
        let shift = slip + if side == 0 { 0 } else { shift_khz };
        let parts: &[(u32, u32)] = match a >> 2 & 3 {
            0 => &[(5_005_000, 10_000)],
            1 => &[(5_015_000, 10_000)],
            2 => &[(5_005_000, 10_000), (5_015_000, 10_000)],
            _ => &[(5_010_000, 20_000)],
        };
        for (part, (centre, width)) in parts.iter().enumerate() {
            number += 1;
            let floor = c & 0x40 != 0;
            let summary = Summary {
                receiver: receiver as u16,
                start_us: (BASE_US + from as u64 * BOTH_TICK_US).saturating_add_signed(off),
                uncertainty_us: within,
                source: TimeSource::Ptp,
                steady_us: 0,
                steady_within_us: 0,
                window_us: len as u32 * BOTH_TICK_US as u32,
                centre_khz: centre + shift,
                width_khz: width - 2 * inward,
                value_cdb: -5_000 - number as i16,
                uncertainty_cdb: 1,
                unit: if side == 0 { Unit::CentiDbm } else { Unit::CentiDbfs },
                detail: if floor { Detail::Floor { covered_pm: 1_000 } } else { Detail::Span { above_floor_cdb: 1, on_air_pm: share.map(|s| s as u16), clipped: false } },
            };
            let span = BothSpan { summary, number, from: from as u16, len, duty, phase: phase + part as u16 * 10 * (duty != 100) as u16 };
            // the second part of a window has the same share, a little later
            let on_here = (span.from..span.from + len).filter(|t| span.on(*t)).count() as u32;
            let span = BothSpan { summary: Summary { detail: match summary.detail {
                Detail::Span { on_air_pm: Some(_), above_floor_cdb, clipped } if part > 0 => Detail::Span { above_floor_cdb, on_air_pm: Some((on_here * 1_000 / len as u32) as u16), clipped },
                detail => detail,
            }, ..summary }, ..span };
            // the one time is of use, and the other is another
            let sent = if steady { Summary { start_us: number, uncertainty_us: 1, steady_us: span.summary.start_us, steady_within_us: span.summary.uncertainty_us, ..span.summary } } else { span.summary };

            let mut given: Option<HeardByBoth> = None;
            let mut proposals = 0u64;
            let mut last = None;
            let mut sink = |h: HeardByBoth| {
                proposals += 1;
                given = given.or(Some(h));
                last = Some(h);
            };
            let before = both.stats();
            if side == 0 {
                both.own(number, &sent, &by(&sent), &mut sink);
            } else {
                let frame = encode(&Head { origin: PEER, epoch: 1, number, oldest: number }, &sent);
                let Verdict::Taken(d) = peers.on_record(0, &frame, number * 1_000_000, None).verdict else { panic!("a good record was not taken") };
                both.declared(&d, &by(&d.summary), &mut sink);
            }
            if floor {
                assert_eq!((proposals, both.stats()), (0, before), "a noise floor is no span");
                continue;
            }

            // The second account: this span with every one of the other side that is kept,
            // the oldest first or not, and with those that are not.
            let others = &told[1 - side][..count[1 - side]];
            let kept_from = others.len().saturating_sub(K);
            let mut lost = false;
            let mut expected = 0;
            // the ring is walked from its first place, whatever is the oldest in it
            for ring in 0..K {
                let Some(at) = (kept_from..others.len()).find(|at| at % K == ring) else { continue };
                let other = others[at].expect("told");
                let (mine, theirs) = if side == 0 { (&span, &other) } else { (&other, &span) };
                let sure = both_pair(mine, theirs);
                let (m, t) = (Window::steady(&told_as(&mine.summary)), Window::steady(&told_as(&theirs.summary)));
                assert_eq!(on_air_together((&m, &mine.summary.detail), (&t, &theirs.summary.detail)), sure);
                assert_eq!(windows_overlap(&t, &m), windows_overlap(&m, &t));
                let extents = (mine.edges(), theirs.edges());
                if sure.at_least_us == 0 || !both_match(extents.0, extents.1) {
                    continue;
                }
                model.pairs += 1;
                if model.crowded_out > 0 {
                    continue;
                }
                let (start, end) = (mine.summary.start_us, mine.summary.start_us + mine.summary.window_us as u64);
                let receivers = (mine.summary.receiver, theirs.summary.receiver);
                let found = series.iter().position(|s| s.is_some_and(|s| {
                    s.receivers == receivers && both_match(s.extents.0, extents.0) && both_match(s.extents.1, extents.1)
                        && start as u128 <= s.to_us as u128 + cfg.gap_us as u128
                        && s.from_us as u128 <= end as u128 + cfg.gap_us as u128
                }));
                let Some(place) = found.or_else(|| series.iter().position(Option::is_none)) else {
                    // no place: from here on only what must hold of any proposal is asked
                    model.crowded_out += 1;
                    continue;
                };
                let s = series[place].get_or_insert(BothSeries { receivers, extents, pairs: 0, least_us: 0, most_us: 0, from_us: start, to_us: end, given: false });
                s.pairs += 1;
                s.least_us += sure.at_least_us;
                s.most_us += sure.at_most_us;
                s.from_us = s.from_us.min(start);
                s.to_us = s.to_us.max(end);
                if !s.given && s.pairs >= cfg.min_pairs && s.least_us >= cfg.min_together_us {
                    s.given = true;
                    expected += 1;
                    let h = last.expect("a proposal is due");
                    if expected == proposals {
                        assert_eq!((h.own_receiver, h.peer_receiver, h.pairs), (s.receivers.0, s.receivers.1, s.pairs));
                        assert_eq!(h.together, Bounds { at_least_us: s.least_us, at_most_us: s.most_us });
                        assert_eq!((h.from_us, h.to_us), (s.from_us, s.to_us));
                        assert_eq!((h.own_level.0, h.peer_level.0), (mine.summary.value_cdb, theirs.summary.value_cdb));
                        assert_eq!((h.own_number, h.theirs), (mine.number, node_exchange::together::Theirs { peer: PEER, epoch: 1, number: theirs.number }));
                    }
                }
            }
            for other in others[..kept_from].iter().flatten() {
                lost |= windows_overlap(&Window::steady(&told_as(&span.summary)), &Window::steady(&told_as(&other.summary))).at_most_us > 0;
            }
            let after = both.stats();
            assert_eq!((after.own + after.declared, after.pairs), (before.own + before.declared + 1, model.pairs));
            assert_eq!(after.proposals, before.proposals + proposals);
            // one it may have been on air with was let go: never passed over in silence
            assert!(!lost || after.late == before.late + 1, "a record came too late and nothing says so");
            assert!(after.late == before.late || kept_from > 0, "nothing was let go");
            if model.crowded_out == 0 {
                assert_eq!((proposals, after.crowded_out), (expected, 0));
            } else {
                assert!(after.crowded_out > 0);
            }

            told[side][count[side]] = Some(span);
            count[side] += 1;
            for h in [given, last].into_iter().flatten() {
                assert_eq!((h.peer, h.may_open_alert(), h.establishes_identity(), h.confidence_pct()), (PEER, false, false, 0));
                assert!(h.pairs >= cfg.min_pairs && h.together.at_least_us >= cfg.min_together_us && h.together.at_least_us <= h.together.at_most_us);
                // the time added up is not more than the time both truly were on air at once
                let truly = both_truly(&told, &h) as u64 * BOTH_TICK_US;
                assert!(h.together.at_least_us <= truly, "surely {} us together, and truly {truly}", h.together.at_least_us);
                fold(&mut digest, h.together.at_least_us);
                fold(&mut digest, h.together.at_most_us ^ (h.pairs as u64) << 40);
                fold(&mut digest, h.from_us ^ h.to_us << 20);
                fold(&mut digest, h.own_number << 32 | h.theirs.number);
            }
        }
    }
    let s = both.stats();
    BothRun { own: s.own as u32, declared: s.declared as u32, pairs: s.pairs as u32, proposals: s.proposals as u32, late: s.late as u32, crowded_out: s.crowded_out as u32, digest }
}

/// A summary whose steady time is its common time.
fn told_as(s: &node_exchange::Summary) -> node_exchange::Summary {
    node_exchange::Summary { steady_us: s.start_us, steady_within_us: s.uncertainty_us, ..*s }
}

/// How long two spans were surely, and may have been, on air at once, worked out from what
/// each states, and held to how long they were.
fn both_pair(a: &BothSpan, b: &BothSpan) -> node_exchange::together::Bounds {
    use node_exchange::{together::Bounds, Detail};
    let (x, y) = (&a.summary, &b.summary);
    let (len_x, len_y) = (x.window_us as i64, y.window_us as i64);
    let begins = y.start_us as i64 - x.start_us as i64;
    let off = x.uncertainty_us as i64 + y.uncertainty_us as i64;
    // a line with four corners: its least and its most over a range are at an end or a corner
    let overlap = |d: i64| (len_x.min(d + len_y) - d.max(0)).max(0);
    let corners = [begins - off, begins + off, -len_y, 0, len_x - len_y, len_x];
    let inside = corners.iter().filter(|d| (begins - off..=begins + off).contains(*d)).map(|d| overlap(*d));
    let (least, most) = inside.fold((i64::MAX, 0), |(l, m), o| (l.min(o), m.max(o)));
    let on = |s| node_exchange::together::Window::steady(&told_as(s));
    let windows = node_exchange::together::windows_overlap(&on(x), &on(y));
    assert_eq!((windows.at_least_us, windows.at_most_us), (least as u64, most as u64));
    // what a share in per mille leaves open, in millionths of a second
    let share = |s: &node_exchange::Summary| match s.detail {
        Detail::Span { on_air_pm: Some(pm), .. } => {
            let part = |pm: i64| s.window_us as i64 * pm;
            ((part(1_000) - part((pm as i64 - 1).max(0)) + 999) / 1_000, (part((pm as i64 + 1).min(1_000)) + 999) / 1_000)
        }
        _ => (s.window_us as i64, s.window_us as i64),
    };
    let ((off_x, on_x), (off_y, on_y)) = (share(x), share(y));
    let sure = Bounds { at_least_us: (least - off_x - off_y).max(0) as u64, at_most_us: most.min(on_x).min(on_y) as u64 };
    if sure.at_most_us > 0 {
        let (from, to) = (a.from.max(b.from), (a.from + a.len).min(b.from + b.len));
        let truly = (from..to.max(from)).filter(|t| a.on(*t) && b.on(*t)).count() as u64 * BOTH_TICK_US;
        assert!(sure.at_least_us <= truly && truly <= sure.at_most_us, "truly {truly} us at once, and said to be {sure:?}");
    }
    sure
}

/// The ticks in which a span of the node's and one of the peer's that a proposal can rest
/// on were on air at once, each tick once.
fn both_truly(told: &[[Option<BothSpan>; 2 * BOTH_STEPS]; 2], h: &node_exchange::together::HeardByBoth) -> u32 {
    let mut air = [[0u64; BOTH_TICKS / 64]; 2];
    for (side, (receiver, extent)) in [(h.own_receiver, h.own_extent), (h.peer_receiver, h.peer_extent)].into_iter().enumerate() {
        // every width here is even, so no half is lost in what the proposal says
        let edges = (2 * extent.low_khz() as i64, 2 * extent.high_khz() as i64);
        for s in told[side].iter().flatten().filter(|s| s.summary.receiver == receiver && both_match(s.edges(), edges)) {
            for t in (s.from..s.from + s.len).filter(|t| s.on(*t)) {
                air[side][t as usize / 64] |= 1 << (t % 64);
            }
        }
    }
    air[0].iter().zip(&air[1]).map(|(a, b)| (a & b).count_ones()).sum()
}

/// What `node-exchange` says two nodes measured at once, on made-up air of which every tick
/// is known: spans that pause, windows of any length in any order, clocks off by as much as
/// they say. What must hold:
///
/// - **"Surely at once" was at once.** For each pair of windows, and for all a proposal adds
///   up: never more than the time both spans truly were on air, each tick counted once.
///   And "at most" is never less than it, for a pair.
/// - The least and the most that two windows overlap are what the four corners of the
///   overlap give.
/// - **A proposal is made once for a series**, when the pairs and the time asked for are
///   there and not before; it opens no alert, establishes no identity and claims no
///   confidence.
/// - **A match that came too late is not passed over in silence.**
/// - Each pair is counted once, whichever of the two came first; a noise floor is no span.
///
/// Two emitters on the same frequencies, one near each node, are in these worlds too, and
/// give the same proposal: that is what its alternatives say.
pub fn heard_by_both(data: &[u8]) {
    let first = both_under(data);
    assert_eq!(first, both_under(data), "the same air came out differently");
}

// ---- how a peer's clock lies to this node's -------------------------------------------

/// The steps of one [`peer_clock`] run.
pub const LINK_STEPS: usize = 128;
/// How much true time a step lets pass, nanoseconds.
pub const LINK_PASS_NS: [u64; 16] = [1, 300, 999, 1_000, 1_001, 50_000, 700_000, 3_000_000, 40_000_000, 250_000_000, 1_000_000_000, 7_000_000_000, 60_000_000_000, 900_000_000_000, 3_600_000_000_000, 86_400_000_000_000];
/// The drift stated for both oscillators, parts per million.
pub const LINK_DRIFT_PPM: [u32; 4] = [1, 20, 100, node_exchange::clocks::MAX_DRIFT_PPM];
/// What a steady clock says when a run begins, microseconds.
pub const LINK_FROM_US: [u64; 4] = [0, 3_000_000, 4_000_000_000_000_000, 1 << 62];

/// What one [`peer_clock`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRun {
    /// Questions asked, answers used and not.
    pub asked: u32,
    pub measured: u32,
    pub unusable: u32,
    /// Lives of the peer after the first, and answers that could not be true.
    pub restarts: u32,
    pub disagreements: u32,
    /// Times a record of the peer's had a place, and times it had none.
    pub placed: u32,
    pub without: u32,
    /// Every bound and place, folded together.
    pub digest: u64,
}

/// An oscillator, in billionths of a microsecond.
#[derive(Clone, Copy)]
struct Oscillator {
    count: u128,
    ppm: i64,
}

impl Oscillator {
    const MICROSECOND: u128 = 1_000_000_000;

    fn from_us(us: u64, ppm: i64) -> Self {
        Oscillator { count: us as u128 * Self::MICROSECOND, ppm }
    }

    fn pass(&mut self, ns: u64) {
        self.count += ns as u128 * (1_000_000 + self.ppm) as u128;
    }

    fn read_us(&self) -> u64 {
        (self.count / Self::MICROSECOND) as u64
    }
}

/// Two nodes with a clock each, and a link that keeps what it is given for as long as it
/// likes and gives it out more than once. The first byte is the set-up: bits 0 and 1 the
/// drift stated ([`LINK_DRIFT_PPM`]), bits 2 and 3 where this node's clock begins, bits 4 and
/// 5 the peer's ([`LINK_FROM_US`]), bit 6 whether the oscillators drift up to four times as
/// much as stated. Then steps of three bytes, up to [`LINK_STEPS`]; the first modulo 9:
///
/// - 0 and 1: time passes ([`LINK_PASS_NS`], the second byte's low half), and the third byte
///   sets both rates;
/// - 2: this node asks; 3: a question comes to the peer; 4: the peer answers one it has; 5: an
///   answer comes back, or with bit 7 of the second byte one with a byte changed;
/// - 6: the peer measures something and says when by its own clock;
/// - 7: the peer starts again; 8: this node does.
///
/// The link has four places for each kind, chosen by the second byte's lowest bits.
///
/// Panics where a property in [`peer_clock()`] does not hold.
pub fn link_under(data: &[u8]) -> LinkRun {
    use node_exchange::clocks::{answer, Drifts, Measured, PeerClock, Stats, Unusable, ANSWER_LEN, QUESTION_LEN};
    use node_exchange::together::Window;
    use node_exchange::{encode, Declared, Detail, Head, Limits, Peers, Summary, Verdict};
    use sensor_ingest::{TimeSource, Unit};
    const PEER: u32 = 0x31;
    const WITHIN: [u32; 4] = [0, 1, 50, 10_000];

    let setup = data.first().copied().unwrap_or(0);
    let ppm = LINK_DRIFT_PPM[(setup & 3) as usize];
    let drifts = Drifts { own_ppm: ppm, peer_ppm: ppm };
    let as_stated = setup & 0x40 == 0;
    let most = if as_stated { ppm as i64 } else { 4 * ppm as i64 };
    let rate = |b: u8| [-most, most, 0, most / 2, -most / 2, most, -most, 1][(b & 7) as usize];

    let mut own = Oscillator::from_us(LINK_FROM_US[(setup >> 2 & 3) as usize], most);
    let mut peer = Oscillator::from_us(LINK_FROM_US[(setup >> 4 & 3) as usize], -most);
    let (mut own_epoch, mut peer_epoch) = (1u32, 1u32);
    let mut clock = PeerClock::new(drifts, PEER, own_epoch).expect("drifts that can be");

    let mut questions: [Option<[u8; QUESTION_LEN]>; 4] = [None; 4];
    let mut came: [Option<([u8; QUESTION_LEN], u64)>; 4] = [None; 4];
    let mut answers: [Option<[u8; ANSWER_LEN]>; 4] = [None; 4];
    // what the peer measured, and what this node's clock truly was then
    let mut events: [Option<(Declared, u128)>; 4] = [None; 4];

    // the second account: the question that waits and when it was asked; the peer's epoch,
    // when it was last measured, and between what its clock then stood
    let mut waiting: Option<(u64, u64)> = None;
    let mut known: Option<(u32, u64, i128, i128)> = None;
    let mut stats = Stats::default();
    let mut honest = as_stated;
    let mut run = LinkRun { asked: 0, measured: 0, unusable: 0, restarts: 0, disagreements: 0, placed: 0, without: 0, digest: 0xcbf2_9ce4_8422_2325 };
    let mut numbers = [None; LINK_STEPS];
    // what one clock counts at the least and at the most while the other counts `span`, in
    // whole microseconds with room for what is lost
    let (slower, faster) = (1_000_000 - ppm as i128, 1_000_000 + ppm as i128);
    let least = |span: i128| if span >= 0 { span * slower / faster } else { -((-span * faster + slower - 1) / slower) };
    let most_of = |span: i128| 1 + if span >= 0 { span * faster / slower } else { -((-span * slower + faster - 1) / faster) };

    for (step, &[op, how, with]) in data.get(1..).unwrap_or(&[]).as_chunks::<3>().0.iter().take(LINK_STEPS).enumerate() {
        let at = (how & 3) as usize;
        match op % 9 {
            0 | 1 => {
                (own.ppm, peer.ppm) = (rate(with), rate(with >> 3));
                own.pass(LINK_PASS_NS[(how & 15) as usize]);
                peer.pass(LINK_PASS_NS[(how & 15) as usize]);
            }
            2 => {
                let bytes = clock.ask(own.read_us());
                let number = u64::from_le_bytes(bytes[8..].try_into().unwrap());
                assert!(!numbers.contains(&Some(number)), "a question asked twice");
                numbers[step] = Some(number);
                questions[at] = Some(bytes);
                waiting = Some((number, own.read_us()));
                stats.asked += 1;
                run.asked += 1;
            }
            3 => came[at] = questions[at].map(|q| (q, peer.read_us())),
            4 => {
                if let Some((q, came_us)) = came[at] {
                    let mut by_hand = [0; ANSWER_LEN];
                    by_hand[1] = 0xA3;
                    by_hand[4..8].copy_from_slice(&PEER.to_le_bytes());
                    by_hand[8..12].copy_from_slice(&peer_epoch.to_le_bytes());
                    by_hand[16..24].copy_from_slice(&q[8..]);
                    by_hand[24..32].copy_from_slice(&came_us.to_le_bytes());
                    by_hand[32..].copy_from_slice(&peer.read_us().to_le_bytes());
                    assert_eq!(answer(PEER, peer_epoch, &q, came_us, peer.read_us()), Some(by_hand));
                    answers[at] = Some(by_hand);
                }
            }
            5 => {
                let Some(mut a) = answers[at] else { continue };
                let changed = (how & 0x80 != 0).then_some((how >> 2 & 31) as usize + (with as usize & 8));
                if let Some(byte) = changed {
                    a[byte] ^= with | 1;
                    // the peer is no other than who it says, and no question's own answer
                    assert_eq!(answer(PEER, peer_epoch, &a[..QUESTION_LEN], 0, 0), None);
                }
                let now = own.read_us();
                let got = clock.on_answer(&a, now);
                fold(&mut run.digest, got.map_or(1, |m| m.within_us << 2 | (m.restarted as u64) << 1 | m.disagreed as u64));
                honest &= changed.is_none() || got.is_err();

                let word = |at: usize| u64::from_le_bytes(a[at..at + 8].try_into().unwrap()) as i128;
                let epoch = u32::from_le_bytes(a[8..12].try_into().unwrap());
                let expected = 'said: {
                    match changed {
                        Some(0..4 | 12..16) => break 'said Err(Unusable::Unreadable),
                        Some(4..8) => break 'said Err(Unusable::WrongOrigin),
                        _ => {}
                    }
                    let Some((_, asked_us)) = waiting.filter(|w| w.0 as i128 == word(16)) else { break 'said Err(Unusable::NotAsked) };
                    waiting = None;
                    if known.is_some_and(|k| epoch < k.0) {
                        break 'said Err(Unusable::OldEpoch);
                    }
                    let (came, left) = (word(24), word(32));
                    // as long on its way as this node waited, less the time the peer had it
                    let on_its_way = most_of((now - asked_us) as i128 + 1) - (left - came);
                    if left < came || on_its_way < 0 {
                        break 'said Err(Unusable::Impossible);
                    }
                    let (mut low, mut high) = (left - 2, left + on_its_way + 2);
                    let same = known.filter(|k| k.0 == epoch);
                    let mut disagreed = false;
                    if let Some((_, then, was_low, was_high)) = same {
                        let (from, to) = (was_low + least((now - then) as i128), was_high + most_of((now - then) as i128));
                        disagreed = !(from..=to).contains(&low) && !(low..=high).contains(&from);
                        let mut edges = [low, high, from, to];
                        edges.sort_unstable();
                        // the two in the middle are what both leave open, the outer two what either does
                        (low, high) = if disagreed { (edges[0], edges[3]) } else { (edges[1], edges[2]) };
                    }
                    let restarted = known.is_some() && same.is_none();
                    known = Some((epoch, now, low, high));
                    Ok(Measured { within_us: ((high - low + 1) / 2) as u64, restarted, disagreed })
                };
                assert_eq!(got, expected);
                match expected {
                    Ok(m) => {
                        assert!(!honest || !m.disagreed, "an honest answer was said not to agree");
                        stats.measured += 1;
                        stats.restarts += m.restarted as u64;
                        stats.disagreements += m.disagreed as u64;
                        run.measured += 1;
                        run.restarts += m.restarted as u32;
                        run.disagreements += m.disagreed as u32;
                    }
                    Err(_) => {
                        stats.unusable += 1;
                        run.unusable += 1;
                    }
                }
            }
            6 => {
                let within = WITHIN[(with & 3) as usize];
                let off = within as i64 * [-1i64, 0, 1, 1][(with >> 2 & 3) as usize];
                let Some(steady_us) = peer.read_us().checked_add_signed(off) else { continue };
                let s = Summary {
                    receiver: 0,
                    start_us: 0,
                    uncertainty_us: 0,
                    source: TimeSource::Rtc,
                    steady_us,
                    steady_within_us: within,
                    window_us: 1 + with as u32,
                    centre_khz: 1,
                    width_khz: 1,
                    value_cdb: 0,
                    uncertainty_cdb: 0,
                    unit: Unit::CentiDbm,
                    detail: Detail::Floor { covered_pm: 1 },
                };
                let mut peers = Peers::<1>::new(Limits { rate_per_s: 1, burst: 1, max_uncertainty_us: 0 }).expect("limits that can be");
                peers.enroll(0, PEER, None, 0);
                let frame = encode(&Head { origin: PEER, epoch: peer_epoch, number: 0, oldest: 0 }, &s);
                let Verdict::Taken(d) = peers.on_record(0, &frame, 0, None).verdict else { panic!("a good record was not taken") };
                assert_eq!(d.summary, s);
                events[at] = Some((d, own.count));
            }
            7 => {
                peer_epoch += 1;
                peer.count = LINK_FROM_US[at & 1] as u128 * Oscillator::MICROSECOND;
                came = [None; 4];
            }
            _ => {
                own_epoch += 1;
                own.count = 0;
                clock = PeerClock::new(drifts, PEER, own_epoch).expect("drifts that can be");
                (stats, waiting, known, events) = (Stats::default(), None, None, [None; 4]);
                honest = as_stated;
            }
        }

        assert_eq!(clock.stats(), stats);
        for (d, truly) in events.iter().flatten() {
            let expected = known.filter(|k| k.0 == d.epoch).and_then(|(_, then, low, high)| {
                let (steady, within) = (d.summary.steady_us as i128, d.summary.steady_within_us as i128);
                let earliest = then as i128 + least(steady - within - high);
                let latest = then as i128 + most_of(steady + within + 1 - low);
                (earliest >= 0).then(|| {
                    let within = (latest - earliest + 1) / 2;
                    Window { start_us: (earliest + within) as u64, within_us: within as u64, length_us: d.summary.window_us }
                })
            });
            let w = clock.window(d);
            assert_eq!(w, expected);
            let Some(w) = w else {
                run.without += 1;
                continue;
            };
            run.placed += 1;
            fold(&mut run.digest, w.start_us);
            fold(&mut run.digest, w.within_us);
            // the truth, in billionths of a microsecond
            let (from, off) = (w.start_us as u128 * Oscillator::MICROSECOND, w.within_us as u128 * Oscillator::MICROSECOND);
            assert!(!honest || truly.abs_diff(from) <= off, "began at {} us, and said to be {w:?}", truly / Oscillator::MICROSECOND);
        }
    }
    run
}

/// How `node-exchange` measures a peer's steady clock and places the peer's records on this
/// node's own, on two oscillators that drift as they like within what is stated and over a
/// link that delays, loses and repeats. What must hold:
///
/// - **A record's place holds the moment it was measured**, for every record of the life
///   that was measured, before the answer and long after, whatever the link did.
/// - An answer counts once, and only to the question that waits; a node that started again
///   takes none from its life before, and none of the peer's lives is taken for another.
/// - Honest answers are never said to disagree. Where the oscillators drift more than
///   stated, or an answer was changed, no place is promised to be true.
/// - A record of a life not measured has no place, and one that may have begun before this
///   node's clock did has none either.
/// - Every answer, refusal, bound, place and count is the one a second account comes to,
///   for honest answers and others.
pub fn peer_clock(data: &[u8]) {
    let first = link_under(data);
    assert_eq!(first, link_under(data), "the same link came out differently");
}

// ---- two whole nodes ------------------------------------------------------------------

/// The steps of one [`two_nodes`] run, and the ticks of 10 ms its world has.
pub const PAIR_STEPS: usize = 96;
const PAIR_TICKS: usize = 8_192;
const PAIR_TICK_US: u64 = 10_000;
/// Ticks kept for the end, when the link is whole.
const PAIR_QUIET: usize = 6 * 100;
/// How many ticks a step lets pass, and how many a node measures at the most.
pub const PAIR_PASS: [u16; 8] = [1, 5, 20, 50, 100, 200, 300, 600];
pub const PAIR_WINDOW: [u16; 4] = [50, 100, 200, 300];
/// Of a hundred ticks, how many an emitter is on air.
pub const PAIR_DUTY: [u16; 4] = [100, 0, 90, 50];
/// How far the two oscillators run from true time, parts per million; 100 is stated.
pub const PAIR_DRIFT: [(i64, i64); 4] = [(0, 0), (100, -100), (-100, 100), (100, 100)];
const PAIR_KEYS: [u32; 2] = [0xA1, 0xB2];
const PAIR_LIAR: u32 = 0x66;
const PAIR_WIRE: usize = 24;

/// What one [`two_nodes`] run came to, for each node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairRun {
    pub measured: [u32; 2],
    /// Spans of the other node: taken, told with a good place, a poor one and none.
    pub taken: [u32; 2],
    pub placed: [u32; 2],
    pub poorly: [u32; 2],
    pub nowhere: [u32; 2],
    /// Proposals that both heard one transmission.
    pub proposals: [u32; 2],
    /// Questions for the other's clock, and what a peer that lies got proposed.
    pub asked: [u32; 2],
    pub lies: u32,
    /// Everything between the two nodes, folded together.
    pub digest: u64,
}

/// One record as it was measured, and whether the other node took it.
#[derive(Clone, Copy)]
struct PairRecord {
    epoch: u32,
    number: u64,
    summary: node_exchange::Summary,
    /// The ticks of its window.
    from: usize,
    to: usize,
    taken: bool,
}

struct PairSide<const N: usize, const K: usize, const S: usize, const W: usize> {
    node: node_exchange::node::Node<2, N, K, S, W>,
    epoch: u32,
    clock: Oscillator,
    /// What its clock said at each tick of this life.
    said_us: [u64; PAIR_TICKS],
    /// Where the next window may begin, for each of its two receivers.
    cursor: [usize; 2],
    records: [Option<PairRecord>; PAIR_STEPS],
    count: usize,
    /// When it is due to ask the other for its clock, and how long it waits after that.
    ask_due_us: u64,
    ask_wait_us: u64,
    /// The same clock and comparison, told by the harness: what the node should come to.
    clock_twin: node_exchange::clocks::PeerClock,
    twin: node_exchange::together::Together<K, S>,
    /// The spans it should hold, the oldest first, and what should have become of the others.
    held: [Option<node_exchange::Declared>; W],
    became: node_exchange::node::Stats,
    others: u64,
    /// What it should propose now, in order.
    proposes: [Option<node_exchange::together::HeardByBoth>; 32],
    proposed: usize,
}

/// What should become of a span a peer declared, with its clock as it is known now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// A place as good as was asked for.
    Placed,
    /// No later answer can give it a better one.
    Poorly,
    /// No answer can ever give it one.
    Nowhere,
    /// The next answer may.
    Waits,
}

fn pair_fate(clock: &node_exchange::clocks::PeerClock, d: &node_exchange::Declared, limit_us: u64) -> Fate {
    let place = clock.window(d);
    if place.is_some_and(|w| w.within_us <= limit_us) {
        return Fate::Placed;
    }
    let Some(known) = clock.last() else { return Fate::Waits };
    if d.epoch != known.epoch {
        return if d.epoch < known.epoch { Fate::Nowhere } else { Fate::Waits };
    }
    let good_answer = known.within_us <= limit_us;
    match place {
        None if good_answer => Fate::Nowhere,
        Some(w) if good_answer && known.at_us >= w.start_us => Fate::Poorly,
        _ => Fate::Waits,
    }
}

impl<const N: usize, const K: usize, const S: usize, const W: usize> PairSide<N, K, S, W> {
    fn goes(&mut self, d: &node_exchange::Declared, fate: Fate) {
        match fate {
            Fate::Placed => self.became.placed += 1,
            Fate::Poorly => self.became.poorly += 1,
            Fate::Nowhere | Fate::Waits => self.became.nowhere += 1,
        }
        if let Some(w) = self.clock_twin.window(d).filter(|_| fate != Fate::Nowhere) {
            let (all, n) = (&mut self.proposes, &mut self.proposed);
            self.twin.declared(d, &w, |h| {
                all[*n] = Some(h);
                *n += 1;
            });
        }
    }

    /// What the node should do with a span it took.
    fn should_take(&mut self, d: &node_exchange::Declared, limit_us: u64) {
        let fate = pair_fate(&self.clock_twin, d, limit_us);
        if fate != Fate::Waits {
            return self.goes(d, fate);
        }
        if let (Some(oldest), Some(_)) = (self.held[0], self.held[W - 1]) {
            let known = self.clock_twin.window(&oldest).is_some();
            self.goes(&oldest, if known { Fate::Poorly } else { Fate::Nowhere });
            self.held.copy_within(1.., 0);
            self.held[W - 1] = None;
        }
        *self.held.iter_mut().find(|h| h.is_none()).expect("room was made") = Some(*d);
    }

    /// What it should do with those that wait once the clock was measured.
    fn should_look_again(&mut self, limit_us: u64) {
        let waited = core::mem::replace(&mut self.held, [None; W]);
        for d in waited.iter().flatten() {
            self.should_take(d, limit_us);
        }
    }
}

/// Two whole nodes, each with two receivers, that measure the same made-up air and tell each
/// other over a link that keeps, loses, repeats and reorders. The first byte is the set-up:
/// bit 0 whether they have much room (16 records and spans, 4 series and 4 spans waiting)
/// or little (4, 4, 2 and 2), bits 1 and 2 how their oscillators drift ([`PAIR_DRIFT`]), bit
/// 3 whether the second was never told the time, bits 4 and 5 where their clocks begin
/// ([`LINK_FROM_US`]), bit 6 whether a place must be known to 200 us or to 5 ms. Then steps of
/// two bytes, up to [`PAIR_STEPS`]; the first modulo 12, and of the second bit 0 mostly says
/// which node:
///
/// 0 and 1: time passes ([`PAIR_PASS`]). 2: the emitters each node hears change: how much of
/// the time they are on air ([`PAIR_DUTY`], bits 0 to 3), whether in step (bit 4), on which of
/// two frequencies (bit 5). 3: a node measures the air since its last window, or only its
/// noise floor (bit 4). 4 and 5: a node
/// sends one datagram, or all it has. 6 and 7: the first datagram for a node arrives, or any
/// (bit 7: and again later). 8: the link loses what it holds. 9: the link is whole for a
/// moment. 10: a node starts again, with where it stood or without (bit 1). 11: a peer that
/// lies sends the first node something.
///
/// Panics where a property in [`two_nodes()`] does not hold.
pub fn pair_under(data: &[u8]) -> PairRun {
    pair_with(data, true)
}

fn pair_with(data: &[u8], liar: bool) -> PairRun {
    if data.first().unwrap_or(&0) & 1 == 0 { pair_world::<4, 4, 2, 2>(data, liar) } else { pair_world::<16, 16, 4, 4>(data, liar) }
}

struct PairWorld<const N: usize, const K: usize, const S: usize, const W: usize> {
    sides: [PairSide<N, K, S, W>; 2],
    tick: usize,
    /// Which ticks an emitter was on air in, for each node and frequency.
    air: [[[u64; PAIR_TICKS / 64]; 2]; 2],
    wire: [[Option<node_exchange::node::Frame>; PAIR_WIRE]; 2],
    setup: node_exchange::node::Setup,
    untimed: bool,
    /// The last question sent to the peer that lies.
    liar_asked: Option<node_exchange::node::Frame>,
    run: PairRun,
}

impl<const N: usize, const K: usize, const S: usize, const W: usize> PairWorld<N, K, S, W> {
    fn now(&self, side: usize) -> u64 {
        self.sides[side].clock.read_us()
    }

    fn true_us(&self, tick: usize) -> u64 {
        1_800_000_000_000_000 + tick as u64 * PAIR_TICK_US
    }

    fn common(&self, side: usize) -> Option<node_exchange::Common> {
        (side == 0 || !self.untimed).then(|| node_exchange::Common { now_us: self.true_us(self.tick), uncertainty_us: 0 })
    }

    fn begin(&mut self, side: usize, at: Option<node_exchange::Position>) {
        let now = self.now(side);
        let s = &mut self.sides[side];
        s.node = node_exchange::node::Node::new(node_exchange::node::Setup { origin: PAIR_KEYS[side], ..self.setup }).expect("a set-up that can be");
        assert!(s.node.enroll(0, PAIR_KEYS[1 - side], s.epoch, at, now));
        if side == 0 {
            assert!(s.node.enroll(1, PAIR_LIAR, s.epoch, None, now));
        }
        s.cursor = [self.tick; 2];
        s.clock_twin = node_exchange::clocks::PeerClock::new(self.setup.drifts, PAIR_KEYS[1 - side], s.epoch).expect("drifts that can be");
        s.twin = node_exchange::together::Together::new(self.setup.together).expect("a comparison that can be");
        (s.held, s.became, s.others) = ([None; W], Default::default(), 0);
        (s.ask_due_us, s.ask_wait_us) = (now, self.setup.waits.first_us);
    }

    fn pass(&mut self, ticks: usize, on: &[[(u16, u16); 2]; 2]) {
        for _ in 0..ticks {
            for side in 0..2 {
                self.sides[side].said_us[self.tick] = self.now(side);
                for (freq, (duty, phase)) in on[side].iter().enumerate() {
                    if (self.tick as u16 + phase) % 100 < *duty {
                        self.air[side][freq][self.tick / 64] |= 1 << (self.tick % 64);
                    }
                }
                self.sides[side].clock.pass(PAIR_TICK_US * 1_000);
            }
            self.tick += 1;
        }
    }

    fn on_air(&self, side: usize, freq: usize, tick: usize) -> bool {
        self.air[side][freq][tick / 64] >> (tick % 64) & 1 == 1
    }

    /// What a node proposes is held to the air.
    fn hold(&mut self, side: usize, h: &node_exchange::together::HeardByBoth) {
        assert_eq!((h.may_open_alert(), h.establishes_identity(), h.confidence_pct()), (false, false, 0));
        assert!(h.pairs >= self.setup.together.min_pairs && h.together.at_least_us >= self.setup.together.min_together_us);
        let s = &self.sides[side];
        let own = |r: &&PairRecord| r.epoch == s.epoch && r.summary.receiver == h.own_receiver;
        let from = s.records.iter().flatten().filter(own).find(|r| r.summary.steady_us == h.from_us).expect("a window of its own").from;
        let to = s.records.iter().flatten().filter(own).find(|r| r.summary.steady_us + r.summary.window_us as u64 == h.to_us).expect("a window of its own").to;
        if h.peer == PAIR_LIAR {
            assert_eq!(side, 0);
            self.run.lies += 1;
            return;
        }
        assert_eq!((h.peer, h.peer_receiver), (PAIR_KEYS[1 - side], h.own_receiver));
        let freq = h.own_receiver as usize;
        let truly = (from..to).filter(|t| self.on_air(0, freq, *t) && self.on_air(1, freq, *t)).count() as u64 * PAIR_TICK_US;
        assert!(h.together.at_least_us <= truly, "surely {} us together, and truly {truly}", h.together.at_least_us);
        self.run.proposals[side] += 1;
        for v in [side as u64, h.pairs as u64, h.together.at_least_us, h.together.at_most_us, h.from_us, h.to_us, h.own_number, h.theirs.number] {
            fold(&mut self.run.digest, v);
        }
    }

    fn measure(&mut self, side: usize, how: u8) {
        use node_exchange::{Detail, Summary};
        use sensor_ingest::{TimeSource, Unit};
        let freq = (how >> 1 & 1) as usize;
        let to = self.tick;
        let from = self.sides[side].cursor[freq].max(to.saturating_sub(PAIR_WINDOW[(how >> 2 & 3) as usize] as usize));
        if from == to {
            return;
        }
        let len = to - from;
        let on = (from..to).filter(|t| self.on_air(side, freq, *t)).count();
        let timed = side == 0 || !self.untimed;
        let s = Summary {
            receiver: freq as u16,
            start_us: if timed { self.true_us(from) } else { 0 },
            uncertainty_us: 0,
            source: if timed { TimeSource::Gnss } else { TimeSource::None },
            steady_us: self.sides[side].said_us[from],
            steady_within_us: 0,
            window_us: (len as u64 * PAIR_TICK_US) as u32,
            centre_khz: 868_000 + 500 * freq as u32,
            width_khz: 200,
            value_cdb: -7_000,
            uncertainty_cdb: 100,
            unit: Unit::CentiDbm,
            detail: if how & 0x10 != 0 { Detail::Floor { covered_pm: 1_000 } } else { Detail::Span { above_floor_cdb: 1_000, on_air_pm: Some((on * 1_000 / len) as u16), clipped: false } },
        };
        let side_of = &mut self.sides[side];
        side_of.cursor[freq] = to;
        let number = side_of.records.iter().flatten().filter(|r| r.epoch == side_of.epoch).count() as u64;
        side_of.records[side_of.count] = Some(PairRecord { epoch: side_of.epoch, number, summary: s, from, to, taken: false });
        side_of.count += 1;
        self.run.measured[side] += 1;
        let mut given = [None; 8];
        let mut n = 0;
        assert_eq!(side_of.node.measured(&s, |h| {
            given[n] = Some(h);
            n += 1;
        }), Ok(number));
        let (mut should, mut n) = ([None; 8], 0);
        side_of.twin.own(number, &s, &node_exchange::together::Window::steady(&s), |h| {
            should[n] = Some(h);
            n += 1;
        });
        let of_the_other = given.iter().flatten().filter(|h| h.peer != PAIR_LIAR);
        assert!(of_the_other.eq(should.iter().flatten()), "another proposal than it should make");
        given.iter().flatten().for_each(|h| self.hold(side, h));
    }

    /// The next datagram a node has for the other. What it has for the peer that lies goes there.
    fn poll(&mut self, side: usize) -> Option<node_exchange::node::Frame> {
        let now = self.now(side);
        loop {
            let s = &mut self.sides[side];
            match s.node.poll(now) {
                None => {
                    // it says to the microsecond when it has something again
                    let due = s.node.due_us().expect("a peer is asked for its clock for ever");
                    assert!(now < due && due <= s.ask_due_us && now < s.ask_due_us, "something is due and is not sent");
                    assert!(s.node.clone().poll(due - 1).is_none() && s.node.clone().poll(due).is_some(), "something is due at another time than it says");
                    return None;
                }
                Some((0, f)) => {
                    // a question when one is due, and nothing before it
                    assert_eq!(f.as_bytes().len() == node_exchange::clocks::QUESTION_LEN, now >= s.ask_due_us);
                    if now >= s.ask_due_us {
                        assert_eq!(f.as_bytes(), s.clock_twin.ask(now));
                        s.ask_due_us = now + s.ask_wait_us;
                        s.ask_wait_us = (2 * s.ask_wait_us).min(self.setup.ask_every_us);
                        self.run.asked[side] += 1;
                    }
                    return Some(f);
                }
                Some((slot, f)) => {
                    assert_eq!((side, slot), (0, 1));
                    if f.as_bytes().len() == node_exchange::clocks::QUESTION_LEN {
                        self.liar_asked = Some(f);
                    }
                }
            }
        }
    }

    /// A datagram comes to a node; what goes back.
    fn arrives(&mut self, side: usize, slot: usize, bytes: &[u8]) -> Option<node_exchange::node::Frame> {
        use node_exchange::node::Came;
        use node_exchange::{Refusal, Verdict};
        let (now, common) = (self.now(side), self.common(side));
        let mut given = [None; 32];
        let mut n = 0;
        let (came, back) = self.sides[side].node.on_datagram(slot, bytes, now, common, |h| {
            given[n] = Some(h);
            n += 1;
        }).expect("a peer that is enrolled");
        given.iter().flatten().for_each(|h| self.hold(side, h));
        if slot == 1 {
            return None;
        }
        let (first_wait, limit) = (self.setup.waits.first_us, self.setup.place_within_us);
        match came {
            Came::Record(Verdict::Taken(d)) => {
                self.run.taken[side] += 1;
                fold(&mut self.run.digest, d.number << 8 | d.missing_before << 32 | side as u64);
                let r = self.sides[1 - side].records.iter_mut().flatten().find(|r| (r.epoch, r.number) == (d.epoch, d.number)).expect("a record that was measured");
                assert!(!r.taken && r.summary == d.summary, "taken twice, or changed on its way");
                r.taken = true;
                match d.summary.detail {
                    node_exchange::Detail::Span { .. } => self.sides[side].should_take(&d, limit),
                    _ => self.sides[side].others += 1,
                }
                if d.restarted {
                    (self.sides[side].ask_due_us, self.sides[side].ask_wait_us) = (now, first_wait);
                }
            }
            Came::Record(Verdict::Refused(why)) => assert!(matches!(why, Refusal::Repeated | Refusal::Early { .. } | Refusal::OldEpoch { .. }), "an honest record was refused: {why:?}"),
            Came::Ack(heard) => assert_ne!(heard, node_exchange::Heard::NeverSent),
            Came::Question => assert!(back.is_some()),
            Came::Clock(told) if told != self.sides[side].clock_twin.on_answer(bytes, now) => panic!("another measurement than the answer gives"),
            Came::Clock(Ok(m)) => {
                assert!(!m.disagreed);
                self.sides[side].should_look_again(limit);
                (self.sides[side].ask_due_us, self.sides[side].ask_wait_us) = (now + self.setup.ask_every_us, first_wait);
            }
            Came::Clock(Err(_)) => {}
        }
        let s = &mut self.sides[side];
        assert_eq!(given, core::mem::take(&mut s.proposes), "another proposal than it should make");
        s.proposed = 0;
        back
    }

    /// The link is whole and quick: everything either has to say arrives, and what follows.
    fn whole(&mut self) {
        for frames in 0.. {
            assert!(frames < 200, "the two never fall silent");
            let mut quiet = true;
            for side in 0..2 {
                if let Some(f) = self.poll(side) {
                    quiet = false;
                    if let Some(back) = self.arrives(1 - side, 0, f.as_bytes()) {
                        assert_eq!(self.arrives(side, 0, back.as_bytes()), None);
                    }
                }
            }
            if quiet {
                return;
            }
        }
    }

    fn put(&mut self, to: usize, f: node_exchange::node::Frame) {
        if let Some(free) = self.wire[to].iter_mut().find(|w| w.is_none()) {
            *free = Some(f);
        }
    }

    /// The books of each node, and of its room for the other.
    fn books(&self) {
        for (side, s) in self.sides.iter().enumerate() {
            let (st, wait) = (s.node.stats(0).expect("enrolled"), s.node.unplaced(0).expect("enrolled") as u64);
            assert!(wait <= W as u64);
            assert_eq!(st.received.taken, st.spans.placed + st.spans.poorly + st.spans.nowhere + wait + s.others, "a span is unaccounted for");
            assert_eq!((st.spans, wait, st.together), (s.became, s.held.iter().flatten().count() as u64, s.twin.stats()), "a span came to another end than it should");
            assert_eq!((st.together.declared, st.received.wrong_origin, st.received.set_aside, st.clock.disagreements), (st.spans.placed + st.spans.poorly, 0, 0, 0));
            assert_eq!(st.together.own, s.records.iter().flatten().filter(|r| r.epoch == s.epoch && matches!(r.summary.detail, node_exchange::Detail::Span { .. })).count() as u64);
            assert_eq!(s.node.stats(1).is_some(), side == 0);
        }
    }
}

fn pair_world<const N: usize, const K: usize, const S: usize, const W: usize>(data: &[u8], liar: bool) -> PairRun {
    use node_exchange::clocks::{answer, Drifts};
    use node_exchange::node::{Node, Setup, Stats};
    use node_exchange::{encode, together, Ack, Head, Limits, Waits};

    let first = data.first().copied().unwrap_or(0);
    let setup = Setup {
        origin: 0,
        waits: Waits { first_us: 100_000, most_us: 800_000 },
        limits: Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 },
        drifts: Drifts { own_ppm: 100, peer_ppm: 100 },
        ask_every_us: 2_000_000,
        place_within_us: if first & 0x40 != 0 { 200 } else { 5_000 },
        together: together::Config { min_together_us: 1_000_000, min_pairs: 2, gap_us: 1_000_000 },
    };
    let drift = PAIR_DRIFT[(first >> 1 & 3) as usize];
    let from = (first >> 4 & 3) as usize;
    let side = |ppm: i64, from_us: u64| PairSide {
        node: Node::<2, N, K, S, W>::new(setup).expect("a set-up that can be"),
        epoch: 1,
        clock: Oscillator::from_us(from_us, ppm),
        said_us: [0; PAIR_TICKS],
        cursor: [0; 2],
        records: [None; PAIR_STEPS],
        count: 0,
        ask_due_us: 0,
        ask_wait_us: 0,
        clock_twin: node_exchange::clocks::PeerClock::new(setup.drifts, 0, 0).expect("drifts that can be"),
        twin: together::Together::new(setup.together).expect("a comparison that can be"),
        held: [None; W],
        became: Stats::default(),
        others: 0,
        proposes: [None; 32],
        proposed: 0,
    };
    assert!(Node::<2, N, K, S, W>::new(Setup { ask_every_us: setup.waits.first_us - 1, ..setup }).is_none());
    let mut w = PairWorld {
        sides: [side(drift.0, LINK_FROM_US[from]), side(drift.1, LINK_FROM_US[3 - from])],
        tick: 0,
        air: [[[0; PAIR_TICKS / 64]; 2]; 2],
        wire: [[None; PAIR_WIRE]; 2],
        setup,
        untimed: first & 8 != 0,
        liar_asked: None,
        run: PairRun { measured: [0; 2], taken: [0; 2], placed: [0; 2], poorly: [0; 2], nowhere: [0; 2], proposals: [0; 2], asked: [0; 2], lies: 0, digest: 0xcbf2_9ce4_8422_2325 },
    };
    w.begin(0, None);
    w.begin(1, None);
    // both hear an emitter that never pauses on the first frequency
    let mut on = [[(100u16, 0u16), (0, 0)]; 2];
    let mut lied = 0u64;
    let add = |run: &mut PairRun, side: usize, s: &Stats| {
        run.placed[side] += s.placed as u32;
        run.poorly[side] += s.poorly as u32;
        run.nowhere[side] += s.nowhere as u32;
    };

    for &[op, how] in data.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(PAIR_STEPS) {
        let side = (how & 1) as usize;
        match op % 12 {
            0 | 1 => {
                let ticks = PAIR_PASS[(how & 7) as usize] as usize;
                if w.tick + ticks + PAIR_QUIET <= PAIR_TICKS {
                    w.pass(ticks, &on);
                }
            }
            2 => {
                let freq = (how >> 5 & 1) as usize;
                on[0][freq] = (PAIR_DUTY[(how & 3) as usize], 0);
                on[1][freq] = (PAIR_DUTY[(how >> 2 & 3) as usize], if how & 0x10 != 0 { 50 } else { 0 });
            }
            3 => w.measure(side, how),
            4 => {
                if let Some(f) = w.poll(side) {
                    w.put(1 - side, f);
                }
            }
            5 => {
                while let Some(f) = w.poll(side) {
                    w.put(1 - side, f);
                }
            }
            6 | 7 => {
                let at = if op % 12 == 6 { w.wire[side].iter().position(Option::is_some) } else { Some((how >> 1 & 63) as usize % PAIR_WIRE) };
                let Some((at, f)) = at.and_then(|at| Some((at, w.wire[side][at]?))) else { continue };
                if how & 0x80 == 0 {
                    w.wire[side][at] = None;
                }
                if let Some(back) = w.arrives(side, 0, f.as_bytes()) {
                    w.put(1 - side, back);
                }
            }
            8 => w.wire = [[None; PAIR_WIRE]; 2],
            9 => w.whole(),
            10 => {
                let s = w.sides[side].node.stats(0).expect("enrolled").spans;
                add(&mut w.run, side, &s);
                w.run.nowhere[side] += w.sides[side].node.unplaced(0).expect("enrolled") as u32;
                let kept = w.sides[side].node.position(0).filter(|_| how & 2 == 0);
                if kept.is_none() {
                    // it knows nothing of what it took, and the new channel opens nothing old
                    w.wire = [[None; PAIR_WIRE]; 2];
                    w.sides[1 - side].records.iter_mut().flatten().for_each(|r| r.taken = false);
                }
                w.sides[side].epoch += 1;
                w.sides[side].clock.count = 0;
                w.begin(side, kept);
            }
            _ if liar => {
                let now = w.now(0);
                match how & 7 {
                    0..4 => {
                        // it says it heard what the first node just did
                        let Some(mut s) = w.sides[0].records.iter().flatten().next_back().map(|r| r.summary) else { continue };
                        s.steady_us += (how >> 3) as u64 * 1_000;
                        let frame = encode(&Head { origin: if how & 3 == 3 { PAIR_KEYS[1] } else { PAIR_LIAR }, epoch: 7, number: lied, oldest: lied }, &s);
                        w.arrives(0, 1, &frame);
                        lied += (how & 3 != 3) as u64;
                    }
                    4 | 5 => {
                        // it says its clock is the first node's, or anything else
                        let Some(q) = w.liar_asked else { continue };
                        let says = if how & 1 == 0 { now } else { how as u64 * 1_000_000 };
                        let back = answer(PAIR_LIAR, 7, q.as_bytes(), says, says).expect("a question");
                        w.arrives(0, 1, &back);
                    }
                    6 => {
                        w.arrives(0, 1, &Ack { origin: PAIR_KEYS[0], epoch: w.sides[0].epoch, next: (how >> 3) as u64 }.encode());
                    }
                    _ => {
                        // the other node's own words through its channel
                        if let Some(f) = w.wire[0].iter().flatten().next().copied() {
                            w.arrives(0, 1, f.as_bytes());
                        }
                    }
                }
            }
            _ => {}
        }
        w.books();
    }

    // The link is whole from now on. Everything either holds arrives, the clocks are measured,
    // and no span waits.
    for _ in 0..PAIR_QUIET / 100 {
        w.pass(100, &on);
        w.whole();
        w.books();
    }
    for side in 0..2 {
        let (node, other) = (&w.sides[side].node, &w.sides[1 - side]);
        assert_eq!((node.waiting(0), node.unplaced(0)), (Some(0), Some(0)), "something still waits");
        let clock = node.clock(0).expect("a clock that was measured");
        assert!(clock.epoch == other.epoch && clock.within_us <= 10, "{clock:?}");
        let s = node.stats(0).expect("enrolled");
        add(&mut w.run, side, &s.spans);
        for v in [s.received.missing, s.received.repeated, s.received.early, s.sent.frames, s.clock.measured, s.clock.unusable, s.together.pairs, s.together.late] {
            fold(&mut w.run.digest, v);
        }
    }
    w.run
}

/// Two whole nodes of `node-exchange`, from what their receivers measure to what they find
/// that both heard, on made-up air, with clocks that drift, over a link that keeps, loses,
/// repeats and reorders, while either starts again, beside a peer that lies. What must hold:
///
/// - **What they say both heard for so long, both did**: never more than the time the
///   emitters each heard were truly on air at once, between the first window and the last.
/// - **Once the link is whole, nothing waits**: every record still held arrives, each clock
///   is measured, and every span taken is told, or counted as one without a place.
/// - Every record is taken as it was measured, and once in each life that remembers.
/// - A span waits for as long as an answer may better its place and there is room, and no
///   longer; the oldest makes room.
/// - The questions for a clock come when they are due and at no other time, and never run
///   on while nobody answers. When a node says that it has nothing before a time, it has
///   nothing before that time and something then.
/// - **A peer that lies changes nothing between the other two**: everything the honest nodes
///   say, count and find is the same without it.
/// - Nothing needs a common time: the second node may never have been told one.
pub fn two_nodes(data: &[u8]) {
    let first = pair_under(data);
    let without = pair_with(data, false);
    assert_eq!(PairRun { lies: 0, ..first }, without, "a peer that lies changed what the other two found");
}

// ---- a node that loses its power ----------------------------------------------------------

/// The steps of one [`node_restarts`] run.
pub const RESTART_STEPS: usize = 128;
/// How many milliseconds a step lets pass.
pub const RESTART_PASS: [u16; 8] = [1, 10, 50, 100, 200, 400, 800, 2_000];
const RESTART_KEYS: [u32; 2] = [0xC3, 0xD4];
const RESTART_WIRE: usize = 24;
/// Places for the records it took.
const RESTART_PLACES: usize = 8;

/// What one [`node_restarts`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartRun {
    /// Lives of the node that loses its power, and how often it began knowing nothing.
    pub lives: u32,
    pub fresh: u32,
    /// Lives that began with something in the store that the next record has still to say.
    pub owing: u32,
    /// How often the two enrolled each other anew while the node ran, and how often that
    /// took another epoch.
    pub anew: u32,
    pub raised: u32,
    /// Writes to its store that were whole, and that were cut.
    pub whole: u32,
    pub cut: u32,
    /// Records it took, and records it holds at the end.
    pub taken: u32,
    pub held: u32,
    /// Records it took and lost before they were kept.
    pub dropped: u32,
    /// Answers that had to wait for the store.
    pub waited: u32,
    /// Records the other node took from it.
    pub taken_of_it: u32,
    /// Records handed on to whoever takes them, and those handed on a second time because
    /// the power went before their place was erased.
    pub handed: u32,
    pub again: u32,
    /// How often the oldest record had to stay because a copy of the store did not stand
    /// past it.
    pub stayed: u32,
    /// Records the node was not given for want of a place, and writes of a place cut short.
    pub no_room: u32,
    pub spent: u32,
    /// Marks written for another enrolment of the place.
    pub marked: u32,
    pub digest: u64,
}

/// A record one node measured: in which enrolment and life, under which number.
#[derive(Clone, Copy, PartialEq, Eq)]
struct RestartSent {
    generation: u32,
    epoch: u32,
    number: u64,
    /// What it holds: every record of a run has another.
    mark: u16,
}

/// A record the node that loses its power took.
#[derive(Clone, Copy, PartialEq, Eq)]
struct RestartHeld {
    id: RestartSent,
    missing_before: u64,
    first: bool,
    restarted: bool,
}

struct RestartWorld<const N: usize> {
    setup: node_exchange::node::Setup,
    now_us: u64,
    /// The node that loses its power with what it lives from, the place the other has in
    /// it, and its store.
    station: node_exchange::station::Station<2, N, 2, 2, 2, RESTART_PLACES>,
    slot: usize,
    store: [[u8; node_exchange::kept::COPY_LEN]; 2],
    /// The record it took that is in no place yet, and every record it ever kept.
    pending: Option<(RestartHeld, node_exchange::Declared)>,
    holds: [Option<RestartHeld>; RESTART_STEPS],
    /// The places it keeps records in, and what was kept in each: a record, or the mark of
    /// another enrolment.
    places: [[u8; node_exchange::held::PLACE_LEN]; RESTART_PLACES],
    in_ring: [Option<Option<(RestartSent, node_exchange::Declared)>>; RESTART_PLACES],
    /// Places whose entry was let go of and that are not erased yet: with the power gone
    /// now, the entry is there again.
    back: [bool; RESTART_PLACES],
    /// The enrolment whose records are in the places and behind no mark, and whether a
    /// mark is still to be written for the one the node has now.
    ring_generation: u32,
    mark_owed: bool,
    /// Since the start, or since the place changed hands, the two copies of the store
    /// have not held the same: until they do, no record is taken.
    both: bool,
    /// Places that hold neither an entry that counts nor erased bytes, and those among
    /// them whose entry was let go of in this life.
    spent: [bool; RESTART_PLACES],
    let_go: [bool; RESTART_PLACES],
    /// What was handed on, and where among everything kept the last of it stands.
    handed: [Option<RestartSent>; RESTART_STEPS],
    handed_last: Option<usize>,
    /// The link is whole and the power stays: room is made for a record instead of leaving it out.
    calm: bool,
    /// By the other node's epoch: the highest "oldest" a datagram handed to the node showed.
    shown: [u64; RESTART_STEPS + 2],
    /// How often the two were enrolled anew, and the highest epoch a frame of this node left
    /// under since.
    generation: u32,
    used_epoch: u32,
    /// How many records it has measured for the other since it last put the other in its place.
    count: u64,
    measured: [Option<RestartSent>; RESTART_STEPS],
    /// The other node, which never loses its power.
    other: node_exchange::node::Node<2, N, 2, 2, 2>,
    other_epoch: u32,
    /// Its epoch when the two last enrolled each other.
    since_epoch: u32,
    other_count: u64,
    other_measured: [Option<RestartSent>; RESTART_STEPS],
    other_took: [Option<RestartSent>; RESTART_STEPS],
    to_node: [Option<node_exchange::node::Frame>; RESTART_WIRE],
    to_other: [Option<node_exchange::node::Frame>; RESTART_WIRE],
    marks: u16,
    run: RestartRun,
}

fn restart_summary(mark: u16, now_us: u64) -> node_exchange::Summary {
    use sensor_ingest::{TimeSource, Unit};
    node_exchange::Summary { receiver: mark, start_us: 0, uncertainty_us: 0, source: TimeSource::None, steady_us: now_us, steady_within_us: 0, window_us: 1_000, centre_khz: 868_000, width_khz: 200, value_cdb: -9_000, uncertainty_cdb: 100, unit: Unit::CentiDbm, detail: node_exchange::Detail::Floor { covered_pm: 1_000 } }
}

fn restart_put<T: Copy>(all: &mut [Option<T>], one: T) -> bool {
    all.iter_mut().find(|a| a.is_none()).map(|free| *free = Some(one)).is_some()
}

impl<const N: usize> RestartWorld<N> {
    /// The two enrol each other anew, over a channel set up anew.
    fn enrol_anew(&mut self) {
        self.enrols(true);
        (self.to_node, self.to_other) = ([None; RESTART_WIRE], [None; RESTART_WIRE]);
        self.other_epoch += 1;
        self.since_epoch = self.other_epoch;
        self.other_count = 0;
        assert!(self.other.enroll(0, RESTART_KEYS[0], self.other_epoch, None, self.now_us));
        self.count = 0;
    }

    /// The node puts the other in its place with nothing known of it: for another
    /// enrolment, or for one the power took before it was kept. The caller first does what
    /// waits to be written, and makes room when there is no place for a mark.
    fn enrols(&mut self, anew: bool) {
        use node_exchange::held::{decode, What};
        use node_exchange::station::{NotNow, Refused, Todo};
        // while a record or a mark waits to be written, no place changes hands
        if self.pending.is_some() || self.mark_owed {
            let before = (self.station.life().epoch(), self.station.node().position(self.slot));
            assert_eq!(self.station.enroll(self.slot, RESTART_KEYS[1], self.now_us), Err(Refused::Wait(NotNow::Busy)), "a place changes hands while a record or a mark waits to be written");
            assert_eq!(before, (self.station.life().epoch(), self.station.node().position(self.slot)), "an enrolment that waits changed something");
        }
        for tries in 0.. {
            assert!(tries < 8, "the peer is never enrolled");
            self.settles();
            // a mark is owed exactly when a record kept since the places were last marked is in one
            let open = self.open();
            let before = (self.station.life().epoch(), self.station.node().position(self.slot));
            match self.station.enroll(self.slot, RESTART_KEYS[1], self.now_us) {
                Ok(()) => {
                    let marks = matches!(self.station.todo(), Ok(Some(Todo::Place(w))) if decode(&w.bytes).is_some_and(|e| e.what == What::Anew));
                    assert_eq!(marks, open, "a mark is the next thing to write exactly when records of the enrolment before are in a place");
                    self.generation += anew as u32;
                    (self.mark_owed, self.both) = (open, true);
                    self.mark_settles();
                    return;
                }
                Err(Refused::Wait(NotNow::Full)) => {
                    assert!(open && self.erased() == 0, "an enrolment waits for a place and one is free, or no mark is owed");
                    assert_eq!(before, (self.station.life().epoch(), self.station.node().position(self.slot)), "an enrolment that waits changed something");
                    self.makes_room();
                }
                Err(why) => panic!("with nothing waiting to be written the peer is not enrolled: {why:?}"),
            }
        }
    }

    /// Records kept since the places were last marked are in a place: another enrolment
    /// needs a mark.
    fn open(&self) -> bool {
        self.in_ring.iter().zip(self.let_go).any(|(kept, gone)| !gone && kept.flatten().is_some_and(|(id, _)| id.generation == self.ring_generation))
    }

    /// With the records it was to set apart let go of, no mark is owed any more. They are
    /// in their places until those are erased: with the power gone before, they are back,
    /// and so is the enrolment they are of, because no copy of the store is written first.
    fn mark_settles(&mut self) {
        self.mark_owed &= self.open();
        if !self.in_ring.iter().flatten().flatten().any(|(id, _)| id.generation == self.ring_generation) {
            self.ring_generation = self.generation;
        }
    }

    /// Since the start, or since the place changed hands, the two copies of the store have
    /// not both held where the node stands. Read from the store itself.
    fn one_copy(&mut self) -> bool {
        let kept = |copy: &[u8]| node_exchange::kept::decode(copy).map(|(_, kept)| kept);
        let stands = match self.station.life().write() {
            Ok(Some(write)) => kept(&write.bytes),
            _ => kept(&self.store[0]),
        };
        self.both &= stands.is_none() || kept(&self.store[0]) != stands || kept(&self.store[1]) != stands;
        self.both
    }

    /// Places that read as erased.
    fn erased(&self) -> usize {
        self.places.iter().filter(|p| p.iter().all(|b| *b == 0) || p.iter().all(|b| *b == 0xFF)).count()
    }

    /// The storage as the node reads it at a start.
    fn begun(&self) -> node_exchange::station::Begin<RESTART_PLACES> {
        node_exchange::station::Begin::read([&self.store[0], &self.store[1]], core::array::from_fn(|at| &self.places[at][..])).expect("a store only this code wrote, cut or lost, can be read")
    }

    /// A life of the node begins from what its store and its places hold.
    fn begin(&mut self) {
        use node_exchange::held::{decode, Ring, What};
        use node_exchange::kept::COPY_LEN;
        use node_exchange::life::NotBegun;
        use node_exchange::station::{NotStarted, Todo};
        let blank = [0u8; COPY_LEN];
        (self.pending, self.mark_owed, self.let_go, self.both) = (None, false, [false; RESTART_PLACES], true);
        self.run.lives += 1;
        // what the places hold is what was kept there, each record as it was taken
        let ring = Ring::<RESTART_PLACES>::read(core::array::from_fn(|at| &self.places[at][..]));
        for (place, bytes) in self.places.iter().enumerate() {
            match (decode(bytes).map(|e| e.what), self.in_ring[place]) {
                (None, None) | (Some(What::Anew), Some(None)) => {}
                (Some(What::Record(found)), Some(Some((_, kept)))) => assert_eq!(found, kept, "a record came back other than it was kept"),
                (found, _) => panic!("place {place} holds {found:?}, which is not what was kept there"),
            }
        }
        assert_eq!(ring.entries(), self.in_ring.iter().flatten().count());
        self.spent = core::array::from_fn(|at| decode(&self.places[at]).is_none() && !self.places[at].iter().all(|b| *b == 0) && !self.places[at].iter().all(|b| *b == 0xFF));
        let begin = self.begun();
        if begin.fresh() {
            // It knows nothing. Over what it could not read it does not begin: a write cut
            // short there could make an old copy whole again. And not with entries in its
            // places: no enrolment it has is a record's.
            let erased = self.store.iter().all(|c| c.iter().all(|b| *b == 0) || c.iter().all(|b| *b == 0xFF));
            let tried = begin.clone().anew::<2, N, 2, 2, 2>(self.setup, [&self.store[0], &self.store[1]]).map(|_| ());
            let expected = match (ring.entries(), erased) {
                (1.., _) => Err(NotStarted::RecordsHeld),
                (0, true) => Ok(()),
                (0, false) => Err(NotStarted::Life(NotBegun::NotErased)),
            };
            assert_eq!(tried, expected);
            assert_eq!(begin.clone().resume::<2, N, 2, 2, 2>(self.setup, self.now_us).err(), Some(NotStarted::Life(NotBegun::Unknown)));
            self.store = [blank; 2];
            // it hands on what its places hold, the oldest first, and lets go of it
            let mut begin = self.begun();
            while let Some(place) = begin.left() {
                let kept = self.entry_kept(place);
                self.handed_on(place, kept);
                assert!(begin.forget(place) && !begin.forget(place));
                (self.back[place], self.spent[place]) = (true, true);
            }
            self.station = begin.anew(self.setup, [&self.store[0], &self.store[1]]).expect("an erased store and nothing held");
            assert!(!self.station.life().may_send() && self.station.poll(self.now_us).is_none(), "a life may send before its epoch is kept");
            // every place is erased before anything else is written
            assert!(self.spent.iter().all(|s| !s) || matches!(self.station.todo(), Ok(Some(Todo::Erase { .. }))), "a place that is not erased is not the first thing to erase");
            self.run.fresh += 1;
            self.used_epoch = 0;
            self.ring_generation = self.generation;
            self.enrol_anew();
            assert_eq!(self.erased(), RESTART_PLACES, "a peer is enrolled before every place is erased");
        } else {
            // What its places hold of the peer since that peer was enrolled is what was kept
            // since then: the node stands behind all of it.
            let of_now = self.in_ring.iter().flatten().flatten().filter(|(id, _)| id.generation == self.ring_generation).count();
            assert_eq!(ring.holds().count(), of_now, "what is said to be held is not what was kept since the enrolment");
            assert_eq!(begin.clone().anew::<2, N, 2, 2, 2>(self.setup, [&blank, &blank]).err(), Some(NotStarted::Life(NotBegun::Known)));
            assert!(begin.left().is_none_or(|place| !begin.clone().forget(place)), "a node that knows its life before lets go of a record unasked");
            self.station = begin.resume(self.setup, self.now_us).expect("a store this node wrote");
            assert!(!self.station.life().may_send() && self.station.poll(self.now_us).is_none(), "a life may send before its epoch is kept");
            let at = self.station.node().position(self.slot);
            self.run.owing += at.is_some_and(|at| at.owed != node_exchange::Owed::default()) as u32;
            // The power went before an enrolment was kept, and the store has the place of the
            // one before. The caller set the channel up anew, knows it, and enrols again.
            if at.is_some_and(|at| at.epoch < self.since_epoch) {
                self.enrols(false);
            }
        }
        self.count = 0;
        let (epoch, node) = (self.station.life().epoch(), self.station.node());
        assert!(epoch > self.used_epoch, "epoch {epoch} comes again");
        assert!(node.waiting(self.slot) == Some(0) && node.waiting(1 - self.slot).is_none(), "another peer than the one that was kept");
        // a life that never got to send may have had this number: what it measured went with it
        let (generation, measured) = (self.generation, &mut self.measured);
        measured.iter_mut().filter(|m| m.is_some_and(|m| (m.generation, m.epoch) == (generation, epoch))).for_each(|m| *m = None);
    }

    /// A frame leaves the node that loses its power.
    fn leaves(&mut self, frame: node_exchange::node::Frame) {
        use node_exchange::kept::{decode, load, Read};
        let epoch = self.station.life().epoch();
        assert!(self.store.iter().all(|copy| decode(copy).is_some_and(|(_, kept)| kept.epoch == epoch)), "something left before its epoch was whole in both copies");
        self.used_epoch = epoch;
        let ack = node_exchange::Ack::decode(frame.as_bytes());
        assert!(ack.is_none_or(|a| a.epoch >= self.since_epoch), "an answer left for an enrolment that is gone");
        if let Some(ack) = ack.filter(|a| a.epoch == self.other_epoch) {
            // Whatever the other node lets go of on this word, this node holds for good.
            let held_from = self.other_count - self.other.waiting(0).expect("enrolled");
            for number in held_from..ack.next {
                let it = |h: &&RestartHeld| (h.id.generation, h.id.epoch, h.id.number) == (self.generation, ack.epoch, number);
                assert!(self.holds.iter().flatten().any(|h| it(&h)), "record {number} is let go of and not held");
            }
            assert!(!self.pending.iter().any(|(p, _)| p.id.epoch == ack.epoch && p.id.number < ack.next), "an answer left before what it speaks for was kept");
            // and the store says so, or nothing was taken yet
            let stands = self.station.node().position(self.slot);
            let Read::Loaded(l) = load([&self.store[0], &self.store[1]]) else { panic!("an answer left with nothing in the store") };
            let stored = l.kept.peers[self.slot].and_then(|k| k.at);
            assert!(stands.is_none() || stored.is_some_and(|at| (at.epoch, at.next) >= (ack.epoch, ack.next)), "an answer left before the store held its place");
        }
        restart_put(&mut self.to_other, frame);
    }

    fn node_sends(&mut self) -> bool {
        let mut any = false;
        // an answer that waited for the store leaves ahead of anything else
        let mut others = false;
        while let Some((slot, frame)) = self.station.poll(self.now_us) {
            assert_eq!(slot, self.slot);
            let answer = node_exchange::Ack::decode(frame.as_bytes()).is_some();
            assert!(!answer || !others, "an answer waited behind something else");
            others |= !answer;
            self.leaves(frame);
            any = true;
        }
        // an answer that lets go of nothing has nothing to wait for once the node may send
        let waits = self.station.life().holds_answer(self.slot);
        assert!(!waits || self.station.node().position(self.slot).is_some() || !self.station.life().may_send(), "an answer waits and nothing was taken");
        any
    }

    fn other_sends(&mut self) -> bool {
        let mut any = false;
        while let Some((_, frame)) = self.other.poll(self.now_us) {
            restart_put(&mut self.to_node, frame);
            any = true;
        }
        any
    }

    fn at_node(&mut self, frame: node_exchange::node::Frame) {
        use node_exchange::node::Came;
        use node_exchange::station::NotNow;
        use node_exchange::{Refusal, Verdict};
        let record = node_exchange::head(frame.as_bytes()).is_some();
        // handed in while a record or a mark waits, or before both copies of the store hold
        // the same, a record is not taken, and nothing changes
        if record && (self.pending.is_some() || self.mark_owed || self.one_copy()) {
            let before = self.station.node().position(self.slot);
            let came = self.station.on_datagram(self.slot, frame.as_bytes(), self.now_us, None, |_| ());
            assert_eq!(came.err(), Some(NotNow::Busy), "a record is taken while a record or a mark waits to be written, or with the place in one copy of the store only");
            assert_eq!(before, self.station.node().position(self.slot));
        }
        // The caller does what waits to be written before it hands the node anything; the
        // copies of the store it writes when it chooses, but for those that put a place
        // that changed hands, or a start, into both.
        self.settles();
        while record && self.one_copy() {
            assert_eq!(self.does(None), Some('c'), "both copies do not hold the same and no copy is asked for");
        }
        let came = loop {
            match self.station.on_datagram(self.slot, frame.as_bytes(), self.now_us, None, |_| ()) {
                Ok(came) => break came.expect("enrolled"),
                // With no place left for it a record is not handed to the node: the other sends it again.
                Err(NotNow::Full) => {
                    assert!(record && self.erased() == 0, "the node is given no record though a place is free");
                    if !self.calm {
                        self.run.no_room += 1;
                        return;
                    }
                    self.makes_room();
                }
                Err(NotNow::Busy) => panic!("nothing waits to be written and the node takes nothing"),
            }
        };
        if let Some(shown) = node_exchange::head(frame.as_bytes()).and_then(|h| Some((self.shown.get_mut(h.epoch as usize)?, h.oldest))) {
            *shown.0 = (*shown.0).max(shown.1);
        }
        let (came, back) = came;
        match came {
            Came::Record(Verdict::Taken(d)) => {
                let sent = self.other_measured.iter().flatten().find(|m| (m.generation, m.epoch, m.number) == (self.generation, d.epoch, d.number)).expect("a record that was measured");
                assert_eq!(d.summary.receiver, sent.mark, "another record than was measured under that number");
                let held = RestartHeld { id: *sent, missing_before: d.missing_before, first: d.first, restarted: d.restarted };
                assert!(!self.holds.iter().flatten().any(|h| h.id == held.id), "a record it holds was taken again");
                self.run.taken += 1;
                fold(&mut self.run.digest, d.number << 16 | d.missing_before << 4 | (d.first as u64) << 1 | d.restarted as u64);
                assert!(self.pending.is_none() && self.erased() > 0, "a record was taken with no place left for it");
                self.pending = Some((held, d));
            }
            Came::Record(Verdict::Refused(why)) => assert!(matches!(why, Refusal::Repeated | Refusal::Early { .. } | Refusal::OldEpoch { .. }), "an honest record was refused: {why:?}"),
            _ => {}
        }
        match back {
            Some(frame) => self.leaves(frame),
            None => self.run.waited += self.station.life().holds_answer(self.slot) as u32,
        }
    }

    fn at_other(&mut self, frame: node_exchange::node::Frame) {
        use node_exchange::node::Came;
        use node_exchange::{Refusal, Verdict};
        let (came, back) = self.other.on_datagram(0, frame.as_bytes(), self.now_us, None, |_| ()).expect("enrolled");
        match came {
            Came::Record(Verdict::Taken(d)) => {
                let sent = self.measured.iter().flatten().find(|m| (m.generation, m.epoch, m.number) == (self.generation, d.epoch, d.number)).expect("a record that was measured");
                assert_eq!(d.summary.receiver, sent.mark, "another record than was measured under that number");
                assert!(!self.other_took.iter().flatten().any(|t| t == sent), "taken twice");
                restart_put(&mut self.other_took, *sent);
                self.run.taken_of_it += 1;
            }
            Came::Record(Verdict::Refused(why)) => assert!(matches!(why, Refusal::Repeated | Refusal::Early { .. } | Refusal::OldEpoch { .. }), "an honest record was refused: {why:?}"),
            _ => {}
        }
        if let Some(back) = back {
            restart_put(&mut self.to_node, back);
        }
    }

    /// Does the one thing the station names: all of it, or `cut` bytes of a write as the
    /// power goes. What it was: an erasure, a place or a copy.
    fn does(&mut self, cut: Option<usize>) -> Option<char> {
        use node_exchange::held::{decode, What, PLACE_LEN};
        use node_exchange::kept::{load, Read};
        use node_exchange::station::Todo;
        let todo = self.station.todo().expect("a store that is not spent")?;
        match todo {
            Todo::Erase { place } => {
                assert!(!self.station.done(&todo, &self.places[place]), "a place that was not erased counts as erased");
                self.places[place] = [if (place + self.run.lives as usize).is_multiple_of(2) { 0 } else { 0xFF }; PLACE_LEN];
                assert!(self.spent[place] && self.station.done(&todo, &self.places[place]));
                (self.in_ring[place], self.back[place], self.spent[place], self.let_go[place]) = (None, false, false, false);
                self.mark_settles();
                Some('e')
            }
            Todo::Place(write) => {
                let at = write.place;
                assert!(self.places[at].iter().all(|b| *b == 0) || self.places[at].iter().all(|b| *b == 0xFF), "a place is written that was not erased");
                let entry = decode(&write.bytes).expect("an entry");
                // the copy the life would write next counts for nothing while a place is due
                if let Ok(Some(copy)) = self.station.life().write() {
                    assert!(!self.station.done(&Todo::Copy(copy), &copy.bytes), "a copy of the store counts ahead of the place that is due");
                }
                // the record that was taken, as it was taken; or the mark that is owed, and
                // only once what was taken from the enrolment before is kept
                let record = match entry.what {
                    What::Record(d) => {
                        let (held, taken) = self.pending.expect("a record nobody took goes into a place");
                        assert_eq!(d, taken, "another record goes into a place than was taken");
                        Some((held, taken))
                    }
                    What::Anew => {
                        assert!(self.pending.is_none() && self.mark_owed, "a mark is written that is not owed, or ahead of a record taken before it");
                        None
                    }
                };
                let whole = match cut {
                    None => {
                        self.places[at] = write.bytes;
                        // another thing than the one named counts for nothing
                        assert!(!self.station.done(&Todo::Erase { place: at }, &self.places[at]));
                        assert!(self.station.done(&todo, &self.places[at]));
                        true
                    }
                    Some(cut) => {
                        self.places[at][..cut].copy_from_slice(&write.bytes[..cut]);
                        self.run.spent += 1;
                        // nothing, or the entry that was being written
                        let found = decode(&self.places[at]);
                        assert!(found.is_none_or(|e| e == entry), "a cut write left another entry than the one being written");
                        found.is_some()
                    }
                };
                match (whole, record) {
                    (false, _) => {}
                    (true, Some((held, taken))) => {
                        self.in_ring[at] = Some(Some((held.id, taken)));
                        assert!(restart_put(&mut self.holds, held));
                        self.pending = None;
                    }
                    (true, None) => {
                        self.in_ring[at] = Some(None);
                        (self.ring_generation, self.mark_owed) = (self.generation, false);
                        self.run.marked += 1;
                    }
                }
                Some('p')
            }
            Todo::Copy(write) => {
                // the order of things: no copy stands past a record that is in no place, nor
                // names an enrolment the places are not marked for, nor is written while a
                // place waits to be erased
                assert!(self.pending.is_none(), "a copy of the store is written while a record that was taken is in no place");
                assert!(!self.mark_owed, "a copy of the store is written before the place is marked for another enrolment");
                assert!(self.spent.iter().all(|s| !s), "a copy of the store is written while a place waits to be erased");
                let before = load([&self.store[0], &self.store[1]]);
                let copy = &mut self.store[write.copy as usize];
                // what the promise is made on: a whole copy, or bytes all erased
                let sound = node_exchange::kept::decode(copy).is_some() || copy.iter().all(|b| *b == 0) || copy.iter().all(|b| *b == 0xFF);
                let Some(cut) = cut else {
                    *copy = write.bytes;
                    // a write that was not asked for counts for nothing, and so does one that did not read back
                    let other = node_exchange::kept::Write { copy: 1 - write.copy, ..write };
                    assert!(!self.station.done(&Todo::Copy(other), &other.bytes));
                    assert!(!self.station.done(&todo, &self.store[1 - write.copy as usize]) || self.store[0] == self.store[1]);
                    assert!(self.station.done(&todo, &self.store[write.copy as usize]));
                    self.run.whole += 1;
                    return Some('c');
                };
                copy[..cut].copy_from_slice(&write.bytes[..cut]);
                self.run.cut += 1;
                // the state before, or the one being written
                let after = load([&self.store[0], &self.store[1]]);
                let new = node_exchange::kept::decode(&write.bytes).map(|(_, kept)| kept);
                match (before, after) {
                    (_, Read::Contradiction) => panic!("a cut write left a store that cannot be read"),
                    (Read::Nothing, Read::Nothing) => {}
                    // over a copy that was damaged, a cut may bring back the state that copy held:
                    // one this node wrote, and newer than the other copy's
                    (Read::Loaded(b), Read::Loaded(a)) => assert!(a.kept == b.kept || Some(a.kept) == new || !sound && a.seq == b.seq + 1 && a.kept.epoch >= b.kept.epoch),
                    (_, Read::Loaded(a)) => assert_eq!(Some(a.kept), new),
                    (_, Read::Nothing) => panic!("a cut write lost the state before it"),
                }
                Some('c')
            }
        }
    }

    /// The one thing that is due is done and does not read back: a place holds another
    /// byte than was written, or an erasure left a bit. It counts for nothing, and the
    /// place is erased before anything else.
    fn misses(&mut self) {
        use node_exchange::held::{decode, PLACE_LEN};
        use node_exchange::station::Todo;
        let todo = self.station.todo().expect("a store that is not spent");
        let place = match todo {
            Some(Todo::Place(write)) => {
                let at = write.place;
                self.places[at] = write.bytes;
                self.places[at][(at * 13 + self.run.lives as usize) % PLACE_LEN] ^= 0x10;
                assert!(decode(&self.places[at]).is_none(), "a place with a bit turned reads as an entry");
                self.run.spent += 1;
                at
            }
            Some(Todo::Erase { place }) => {
                self.places[place] = [0xFF; PLACE_LEN];
                self.places[place][place] = 0x7F;
                // what was there is gone all the same
                (self.in_ring[place], self.back[place], self.let_go[place]) = (None, false, false);
                self.mark_settles();
                place
            }
            _ => return,
        };
        self.spent[place] = true;
        assert!(!self.station.done(&todo.expect("one of the two"), &self.places[place]), "what did not read back counts");
        assert_eq!(self.station.todo(), Ok(Some(Todo::Erase { place })), "a place that did not read back is not the next thing to erase");
    }

    /// What kind of thing is due next.
    fn due(&self) -> Option<char> {
        use node_exchange::station::Todo;
        self.station.todo().expect("a store that is not spent").map(|todo| match todo {
            Todo::Erase { .. } => 'e',
            Todo::Place(_) => 'p',
            Todo::Copy(_) => 'c',
        })
    }

    /// Erasures and places: what a caller does before it hands the node anything.
    fn settles(&mut self) {
        while matches!(self.due(), Some('e' | 'p')) {
            self.does(None);
        }
    }

    /// The node keeps what it took, and then where it stands: everything that is due, up
    /// to one copy of the store. Whether anything was.
    fn keeps(&mut self) -> bool {
        let mut any = false;
        while let Some(what) = self.does(None) {
            any = true;
            if what == 'c' {
                break;
            }
        }
        any
    }

    /// Everything that is due. Whether anything was.
    fn does_all(&mut self) -> bool {
        let mut any = false;
        for done in 0.. {
            assert!(done < 64, "the station never has nothing to do");
            if self.does(None).is_none() {
                break;
            }
            any = true;
        }
        any
    }

    /// What a place holds, which is what was kept there.
    fn entry_kept(&self, place: usize) -> Option<(RestartSent, node_exchange::Declared)> {
        use node_exchange::held::{decode, What};
        let entry = decode(&self.places[place]).expect("a place that is counted holds an entry");
        let kept = self.in_ring[place].expect("an entry nobody kept");
        match (entry.what, kept) {
            (What::Anew, None) => {}
            (What::Record(found), Some((_, was))) => assert_eq!(found, was, "a record is handed on other than it was kept"),
            _ => panic!("place {place} holds another kind of entry than was kept there"),
        }
        kept
    }

    /// Whoever takes the records has the entry of `place`: in the order it was kept, and a
    /// second time only where the power went before its place was erased.
    fn handed_on(&mut self, place: usize, kept: Option<(RestartSent, node_exchange::Declared)>) {
        let Some((id, _)) = kept else { return };
        if self.handed.iter().flatten().any(|h| *h == id) {
            assert!(self.back[place], "a record is handed on twice and the power did not go in between");
            self.run.again += 1;
        } else {
            let order = self.holds.iter().flatten().position(|h| h.id == id).expect("a record that was kept");
            assert!(self.handed_last.is_none_or(|last| last < order), "records are handed on out of the order they were kept in");
            self.handed_last = Some(order);
            assert!(restart_put(&mut self.handed, id));
            self.run.handed += 1;
            fold(&mut self.run.digest, 0x4_0000_0000 | id.number << 8 | place as u64);
        }
    }

    /// Whoever takes the records is handed the oldest entry, and the node lets go of it.
    /// `false` when there is none, or it has to stay.
    fn hands_on(&mut self) -> bool {
        use node_exchange::held::NotYet;
        let Some(place) = self.station.oldest() else { return false };
        let kept = self.entry_kept(place);
        // What the two copies hold, read from the store itself: both stand past the record.
        let (store, slot) = (self.store, self.slot);
        let past = |d: &node_exchange::Declared| {
            let at = |copy: &[u8]| node_exchange::kept::decode(copy).and_then(|(_, kept)| kept.peers[slot]?.at);
            store.iter().all(|copy| at(copy).is_some_and(|at| (at.epoch, at.next) > (d.epoch, d.number)))
        };
        // until this life has written a copy it does not know both
        let knows = self.station.life().stored().is_some();
        match (self.station.release(place), kept) {
            (Ok(()), None) => {}
            (Ok(()), Some((id, d))) => assert!(id.generation != self.ring_generation || past(&d), "a record is let go of that the node could take again"),
            (Err(NotYet::NotStored), Some((id, d))) => {
                assert!(id.generation == self.ring_generation && !(knows && past(&d)), "a record stays that both copies stand past, or that is of an enrolment before");
                // and the write that brings the copies up is asked for
                assert!(self.due().is_some(), "a record has to stay and nothing is asked for that lets it go");
                self.run.stayed += 1;
                return false;
            }
            (Err(why), _) => panic!("the oldest entry stays: {why:?}"),
        }
        assert_eq!(self.station.release(place), Err(NotYet::Nothing), "an entry is let go of twice");
        self.handed_on(place, kept);
        (self.back[place], self.spent[place], self.let_go[place]) = (true, true, true);
        self.mark_settles();
        assert_eq!(self.due(), Some('e'), "a place that was let go of is not the next thing to erase");
        true
    }

    /// Everything that is due is done, the oldest entry is handed on and its place erased:
    /// a place is free.
    fn makes_room(&mut self) {
        for tries in 0.. {
            assert!(tries < 8, "everything is written and the oldest entry stays");
            self.does_all();
            if self.hands_on() {
                break;
            }
        }
        self.does_all();
    }

    /// The link is whole and the node keeps what it takes at once: everything either has to
    /// say arrives.
    fn whole(&mut self) {
        self.calm = true;
        for rounds in 0.. {
            assert!(rounds < 400, "the two never fall silent");
            let mut quiet = !self.does_all() & !self.node_sends() & !self.other_sends();
            for at in 0..RESTART_WIRE {
                if let Some(frame) = self.to_other[at].take() {
                    self.at_other(frame);
                    quiet = false;
                }
                if let Some(frame) = self.to_node[at].take() {
                    self.at_node(frame);
                    quiet = false;
                }
            }
            if quiet {
                self.calm = false;
                return;
            }
        }
    }

    /// Between two records it holds in a row, the later one says exactly how many are missing.
    fn holes(&self) {
        let mut before: Option<&RestartHeld> = None;
        for held in self.holds.iter().flatten() {
            match before.filter(|b| b.id.generation == held.id.generation) {
                None => assert!(held.first && !held.restarted && held.missing_before == 0, "the first record after an enrolment says more than it can know"),
                // The other node started again: it numbers from zero, and the record says so.
                // Its own numbers before this one are missing; of the lives before, no more
                // than a datagram showed to be (a power cut may have taken that knowledge).
                Some(b) if b.id.epoch != held.id.epoch => {
                    assert!(held.restarted && !held.first && held.id.epoch > b.id.epoch, "a new life of the other node is not said to be one");
                    let shown = |epoch: u32| self.shown[epoch as usize];
                    let of_before = shown(b.id.epoch).saturating_sub(b.id.number + 1) + (b.id.epoch + 1..held.id.epoch).map(shown).sum::<u64>();
                    let most = held.id.number + of_before;
                    assert!((held.id.number..=most).contains(&held.missing_before), "a new life begins with {}, {} are called missing, and {most} can be", held.id.number, held.missing_before);
                }
                Some(b) => {
                    assert!(!held.first && !held.restarted && held.id.number > b.id.number, "records out of their order");
                    assert_eq!(held.missing_before, held.id.number - b.id.number - 1, "after {} comes {}", b.id.number, held.id.number);
                }
            }
            before = Some(held);
        }
    }
}

/// One node with its store, whose power goes at any moment, and another that stays, over a
/// link that keeps, loses, repeats and reorders. The first byte is the set-up: bit 0 whether
/// each holds 16 records for the other or 4, bit 1 the place the other node has in the
/// first. Then steps of two bytes, up to [`RESTART_STEPS`]; the first modulo 16:
///
/// 0 and 1: time passes ([`RESTART_PASS`]). 2 and 3: the node, or the other, measures
/// something. 4 and 5: the other, or the node, sends all it has. 6 and 7: a datagram arrives
/// at the node, or at the other: the first on its way, or any (bit 0; bit 7: and again
/// later). 8: the node keeps what it took and where it stands. 9: it begins to, and the power
/// goes after so many bytes of the write. 10: the power goes. 11: the link loses what it
/// holds, or is whole for a moment (bit 0). 12: one copy of the store is lost, to zeros, ones
/// or one bit turned, and the power goes. 13: both are, and it goes. 14: the other node
/// starts again, knowing where it stood. 15: the two enrol each other anew while the node
/// runs.
///
/// Panics where a property in [`node_restarts()`] does not hold.
pub fn restart_under(data: &[u8]) -> RestartRun {
    if data.first().unwrap_or(&0) & 1 == 0 { restart_world::<4>(data) } else { restart_world::<16>(data) }
}

fn restart_world<const N: usize>(data: &[u8]) -> RestartRun {
    use node_exchange::clocks::Drifts;
    use node_exchange::held::PLACE_LEN;
    use node_exchange::kept::COPY_LEN;
    use node_exchange::node::{Node, Setup};
    use node_exchange::station::Begin;
    use node_exchange::{together, Limits, Waits};

    let first = data.first().copied().unwrap_or(0);
    let setup = |origin| Setup {
        origin,
        waits: Waits { first_us: 100_000, most_us: 800_000 },
        limits: Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 },
        drifts: Drifts { own_ppm: 100, peer_ppm: 100 },
        ask_every_us: 2_000_000,
        place_within_us: 5_000,
        together: together::Config { min_together_us: 1_000_000, min_pairs: 2, gap_us: 1_000_000 },
    };
    let store = [[0u8; COPY_LEN]; 2];
    let mut w = RestartWorld::<N> {
        setup: setup(RESTART_KEYS[0]),
        now_us: 1_000_000,
        station: Begin::read([&store[0], &store[1]], [&[0u8; PLACE_LEN][..]; RESTART_PLACES]).expect("an empty store").anew(setup(RESTART_KEYS[0]), [&store[0], &store[1]]).expect("an erased store"),
        slot: (first >> 1 & 1) as usize,
        store,
        pending: None,
        holds: [None; RESTART_STEPS],
        places: [[0; PLACE_LEN]; RESTART_PLACES],
        in_ring: [None; RESTART_PLACES],
        back: [false; RESTART_PLACES],
        ring_generation: 0,
        mark_owed: false,
        both: true,
        spent: [false; RESTART_PLACES],
        let_go: [false; RESTART_PLACES],
        handed: [None; RESTART_STEPS],
        handed_last: None,
        calm: false,
        shown: [0; RESTART_STEPS + 2],
        generation: 0,
        used_epoch: 0,
        count: 0,
        measured: [None; RESTART_STEPS],
        other: Node::new(setup(RESTART_KEYS[1])).expect("a set-up that can be"),
        other_epoch: 0,
        since_epoch: 0,
        other_count: 0,
        other_measured: [None; RESTART_STEPS],
        other_took: [None; RESTART_STEPS],
        to_node: [None; RESTART_WIRE],
        to_other: [None; RESTART_WIRE],
        marks: 0,
        run: RestartRun { lives: 0, fresh: 0, owing: 0, anew: 0, raised: 0, whole: 0, cut: 0, taken: 0, held: 0, dropped: 0, waited: 0, taken_of_it: 0, handed: 0, again: 0, stayed: 0, no_room: 0, spent: 0, marked: 0, digest: 0xcbf2_9ce4_8422_2325 },
    };
    w.begin();

    for &[op, how] in data.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(RESTART_STEPS) {
        match op % 19 {
            0 | 1 => w.now_us += RESTART_PASS[(how & 7) as usize] as u64 * 1_000,
            2 => {
                let summary = restart_summary(w.marks, w.now_us);
                w.station.measured(&summary, |_| ()).expect("a record that can be");
                restart_put(&mut w.measured, RestartSent { generation: w.generation, epoch: w.station.life().epoch(), number: w.count, mark: w.marks });
                w.count += 1;
                w.marks += 1;
            }
            3 => {
                let summary = restart_summary(w.marks, w.now_us);
                w.other.measured(&summary, |_| ()).expect("a record that can be");
                restart_put(&mut w.other_measured, RestartSent { generation: w.generation, epoch: w.other_epoch, number: w.other_count, mark: w.marks });
                w.other_count += 1;
                w.marks += 1;
            }
            4 => {
                w.other_sends();
            }
            5 => {
                w.node_sends();
            }
            6 | 7 => {
                let wire = if op % 19 == 6 { &mut w.to_node } else { &mut w.to_other };
                let at = if how & 1 == 0 { wire.iter().position(Option::is_some) } else { Some((how >> 1 & 31) as usize % RESTART_WIRE) };
                let Some((at, frame)) = at.and_then(|at| Some((at, wire[at]?))) else { continue };
                if how & 0x80 == 0 {
                    wire[at] = None;
                }
                if op % 19 == 6 { w.at_node(frame) } else { w.at_other(frame) }
            }
            8 => {
                w.keeps();
            }
            9 | 10 | 12 | 13 | 16 | 17 => {
                match op % 19 {
                    // the power goes after so many bytes of the next copy of the store, with
                    // what was taken kept first
                    9 => {
                        w.settles();
                        if w.due() == Some('c') {
                            w.does(Some(how as usize * COPY_LEN / 256));
                        }
                    }
                    12 => {
                        let copy = &mut w.store[(how & 1) as usize];
                        match how >> 1 & 3 {
                            0 => *copy = [0; COPY_LEN],
                            1 => *copy = [0xFF; COPY_LEN],
                            _ => copy[(how >> 3) as usize * COPY_LEN / 32] ^= 1 << (how >> 1 & 7),
                        }
                    }
                    13 => w.store = [[if how & 1 == 0 { 0 } else { 0xFF }; COPY_LEN]; 2],
                    // the power goes while a record is being kept, after so many bytes of it
                    // or a mark is being written
                    16 => {
                        while w.due() == Some('e') {
                            w.does(None);
                        }
                        if w.due() == Some('p') {
                            w.does(Some(how as usize * PLACE_LEN / 256));
                        }
                    }
                    // and after a record was handed on, before its place is erased
                    17 => {
                        w.hands_on();
                    }
                    _ => {}
                }
                w.run.dropped += w.pending.is_some() as u32;
                w.begin();
            }
            14 => {
                // what it had not sent is gone, and only its new epoch says so
                let stood = w.other.position(0);
                w.other_epoch += 1;
                w.other_count = 0;
                assert!(w.other.enroll(0, RESTART_KEYS[0], w.other_epoch, stood, w.now_us));
            }
            15 => {
                // What the node took and has not kept, it still keeps. If it has spoken
                // under its epoch, the new enrolment has to have another.
                let (before, spoken) = (w.station.life().epoch(), w.used_epoch == w.station.life().epoch());
                w.enrol_anew();
                w.run.anew += 1;
                w.run.raised += (w.station.life().epoch() != before) as u32;
                assert!(w.station.life().epoch() > w.used_epoch, "a peer is enrolled anew under an epoch the node has spoken in");
                assert_eq!(w.station.life().epoch(), before + spoken as u32, "the epoch after, and whether anything had left under the one before");
            }
            18 => {
                // the oldest record is handed on, if it may go; or the one thing that is due
                // is done, and reads back or does not
                match how & 3 {
                    0 => {
                        w.hands_on();
                    }
                    2 => w.misses(),
                    _ => {
                        w.does(None);
                    }
                }
            }
            _ if how & 1 == 0 => (w.to_node, w.to_other) = ([None; RESTART_WIRE], [None; RESTART_WIRE]),
            _ => w.whole(),
        }
        w.holes();
    }

    // The power stays and the link is whole from now on: everything either still holds
    // arrives, and nothing is owed.
    for _ in 0..6 {
        w.now_us += 1_000_000;
        w.whole();
    }
    w.holes();
    assert_eq!((w.station.node().waiting(w.slot), w.other.waiting(0), w.station.todo()), (Some(0), Some(0), Ok(None)), "something still waits");
    assert!(w.pending.is_none() && !w.station.life().holds_answer(w.slot));
    let last = w.holds.iter().flatten().rfind(|h| (h.id.generation, h.id.epoch) == (w.generation, w.other_epoch));
    assert_eq!(last.map_or(0, |h| h.id.number + 1), w.other_count, "the newest record never arrived");
    // With the node's store written once more for it, everything it kept can be handed on:
    // each record once, or again only where the power went before its place was erased.
    while w.station.ring().entries() > 0 {
        w.makes_room();
    }
    assert_eq!((w.station.todo(), w.erased()), (Ok(None), RESTART_PLACES));
    for held in w.holds.iter().flatten() {
        assert!(w.handed.iter().flatten().any(|h| *h == held.id), "a record that was kept was never handed on");
    }
    assert_eq!(w.run.handed as usize, w.holds.iter().flatten().count());
    w.run.held = w.holds.iter().flatten().count() as u32;
    let stats = w.station.node().stats(w.slot).expect("enrolled");
    for v in [w.run.lives as u64, w.run.whole as u64, w.run.cut as u64, w.run.held as u64, w.run.taken_of_it as u64, stats.received.missing, w.station.life().epoch() as u64, w.run.anew as u64, w.run.raised as u64] {
        fold(&mut w.run.digest, v);
    }
    w.run
}

/// One life after another of a node of `node-exchange` (module `life`, with `kept` and
/// `node` behind it), whose power goes at any moment and in any write, beside a node that
/// stays. What must hold:
///
/// - **No epoch comes twice** between two enrolments, whatever was cut or lost.
/// - **The other node never lets go of a record this one does not hold for good**: an answer
///   leaves only when what it speaks for is kept, and its place is whole in the store.
/// - Nothing leaves before the epoch it is sent under is whole in both copies.
/// - A peer enrolled anew after the node has spoken gets the next epoch, and only then; no
///   answer leaves for the enrolment before.
/// - An answer that waited for the store leaves ahead of anything else.
/// - A life begins anew only over two erased copies.
/// - **No record it holds is taken again, and none is called missing**: between two records
///   held in a row, the later one says exactly how many are missing, across any restart.
/// - A write cut at any byte leaves the state before it or the one being written.
/// - **What it took is kept in places of a store** (module `held`), each written only when
///   erased. A write cut at any byte leaves nothing or the record, and every record kept is
///   read again at each start as it was taken.
/// - What the places say at a start to be held is what was kept since the peer was enrolled.
/// - **A record leaves its place in the order it was kept**, and only when both copies of
///   the node's store stand past it or it is of an enrolment before; it stays only when one
///   does not. It is handed on twice only where the power went before its place was erased,
///   and in the end every record kept was handed on.
/// - With no place free the node is given no record, and takes it when the other sends again.
/// - After a start, and after the other was enrolled anew, no record is taken until both
///   copies of the store hold the same.
/// - A lost copy costs nothing; with both lost the node knows it, and begins anew.
/// - That the other node started again is said by the first record taken of its new life,
///   whenever the power went in between. That record calls missing its own numbers before
///   it, and of the lives before no more than a datagram showed to be.
/// - Once the power stays and the link is whole, everything arrives and nothing waits.
pub fn node_restarts(data: &[u8]) {
    restart_under(data);
}

const PEERS_N: usize = 3;
const PEERS_PLACES: usize = 6;
/// The steps of one [`station_peers`] run.
pub const PEERS_STEPS: usize = 128;
const PEERS_OWN: u32 = 0x0050_0000;
const PEERS_KEYS: [u32; PEERS_N] = [0x0051_0000, 0x0052_0000, 0x0053_0000];
/// The records a peer holds to send again.
const PEERS_HOLDS: u64 = 6;

/// What one [`station_peers`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeersRun {
    pub lives: u32,
    /// Lives that began knowing nothing.
    pub fresh: u32,
    /// Places that changed hands: a peer enrolled, a peer withdrawn, and either done again
    /// after a start because the store did not have it.
    pub enrolled: u32,
    pub withdrawn: u32,
    pub redone: u32,
    /// Marks written.
    pub marked: u32,
    /// Records taken, kept in a place, and lost with the power before that.
    pub taken: u32,
    pub kept: u32,
    pub dropped: u32,
    /// Records that were told to wait, and that found no place.
    pub waited: u32,
    pub no_room: u32,
    /// Records handed on, handed on a second time, and times the oldest had to stay.
    pub handed: u32,
    pub again: u32,
    pub stayed: u32,
    /// Places that did not read back, or were cut.
    pub spent: u32,
    /// Answers that left the node.
    pub answers: u32,
    pub digest: u64,
}

/// A record of one peer under one enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeersId {
    slot: u8,
    generation: u32,
    epoch: u32,
    number: u64,
}

/// What was kept in a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeersEntry {
    Record(PeersId, node_exchange::Declared),
    Mark(u8),
}

#[derive(Debug, Clone, Copy)]
struct PeersPeer {
    /// The caller has it enrolled, and how many times its place changed hands.
    enrolled: bool,
    generation: u32,
    /// The peer's own life, the oldest record it still holds and the next it will measure.
    epoch: u32,
    oldest: u64,
    next: u64,
    /// The enrolment whose records are in the places behind no mark, and whether a mark is
    /// still to be written for the one it has now.
    ring_generation: u32,
    mark_owed: bool,
}

struct PeersWorld {
    setup: node_exchange::node::Setup,
    now_us: u64,
    station: node_exchange::station::Station<PEERS_N, 4, 2, 2, 2, PEERS_PLACES>,
    store: [[u8; node_exchange::kept::COPY_LEN]; 2],
    /// What each copy says of each peer: enrolled or not, and its place's changes of hands
    /// when the copy was written. `None` for a copy that is not whole.
    says: [Option<[(bool, u32); PEERS_N]>; 2],
    places: [[u8; node_exchange::held::PLACE_LEN]; PEERS_PLACES],
    in_ring: [Option<PeersEntry>; PEERS_PLACES],
    /// Places whose entry was let go of and that are not erased: with the power gone now,
    /// the entry is there again.
    back: [bool; PEERS_PLACES],
    /// Places that hold neither an entry that counts nor erased bytes, and those whose
    /// entry was let go of in this life.
    spent: [bool; PEERS_PLACES],
    let_go: [bool; PEERS_PLACES],
    /// Since the start, or since a place changed hands, the two copies have not both held
    /// where the node stands.
    both: bool,
    peers: [PeersPeer; PEERS_N],
    /// The record that was taken and is in no place yet.
    pending: Option<(PeersId, node_exchange::Declared)>,
    /// Every record ever kept, in the order it was kept, and every one handed on.
    kept: [Option<PeersId>; 2 * PEERS_STEPS],
    handed: [Option<PeersId>; 2 * PEERS_STEPS],
    handed_last: Option<usize>,
    /// The power stays and room is made: every record is taken.
    calm: bool,
    run: PeersRun,
}

impl PeersWorld {
    fn mark(id: PeersId) -> u16 {
        (id.slot as u16) << 12 ^ (id.epoch as u16) << 7 ^ id.number as u16
    }

    fn copy(copy: &[u8]) -> Option<node_exchange::kept::Kept> {
        node_exchange::kept::decode(copy).map(|(_, kept)| kept)
    }

    /// Records of this peer kept since its places were last marked are in a place: another
    /// change of hands needs a mark.
    fn open(&self, slot: usize) -> bool {
        self.in_ring.iter().zip(self.let_go).any(|(kept, gone)| !gone && matches!(kept, Some(PeersEntry::Record(id, _)) if id.slot as usize == slot && id.generation == self.peers[slot].ring_generation))
    }

    /// With the records it was to set apart let go of, no mark is owed any more. They are in
    /// their places until those are erased, and until then they are of the enrolment they
    /// were kept under.
    fn mark_settles(&mut self) {
        for slot in 0..PEERS_N {
            self.peers[slot].mark_owed &= self.open(slot);
            let of = self.peers[slot].ring_generation;
            if !self.in_ring.iter().any(|kept| matches!(kept, Some(PeersEntry::Record(id, _)) if id.slot as usize == slot && id.generation == of)) {
                self.peers[slot].ring_generation = self.peers[slot].generation;
            }
        }
    }

    /// A record or a mark waits to be written.
    fn waits(&self) -> bool {
        self.pending.is_some() || self.peers.iter().any(|p| p.mark_owed)
    }

    /// The two copies of the store have not both held where the node stands since the
    /// start, or since a place changed hands. Read from the store itself.
    fn one_copy(&mut self) -> bool {
        let stands = match self.station.life().write() {
            Ok(Some(write)) => Self::copy(&write.bytes),
            _ => Self::copy(&self.store[0]),
        };
        self.both &= stands.is_none() || Self::copy(&self.store[0]) != stands || Self::copy(&self.store[1]) != stands;
        self.both
    }

    /// A change of hands that changes nothing the store holds asks for no write: a copy
    /// that holds where the node stands says it of every peer whose place is marked.
    fn says_now(&mut self) {
        let stands = match self.station.life().write() {
            Ok(Some(write)) => Self::copy(&write.bytes),
            _ => Self::copy(&self.store[0]),
        };
        for c in 0..2 {
            if let Some(says) = self.says[c].as_mut().filter(|_| stands.is_some() && Self::copy(&self.store[c]) == stands) {
                for (slot, peer) in self.peers.iter().enumerate().filter(|(_, peer)| !peer.mark_owed) {
                    says[slot] = (peer.enrolled, peer.generation);
                }
            }
        }
    }

    fn erased(&self) -> usize {
        self.places.iter().filter(|p| p.iter().all(|b| *b == 0) || p.iter().all(|b| *b == 0xFF)).count()
    }

    fn begun(&self) -> node_exchange::station::Begin<PEERS_PLACES> {
        node_exchange::station::Begin::read([&self.store[0], &self.store[1]], core::array::from_fn(|at| &self.places[at][..])).expect("a store only this code wrote, cut or lost, can be read")
    }

    /// The place of a peer changes hands: it is enrolled, or withdrawn. `anew` when the
    /// caller does it for the first time, and not again because the store did not have it.
    fn changes(&mut self, slot: usize, enrol: bool, anew: bool) {
        use node_exchange::held::{decode, What};
        use node_exchange::station::{NotNow, Refused, Todo};
        let (key, now_us) = (PEERS_KEYS[slot], self.now_us);
        let hand = |station: &mut node_exchange::station::Station<PEERS_N, 4, 2, 2, 2, PEERS_PLACES>| if enrol { station.enroll(slot, key, now_us) } else { station.withdraw(slot).map_err(Refused::Wait) };
        // while a record or a mark waits to be written, no place changes hands
        if self.waits() {
            let before = (self.station.life().epoch(), self.station.node().position(slot), self.station.node().waiting(slot));
            assert_eq!(hand(&mut self.station), Err(Refused::Wait(NotNow::Busy)), "a place changes hands while a record or a mark waits to be written");
            assert_eq!(before, (self.station.life().epoch(), self.station.node().position(slot), self.station.node().waiting(slot)), "a change of hands that waits changed something");
        }
        for tries in 0.. {
            assert!(tries < 8, "the place never changes hands");
            self.settles();
            let open = self.open(slot);
            match hand(&mut self.station) {
                Ok(()) => {
                    let marks = matches!(self.station.todo(), Ok(Some(Todo::Place(w))) if decode(&w.bytes).is_some_and(|e| e.what == What::Anew && e.slot as usize == slot));
                    assert_eq!(marks, open, "a mark for the place is the next thing to write exactly when records of the enrolment before are in a place");
                    assert_eq!(self.station.node().waiting(slot).is_some(), enrol);
                    let peer = &mut self.peers[slot];
                    peer.generation += anew as u32;
                    (peer.enrolled, peer.mark_owed) = (enrol, open);
                    self.both = true;
                    self.mark_settles();
                    self.says_now();
                    match (enrol, anew) {
                        (true, true) => self.run.enrolled += 1,
                        (false, true) => self.run.withdrawn += 1,
                        _ => self.run.redone += 1,
                    }
                    return;
                }
                Err(Refused::Wait(NotNow::Full)) => {
                    assert!(open && self.erased() == 0, "a change of hands waits for a place and one is free, or no mark is owed");
                    self.makes_room();
                }
                Err(why) => panic!("with nothing waiting to be written the place does not change hands: {why:?}"),
            }
        }
    }

    /// A life of the node begins from what its store and its places hold.
    fn begin(&mut self) {
        use node_exchange::held::{decode, Ring, What};
        use node_exchange::kept::COPY_LEN;
        self.run.dropped += self.pending.is_some() as u32;
        (self.pending, self.let_go, self.both) = (None, [false; PEERS_PLACES], true);
        self.peers.iter_mut().for_each(|p| p.mark_owed = false);
        self.run.lives += 1;
        // what the places hold is what was kept there, each record as it was taken
        for (place, bytes) in self.places.iter().enumerate() {
            match (decode(bytes), self.in_ring[place]) {
                (None, None) => {}
                (Some(e), Some(PeersEntry::Mark(slot))) if e.what == What::Anew && e.slot == slot => {}
                (Some(e), Some(PeersEntry::Record(id, kept))) if e.what == What::Record(kept) && e.slot == id.slot => {}
                (found, kept) => panic!("place {place} holds {found:?}, and what was kept there is {kept:?}"),
            }
        }
        self.spent = core::array::from_fn(|at| decode(&self.places[at]).is_none() && !self.places[at].iter().all(|b| *b == 0) && !self.places[at].iter().all(|b| *b == 0xFF));
        let begin = self.begun();
        if begin.fresh() {
            // It knows nothing, and no enrolment it has is a record's: everything its places
            // hold is handed on and let go of before it begins, over two erased copies.
            assert!(begin.clone().resume::<PEERS_N, 4, 2, 2, 2>(self.setup, self.now_us).is_err());
            (self.store, self.says) = ([[0; COPY_LEN]; 2], [None; 2]);
            let mut begin = self.begun();
            assert_eq!(begin.clone().anew::<PEERS_N, 4, 2, 2, 2>(self.setup, [&self.store[0], &self.store[1]]).is_ok(), begin.left().is_none(), "a node that knows nothing begins with entries in its places");
            while let Some(place) = begin.left() {
                self.handed_on(place);
                assert!(begin.forget(place) && !begin.forget(place));
                (self.back[place], self.spent[place], self.let_go[place]) = (true, true, true);
            }
            self.station = begin.anew(self.setup, [&self.store[0], &self.store[1]]).expect("an erased store and nothing held");
            self.run.fresh += 1;
            // every peer is enrolled anew, over a channel set up anew
            for slot in 0..PEERS_N {
                if self.peers[slot].enrolled {
                    self.changes(slot, true, true);
                    let peer = &mut self.peers[slot];
                    (peer.epoch, peer.oldest, peer.next) = (peer.epoch + 1, 0, 0);
                }
            }
            self.settles();
            assert_eq!(self.erased(), PEERS_PLACES, "a copy of the store is due before every place is erased");
        } else {
            // What the places say to be held of each peer is what was kept of it since its
            // place last changed hands.
            let ring = Ring::<PEERS_PLACES>::read(core::array::from_fn(|at| &self.places[at][..]));
            for slot in 0..PEERS_N {
                let of_now = self.in_ring.iter().filter(|kept| matches!(kept, Some(PeersEntry::Record(id, _)) if id.slot as usize == slot && id.generation == self.peers[slot].ring_generation)).count();
                assert_eq!(ring.holds().filter(|held| held.0 == slot).count(), of_now, "what is said to be held of peer {slot} is not what was kept since it was enrolled");
            }
            // the copy it starts from, and what that says of each peer
            let newest = (0..2).filter_map(|c| node_exchange::kept::decode(&self.store[c]).map(|(seq, _)| (seq, c))).max().expect("a store that reads").1;
            let says = self.says[newest].expect("a copy reads that was not written whole");
            assert!(begin.clone().anew::<PEERS_N, 4, 2, 2, 2>(self.setup, [&[0; COPY_LEN], &[0; COPY_LEN]]).is_err());
            self.station = begin.resume(self.setup, self.now_us).expect("a store this node wrote");
            for slot in 0..PEERS_N {
                let peer = self.peers[slot];
                assert_eq!(self.station.node().waiting(slot).is_some(), says[slot].0, "the node knows another peer than its store named");
                // The power went before a change of hands was kept. The caller knows what it
                // did, and does it again.
                if peer.enrolled && says[slot] != (true, peer.generation) {
                    self.changes(slot, true, false);
                } else if !peer.enrolled && says[slot].0 {
                    self.changes(slot, false, false);
                }
            }
        }
    }

    /// A frame leaves the node for a peer.
    fn leaves(&mut self, slot: usize, frame: node_exchange::node::Frame) {
        use node_exchange::kept::{load, Read};
        let epoch = self.station.life().epoch();
        assert!(self.store.iter().all(|copy| Self::copy(copy).is_some_and(|kept| kept.epoch == epoch)), "something left before its epoch was whole in both copies");
        assert!(self.peers[slot].enrolled, "something left for a peer that is not enrolled");
        if let Some(ack) = node_exchange::Ack::decode(frame.as_bytes()) {
            // Whatever the peer lets go of on this word, the node holds for good: what the
            // answer speaks for is in a place, and the store stands where it says.
            assert!(!self.pending.is_some_and(|(id, _)| id.slot as usize == slot && (id.epoch, id.number) < (ack.epoch, ack.next)), "an answer left before what it speaks for was kept");
            let stands = self.station.node().position(slot);
            let Read::Loaded(l) = load([&self.store[0], &self.store[1]]) else { panic!("an answer left with nothing in the store") };
            let stored = l.kept.peers[slot].and_then(|k| k.at);
            assert!(stands.is_none() || stored.is_some_and(|at| (at.epoch, at.next) >= (ack.epoch, ack.next)), "an answer left for a peer before the store held that peer's place");
            // and it is that peer's: every record the peer may let go of on it was kept
            // since the peer was enrolled
            let peer = self.peers[slot];
            if ack.epoch == peer.epoch {
                for number in peer.oldest..ack.next.min(peer.next) {
                    let id = PeersId { slot: slot as u8, generation: peer.generation, epoch: peer.epoch, number };
                    assert!(self.kept.iter().flatten().any(|k| *k == id), "on an answer a peer lets go of record {number}, which the node does not hold");
                }
            }
            self.run.answers += 1;
            fold(&mut self.run.digest, 0x8_0000_0000 | (slot as u64) << 24 | ack.next);
        }
    }

    /// The node sends what it has to send.
    fn node_sends(&mut self) {
        while let Some((slot, frame)) = self.station.poll(self.now_us) {
            self.leaves(slot, frame);
        }
    }

    /// A record of a peer comes in.
    fn at_node(&mut self, slot: usize, number: u64) {
        use node_exchange::node::Came;
        use node_exchange::station::NotNow;
        use node_exchange::{Head, Refusal, Verdict};
        let peer = self.peers[slot];
        let id = PeersId { slot: slot as u8, generation: peer.generation, epoch: peer.epoch, number };
        let frame = node_exchange::encode(&Head { origin: PEERS_KEYS[slot], epoch: peer.epoch, number, oldest: peer.oldest }, &restart_summary(Self::mark(id), self.now_us));
        if !peer.enrolled {
            let came = self.station.on_datagram(slot, &frame, self.now_us, None, |_| ());
            assert!(!matches!(came, Ok(Some((Came::Record(Verdict::Taken(_)), _)))), "a record of a peer that is not enrolled was taken");
            return;
        }
        // handed in while a record or a mark waits, or before both copies of the store hold
        // who the peers are, a record is not taken, and nothing changes
        if self.waits() || self.one_copy() {
            let before = self.station.node().position(slot);
            let came = self.station.on_datagram(slot, &frame, self.now_us, None, |_| ());
            assert_eq!(came.err(), Some(NotNow::Busy), "a record is taken while a record or a mark waits to be written, or with a place in one copy of the store only");
            assert_eq!(before, self.station.node().position(slot));
            self.run.waited += 1;
        }
        self.settles();
        while self.one_copy() {
            assert_eq!(self.does(None), Some('c'), "both copies do not hold the same and no copy is asked for");
        }
        let came = loop {
            match self.station.on_datagram(slot, &frame, self.now_us, None, |_| ()) {
                Ok(came) => break came.expect("enrolled"),
                Err(NotNow::Full) => {
                    assert_eq!(self.erased(), 0, "the node is given no record though a place is free");
                    if !self.calm {
                        self.run.no_room += 1;
                        return;
                    }
                    self.makes_room();
                }
                Err(NotNow::Busy) => panic!("nothing waits to be written and the node takes nothing"),
            }
        };
        if let Some(frame) = came.1 {
            assert!(!matches!(came.0, Came::Record(Verdict::Taken(_))), "the answer to a record left before the record was kept");
            self.leaves(slot, frame);
        }
        match came.0 {
            Came::Record(Verdict::Taken(d)) => {
                assert_eq!((d.peer, d.epoch, d.number, d.summary.receiver), (PEERS_KEYS[slot], id.epoch, id.number, Self::mark(id)), "another record than the peer sent");
                assert!(!self.kept.iter().flatten().any(|k| *k == id), "a record that was kept was taken again");
                assert!(self.pending.is_none() && self.erased() > 0, "a record was taken with no place left for it");
                // who the peers are is in both copies, as the store itself reads
                let names = |copy: &[u8]| Self::copy(copy).map(|kept| kept.peers.map(|p| p.map(|known| known.key_ref)));
                assert!(names(&self.store[0]).is_some() && names(&self.store[0]) == names(&self.store[1]), "a record was taken with the peers in one copy of the store only");
                self.pending = Some((id, d));
                self.run.taken += 1;
                fold(&mut self.run.digest, (slot as u64) << 56 | (id.epoch as u64) << 32 | number << 8 | d.first as u64);
            }
            Came::Record(Verdict::Refused(why)) => assert!(matches!(why, Refusal::Repeated | Refusal::Early { .. }), "an honest record was refused: {why:?}"),
            other => panic!("a record came as {other:?}"),
        }
    }

    /// Does the one thing the station names: all of it, or `cut` bytes of a write as the
    /// power goes. What it was: an erasure, a place or a copy.
    fn does(&mut self, cut: Option<usize>) -> Option<char> {
        use node_exchange::held::{decode, What, PLACE_LEN};
        use node_exchange::station::Todo;
        let todo = self.station.todo().expect("a store that is not spent")?;
        match todo {
            Todo::Erase { place } => {
                assert!(self.spent[place], "a place is erased that holds an entry, or nothing");
                if let Some(cut) = cut {
                    // an erasure the power went in: what was there is gone, unless nothing was done
                    if cut > 0 {
                        self.places[place] = [0xFF; PLACE_LEN];
                        self.places[place][cut % PLACE_LEN] = 0x7F;
                        (self.in_ring[place], self.back[place]) = (None, false);
                    }
                    return Some('e');
                }
                assert!(!self.station.done(&todo, &self.places[place]), "a place that was not erased counts as erased");
                self.places[place] = [if (place + self.run.lives as usize).is_multiple_of(2) { 0 } else { 0xFF }; PLACE_LEN];
                assert!(self.station.done(&todo, &self.places[place]));
                (self.in_ring[place], self.back[place], self.spent[place], self.let_go[place]) = (None, false, false, false);
                self.mark_settles();
                Some('e')
            }
            Todo::Place(write) => {
                let at = write.place;
                assert!(self.places[at].iter().all(|b| *b == 0) || self.places[at].iter().all(|b| *b == 0xFF), "a place is written that was not erased");
                let entry = decode(&write.bytes).expect("an entry");
                // the copy the life would write next counts for nothing while a place is due
                if let Ok(Some(copy)) = self.station.life().write() {
                    assert!(!self.station.done(&Todo::Copy(copy), &copy.bytes), "a copy of the store counts ahead of the place that is due");
                }
                // the record that was taken, as it was taken; or the mark that is owed, for
                // the place it is owed for
                let kept = match entry.what {
                    What::Record(d) => {
                        let (id, taken) = self.pending.expect("a record nobody took goes into a place");
                        assert_eq!((d, entry.slot), (taken, id.slot), "another record goes into a place than was taken");
                        PeersEntry::Record(id, taken)
                    }
                    What::Anew => {
                        assert!(self.pending.is_none() && self.peers.get(entry.slot as usize).is_some_and(|p| p.mark_owed), "a mark is written that is not owed, or ahead of a record taken before it");
                        PeersEntry::Mark(entry.slot)
                    }
                };
                let whole = match cut {
                    None => {
                        self.places[at] = write.bytes;
                        assert!(self.station.done(&todo, &self.places[at]));
                        true
                    }
                    Some(cut) => {
                        self.places[at][..cut].copy_from_slice(&write.bytes[..cut]);
                        let found = decode(&self.places[at]);
                        assert!(found.is_none_or(|e| e == entry), "a cut write left another entry than the one being written");
                        self.run.spent += found.is_none() as u32;
                        found.is_some()
                    }
                };
                if whole {
                    self.in_ring[at] = Some(kept);
                    match kept {
                        PeersEntry::Record(id, _) => {
                            assert!(restart_put(&mut self.kept, id));
                            self.pending = None;
                            self.run.kept += 1;
                        }
                        PeersEntry::Mark(slot) => {
                            let peer = &mut self.peers[slot as usize];
                            (peer.ring_generation, peer.mark_owed) = (peer.generation, false);
                            self.run.marked += 1;
                            self.says_now();
                        }
                    }
                }
                Some('p')
            }
            Todo::Copy(write) => {
                // the order of things, whoever the peers are
                assert!(self.pending.is_none(), "a copy of the store is written while a record that was taken is in no place");
                assert!(self.peers.iter().all(|p| !p.mark_owed), "a copy of the store is written before a place is marked for another enrolment");
                assert!(self.spent.iter().all(|s| !s), "a copy of the store is written while a place waits to be erased");
                let (c, now) = (write.copy as usize, core::array::from_fn(|slot| (self.peers[slot].enrolled, self.peers[slot].generation)));
                // and it names the peers the caller has enrolled, and no other
                let names = Self::copy(&write.bytes).expect("a copy").peers;
                assert!((0..PEERS_N).all(|slot| names[slot].map(|known| known.key_ref) == self.peers[slot].enrolled.then_some(PEERS_KEYS[slot])) && names[PEERS_N..].iter().all(Option::is_none), "the store is to name other peers than are enrolled");
                match cut {
                    None => {
                        self.store[c] = write.bytes;
                        let other = node_exchange::kept::Write { copy: 1 - write.copy, ..write };
                        assert!(!self.station.done(&Todo::Copy(other), &other.bytes), "a write to the other copy counts");
                        assert!(self.station.done(&todo, &self.store[c]));
                        self.says[c] = Some(now);
                    }
                    Some(cut) => {
                        let before = self.store[c];
                        self.store[c][..cut].copy_from_slice(&write.bytes[..cut]);
                        if self.store[c] == write.bytes {
                            self.says[c] = Some(now);
                        } else if self.store[c] != before {
                            self.says[c] = None;
                        }
                    }
                }
                Some('c')
            }
        }
    }

    /// The one thing that is due is done and does not read back: a place holds another
    /// byte than was written, or an erasure left a bit. It counts for nothing, and the
    /// place is erased before anything else.
    fn misses(&mut self) {
        use node_exchange::held::{decode, PLACE_LEN};
        use node_exchange::station::Todo;
        let todo = self.station.todo().expect("a store that is not spent");
        let place = match todo {
            Some(Todo::Place(write)) => {
                let at = write.place;
                self.places[at] = write.bytes;
                self.places[at][(at * 13 + self.run.lives as usize) % PLACE_LEN] ^= 0x10;
                assert!(decode(&self.places[at]).is_none(), "a place with a bit turned reads as an entry");
                self.run.spent += 1;
                at
            }
            Some(Todo::Erase { place }) => {
                self.places[place] = [0xFF; PLACE_LEN];
                self.places[place][place] = 0x7F;
                (self.in_ring[place], self.back[place], self.let_go[place]) = (None, false, false);
                self.mark_settles();
                place
            }
            _ => return,
        };
        self.spent[place] = true;
        assert!(!self.station.done(&todo.expect("one of the two"), &self.places[place]), "what did not read back counts");
        assert!(matches!(self.station.todo(), Ok(Some(Todo::Erase { .. }))), "a place did not read back and no place is the next thing to erase");
    }

    fn due(&self) -> Option<char> {
        use node_exchange::station::Todo;
        self.station.todo().expect("a store that is not spent").map(|todo| match todo {
            Todo::Erase { .. } => 'e',
            Todo::Place(_) => 'p',
            Todo::Copy(_) => 'c',
        })
    }

    /// Erasures and places: what a caller does before it hands the node anything.
    fn settles(&mut self) {
        while matches!(self.due(), Some('e' | 'p')) {
            self.does(None);
        }
    }

    /// Everything that is due, up to one copy of the store.
    fn keeps(&mut self) {
        while let Some(what) = self.does(None) {
            if what == 'c' {
                break;
            }
        }
    }

    /// Everything that is due.
    fn does_all(&mut self) {
        for done in 0.. {
            assert!(done < 64, "the station never has nothing to do");
            if self.does(None).is_none() {
                break;
            }
        }
    }

    /// Whoever takes the records has the entry of `place`: a record in the order it was
    /// kept, and a second time only where the power went before its place was erased.
    fn handed_on(&mut self, place: usize) {
        use node_exchange::held::{decode, What};
        let entry = decode(&self.places[place]).expect("a place that is counted holds an entry");
        let id = match (entry.what, self.in_ring[place].expect("an entry nobody kept")) {
            (What::Anew, PeersEntry::Mark(slot)) if slot == entry.slot => return,
            (What::Record(found), PeersEntry::Record(id, was)) if found == was => id,
            (found, kept) => panic!("place {place} holds {found:?}, and what was kept there is {kept:?}"),
        };
        if self.handed.iter().flatten().any(|h| *h == id) {
            assert!(self.back[place], "a record is handed on twice and the power did not go in between");
            self.run.again += 1;
        } else {
            let order = self.kept.iter().flatten().position(|k| *k == id).expect("a record that was kept");
            assert!(self.handed_last.is_none_or(|last| last < order), "records are handed on out of the order they were kept in");
            self.handed_last = Some(order);
            assert!(restart_put(&mut self.handed, id));
            self.run.handed += 1;
            fold(&mut self.run.digest, 0x4_0000_0000 | (id.slot as u64) << 24 | id.number << 8 | place as u64);
        }
    }

    /// Whoever takes the records is handed the oldest entry, and the node lets go of it.
    /// `false` when there is none, or it has to stay.
    fn hands_on(&mut self) -> bool {
        use node_exchange::held::NotYet;
        let Some(place) = self.station.oldest() else { return false };
        let kept = self.in_ring[place].expect("an entry nobody kept");
        // What the two copies hold, read from the store itself: both stand past the record.
        let store = self.store;
        let past = |id: &PeersId| store.iter().all(|copy| Self::copy(copy).and_then(|kept| kept.peers[id.slot as usize]?.at).is_some_and(|at| (at.epoch, at.next) > (id.epoch, id.number)));
        // until this life has written a copy it does not know both
        let knows = self.station.life().stored().is_some();
        match (self.station.release(place), kept) {
            // a mark is the oldest entry: no record of its place is before it
            (Ok(()), PeersEntry::Mark(_)) => {}
            (Ok(()), PeersEntry::Record(id, _)) => assert!(id.generation != self.peers[id.slot as usize].ring_generation || past(&id), "a record is let go of that the node could take again"),
            (Err(NotYet::NotStored), PeersEntry::Record(id, _)) => {
                assert!(id.generation == self.peers[id.slot as usize].ring_generation && !(knows && past(&id)), "a record stays that both copies stand past, or that is of an enrolment before");
                assert!(self.due().is_some(), "a record has to stay and nothing is asked for that lets it go");
                self.run.stayed += 1;
                return false;
            }
            (Err(why), _) => panic!("the oldest entry stays: {why:?}"),
        }
        assert_eq!(self.station.release(place), Err(NotYet::Nothing), "an entry is let go of twice");
        self.handed_on(place);
        (self.back[place], self.spent[place], self.let_go[place]) = (true, true, true);
        self.mark_settles();
        assert_eq!(self.due(), Some('e'), "a place that was let go of is not the next thing to erase");
        true
    }

    /// Everything that is due is done, the oldest entry is handed on and its place erased.
    fn makes_room(&mut self) {
        for tries in 0.. {
            assert!(tries < 8, "everything is written and the oldest entry stays");
            self.does_all();
            if self.hands_on() {
                break;
            }
        }
        self.does_all();
    }

    /// The power stays and room is made: every peer sends what it holds, in order.
    fn whole(&mut self) {
        self.calm = true;
        self.does_all();
        for slot in 0..PEERS_N {
            let peer = self.peers[slot];
            if !peer.enrolled {
                continue;
            }
            self.now_us += 1_000_000;
            for number in peer.oldest..peer.next {
                self.at_node(slot, number);
            }
            if peer.next > peer.oldest {
                let at = self.station.node().position(slot).expect("a peer whose records came");
                assert_eq!((at.epoch, at.next), (peer.epoch, peer.next), "with the power on and room made, not all of a peer's records arrived");
            }
        }
        self.does_all();
        for rounds in 0.. {
            assert!(rounds <= 2 * PEERS_PLACES, "the places never empty");
            if self.station.ring().entries() == 0 {
                break;
            }
            self.makes_room();
        }
        assert_eq!((self.station.todo(), self.erased(), self.pending), (Ok(None), PEERS_PLACES, None), "something still waits");
        self.now_us += 1_000_000;
        self.node_sends();
        assert!((0..PEERS_N).all(|slot| !self.station.life().holds_answer(slot)), "an answer still waits for the store");
        assert!(self.kept.iter().flatten().all(|k| self.handed.iter().flatten().any(|h| h == k)), "a record that was kept was never handed on");
        // and both copies name exactly the peers that are enrolled
        for copy in &self.store {
            let names = Self::copy(copy).expect("a whole copy").peers;
            assert!((0..PEERS_N).all(|slot| names[slot].is_some() == self.peers[slot].enrolled), "a copy of the store names other peers than are enrolled");
        }
        fold(&mut self.run.digest, self.station.life().epoch() as u64);
    }
}

/// One node with its store and three peers, each in a place of its own, whose records go
/// into the same six places. The first byte says which peers are enrolled at the start
/// (bits 0 to 2). Then steps of two bytes, up to [`PEERS_STEPS`]; the first modulo 14, and
/// the second names a peer (modulo 3) with what is left of it as a choice:
///
/// 0: the peer measures something. 1: it sends one of the records it holds. 2: it lets go
/// of its oldest. 3: it starts again. 4: the one thing that is due is done. 5: it is done
/// and does not read back. 6: everything due is done, up to one copy of the store. 7: the
/// oldest entry is handed on. 8: the peer is enrolled anew, over a channel set up anew.
/// 9: it is withdrawn. 10: the power goes. 11: it goes after so many bytes of the thing
/// that is due. 12: a copy of the store is lost, or both, and the power goes. 13: the node
/// sends what it has to send.
///
/// Panics where a property in [`station_peers()`] does not hold.
pub fn peers_under(data: &[u8]) -> PeersRun {
    use node_exchange::clocks::Drifts;
    use node_exchange::held::PLACE_LEN;
    use node_exchange::kept::COPY_LEN;
    use node_exchange::node::Setup;
    use node_exchange::station::{Begin, Todo};
    use node_exchange::{together, Limits, Waits};

    let first = data.first().copied().unwrap_or(0);
    let setup = Setup {
        origin: PEERS_OWN,
        waits: Waits { first_us: 100_000, most_us: 800_000 },
        limits: Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 0 },
        drifts: Drifts { own_ppm: 100, peer_ppm: 100 },
        ask_every_us: 2_000_000,
        place_within_us: 5_000,
        together: together::Config { min_together_us: 1_000_000, min_pairs: 2, gap_us: 1_000_000 },
    };
    let store = [[0u8; COPY_LEN]; 2];
    let mut w = PeersWorld {
        setup,
        now_us: 1_000_000,
        station: Begin::read([&store[0], &store[1]], [&[0u8; PLACE_LEN][..]; PEERS_PLACES]).expect("an empty store").anew(setup, [&store[0], &store[1]]).expect("an erased store"),
        store,
        says: [None; 2],
        places: [[0; PLACE_LEN]; PEERS_PLACES],
        in_ring: [None; PEERS_PLACES],
        back: [false; PEERS_PLACES],
        spent: [false; PEERS_PLACES],
        let_go: [false; PEERS_PLACES],
        both: true,
        peers: core::array::from_fn(|slot| PeersPeer { enrolled: first >> slot & 1 == 1, generation: 0, epoch: 0, oldest: 0, next: 0, ring_generation: 0, mark_owed: false }),
        pending: None,
        kept: [None; 2 * PEERS_STEPS],
        handed: [None; 2 * PEERS_STEPS],
        handed_last: None,
        calm: false,
        run: PeersRun { lives: 0, fresh: 0, enrolled: 0, withdrawn: 0, redone: 0, marked: 0, taken: 0, kept: 0, dropped: 0, waited: 0, no_room: 0, handed: 0, again: 0, stayed: 0, spent: 0, answers: 0, digest: 0xCBF2_9CE4_8422_2325 },
    };
    w.begin();

    for &[op, how] in data.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(PEERS_STEPS) {
        let (slot, choice) = ((how % 3) as usize, (how / 3) as u64);
        w.now_us += 20_000;
        match op % 14 {
            0 => {
                let peer = &mut w.peers[slot];
                peer.next += 1;
                peer.oldest = peer.oldest.max(peer.next.saturating_sub(PEERS_HOLDS));
            }
            1 => {
                let peer = w.peers[slot];
                if peer.next > peer.oldest {
                    w.at_node(slot, peer.oldest + choice % (peer.next - peer.oldest));
                }
            }
            2 => w.peers[slot].oldest = (w.peers[slot].oldest + 1).min(w.peers[slot].next),
            3 => {
                let peer = &mut w.peers[slot];
                (peer.epoch, peer.oldest, peer.next) = (peer.epoch + 1, 0, 0);
            }
            4 => {
                w.does(None);
            }
            5 => w.misses(),
            6 => w.keeps(),
            7 => {
                w.hands_on();
            }
            // over a channel set up anew the peer numbers anew, under any epoch
            8 => {
                w.changes(slot, true, true);
                let peer = &mut w.peers[slot];
                (peer.epoch, peer.oldest, peer.next) = (1 + choice as u32 % 5, 0, 0);
            }
            9 => {
                if w.peers[slot].enrolled {
                    w.changes(slot, false, true);
                }
            }
            10 => w.begin(),
            11 => {
                let len = match w.station.todo() {
                    Ok(Some(Todo::Copy(_))) => COPY_LEN,
                    _ => PLACE_LEN,
                };
                w.does(Some(how as usize * len / 256));
                w.begin();
            }
            12 => {
                for c in 0..2 {
                    if how >> 2 & 3 == 3 || (how & 1) as usize == c {
                        (w.store[c], w.says[c]) = ([if how & 2 == 0 { 0 } else { 0xFF }; COPY_LEN], None);
                    }
                }
                w.begin();
            }
            _ => {
                w.now_us += 1_000_000;
                w.node_sends();
            }
        }
    }
    w.whole();
    w.run
}

/// For any bytes read as [`peers_under`] reads them: a node with three peers, whose records
/// share the places of one store.
///
/// - Nothing stops it.
/// - **The node names one thing to write at a time, whoever the peers are.** No copy of the
///   store is written while a record that was taken is in no place, before a place is marked
///   for the peer it changed hands for, or while a place waits to be erased; and a copy names
///   exactly the peers that are enrolled.
/// - **Who the peers are is in both copies before a record is taken**: after a start, and
///   after any place changed hands, no record is taken until both copies hold the same.
/// - While a record or a mark waits, no record is taken and no place changes hands; with a
///   place free and nothing waiting, a record is never turned away for want of one.
/// - A mark is the next thing written exactly when records of the peer whose place changes
///   hands are in a place since it was enrolled, for that peer and no other.
/// - **No record that was kept is taken again** under the enrolment it was kept under.
/// - What the places say at a start to be held of each peer is what was kept of it since its
///   place last changed hands: another peer's mark sets nothing of it apart.
/// - A record leaves in the order it was kept, over all peers, exactly when both copies stand
///   past it or it is of an enrolment before; twice only where the power went before its
///   place was erased; and in the end every record kept was handed on.
/// - **An answer leaves for a peer only when the store holds that peer's place**, the record
///   it speaks for is in a place, and the epoch it is sent under is whole in both copies.
/// - A change of hands the power took is done again at the next start, and a node that knows
///   nothing enrols every peer anew.
/// - Once the power stays and room is made, every record a peer still holds arrives, no
///   answer waits, and both copies name exactly the peers that are enrolled.
pub fn station_peers(data: &[u8]) {
    peers_under(data);
}

/// The steps of one [`channel_occupancy()`] run.
pub const CHANNELS_STEPS: usize = 256;
/// The lengths of a window, the longest dwells and the least shares a run chooses from.
pub const CHANNELS_WINDOW_US: [u32; 4] = [100_000, 1_000_000, 250_000, 2_000_000];
pub const CHANNELS_MAX_DWELL_US: [u32; 4] = [1_000, 20_000, 100_000, u32::MAX];
pub const CHANNELS_MIN_COVERED_PM: [u16; 4] = [1, 20, 100, 1_000];

/// What one [`channel_occupancy()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelsRun {
    /// Readings counted, and refused: no such channel, empty, too long, figures that do
    /// not fit each other, and one that begins before the last ended.
    pub counted: u32,
    pub refused: [u32; 5],
    /// Windows closed: by a reading, and when asked.
    pub by_reading: u32,
    pub when_asked: u32,
    /// Channels of a closed window with figures, of those with a floor, and those heard
    /// too little for either.
    pub figures: u32,
    pub floors: u32,
    pub thin: u32,
    pub digest: u64,
}

/// The readings a radio gives of the sixteen channels, through `channel-occupancy`,
/// beside a second account of each window worked out here from the readings themselves.
///
/// Byte 0 is the set-up: bits 0 and 1 the window ([`CHANNELS_WINDOW_US`]), 2 and 3 the
/// longest dwell ([`CHANNELS_MAX_DWELL_US`], no longer than the window), 4 and 5 the least
/// share ([`CHANNELS_MIN_COVERED_PM`]), bit 6 the fewest samples (1 or 200), bit 7 the
/// level a sample counts from (-85 dBm or 0).
///
/// Then steps of six bytes, up to [`CHANNELS_STEPS`]:
///
/// - the channel: under 224 one of the sixteen, under 240 one below them, else the byte;
/// - the time: bits 0 to 2 how long after the last reading counted this one begins
///   (nothing, 1 µs, 0.5 ms, 5 ms, 50 ms, half a window, a window, three); bit 7, it
///   begins before that one ended instead; bit 5, it begins so late that it ends after
///   the clock does; bit 6, no reading: the meter is asked to close the window then;
/// - the dwell (1 µs, 0.1 ms, 1 ms, 10 ms, the longest, one more than that, none, a window);
/// - the samples (1, 2, 3, 16, 100, 1,000, 65,535, none);
/// - how many sixteenths of them were at or above the level;
/// - the levels: bits 0 and 1 how far they lie from the level; bit 2, the quiet ones are
///   not all alike; and with bit 7, by bits 3 to 5, what does not fit: one more above the
///   level than were taken; a mean under the lowest, or over the highest; samples above
///   and no level that high, or none above and one that high; samples below and no level
///   that low, or none below and one that low.
///
/// Panics where a property in [`channel_occupancy()`] does not hold.
pub fn channels_under(data: &[u8]) -> ChannelsRun {
    use channel_occupancy::{Meter, Reading, Refused, Setup, Window, CHANNELS, FIRST, LAST};
    use sensor_ingest::{decode, encode, Body, Detail, Header, Record, TimeSource, Unit, UnitTime, MAX_RECORD};

    let first = data.first().copied().unwrap_or(0);
    let window_us = CHANNELS_WINDOW_US[(first & 3) as usize];
    let setup = Setup {
        window_us,
        max_dwell_us: CHANNELS_MAX_DWELL_US[(first >> 2 & 3) as usize].min(window_us),
        level_cdb: if first & 0x80 == 0 { -8_500 } else { 0 },
        min_covered_pm: CHANNELS_MIN_COVERED_PM[(first >> 4 & 3) as usize],
        min_samples: if first & 0x40 == 0 { 1 } else { 200 },
        width_khz: 2_000,
        unit: Unit::CentiDbm,
        uncertainty_cdb: 600,
    };
    let mut meter = Meter::new(setup).expect("a set-up with everything stated");
    let mut run = ChannelsRun { counted: 0, refused: [0; 5], by_reading: 0, when_asked: 0, figures: 0, floors: 0, thin: 0, digest: 0xCBF2_9CE4_8422_2325 };

    // The second account: the readings of the open window as they were counted, when the
    // last one ended, and the time and the samples that were counted and that windows held.
    let nothing = Reading { channel: 0, start_us: 0, dwell_us: 0, samples: 0, above: 0, lowest_cdb: 0, mean_cdb: 0, highest_cdb: 0 };
    let mut held = [nothing; CHANNELS_STEPS];
    let mut n = 0usize;
    let mut until_us = 0u64;
    let (mut counted_us, mut counted_samples, mut windowed_us, mut windowed_samples) = (0u64, 0u64, 0u64, 0u64);

    // A window against the readings it is of.
    let holds = |window: &Window, of: &[Reading], run: &mut ChannelsRun| {
        let (first, last) = (of.first().expect("a window of no reading"), of.last().expect("a window of no reading"));
        let span = (last.start_us + last.dwell_us as u64 - first.start_us).max(window_us as u64);
        assert_eq!((window.start_us, window.span_us as u64), (first.start_us, span), "a window begins with its first reading and ends with its length, or its last dwell");
        assert!(span < window_us as u64 + setup.max_dwell_us as u64, "a window is longer than its length and the longest dwell");
        let (mut all_us, mut all_pm) = (0u64, 0u64);
        for channel in 0..=u8::MAX {
            let mine = || of.iter().filter(move |r| r.channel == channel);
            let Some(heard) = window.heard(channel) else {
                assert!(!(FIRST..=LAST).contains(&channel) && window.covered_pm(channel).is_none() && window.aggregate(channel).is_none() && window.floor(channel).is_none(), "a channel the plan does not have was heard");
                assert_eq!(mine().count(), 0, "a reading of no channel was counted");
                continue;
            };
            assert!((FIRST..=LAST).contains(&channel));
            let listened: u64 = mine().map(|r| r.dwell_us as u64).sum();
            let samples: u64 = mine().map(|r| r.samples as u64).sum();
            let above: u64 = mine().map(|r| r.above as u64).sum();
            assert_eq!((heard.listened_us as u64, heard.samples), (listened, samples), "channel {channel}: not the time and the samples of its readings");
            let covered = listened * 1_000 / span;
            assert_eq!(window.covered_pm(channel), Some(covered as u16));
            (all_us, all_pm) = (all_us + listened, all_pm + covered);
            let enough = covered >= setup.min_covered_pm as u64 && samples >= setup.min_samples as u64;
            assert_eq!(heard.figures.is_some(), enough, "channel {channel}: figures exactly when it was heard enough");
            assert_eq!(window.aggregate(channel).is_some(), enough);
            let Some(figures) = heard.figures else {
                assert!(window.floor(channel).is_none(), "a floor without figures");
                run.thin += (listened > 0) as u32;
                continue;
            };
            run.figures += 1;
            let lowest = mine().map(|r| r.lowest_cdb).min().expect("figures of no reading");
            let highest = mine().map(|r| r.highest_cdb).max().expect("figures of no reading");
            // the share, cut down: never more than was there, and whole only when all were
            let share = figures.occupancy_pm as u64;
            assert!(share * samples <= above * 1_000 && above * 1_000 < (share + 1) * samples, "channel {channel}: not the share of its samples");
            assert_eq!((share == 1_000, share <= 1_000), (above == samples, true));
            // the mean of the means, each by its samples, cut down
            let sum: i128 = mine().map(|r| r.mean_cdb as i128 * r.samples as i128).sum();
            let mean = figures.mean_cdb as i128;
            assert!(mean * samples as i128 <= sum && sum < (mean + 1) * samples as i128, "channel {channel}: not the mean of its readings");
            assert!(lowest <= figures.mean_cdb && figures.mean_cdb <= highest && figures.peak_cdb == highest, "channel {channel}: a mean outside its levels, or another peak");
            // a floor only where some sample was below the level, and then the lowest
            assert_eq!(figures.floor_cdb, (above < samples).then_some(lowest), "channel {channel}: a floor where every sample was at the level, or none where one was not");
            assert!(figures.floor_cdb.is_none_or(|floor| floor < setup.level_cdb));
            run.floors += figures.floor_cdb.is_some() as u32;

            // as the observations the node's path takes
            let aggregate = window.aggregate(channel).expect("figures");
            let centre = 2_405_000 + 5_000 * (channel as u32 - 11);
            assert_eq!((aggregate.centre_khz, aggregate.width_khz, aggregate.window_us as u64, aggregate.unit, aggregate.uncertainty_cdb), (centre, 2_000, span, Unit::CentiDbm, 600));
            assert_eq!((aggregate.value_cdb, aggregate.detail), (figures.mean_cdb, Detail::Aggregate { peak_cdb: highest, occupancy_pm: figures.occupancy_pm }));
            let floor = window.floor(channel);
            assert_eq!(floor.map(|f| (f.value_cdb, f.detail, f.centre_khz, f.window_us as u64)), figures.floor_cdb.map(|level| (level, Detail::Floor { covered_pm: covered as u16 }, centre, span)));
            for observation in [Some(aggregate), floor].into_iter().flatten() {
                assert!(!observation.identifying(), "a figure of a channel is said to single something out");
                let header = Header { minor: 0, key_ref: 1, boot: 1, seq: 0, time: UnitTime { mono_us: window.start_us, wall_us: None, uncertainty_us: None, source: TimeSource::None } };
                let record = Record { header, body: Body::Observation(observation) };
                let mut bytes = [0u8; MAX_RECORD];
                let len = encode(&record, &mut bytes).expect("a figure the record layout has no room for");
                assert_eq!(decode(&bytes[..len]), Ok(record), "a figure does not come back from its record");
            }
            fold(&mut run.digest, (channel as u64) << 48 | share << 32 | (figures.mean_cdb as u16 as u64) << 16 | covered);
        }
        // the radio listens to one channel at a time
        assert!(all_us <= span && all_pm <= 1_000, "the channels were listened to for more than the window");
        assert_eq!(all_us, of.iter().map(|r| r.dwell_us as u64).sum::<u64>());
        (all_us, of.iter().map(|r| r.samples as u64).sum::<u64>())
    };

    for step in data.get(1..).unwrap_or(&[]).as_chunks::<6>().0.iter().take(CHANNELS_STEPS) {
        let [which, when, dwell, samples, share, levels] = *step;
        let gap = [0, 1, 500, 5_000, 50_000, window_us as u64 / 2, window_us as u64, 3 * window_us as u64][(when & 7) as usize];
        let open = meter.open_since();
        assert_eq!(open, (n > 0).then(|| held[0].start_us), "the window that is open is not the one the readings opened");

        if when & 0x40 != 0 {
            // the meter is asked: it closes the window exactly when its length has passed
            let now_us = until_us.saturating_add(gap);
            let due = open.is_some_and(|start| now_us - start >= window_us as u64);
            let before = meter.clone();
            let closed = meter.close(now_us);
            assert_eq!(closed.is_some(), due, "a window closed before its length had passed, or stayed open after");
            match closed {
                Some(window) => {
                    let (us, samples) = holds(&window, &held[..n], &mut run);
                    (windowed_us, windowed_samples, n) = (windowed_us + us, windowed_samples + samples, 0);
                    run.when_asked += 1;
                    assert_eq!((meter.open_since(), meter.close(u64::MAX)), (None, None));
                }
                None => assert_eq!(meter, before, "a window that was not closed changed"),
            }
            continue;
        }

        let dwell_us = [1, 100, 1_000, 10_000, setup.max_dwell_us, setup.max_dwell_us.saturating_add(1), 0, window_us][(dwell & 7) as usize];
        let taken = [1u16, 2, 3, 16, 100, 1_000, u16::MAX, 0][(samples & 7) as usize];
        let mut above = (taken as u32 * (share % 17) as u32 / 16) as u16;
        // Levels that fit the counts: the quiet samples under the level and the loud ones
        // at it or over, and the mean of the two by their numbers.
        let far = [1i32, 50, 700, 3_000][(levels & 3) as usize];
        let level = setup.level_cdb as i32;
        let (quiet, loud) = (level - far, level + far - 1);
        let uneven = if levels & 4 != 0 { 10 } else { 0 };
        let (mut lowest, mut highest) = match (above == 0, above == taken) {
            (true, false) => (quiet - uneven, quiet),
            (false, true) => (loud, loud + uneven),
            _ => (quiet, loud),
        };
        let mut mean = if taken == 0 { lowest } else { (loud * above as i32 + quiet * (taken - above) as i32).div_euclid(taken as i32).clamp(lowest, highest) };
        if levels & 0x80 != 0 {
            match levels >> 3 & 7 {
                1 => above = taken.saturating_add(1),
                2 => mean = lowest - 1,
                3 => mean = highest + 1,
                4 => highest = highest.min(level - 1),
                5 => highest = highest.max(level),
                6 => lowest = lowest.max(level),
                7 => lowest = lowest.min(level - 1),
                _ => {}
            }
        }
        let channel = match which {
            0..=223 => FIRST + which % CHANNELS as u8,
            224..=239 => which % FIRST,
            _ => which,
        };
        let start_us = if when & 0x80 != 0 {
            until_us.saturating_sub(1 + (when & 7) as u64 * 1_000)
        } else if when & 0x20 != 0 {
            u64::MAX - (when & 7) as u64
        } else {
            until_us.saturating_add(gap)
        };
        let reading = Reading { channel, start_us, dwell_us, samples: taken, above, lowest_cdb: lowest as i16, mean_cdb: mean as i16, highest_cdb: highest as i16 };

        // What becomes of it, said here from the rules: the first that applies.
        let fits = reading.above <= reading.samples
            && reading.lowest_cdb <= reading.mean_cdb
            && reading.mean_cdb <= reading.highest_cdb
            && (reading.above >= 1) == (reading.highest_cdb >= setup.level_cdb)
            && (reading.above < reading.samples) == (reading.lowest_cdb < setup.level_cdb);
        let want = if !(11..=26).contains(&channel) {
            Err(Refused::NoSuchChannel)
        } else if taken == 0 || dwell_us == 0 {
            Err(Refused::Empty)
        } else if dwell_us > setup.max_dwell_us {
            Err(Refused::TooLong)
        } else if !fits {
            Err(Refused::Inconsistent)
        } else if start_us < until_us || start_us.checked_add(dwell_us as u64).is_none() {
            Err(Refused::Overlaps)
        } else {
            Ok(open.is_some_and(|start| start_us - start >= window_us as u64))
        };
        let before = meter.clone();
        let got = meter.reading(&reading);
        assert_eq!(got.map(|closed| closed.is_some()), want, "a reading was counted or refused for another reason than the first that applies");
        match got {
            Err(why) => {
                // refused: the same window comes of it as would have without it
                let (mut with, mut without) = (meter.clone(), before);
                assert_eq!((meter.open_since(), with.close(u64::MAX)), (without.open_since(), without.close(u64::MAX)), "a reading that was refused changed something");
                run.refused[why as usize] += 1;
            }
            Ok(closed) => {
                if let Some(window) = closed {
                    let (us, samples) = holds(&window, &held[..n], &mut run);
                    (windowed_us, windowed_samples, n) = (windowed_us + us, windowed_samples + samples, 0);
                    run.by_reading += 1;
                }
                (held[n], n) = (reading, n + 1);
                until_us = start_us + dwell_us as u64;
                (counted_us, counted_samples) = (counted_us + dwell_us as u64, counted_samples + taken as u64);
                run.counted += 1;
                fold(&mut run.digest, (channel as u64) << 56 ^ start_us ^ (above as u64) << 40);
            }
        }
    }

    // At the end the window that is open is closed, and every microsecond and every
    // sample that was counted lies in one window.
    assert_eq!(meter.open_since().is_some(), n > 0);
    let last = meter.close(u64::MAX);
    // one that began less than its length before the end of the clock stays open
    assert_eq!(last.is_some(), n > 0 && u64::MAX - held[0].start_us >= window_us as u64);
    match last {
        Some(window) => {
            let (us, samples) = holds(&window, &held[..n], &mut run);
            (windowed_us, windowed_samples) = (windowed_us + us, windowed_samples + samples);
            run.when_asked += 1;
        }
        None => {
            windowed_us += held[..n].iter().map(|r| r.dwell_us as u64).sum::<u64>();
            windowed_samples += held[..n].iter().map(|r| r.samples as u64).sum::<u64>();
        }
    }
    assert_eq!((windowed_us, windowed_samples), (counted_us, counted_samples), "time or samples that were counted lie in no window, or in two");
    let stats = meter.stats();
    assert_eq!((stats.counted, stats.windows), (run.counted as u64, (run.by_reading + run.when_asked) as u64), "the books do not say what was counted");
    assert_eq!([stats.no_such_channel, stats.empty, stats.too_long, stats.inconsistent, stats.overlaps], run.refused.map(u64::from), "the books do not say what was refused");
    fold(&mut run.digest, stats.windows);
    run
}

/// For any bytes read as [`channels_under`] reads them: the readings a radio gives of
/// the sixteen 802.15.4 channels at 2.4 GHz, added up window after window.
///
/// - Nothing stops it.
/// - **Every reading is counted, or refused for the first reason that applies**, and the
///   books say which. One that is refused changes nothing else.
/// - A window closes exactly when a reading begins its length or more after it began, or
///   when the meter is asked then; it begins with its first reading and is as long as
///   was set, or reaches to the end of its last dwell.
/// - **Every microsecond listened and every sample lies in exactly one window**, on the
///   channel it was taken on, and the channels of a window were listened to for no more
///   than the window.
/// - A channel has figures exactly when it was listened to for the least share and the
///   fewest samples: one that was not is never said to be empty.
/// - The share is the share of the samples at or above the level, cut down, and whole
///   only when all were. The mean is the mean of the readings by their samples, cut
///   down, between the lowest and the highest; the peak is the highest.
/// - **A floor is given only where some sample was below the level**, and is then the
///   lowest level stated.
/// - Each figure is an observation the node's record layout takes and gives back, on the
///   channel's centre, and none is said to single out a device.
pub fn channel_occupancy(data: &[u8]) {
    channels_under(data);
}

/// The steps of one [`channel_change()`] run.
pub const CHANGE_STEPS: usize = 256;
/// The shares that count as occupied and as quiet, and the times a run chooses from.
pub const CHANGE_SHARES_PM: [(u16, u16); 4] = [(250, 50), (1_000, 0), (1, 0), (500, 499)];
pub const CHANGE_HOLD_US: [u64; 4] = [3_000_000, 0, 1_000_000, 10_000_000];
pub const CHANGE_CLEAR_US: [u64; 4] = [5_000_000, 0, 1_000_000, 10_000_000];
pub const CHANGE_MAX_GAP_US: [u64; 4] = [1_500_000, 0, 500_000, 60_000_000];

/// What one [`channel_change()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeRun {
    /// Shares used, and refused: no such channel, unfit, out of order.
    pub used: u32,
    pub refused: [u32; 3],
    /// Shares used that were neither occupied nor quiet.
    pub between: u32,
    /// Channels whose first stretch showed them quiet, and occupied.
    pub first: [u32; 2],
    /// Changes said: to occupied, and to quiet.
    pub occupied: u32,
    pub quiet: u32,
    pub digest: u64,
}

/// The shares of the sixteen channels, window after window, through
/// `channel_occupancy::change`, beside a second account worked out here from the list of
/// shares that were used, and beside `sensor_detect::occupancy`, which follows any band.
///
/// Byte 0 is the set-up: bits 0 and 1 the two shares ([`CHANGE_SHARES_PM`]), 2 and 3 how
/// long occupied ([`CHANGE_HOLD_US`]), 4 and 5 how long quiet ([`CHANGE_CLEAR_US`]), 6
/// and 7 the longest gap ([`CHANGE_MAX_GAP_US`]).
///
/// Then steps of three bytes, up to [`CHANGE_STEPS`]:
///
/// - the channel: bits 0 to 4, under 16 one of the sixteen, else 10, 27, 0 or 255; bit 5,
///   whatever measures has started again before this share, so a boot begins; bit 6, the
///   share is said to be of the boot before;
/// - the time: bits 0 to 2 how long after the channel's last share of that boot ended
///   this one begins (nothing, nothing, 1 µs, the longest gap, 1 µs more, three times
///   that, 1 µs before it ended, a quarter of the clock later); bits 3 to 5 how long its
///   window was (a second four times in eight, 250 ms, 4 s, the longest there is, none);
/// - the share: by its low three bits nothing, the quiet share, one above it, one under
///   the occupied share, that share, the whole, one above the whole, or four times the
///   byte.
///
/// Panics where a property in [`channel_change()`] does not hold.
pub fn changes_under(data: &[u8]) -> ChangeRun {
    use channel_occupancy::change::{Became, Change, Follow, Kind, Refused, Share, Status, Times};
    use channel_occupancy::{CHANNELS, FIRST, LAST};
    use sensor_detect::occupancy::{Change as BandChange, Followed, Watch};
    use sensor_detect::{Band, Source, Stamp, UNBOUNDED};

    let first = data.first().copied().unwrap_or(0);
    let (busy_pm, quiet_pm) = CHANGE_SHARES_PM[(first & 3) as usize];
    let times = Times {
        busy_pm,
        quiet_pm,
        hold_us: CHANGE_HOLD_US[(first >> 2 & 3) as usize],
        clear_us: CHANGE_CLEAR_US[(first >> 4 & 3) as usize],
        max_gap_us: CHANGE_MAX_GAP_US[(first >> 6) as usize],
    };
    let mut follow = Follow::new(times).expect("two shares in order");
    // The watch `sensor-detect` has for any band, given the sixteen channels as bands of
    // 2 MHz: it is handed every share as the aggregate a unit would send.
    let followed: [Followed; CHANNELS] = core::array::from_fn(|i| Followed { centre_khz: 2_405_000 + 5_000 * i as u32, width_khz: 2_000 });
    let mut watch = Watch::<CHANNELS>::new(times, &followed).expect("sixteen bands and two shares in order");
    let mut run = ChangeRun { used: 0, refused: [0; 3], between: 0, first: [0; 2], occupied: 0, quiet: 0, digest: 0xCBF2_9CE4_8422_2325 };

    // The second account: every share that was used, in the order it came, with what it
    // showed; and of each channel what stands and what was last said of it.
    #[derive(Clone, Copy)]
    struct Used {
        channel: u8,
        boot: u32,
        start_us: u64,
        until_us: u64,
        kind: Option<Kind>,
    }
    // the shares of one channel, the last one first
    fn mine(used: &[Used], channel: u8) -> impl Iterator<Item = &Used> + Clone {
        used.iter().rev().filter(move |u| u.channel == channel)
    }
    let mut used = [Used { channel: 0, boot: 0, start_us: 0, until_us: 0, kind: None }; CHANGE_STEPS];
    let mut n = 0usize;
    let mut shown: [Option<(Kind, u32, u64)>; CHANNELS] = [None; CHANNELS];
    let mut last_said: [Option<Kind>; CHANNELS] = [None; CHANNELS];
    let mut boot = 1u32;

    for step in data.get(1..).unwrap_or(&[]).as_chunks::<3>().0.iter().take(CHANGE_STEPS) {
        let [which, when, share] = *step;
        if which & 0x20 != 0 {
            boot += 1;
        }
        let said_boot = if which & 0x40 != 0 { boot - 1 } else { boot };
        let channel = match which & 0x1F {
            c @ 0..=15 => FIRST + c,
            16 | 20 | 24 | 28 => 10,
            17 | 21 | 25 | 29 => 27,
            18 | 22 | 26 | 30 => 0,
            _ => 255,
        };
        // the channel's last share that was used, if it was of the boot this one names
        let last = mine(&used[..n], channel).next().copied();
        let ended = last.filter(|u| u.boot == said_boot).map_or(0, |u| u.until_us);
        let start_us = match when & 7 {
            0 | 1 => ended,
            2 => ended.saturating_add(1),
            3 => ended.saturating_add(times.max_gap_us),
            4 => ended.saturating_add(times.max_gap_us).saturating_add(1),
            5 => ended.saturating_add(3 * times.max_gap_us + 1),
            6 => ended.saturating_sub(1),
            _ => ended.saturating_add(1 << 62),
        };
        let span_us = [1_000_000, 1_000_000, 1_000_000, 1_000_000, 250_000, 4_000_000, u32::MAX, 0][(when >> 3 & 7) as usize];
        let occupancy_pm = [0, quiet_pm, quiet_pm + 1, busy_pm - 1, busy_pm, 1_000, 1_001, share as u16 * 4][(share & 7) as usize];
        let given = Share { channel, boot: said_boot, start_us, span_us, occupancy_pm };

        // What becomes of it, said here from the rules: the first that applies.
        let follows = match last {
            Some(u) if u.boot == said_boot => start_us >= u.until_us,
            Some(u) => said_boot > u.boot,
            None => true,
        };
        let refused = if !(FIRST..=LAST).contains(&channel) {
            Some(Refused::NoSuchChannel)
        } else if span_us == 0 || occupancy_pm > 1_000 {
            Some(Refused::Unfit)
        } else if !follows {
            Some(Refused::OutOfOrder)
        } else {
            None
        };
        let before: [Status; CHANNELS] = core::array::from_fn(|i| follow.status().nth(i).expect("sixteen channels"));
        let books = follow.stats();
        let got = follow.share(&given);

        // The same share as an aggregate of a band: a channel's centre, or for no channel
        // a frequency beside them, or a channel's centre at another width.
        let (centre_khz, width_khz) = match channel {
            c @ 11..=26 => (2_405_000 + 5_000 * (c as u32 - 11), 2_000),
            10 => (2_400_000, 2_000),
            27 => (2_485_000, 2_000),
            0 => (2_405_000, 1_000),
            _ => (2_442_500, 2_000),
        };
        let stamp = Stamp { mono_us: start_us, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        let band = Band { boot: said_boot, centre_khz, width_khz, window_us: span_us, mean_cdb: -9_000, peak_cdb: -6_000, occupancy_pm, unit: sensor_detect::Unit::CentiDbm, gain: 0, uncertainty_cdb: 100, stamp };
        let watched = watch.stats();
        let mut by_band = None;
        watch.on_band(&band, |change| {
            assert!(by_band.replace(change).is_none(), "one aggregate changed what is said twice");
        });
        // It says of the band what the follower says of the channel, and counts alike.
        let same = by_band.map(|change| {
            let b = *change.became();
            let became = Became { channel, boot: b.boot, since_us: b.since_us, at_us: b.at.mono_us, occupancy_pm: b.occupancy_pm, after_us: b.after_us };
            assert_eq!((b.band, b.at), (followed[(channel - FIRST) as usize], stamp), "a change was said of another band, or at another moment");
            if matches!(change, BandChange::Occupied(_)) { Change::Occupied(became) } else { Change::Quiet(became) }
        });
        assert_eq!(same, got.ok().flatten(), "the watch for any band does not say what the follower of the channels says");
        let (now, then) = (watch.stats(), follow.stats());
        assert_eq!(
            (now.used, now.not_followed, now.unfit, now.out_of_order, now.between, now.first_quiet, now.first_occupied, now.occupied, now.quiet),
            (then.shares, then.no_such_channel, then.unfit, then.out_of_order, then.between, then.first_quiet, then.first_occupied, then.occupied, then.quiet),
            "the watch for any band does not count as the follower of the channels counts"
        );
        assert_eq!(now.used + now.not_followed + now.unfit + now.out_of_order, watched.used + watched.not_followed + watched.unfit + watched.out_of_order + 1);
        for (of, channel) in watch.status().zip(follow.status()) {
            assert_eq!((of.shown, of.last_share), (channel.shown, channel.last_share), "the watch for any band does not know what the follower of the channels knows");
        }
        if let Some(why) = refused {
            assert_eq!(got, Err(why), "a share was used, or refused for another reason than the first that applies");
            let after: [Status; CHANNELS] = core::array::from_fn(|i| follow.status().nth(i).expect("sixteen channels"));
            assert_eq!(before, after, "a share that was refused changed what is known of a channel");
            let now = follow.stats();
            assert_eq!((now.shares, now.between, now.occupied, now.quiet, now.first_quiet, now.first_occupied), (books.shares, books.between, books.occupied, books.quiet, books.first_quiet, books.first_occupied), "a share that was refused was counted as used");
            run.refused[why as usize] += 1;
            continue;
        }
        let got = got.expect("a share that fits was refused");
        let kind = if occupancy_pm >= busy_pm {
            Some(Kind::Occupied)
        } else if occupancy_pm <= quiet_pm {
            Some(Kind::Quiet)
        } else {
            None
        };
        let until_us = start_us.saturating_add(span_us as u64);
        (used[n], n) = (Used { channel, boot: said_boot, start_us, until_us, kind }, n + 1);
        run.used += 1;
        run.between += kind.is_none() as u32;
        let slot = (channel - FIRST) as usize;

        // The stretch this share ends, read back from the list: the shares of its channel
        // before it that showed the same, each no further from the next than the gap and
        // of the same boot. One that showed anything else is where it stops.
        let stretch = kind.map(|kind| {
            let (mut from, mut boot_of, mut count) = (start_us, said_boot, 1u32);
            for u in mine(&used[..n], channel).skip(1) {
                if u.kind != Some(kind) || u.boot != boot_of || from - u.until_us > times.max_gap_us {
                    break;
                }
                (from, boot_of, count) = (u.start_us, u.boot, count + 1);
            }
            (kind, from, count)
        });
        // It moves what is said when it shows something other than what stands and is
        // longer than its time.
        let want = stretch.and_then(|(kind, from, _)| {
            let longer_than = if kind == Kind::Occupied { times.hold_us } else { times.clear_us };
            (shown[slot].is_none_or(|(stands, ..)| stands != kind) && until_us - from > longer_than).then_some((kind, from))
        });
        let change = want.and_then(|(kind, from)| {
            let (_, boot_before, since) = shown[slot].replace((kind, said_boot, from))?;
            let became = Became { channel, boot: said_boot, since_us: from, at_us: start_us, occupancy_pm, after_us: (boot_before == said_boot).then(|| from - since) };
            Some(if kind == Kind::Occupied { Change::Occupied(became) } else { Change::Quiet(became) })
        });
        if let (Some((kind, _)), None) = (want, change) {
            run.first[kind as usize] += 1;
        }
        assert_eq!(got, change, "channel {channel}: a change was said that the shares do not show, or one they show was not");
        assert_eq!(follow.status().nth(slot), Some(Status { channel, shown: shown[slot], last_share: Some((said_boot, until_us)) }), "channel {channel}: not what the shares have shown");
        for (i, status) in follow.status().enumerate().filter(|(i, _)| *i != slot) {
            assert_eq!(status, before[i], "a share changed what is known of another channel");
        }

        if let Some(change) = got {
            let b = *change.became();
            let now = if matches!(change, Change::Occupied(_)) { Kind::Occupied } else { Kind::Quiet };
            // said once: what was last said of the channel, or what its first stretch
            // showed, was the other
            assert_ne!(last_said[slot], Some(now), "channel {channel}: the same was said twice in a row");
            last_said[slot] = Some(now);
            // every share of the channel from where the stretch began showed it, and none
            // of them was needed less: without this one it was not yet long enough
            let (longer_than, shows): (u64, fn(u16, Times) -> bool) = match now {
                Kind::Occupied => (times.hold_us, |pm, t| pm >= t.busy_pm),
                Kind::Quiet => (times.clear_us, |pm, t| pm <= t.quiet_pm),
            };
            assert!(shows(b.occupancy_pm, times) && b.at_us == start_us && b.since_us <= b.at_us && b.boot == said_boot);
            let of_it = || mine(&used[..n], channel).take_while(move |u| u.boot == b.boot && u.start_us >= b.since_us);
            assert!(of_it().all(|u| u.kind == Some(now)) && of_it().last().is_some_and(|u| u.start_us == b.since_us), "channel {channel}: a share of the stretch did not show what was said");
            assert!(until_us - b.since_us > longer_than, "channel {channel}: said before the stretch was longer than its time");
            assert!(of_it().nth(1).is_none_or(|u| u.until_us - b.since_us <= longer_than), "channel {channel}: said later than the first share that made it long enough");
            match now {
                Kind::Occupied => run.occupied += 1,
                Kind::Quiet => run.quiet += 1,
            }
            fold(&mut run.digest, (channel as u64) << 56 ^ (now as u64) << 48 ^ b.since_us ^ b.at_us.rotate_left(17) ^ b.after_us.map_or(u64::MAX, |a| a.rotate_left(31)));
        } else if let (Some((kind, _)), true) = (want, last_said[slot].is_none()) {
            // a first stretch is not a change; the next thing said is the other
            last_said[slot] = Some(kind);
        }
        fold(&mut run.digest, (channel as u64) << 56 ^ (said_boot as u64) << 40 ^ start_us ^ (occupancy_pm as u64) << 20);
    }

    let stats = follow.stats();
    assert_eq!((stats.shares, stats.between), (run.used as u64, run.between as u64), "the books do not say what was used");
    assert_eq!([stats.no_such_channel, stats.unfit, stats.out_of_order], run.refused.map(u64::from), "the books do not say what was refused");
    assert_eq!((stats.first_quiet, stats.first_occupied, stats.occupied, stats.quiet), (run.first[0] as u64, run.first[1] as u64, run.occupied as u64, run.quiet as u64), "the books do not say what was shown");
    // a channel is said to have changed only after it was shown to be something
    assert!(stats.occupied + stats.quiet == 0 || stats.first_quiet + stats.first_occupied > 0);
    assert!(stats.first_quiet + stats.first_occupied <= CHANNELS as u64, "more first stretches than channels");
    fold(&mut run.digest, stats.shares);
    run
}

/// For any bytes read as [`changes_under`] reads them: what the shares of the sixteen
/// 802.15.4 channels show, window after window.
///
/// - Nothing stops it.
/// - **Every share is used, or refused for the first reason that applies**, and the books
///   say which. One that is refused changes nothing that is known of any channel.
/// - A share changes what is known of its own channel and of no other.
/// - **A change is said exactly when the shares show it**: read back from the list of
///   shares that were used, the ones of the channel before this one that showed the same,
///   each no further from the next than the gap and in one boot, reach back further than
///   the set time, and the channel stood as the other.
/// - It is said at the first share that makes the stretch long enough, with the start of
///   the stretch, and every share of the channel since then showed it.
/// - **A channel's first stretch is not a change**, and after it the two changes take
///   turns: the same is never said twice in a row.
/// - How long after is given only within one boot.
/// - **The watch `sensor-detect` has for any band says the same**, handed every share as
///   the aggregate a unit would send of that channel as a band: the same changes at the
///   same moments, the same counts, and the same knowledge of each band. An aggregate of
///   a band it does not follow, by its centre or by its width, changes nothing.
pub fn channel_change(data: &[u8]) {
    changes_under(data);
}

/// The steps of one [`tracks_several()`] run, the senders it has and the places of its table.
pub const SEVERAL_STEPS: usize = 256;
pub const SEVERAL_SENDERS: usize = 16;
pub const SEVERAL_PLACES: usize = 6;
/// What a run chooses from: the speed that is not passed, how long until a sender is
/// forgotten, and how far back steps are together.
pub const SEVERAL_MAX_KNOTS10: [u32; 4] = [600, 1, 6_000, 100_000];
pub const SEVERAL_FORGET_MS: [u64; 4] = [600_000, 30_000, 0, u64::MAX];
pub const SEVERAL_TOGETHER_MS: [u64; 4] = [60_000, 0, 600_000, u64::MAX];

/// What one [`tracks_several()`] run came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeveralRun {
    /// Reports ruled on, and refused: off the globe, out of order.
    pub reports: u32,
    pub refused: [u32; 2],
    /// First reports, possible steps, implausible ones, and those with no verdict.
    pub first: u32,
    pub possible: u32,
    pub implausible: u32,
    pub unknown: u32,
    /// Senders forgotten, and given up because the table was full.
    pub forgotten: u32,
    pub evicted: u32,
    /// The most senders an implausible step was counted together with.
    pub most_together: u16,
    pub digest: u64,
}

/// Position reports of up to sixteen senders through `track_check::several`, with a table
/// of six places, beside a second account kept here for every sender.
///
/// Byte 0 is the set-up: bits 0 and 1 the speed that is not passed
/// ([`SEVERAL_MAX_KNOTS10`]); bit 2, a place may be 50 m off; bit 3, the clock 2 s; bits 4
/// and 5 how long until a sender is forgotten ([`SEVERAL_FORGET_MS`]); 6 and 7 how far
/// back steps are together ([`SEVERAL_TOGETHER_MS`]).
///
/// Then steps of four bytes, up to [`SEVERAL_STEPS`]:
///
/// - the sender: bits 0 to 3; bit 6, its place is far off (a step is then 0.7° north and
///   1.4° east, where it is otherwise a thousandth of a degree); bit 7, it is north of the pole;
/// - the time, by its low three bits: how long after the last report this one was
///   received (at once, 1 s, 10 s, 60 s, 1 ms more, 10 min, 1 ms more), or 1 ms before it;
/// - how many steps north of 44° N and east of 29° E the place is, each a signed byte.
///
/// Panics where a property in [`tracks_several()`] does not hold.
pub fn several_under(data: &[u8]) -> SeveralRun {
    use track_check::several::{Refused, Report, Setup, Step, Tracker};
    use track_check::{verdict, Limits, Place, Verdict};
    const PER_DEGREE: i64 = 600_000;

    let first = data.first().copied().unwrap_or(0);
    let setup = Setup {
        limits: Limits { max_knots10: SEVERAL_MAX_KNOTS10[(first & 3) as usize], place_error_m: if first & 4 != 0 { 50 } else { 0 } },
        time_slack_ms: if first & 8 != 0 { 2_000 } else { 0 },
        forget_after_ms: SEVERAL_FORGET_MS[(first >> 4 & 3) as usize],
        together_ms: SEVERAL_TOGETHER_MS[(first >> 6) as usize],
    };
    let mut tracker = Tracker::<SEVERAL_PLACES, PER_DEGREE>::new(setup).expect("a table with places");
    let mut run = SeveralRun { reports: 0, refused: [0; 2], first: 0, possible: 0, implausible: 0, unknown: 0, forgotten: 0, evicted: 0, most_together: 0, digest: 0xCBF2_9CE4_8422_2325 };

    // The second account: of each sender whether it is held, with its last place, when it
    // was heard, the order it was placed in and when it last had an implausible step.
    #[derive(Clone, Copy)]
    struct Known {
        place: Place<PER_DEGREE>,
        at_ms: u64,
        placed: u32,
        implausible_at: Option<u64>,
    }
    let mut known: [Option<Known>; SEVERAL_SENDERS] = [None; SEVERAL_SENDERS];
    // And, kept through every forgetting: when each sender last had an implausible step.
    let mut ever: [Option<u64>; SEVERAL_SENDERS] = [None; SEVERAL_SENDERS];
    let (mut now_ms, mut placed) = (0u64, 0u32);

    for step in data.get(1..).unwrap_or(&[]).as_chunks::<4>().0.iter().take(SEVERAL_STEPS) {
        let [who, when, north, east] = *step;
        let sender = (who & 15) as usize;
        // keys that differ from each other in one or two bits, all over the word: a
        // comparison of part of a key takes two senders for one
        let key = if sender == 0 { 0 } else { 1u32 << (2 * sender + 1) };
        let (north, east) = (north as i8 as i32, east as i8 as i32);
        let place: Place<PER_DEGREE> = if who & 0x80 != 0 {
            Place { lat: 91 * 600_000, lon: east * 600 }
        } else if who & 0x40 != 0 {
            Place { lat: north * 420_000, lon: east * 840_000 }
        } else {
            Place { lat: 44 * 600_000 + north * 600, lon: 29 * 600_000 + east * 600 }
        };
        let at_ms = match when & 7 {
            7 => now_ms.saturating_sub(1),
            way => now_ms + [0, 1_000, 10_000, 60_000, 60_001, 600_000, 600_001][way as usize],
        };
        let report = Report { key, place, at_ms };

        let refused = if who & 0x80 != 0 {
            Some(Refused::OffGlobe)
        } else if at_ms < now_ms {
            Some(Refused::OutOfOrder)
        } else {
            None
        };
        let before = tracker.clone();
        let got = tracker.report(&report);
        if let Some(why) = refused {
            assert_eq!(got, Err(why), "a report was ruled on, or refused for another reason than the first that applies");
            let (mut with, mut without) = (tracker.clone(), before);
            assert_eq!((with.senders(), with.together()), (without.senders(), without.together()), "a report that was refused changed what is held");
            // and the same comes of the next report as would have without it
            let next = Report { key, place: Place { lat: 44 * 600_000, lon: 29 * 600_000 }, at_ms: now_ms };
            assert_eq!(with.report(&next), without.report(&next), "a report that was refused changed what the next one comes to");
            run.refused[why as usize] += 1;
            continue;
        }
        let got = got.expect("a report that fits was refused");
        now_ms = at_ms;
        run.reports += 1;

        // Whoever was not heard for the set time is forgotten.
        for k in known.iter_mut() {
            if k.is_some_and(|k| at_ms - k.at_ms > setup.forget_after_ms) {
                *k = None;
                run.forgotten += 1;
            }
        }
        let want = match known[sender] {
            None => {
                // with no place free, the one heard longest ago goes; of two, the one placed first
                if known.iter().flatten().count() == SEVERAL_PLACES {
                    let oldest = known.iter().flatten().map(|k| (k.at_ms, k.placed)).min().expect("a full table");
                    let gone = known.iter().position(|k| k.is_some_and(|k| (k.at_ms, k.placed) == oldest)).expect("the oldest is held");
                    known[gone] = None;
                    run.evicted += 1;
                }
                known[sender] = Some(Known { place, at_ms, placed, implausible_at: None });
                placed += 1;
                run.first += 1;
                Step::First
            }
            Some(last) => {
                // the pair's own verdict, with the longest the time between them can have been
                let ruled = verdict(last.place, place, at_ms - last.at_ms + setup.time_slack_ms as u64, &setup.limits);
                let mut next = Known { place, at_ms, ..last };
                let step = match ruled {
                    Verdict::Possible { at_least_knots10 } => {
                        run.possible += 1;
                        Step::Possible { at_least_knots10 }
                    }
                    Verdict::Unknown => {
                        assert_eq!(at_ms - last.at_ms + setup.time_slack_ms as u64, 0, "no verdict on two places on the globe with time between them");
                        run.unknown += 1;
                        Step::Unknown
                    }
                    Verdict::ImplausibleTrack { at_least_knots10 } => {
                        (next.implausible_at, ever[sender]) = (Some(at_ms), Some(at_ms));
                        run.implausible += 1;
                        Step::Implausible { at_least_knots10, together: 0 }
                    }
                };
                known[sender] = Some(next);
                step
            }
        };
        // How many are together: the senders held whose last such step is within the time.
        let held_together = known.iter().flatten().filter(|k| k.implausible_at.is_some_and(|at| at_ms - at <= setup.together_ms)).count() as u16;
        // And whether held or not: never more than had such a step in that time.
        let had_one = ever.iter().flatten().filter(|at| at_ms - **at <= setup.together_ms).count() as u16;
        let want = match want {
            Step::Implausible { at_least_knots10, .. } => Step::Implausible { at_least_knots10, together: held_together },
            other => other,
        };
        assert_eq!(got, want, "a report of sender {sender} came to something else than its last report and the rules give");
        assert_eq!(tracker.together(), held_together, "the count is not of the senders held that had an implausible step in the time");
        assert!(held_together <= had_one, "more senders counted together than had an implausible step in the time");
        if run.forgotten == 0 && run.evicted == 0 {
            assert_eq!(held_together, had_one, "a sender that was never wiped is missing from the count");
        }
        if let Step::Implausible { together, .. } = got {
            assert!(together >= 1 && together as usize <= SEVERAL_PLACES, "an implausible step is together with itself, and with no more than are held");
            run.most_together = run.most_together.max(together);
        }
        assert_eq!(tracker.senders(), known.iter().flatten().count(), "not the senders that were heard in the time, as far as the table has places");
        assert!(tracker.senders() <= SEVERAL_PLACES);
        fold(&mut run.digest, (sender as u64) << 56 ^ at_ms ^ (held_together as u64) << 40 ^ match got {
            Step::First => 1 << 48,
            Step::Unknown => 2 << 48,
            Step::Possible { at_least_knots10 } => 3 << 48 | at_least_knots10 as u64,
            Step::Implausible { at_least_knots10, .. } => 4 << 48 | at_least_knots10 as u64,
        });
    }

    let stats = tracker.stats();
    assert_eq!((stats.reports, stats.off_globe, stats.out_of_order), (run.reports as u64, run.refused[0] as u64, run.refused[1] as u64), "the books do not say what was ruled on and what was refused");
    assert_eq!((stats.first, stats.possible, stats.implausible, stats.unknown), (run.first as u64, run.possible as u64, run.implausible as u64, run.unknown as u64), "the books do not say what the reports came to");
    assert_eq!(stats.first + stats.possible + stats.implausible + stats.unknown, stats.reports);
    assert_eq!((stats.forgotten, stats.evicted, stats.most_together), (run.forgotten as u64, run.evicted as u64, run.most_together), "the books do not say who was wiped");
    // what it prints holds no key
    fold(&mut run.digest, stats.reports << 32 | stats.evicted << 16 | stats.forgotten);
    run
}

/// For any bytes read as [`several_under`] reads them: the position reports of several
/// senders, paired and counted.
///
/// - Nothing stops it.
/// - **Every report is ruled on, or refused for the first reason that applies**, and one
///   that is refused changes neither what is held nor what the next report comes to.
/// - A sender's first report, and its first after it was wiped, is a first report and no
///   track. Every other is ruled on against the sender's last, with the time between
///   them and the clock's allowance: the pair's own verdict, to the tenth of a knot.
/// - A sender not heard for longer than the set time is wiped; with no place free the one
///   heard longest ago is, and of two heard at one moment the one placed first.
/// - **The count with an implausible step is of the senders held whose latest such step
///   was within the set time**, this one included. It is **never more than had one in
///   that time**, and exactly that many as long as no sender was wiped.
/// - The books say what every report came to and who was wiped.
pub fn tracks_several(data: &[u8]) {
    several_under(data);
}

/// The sample rates of an [`aircraft_samples()`] run, chosen by bits 0 and 1 of its first
/// byte: one to four samples to a half microsecond.
pub const PULSE_RATES_HZ: [u32; 4] = [2_000_000, 4_000_000, 6_000_000, 8_000_000];
/// The most samples of a run.
pub const PULSE_SAMPLES: usize = 4_096;
/// Bytes of one frame in a scene.
pub const PULSE_STEP: usize = 18;
/// The spread of the noise in a scene, counts either way, by bits 4 and 5 of the set-up.
pub const PULSE_NOISE: [i32; 4] = [0, 8, 60, 400];

/// What a run of [`aircraft_samples()`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PulseRun {
    pub samples: usize,
    /// Frames put on air, in a scene.
    pub sent: u32,
    pub tries: u64,
    pub frames: u64,
}

/// The samples an input stands for, how many, and the frames that must come out of them
/// (`None` if that is not known beforehand).
///
/// Bits 0 and 1 of the first byte choose the rate. With bit 2 clear, what follows is
/// samples, a signed byte each for I and Q, times 256 if bit 3 is set. With bit 2 set it
/// is a scene, steps of [`PULSE_STEP`] bytes, each a frame on air: the samples between
/// it and the one before; its strength, in hundreds of counts; how its carrier turns
/// (bits 0 and 1, quarter turns a sample) and how many quarters of a sample late it
/// starts (bits 2 and 3); flags; and its 14 bytes. Unless flag 1 says to send them as
/// they are, the format (17, or 18 with flag 2) and the parity are put right. Flag 4
/// counts the gap from the start of the frame before, so that the two overlap.
#[allow(clippy::type_complexity)]
fn pulse_input(data: &[u8]) -> ([[i16; 2]; PULSE_SAMPLES], usize, u32, Option<[Option<adsb_decoder::Squitter>; 16]>) {
    let mut samples = [[0i16; 2]; PULSE_SAMPLES];
    let (setup, rest) = data.split_first().map_or((0, &[][..]), |(first, rest)| (*first, rest));
    if setup & 4 == 0 {
        let scale = if setup & 8 != 0 { 256 } else { 1 };
        let count = (rest.len() / 2).min(PULSE_SAMPLES);
        for (sample, raw) in samples.iter_mut().zip(rest.as_chunks::<2>().0) {
            *sample = raw.map(|b| b as i8 as i16 * scale);
        }
        return (samples, count, 0, None);
    }
    let per_half = (setup & 3) as usize + 1;
    // how much of each sample a pulse covers, in quarters of its strength
    let (mut last_start, mut end, mut sent) = (0usize, 0usize, 0u32);
    let mut wanted = [None; 16];
    let mut known = PULSE_NOISE[(setup >> 4 & 3) as usize] == 0;
    for step in rest.as_chunks::<PULSE_STEP>().0 {
        let [gap, strength, carrier, flags, frame @ ..] = step;
        let mut frame: [u8; adsb_decoder::FRAME_BYTES] = *frame;
        if flags & 1 == 0 {
            frame[0] = if flags & 2 != 0 { 18 << 3 } else { 17 << 3 | frame[0] & 7 };
            let parity = adsb_decoder::parity(&frame[..11]);
            frame[11..].copy_from_slice(&parity.to_be_bytes()[1..]);
        }
        let start = if flags & 4 != 0 { last_start } else { end } + *gap as usize;
        // one sample more than the frame, for a start between two samples
        let stop = start + pulses_long(per_half) + 1;
        if stop > PULSE_SAMPLES {
            break;
        }
        let late = (carrier >> 2 & 3) as usize;
        // a frame that covers another, that is not one to be read, or whose pulses fall
        // evenly on two samples of one half each
        known &= start >= end && !(per_half == 1 && late == 2);
        let mut put = |half: usize| {
            for quarter in 0..4 * per_half {
                let at = start + (4 * half * per_half + late + quarter) / 4;
                let part = (*strength as i32 + 1) * 25;
                let [i, q] = [[part, 0], [0, part], [-part, 0], [0, -part]][(*carrier & 3) as usize * at % 4];
                samples[at] = [samples[at][0].saturating_add(i as i16), samples[at][1].saturating_add(q as i16)];
            }
        };
        [0, 2, 7, 9].into_iter().for_each(&mut put);
        for bit in 0..8 * adsb_decoder::FRAME_BYTES {
            let one = frame[bit / 8] & 0x80 >> (bit % 8) != 0;
            put(16 + 2 * bit + !one as usize);
        }
        match adsb_decoder::read(&frame) {
            Ok(squitter) if (sent as usize) < wanted.len() => wanted[sent as usize] = Some(squitter),
            _ => known = false,
        }
        (last_start, end, sent) = (start, end.max(stop), sent + 1);
    }
    let count = (end + 4).min(PULSE_SAMPLES);
    let spread = PULSE_NOISE[(setup >> 4 & 3) as usize];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut noise = || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) % (2 * spread as u64 + 1)) as i32 - spread
    };
    for s in samples[..count].iter_mut().filter(|_| spread > 0) {
        *s = s.map(|v| v.saturating_add(noise() as i16));
    }
    (samples, count, sent, known.then_some(wanted))
}

/// The samples a frame with its preamble is long.
const fn pulses_long(per_half: usize) -> usize {
    240 * per_half
}

/// Runs an input through `adsb-decoder`'s reader of samples, checks what must hold, and
/// says what came of it. See [`aircraft_samples()`].
pub fn aircraft_samples_run(data: &[u8]) -> PulseRun {
    use adsb_decoder::pulses::{Reader, Received};
    let (samples, count, sent, wanted) = pulse_input(data);
    let samples = &samples[..count];
    let rate = PULSE_RATES_HZ[(data.first().copied().unwrap_or(0) & 3) as usize];
    let per_half = (rate / 2_000_000) as usize;
    let read_in = |piece: usize| {
        let Some(mut reader) = Reader::<957>::new(rate) else { unreachable!("a rate of the check's own was refused") };
        let (mut out, mut n) = ([None::<Received>; PULSE_SAMPLES / 240 + 1], 0);
        let mut taken = |r: Received| {
            out[n] = Some(r);
            n += 1;
        };
        samples.chunks(piece).for_each(|part| reader.push(part, &mut taken));
        (out, n, reader.stats())
    };
    let whole = read_in(PULSE_SAMPLES);
    assert_eq!(whole, read_in(1), "a sample at a time, other frames");
    assert_eq!(whole, read_in(77), "in pieces, other frames");
    let (out, n, stats) = whole;
    assert_eq!((stats.samples, stats.frames), (count as u64, n as u64));

    // the check's own account, from the description of the signal: every start tried
    // with sums made anew
    let power = |s: &[i16; 2]| (s[0] as i64).pow(2) + (s[1] as i64).pow(2);
    let (mut start, mut frames, mut tries) = (0, 0, 0u64);
    while start + pulses_long(per_half) <= count {
        let half = |k: usize| samples[start + k * per_half..][..per_half].iter().map(power).sum::<i64>();
        let weakest = [0, 2, 7, 9].into_iter().map(half).min();
        let strongest = [1, 3, 4, 5, 6, 8, 10, 11, 12, 13, 14, 15].into_iter().map(half).max();
        if weakest <= strongest {
            start += 1;
            continue;
        }
        tries += 1;
        let mut bits = 0u128;
        for bit in 0..112 {
            bits = bits << 1 | (half(16 + 2 * bit) > half(17 + 2 * bit)) as u128;
        }
        let frame = &bits.to_be_bytes()[2..];
        match adsb_decoder::read(frame) {
            Ok(squitter) => {
                assert_eq!(out.get(frames).copied().flatten(), Some(Received { squitter, first_sample: start as u64 }), "frame {frames}");
                frames += 1;
                start += pulses_long(per_half);
            }
            Err(_) => start += 1,
        }
    }
    assert_eq!((n, stats.tries), (frames, tries), "more frames or tries than the samples hold");

    if let Some(wanted) = wanted {
        assert!((0..sent as usize).all(|k| out[k].map(|r| r.squitter) == wanted[k]) && n == sent as usize, "{sent} frames on air with nothing else, and {n} read");
    }
    PulseRun { samples: count, sent, tries: stats.tries, frames: stats.frames }
}

/// Fuzz target `aircraft_samples`: samples at 1090 MHz through `adsb-decoder`'s `pulses`,
/// either any samples at all or frames put on air by the check (`pulse_input`).
///
/// What must hold:
///
/// - Nothing stops it, at either end of the range of a sample too.
/// - However the samples are cut into pieces, the same frames come out.
/// - The frames, where each starts, and the number of tries are those of a second
///   account that makes every sum anew at every start.
/// - **Frames on air with nothing else are all read, in order, and nothing more**: at any
///   strength, with any carrier, with samples that begin anywhere in a pulse (with one
///   sample to a half microsecond, anywhere but in its middle), one right after another.
pub fn aircraft_samples(data: &[u8]) {
    aircraft_samples_run(data);
}

/// The samples to a bit of a [`ship_samples()`] run, chosen by bits 0 and 1 of its first
/// byte.
pub const SHIP_PER_BIT: [usize; 4] = [4, 5, 8, 10];
/// The most samples of a run.
pub const SHIP_SAMPLES: usize = 4_096;
/// Bytes of one message in a scene.
pub const SHIP_STEP: usize = 25;
/// The spread of the noise in a scene, counts either way, by bits 4 and 5 of the set-up.
pub const SHIP_NOISE: [i32; 4] = [0, 100, 1_000, 4_000];
/// One turn in 64 steps, 125 high.
const TURN: [i32; 64] = [
    0, 12, 24, 36, 48, 59, 69, 79, 88, 97, 104, 110, 115, 120, 123, 124,
    125, 124, 123, 120, 115, 110, 104, 97, 88, 79, 69, 59, 48, 36, 24, 12,
    0, -12, -24, -36, -48, -59, -69, -79, -88, -97, -104, -110, -115, -120, -123, -124,
    -125, -124, -123, -120, -115, -110, -104, -97, -88, -79, -69, -59, -48, -36, -24, -12,
];

/// What a run of [`ship_samples()`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShipRun {
    pub samples: usize,
    /// Messages put on air, in a scene.
    pub sent: u32,
    pub tries: u64,
    pub messages: u64,
}

/// What an input of [`ship_samples()`] stands for.
struct ShipInput {
    samples: [[i16; 2]; SHIP_SAMPLES],
    count: usize,
    sent: usize,
    /// The reports that must come out, if that is known beforehand.
    wanted: Option<[Option<ais_decoder::Report>; 8]>,
}

/// The report in 21 bytes of data, by way of a line of text.
fn ship_line(data: &[u8; 21]) -> Option<ais_decoder::Report> {
    let mut line = *b"!AIVDM,1,1,,A,0000000000000000000000000000,0*00";
    for k in 0..28 {
        let six = (0..6).fold(0, |six, n| six << 1 | data[(6 * k + n) / 8] >> (7 - (6 * k + n) % 8) & 1);
        line[14 + k] = if six < 40 { six + 48 } else { six + 56 };
    }
    let sum = line[1..line.len() - 3].iter().fold(0, |sum, c| sum ^ c);
    let end = line.len();
    line[end - 2] = b"0123456789ABCDEF"[(sum >> 4) as usize];
    line[end - 1] = b"0123456789ABCDEF"[(sum & 15) as usize];
    ais_decoder::decode(&ais_decoder::parse(&line).ok()?).ok()
}

/// One bit through the division that makes the check sequence, in the order sent.
fn ship_division(rest: u16, bit: bool) -> u16 {
    let over = (rest >> 15 == 1) != bit;
    rest << 1 ^ if over { 0x1021 } else { 0 }
}

/// Bits 0 and 1 of the first byte choose the samples to a bit. With bit 2 clear, what
/// follows is samples, a signed byte each for I and Q, times 256 if bit 3 is set. With
/// bit 2 set it is a scene, steps of [`SHIP_STEP`] bytes, each a message on air: the
/// samples between it and the one before; its strength; how far its carrier is off, in
/// steps of some 12 Hz; flags; and its 21 bytes. Flag 1 sends a check sequence with one
/// bit wrong, flag 2 leaves the training bits and the first flag out, so that a message
/// right after another uses its last flag, flag 4 sends the message with a byte more, flag
/// 8 without the stuffed 0s, and flag 16 puts one 1 between the check sequence and the
/// flag.
fn ship_input(data: &[u8]) -> ShipInput {
    let mut out = ShipInput { samples: [[0; 2]; SHIP_SAMPLES], count: 0, sent: 0, wanted: None };
    let (setup, rest) = data.split_first().map_or((0, &[][..]), |(first, rest)| (*first, rest));
    if setup & 4 == 0 {
        let scale = if setup & 8 != 0 { 256 } else { 1 };
        out.count = (rest.len() / 2).min(SHIP_SAMPLES);
        for (sample, raw) in out.samples.iter_mut().zip(rest.as_chunks::<2>().0) {
            *sample = raw.map(|b| b as i8 as i16 * scale);
        }
        return out;
    }
    let per_bit = SHIP_PER_BIT[(setup & 3) as usize];
    let spread = SHIP_NOISE[(setup >> 4 & 3) as usize];
    let (mut wanted, mut known) = ([None; 8], spread == 0);
    let (mut phase, mut level, mut end) = (0u16, false, 0usize);
    for step in rest.as_chunks::<SHIP_STEP>().0 {
        let [gap, strength, off, flags, message @ ..] = step;
        // the longest there is: training, two flags, a byte and a bit more, and a 0 after every five
        if out.sent == wanted.len() || end + *gap as usize + 280 * per_bit > SHIP_SAMPLES {
            break;
        }
        let mut at = end + *gap as usize;
        let mut put = |one: bool| {
            level ^= !one;
            for _ in 0..per_bit {
                let quarter = (16_384 / per_bit) as i32;
                phase = phase.wrapping_add((if level { quarter } else { -quarter } + *off as i8 as i32 * 80 / per_bit as i32) as u16);
                let of = |phase: u16| (TURN[(phase >> 10) as usize] * (*strength as i32 + 1)) as i16;
                out.samples[at] = [of(phase.wrapping_add(16_384)), of(phase)];
                at += 1;
            }
        };
        let flag = [false, true, true, true, true, true, true, false];
        if flags & 2 == 0 {
            (0..24).for_each(|k| put(k % 2 == 1));
            flag.into_iter().for_each(&mut put);
        }
        let mut ones = 0;
        let mut stuffed = |one: bool| {
            put(one);
            ones = if one { ones + 1 } else { 0 };
            if ones == 5 && flags & 8 == 0 {
                put(false);
                ones = 0;
            }
        };
        let mut check = 0xffff;
        for k in 0..if flags & 4 != 0 { 176 } else { 168 } {
            let one = message[k / 8 % 21] >> (k % 8) & 1 == 1;
            check = ship_division(check, one);
            stuffed(one);
        }
        let check = !check ^ (*flags & 1) as u16;
        (0..16).rev().for_each(|k| stuffed(check >> k & 1 == 1));
        if flags & 16 != 0 {
            put(true);
        }
        flag.into_iter().for_each(&mut put);
        known &= flags & 29 == 0 && (flags & 2 == 0 || *gap == 0 && out.sent > 0);
        wanted[out.sent] = ship_line(message);
        (end, out.sent) = (at, out.sent + 1);
    }
    // the last average a message is read from is over before the samples are
    out.count = (end + 2 * per_bit).min(SHIP_SAMPLES);
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut noise = || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) % (2 * spread as u64 + 1)) as i32 - spread
    };
    for s in out.samples[..out.count].iter_mut().filter(|_| spread > 0) {
        *s = s.map(|v| v.saturating_add(noise() as i16));
    }
    out.wanted = known.then_some(wanted);
    out
}

/// Runs an input through `ais-decoder`'s reader of samples, checks what must hold, and
/// says what came of it. See [`ship_samples()`].
pub fn ship_samples_run(data: &[u8]) -> ShipRun {
    use ais_decoder::signal::{Reader, Received, BIT_RATE};
    /// No more messages than this fit the samples: 200 bits of 4 samples each.
    const MOST: usize = SHIP_SAMPLES / 800 + 1;
    let input = ship_input(data);
    let samples = &input.samples[..input.count];
    let per_bit = SHIP_PER_BIT[(data.first().copied().unwrap_or(0) & 3) as usize];
    let read_in = |piece: usize| {
        let Some(mut reader) = Reader::new(BIT_RATE * per_bit as u32) else { unreachable!("a rate of the check's own was refused") };
        let (mut out, mut n) = ([None::<Received>; MOST], 0);
        let mut taken = |r: Received| {
            out[n] = Some(r);
            n += 1;
        };
        samples.chunks(piece).for_each(|part| reader.push(part, &mut taken));
        (out, n, reader.stats())
    };
    let whole = read_in(SHIP_SAMPLES);
    assert_eq!(whole, read_in(1), "a sample at a time, other messages");
    assert_eq!(whole, read_in(77), "in pieces, other messages");
    let (out, n, stats) = whole;
    assert_eq!((stats.samples, stats.messages), (input.count as u64, n as u64));

    // the check's own account: the bits of each place and offset by themselves, with
    // every sum made anew, and the message between two flags looked for in them
    let averaged = per_bit * 3 / 4;
    let sum = |end: usize, branch: usize| samples[(end + 1).saturating_sub(averaged)..=end].iter().map(|s| s[branch] as i64).sum::<i64>();
    let (mut tries, mut found) = (0u64, [None::<(usize, usize, Option<ais_decoder::Report>)>; 256]);
    for place in 0..per_bit {
        // 0, 20 and 40 degrees either way, times 256
        for (o, [cos, sin]) in [[256, 0], [241, 88], [241, -88], [196, 165], [196, -165]].into_iter().enumerate() {
            let mut bits = [false; SHIP_SAMPLES / 4];
            let (mut count, mut before) = (0, false);
            for end in (place..samples.len()).step_by(per_bit) {
                let now = [sum(end, 0), sum(end, 1)];
                let old = if end < per_bit { [0, 0] } else { [sum(end - per_bit, 0), sum(end - per_bit, 1)] };
                // the average now, turned back by the offset, is ahead of the old one
                let back = [now[0] * cos + now[1] * sin, now[1] * cos - now[0] * sin];
                let forward = back[1] * old[0] - back[0] * old[1] > 0;
                bits[count] = forward == before;
                (before, count) = (forward, count + 1);
            }
            let bits = &bits[..count];
            // where a flag's last bit is: a 0 after six 1s that no seventh came before
            let flag_ends = |k: usize| !bits[k] && k >= 6 && bits[k - 6..k].iter().all(|b| *b) && (k == 6 || !bits[k - 7]);
            let mut last: Option<usize> = None;
            for k in (0..count).filter(|k| flag_ends(*k)) {
                let from = last.replace(k).map(|last| last + 1);
                // the first 0 of this flag is at k - 7, and is not the last bit of the one before
                let Some(between) = from.and_then(|from| bits.get(from..k.checked_sub(7)?)) else { continue };
                let (mut data, mut check, mut ones, mut length, mut good) = ([0u8; 21], 0xffffu16, 0, 0usize, true);
                let mut stated = 0u16;
                for one in between {
                    good &= !(*one && ones == 6);
                    if !one && ones == 5 {
                        ones = 0;
                        continue;
                    }
                    ones = if *one { ones + 1 } else { 0 };
                    if length < 168 {
                        data[length / 8] |= (*one as u8) << (length % 8);
                        check = ship_division(check, *one);
                    } else {
                        stated = stated << 1 | *one as u16;
                    }
                    length += 1;
                }
                // five 1s and then the flag: its first 0 is one of the stuffed kind
                if !good || length != 184 || ones == 5 {
                    continue;
                }
                let report = if !check == stated { ship_line(&data) } else { None };
                let Some(free) = found.get_mut(tries as usize) else { unreachable!("more tries than there is room for") };
                *free = Some((place + k * per_bit, o, report));
                tries += 1;
            }
        }
    }
    assert_eq!(stats.tries, tries, "other stretches tried");
    let found = &mut found[..tries as usize];
    found.sort_unstable_by_key(|f| f.map(|(at, o, _)| (at, o)));
    let (mut messages, mut last) = (0, None);
    for (at, _, report) in found.iter().flatten() {
        let Some(report) = *report else { continue };
        if last.is_none_or(|last| at - last >= 2 * per_bit) {
            assert_eq!(out.get(messages).copied().flatten(), Some(Received { report, last_sample: *at as u64 }), "message {messages}");
            (messages, last) = (messages + 1, Some(*at));
        }
    }
    assert_eq!(n, messages, "more messages than the samples hold");

    if let Some(wanted) = input.wanted {
        assert!(n == input.sent && (0..n).all(|k| out[k].map(|r| r.report) == wanted[k]), "{} messages on air with nothing else, and {n} read", input.sent);
    }
    ShipRun { samples: input.count, sent: input.sent as u32, tries: stats.tries, messages: stats.messages }
}

/// Fuzz target `ship_samples`: samples of one ship channel through `ais-decoder`'s
/// `signal`, either any samples at all or messages put on air by the check
/// (`ship_input`), on a carrier whose turns are not rounded off.
///
/// What must hold:
///
/// - Nothing stops it, at either end of the range of a sample too.
/// - However the samples are cut into pieces, the same messages come out.
/// - The messages, where each ends, and the stretches tried are those of a second
///   account that makes every average anew and looks for the flags in the bits of each
///   place and offset by themselves.
/// - A report is the one a line of text with the same bits gives.
/// - **Messages on air with nothing else are all read, once each, in order**: at any
///   strength, with a carrier up to 1500 Hz off, one right after another, with or
///   without a flag of their own between them.
pub fn ship_samples(data: &[u8]) {
    ship_samples_run(data);
}

/// The sample rate of a [`channel_cut()`] run.
pub const CUT_RATE_HZ: u32 = 960_000;
/// The channel spacings, chosen by bits 0 and 1 of the first byte: averages of 1, 5, 24
/// and 64 samples.
pub const CUT_SPACING_HZ: [u32; 4] = [960_000, 192_000, 40_000, 15_000];
/// The most samples of a run.
pub const CUT_SAMPLES: usize = 2_000;

/// What a run of [`channel_cut()`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CutRun {
    /// Whether the set-up was one the crate takes.
    pub taken: bool,
    pub samples: u64,
    pub out: u64,
    pub held: u64,
    /// The largest value that came out, without its sign.
    pub most: u16,
}

/// Runs an input through `iq_spectrum::channel`, checks what must hold, and says what
/// came of it. See [`channel_cut()`].
///
/// The first byte: the spacing (bits 0 and 1); how many of the lowest output rates at
/// or above it to pass over (bits 2 and 3); and the gain (bits 4 to 7, so that some are
/// refused). The next two: the channel's middle in steps of 15 Hz, bit 0 of the first of
/// them set, or else in quarters of the sample rate, for which the check knows the sines
/// without a table. Then samples, a signed byte each for I and Q, times 256; -128 for
/// both with bit 1 of the second byte set gives a run of 40 of them.
pub fn channel_cut_run(data: &[u8]) -> CutRun {
    use iq_spectrum::channel::{Channel, Setup, MAX_GAIN_BITS};
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let spacing_hz = CUT_SPACING_HZ[(byte(0) & 3) as usize];
    let length = (CUT_RATE_HZ / spacing_hz) as usize;
    let output_hz = [960_000, 480_000, 192_000, 96_000, 48_000, 40_000, 20_000, 15_000].into_iter().rev().filter(|hz| *hz >= spacing_hz).nth((byte(0) >> 2 & 3) as usize).unwrap_or(CUT_RATE_HZ);
    let gain_bits = (byte(0) >> 4) as u32;
    let fine = byte(1) & 1 != 0;
    let quarters = (byte(1) >> 2) as i32 % 5 - 2;
    let offset_hz = if fine { i16::from_le_bytes([byte(1), byte(2)]) as i32 * 15 } else { quarters * (CUT_RATE_HZ / 4) as i32 };
    let mut samples = [[0i16; 2]; CUT_SAMPLES];
    let mut count = 0;
    for raw in data.get(3..).unwrap_or(&[]).as_chunks::<2>().0 {
        let times = if byte(1) & 2 != 0 && *raw == [0x80; 2] { 40 } else { 1 };
        for free in samples.iter_mut().skip(count).take(times) {
            *free = raw.map(|b| b as i8 as i16 * 256);
            count += 1;
        }
    }
    let samples = &samples[..count];
    let setup = Setup { sample_rate_hz: CUT_RATE_HZ, offset_hz, spacing_hz, output_hz, gain_bits };
    // one place too few for the average, and as many as it takes
    if length == 64 {
        assert!(Channel::<63>::new(setup).is_none(), "an average longer than there is room for");
    }
    if spacing_hz > 15_000 {
        assert!(Channel::<64>::new(Setup { output_hz: 15_000, ..setup }).is_none(), "an output rate below the spacing");
    }
    let read_in = |piece: usize| {
        let mut channel = Channel::<64>::new(setup)?;
        let (mut out, mut n) = ([[0i16; 2]; CUT_SAMPLES], 0);
        samples.chunks(piece).for_each(|part| {
            channel.push(part, |s| {
                out[n] = s;
                n += 1;
            })
        });
        Some((out, n, channel.stats()))
    };
    let whole = read_in(CUT_SAMPLES);
    let Some((out, n, stats)) = whole else {
        assert!(gain_bits > MAX_GAIN_BITS || offset_hz.unsigned_abs() > CUT_RATE_HZ / 2, "a set-up that works was refused");
        return CutRun::default();
    };
    assert!(gain_bits <= MAX_GAIN_BITS && offset_hz.unsigned_abs() <= CUT_RATE_HZ / 2, "a set-up that cannot work was taken");
    assert_eq!(whole, read_in(1), "a sample at a time, another channel");
    assert_eq!(whole, read_in(77), "in pieces, another channel");
    let every = (CUT_RATE_HZ / output_hz) as usize;
    assert_eq!((stats.samples_in, stats.samples_out, n), (count as u64, n as u64, count / every));
    let out = &out[..n];
    let most = out.iter().flatten().map(|v| v.unsigned_abs()).max().unwrap_or(0);

    // nothing comes out higher than it went in, but for the gain and a count or so
    let highest = samples.iter().map(|[i, q]| (*i as i64).pow(2) + (*q as i64).pow(2)).max().unwrap_or(0);
    for [i, q] in out {
        let height = (*i as i64).pow(2) + (*q as i64).pow(2);
        // the sines are good to a part in 32 768, and four averages round four times
        let bound = highest.isqrt() + 3;
        assert!(height <= (bound << gain_bits).pow(2) + (bound << gain_bits) * 4, "{height} from {highest}");
    }
    if !fine {
        // the check's own account: each average made anew over the one before, in parts
        // of a count, from samples turned by whole quarters
        let mut stage = [[0i64; 2]; CUT_SAMPLES];
        for (n, (to, [i, q])) in stage.iter_mut().zip(samples).enumerate() {
            let (i, q) = (*i as i64 * 256, *q as i64 * 256);
            *to = [[i, q], [q, -i], [-i, -q], [-q, i]][(n as i32 * quarters).rem_euclid(4) as usize];
        }
        for _ in 0..4 {
            let before = stage;
            for n in 0..count {
                let from = (n + 1).saturating_sub(length);
                for branch in 0..2 {
                    let sum: i64 = before[from..=n].iter().map(|s| s[branch]).sum();
                    // to the nearest part
                    stage[n][branch] = (2 * sum + length as i64).div_euclid(2 * length as i64);
                }
            }
        }
        let (mut held, mut must) = (0, 0);
        for (k, got) in out.iter().enumerate() {
            let from = stage[k * every + every - 1];
            held += got.iter().any(|v| [i16::MIN, i16::MAX].contains(v)) as u64;
            // past the edge by more than the rounding can be
            must += from.iter().any(|v| (*v << gain_bits).abs() > (32_768 << 8) + 256 + (4 << gain_bits)) as u64;
            for (got, want) in got.iter().zip(from) {
                let want = (want << gain_bits).clamp(-(32_768 << 8), 32_767 << 8);
                // each average may round the other way by a part, and so may the end
                assert!(((*got as i64) * 256 - want).abs() <= 128 + (4 << gain_bits), "sample {k}: {got} and {want}/256");
            }
        }
        assert!((must..=held).contains(&stats.held), "{} samples said to be held, of {must} past the edge and {held} at it", stats.held);
    }
    CutRun { taken: true, samples: stats.samples_in, out: stats.samples_out, held: stats.held, most }
}

/// Fuzz target `channel_cut`: samples of a band through `iq_spectrum::channel`, which
/// cuts one channel out of it.
///
/// What must hold:
///
/// - Nothing stops it, at either end of the range of a sample too. A set-up is refused
///   exactly when it cannot work.
/// - However the samples are cut into pieces, the same channel comes out, and one sample
///   comes out for as many as the two rates say.
/// - Nothing comes out higher than the highest sample that went in, but for the gain.
/// - With the channel's middle at a quarter of the sample rate, a half, or nought, every
///   sample is that of a second account that makes every average anew, to a count.
pub fn channel_cut(data: &[u8]) {
    channel_cut_run(data);
}

/// Bytes of a DroneID block before its check of 24 bits.
pub const DRONEID_FRAME: usize = 173;

/// What a run of [`droneid_levels()`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LevelsRun {
    /// Whether the levels were those of a frame the check coded.
    pub coded: bool,
    /// Levels taken away or turned over.
    pub hurt: u32,
    /// Rounds it took, or nought if no frame came out.
    pub rounds: u8,
}

/// The check of 24 bits as a division of the bits by the standard's polynomial.
fn droneid_check(bytes: &[u8]) -> u32 {
    let mut rest = 0u32;
    for bit in (0..8 * bytes.len() + 24).map(|n| bytes.get(n / 8).is_some_and(|b| b >> (7 - n % 8) & 1 == 1)) {
        rest = rest << 1 | bit as u32;
        if rest >> 24 & 1 == 1 {
            // x to the 24, 23, 18, 17, 14, 11, 10, 7, 6, 5, 4, 3, 1 and 0
            rest ^= [24, 23, 18, 17, 14, 11, 10, 7, 6, 5, 4, 3, 1, 0].iter().map(|p| 1u32 << p).sum::<u32>();
        }
    }
    rest
}

/// The check's own coder, from ETSI TS 136 212 and 136 211: a frame and its check to 7200
/// scrambled bits. The matrix the standard draws is kept, with its empty places as 2.
fn droneid_coded(frame: &[u8; DRONEID_FRAME]) -> [u8; 7_200] {
    const K: usize = 1_408;
    let check = droneid_check(frame).to_be_bytes();
    let bit = |n: usize| frame.get(n / 8).copied().unwrap_or_else(|| check[1 + n / 8 - DRONEID_FRAME]) >> (7 - n % 8) & 1;
    // the three streams with their closing bits
    let mut streams = [[0u8; K + 4]; 3];
    let mut end = [0u8; 12];
    for second in 0..2 {
        let mut d = [0u8; 3];
        #[allow(clippy::needless_range_loop)] // the place is the bit's number everywhere here
        for n in 0..K + 3 {
            let back = d[1] ^ d[2];
            let own = if n >= K { back } else if second == 1 { bit((43 * n + 88 * n * n) % K) } else { bit(n) };
            let fed = own ^ back;
            let added = fed ^ d[0] ^ d[2];
            if n < K {
                streams[1 + second][n] = added;
            } else {
                let at = 6 * second + 2 * (n - K);
                (end[at], end[at + 1]) = (own, added);
            }
            d = [fed, d[0], d[1]];
        }
    }
    (0..K).for_each(|n| streams[0][n] = bit(n));
    end.iter().enumerate().for_each(|(n, b)| streams[n % 3][K + n / 3] = *b);
    // 45 rows of 32 with the first 28 places empty, read by columns; the third stream
    // begins one place later
    let columns = [0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31];
    let place = |stream: usize, n: usize| {
        let at = (32 * (n % 45) + columns[n / 45] + (stream == 2) as usize) % 1_440;
        at.checked_sub(28).map_or(2, |at| streams[stream][at])
    };
    let mut ring = [2u8; 3 * 1_440];
    for n in 0..1_440 {
        ring[n] = place(0, n);
        ring[1_440 + 2 * n] = place(1, n);
        ring[1_441 + 2 * n] = place(2, n);
    }
    let mut out = [0u8; 7_200];
    let kept = (0..).map(|n| ring[(90 + n) % ring.len()]).filter(|b| *b != 2);
    out.iter_mut().zip(kept).for_each(|(to, b)| *to = b);
    // the sequence by its definition, 31 values of each part at a time
    let (mut x1, mut x2) = ([0u8; 1_600 + 7_200 + 31], [0u8; 1_600 + 7_200 + 31]);
    x1[0] = 1;
    (0..31).for_each(|n| x2[n] = (0x1234_5678u32 >> n & 1) as u8);
    for n in 0..1_600 + 7_200 {
        x1[n + 31] = x1[n + 3] ^ x1[n];
        x2[n + 31] = x2[n + 3] ^ x2[n + 2] ^ x2[n + 1] ^ x2[n];
    }
    out.iter_mut().enumerate().for_each(|(n, b)| *b ^= x1[n + 1_600] ^ x2[n + 1_600]);
    out
}

/// The frame an input holds: its bytes, again from the first when they run out.
fn droneid_frame(data: &[u8]) -> [u8; DRONEID_FRAME] {
    let mut frame = [0u8; DRONEID_FRAME];
    frame.iter_mut().zip(data.iter().cycle()).for_each(|(to, b)| *to = *b);
    frame
}

/// Runs an input through `dji-droneid-signal`'s `code`, checks what must hold, and says
/// what came of it. See [`droneid_levels()`].
///
/// With bit 0 of the first byte clear the rest are levels, again from the first when they
/// run out. With it set the check codes a frame: the second byte is the height of the
/// levels (1 to 127), the third how many are taken away (times 8) and the fourth how many
/// are turned over (times 6), at places drawn from the fifth, and the rest is the frame.
pub fn droneid_levels_run(data: &[u8]) -> LevelsRun {
    use dji_droneid_signal::code::{Decoder, BYTES, LEVELS};
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let coded = byte(0) & 1 == 1;
    let frame = droneid_frame(data.get(5..).unwrap_or(&[]));
    let mut levels = [0i8; LEVELS];
    let (gone, turned) = (byte(2) as u32 * 8, byte(3) as u32 * 6);
    if coded {
        let height = (byte(1) % 127 + 1) as i8;
        levels.iter_mut().zip(droneid_coded(&frame)).for_each(|(l, bit)| *l = if bit == 0 { height } else { -height });
        let mut state = byte(4) as u64;
        for n in 0..gone + turned {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let level = &mut levels[(state >> 33) as usize % LEVELS];
            *level = if n < gone { 0 } else { -*level };
        }
    } else {
        levels.iter_mut().zip(data.get(1..).unwrap_or(&[]).iter().cycle()).for_each(|(l, b)| *l = *b as i8);
    }
    let mut decoder = Decoder::new();
    let first = decoder.decode(&levels);
    if let Some(d) = &first {
        let sum = droneid_check(&d.bytes[..DRONEID_FRAME]).to_be_bytes();
        assert_eq!(d.bytes[DRONEID_FRAME..], sum[1..], "a frame whose check does not hold");
        assert!(d.bytes.iter().any(|b| *b != 0), "a frame of nothing");
        assert!((1..=dji_droneid_signal::code::ROUNDS).contains(&d.rounds) && d.bytes.len() == BYTES);
    }
    let hurt = if coded { gone + turned } else { 0 };
    if coded && frame.iter().all(|b| *b == 0) {
        assert!(hurt > 0 || first.is_none(), "a frame of nothing");
    } else if coded && turned <= DRONEID_TURNED {
        assert_eq!(first.map(|d| d.bytes.first_chunk() == Some(&frame)), Some(true), "{hurt} levels hurt and the frame lost");
        assert!(hurt > 0 || first.is_some_and(|d| d.rounds == 1));
    }
    // nothing of the last one plays a part in the next
    assert!(decoder.decode(&levels) == first, "the same levels, another frame");
    LevelsRun { coded, hurt, rounds: first.map_or(0, |d| d.rounds) }
}

/// Levels of 7200 that may be turned over, with up to 2040 more taken away, and the frame
/// still sure to come.
pub const DRONEID_TURNED: u32 = 1_002;

/// Fuzz target `droneid_levels`: levels through `dji-droneid-signal`'s `code`, either any at
/// all or those of a frame the check codes itself, some of them taken away or turned over.
///
/// What must hold:
///
/// - Nothing stops it, whatever the levels.
/// - A frame that comes out has the check of 24 bits a second account works out, and is
///   not all noughts.
/// - **A frame the check coded comes back**, at any height, in the first round if nothing
///   was done to it, and in some round with up to 2040 levels taken away and [`DRONEID_TURNED`] turned over.
/// - The same levels again give the same.
pub fn droneid_levels(data: &[u8]) {
    droneid_levels_run(data);
}

/// Samples of a [`droneid_samples()`] run.
pub const DRONEID_SAMPLES: usize = 12_000;
/// The spread of its noise, counts either way, by bits 2 and 3 of the first byte.
pub const DRONEID_NOISE: [i32; 4] = [0, 1_500, 5_000, 12_000];

/// What a run of [`droneid_samples()`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DroneIdRun {
    /// Whether a whole burst was put on air.
    pub sent: bool,
    pub places: u32,
    pub bursts: u32,
    pub frames: u32,
}

/// One symbol of a burst: its 600 carriers turned into 1024 samples by the transform run
/// on the mirror image, some 3100 counts high in the mean.
fn droneid_symbol(values: &[[i32; 2]; 600], turn: &iq_spectrum::Transform<1_024>) -> [[i32; 2]; 1_024] {
    let (mut re, mut im) = ([0i32; 1_024], [0i32; 1_024]);
    for (k, [x, y]) in values.iter().enumerate() {
        // 300 below the middle, the middle left out, 300 above
        let bin = if k < 300 { 724 + k } else { k - 299 };
        (re[bin], im[bin]) = (*x, -*y);
    }
    turn.run(&mut re, &mut im);
    core::array::from_fn(|n| [re[n] >> 6, -im[n] >> 6])
}

/// Runs an input through `dji-droneid-signal`'s `burst`, checks what must hold, and says
/// what came of it. See [`droneid_samples()`].
///
/// The first byte: bit 0 clear for samples alone, set for a burst; bit 1 for nine symbols
/// and not eight; bits 2 and 3 the noise. The second: how many times 8 samples pass before
/// it. The third: the tuning error in steps of 1.4 kHz, signed. The fourth: the seed of the
/// noise. The rest is the frame, or samples of a signed byte each for I and Q, times 256,
/// again from the first when they run out.
pub fn droneid_samples_run(data: &[u8]) -> DroneIdRun {
    use dji_droneid_signal::burst::{Reader, Received};
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let setup = byte(0);
    let (sent, nine) = (setup & 1 == 1, setup & 2 != 0);
    let spread = DRONEID_NOISE[(setup >> 2 & 3) as usize];
    let rest = data.get(4..).unwrap_or(&[]);
    let frame = droneid_frame(rest);
    let start = byte(1) as usize * 8;
    // parts of 1024 of a turn a 1024 samples: 96 make 1.4 kHz
    let off = byte(2) as i8 as i64;
    let mut samples = [[0i16; 2]; DRONEID_SAMPLES];
    let mut end = DRONEID_SAMPLES;
    if sent {
        let bits = droneid_coded(&frame);
        let Some(turn) = iq_spectrum::Transform::<1_024>::new() else { unreachable!("1024 is a length it has") };
        let (mut at, mut taken) = (start, 0);
        for symbol in (if nine { 1 } else { 2 })..=9usize {
            let mut values = [[0i32; 2]; 600];
            for (k, value) in values.iter_mut().enumerate() {
                let n = k + (k >= 300) as usize;
                let root = match symbol { 4 => 600, 6 => 147, _ => 0 };
                *value = if root > 0 {
                    // minus half a turn times root n (n + 1) / 601
                    let (c, s) = iq_spectrum::cos_sin_q30((root * (n * (n + 1) / 2)) % 601, 601);
                    [c >> 17, -s >> 17]
                } else {
                    let two = if symbol == 1 { [0, (k % 3 != 0) as u8] } else { [bits[taken], bits[taken + 1]] };
                    taken += if symbol == 1 { 0 } else { 2 };
                    two.map(|b| if b == 0 { 5_793 } else { -5_793 })
                };
            }
            let body = droneid_symbol(&values, &turn);
            let prefix = if symbol == 1 || symbol == 9 { 80 } else { 72 };
            for n in 0..prefix + 1_024 {
                let [i, q] = body[(1_024 - prefix + n) % 1_024].map(|v| v as i64);
                // turned on by the tuning error
                let (c, s) = iq_spectrum::cos_sin_q30((off * 96 * at as i64).rem_euclid(1 << 20) as usize, 1 << 20);
                let (c, s) = (c as i64, s as i64);
                samples[at] = [(i * c - q * s) >> 30, (i * s + q * c) >> 30].map(|v| v.clamp(-32_768, 32_767) as i16);
                at += 1;
            }
        }
        end = (at + 1_200).min(DRONEID_SAMPLES);
    } else {
        for (to, raw) in samples.iter_mut().zip(rest.as_chunks::<2>().0.iter().cycle()) {
            *to = raw.map(|b| b as i8 as i16 * 256);
        }
    }
    let samples = &mut samples[..end];
    let mut state = byte(3) as u64;
    for s in samples.iter_mut().filter(|_| spread > 0) {
        *s = s.map(|v| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            v.saturating_add((((state >> 33) % (2 * spread as u64 + 1)) as i32 - spread) as i16)
        });
    }
    let samples = &*samples;
    let read_in = |piece: usize| {
        let Some(mut reader) = Reader::new() else { unreachable!("the reader's own sizes were refused") };
        let (mut out, mut n) = ([None::<Received>; 4], 0);
        let mut taken = |r: Received| {
            out[n] = Some(r);
            n += 1;
        };
        samples.chunks(piece).for_each(|part| reader.push(part, &mut taken));
        reader.finish(&mut taken);
        (out, n, reader.stats())
    };
    let whole = read_in(DRONEID_SAMPLES);
    assert_eq!(whole, read_in(1), "a sample at a time, other frames");
    assert_eq!(whole, read_in(777), "in pieces, other frames");
    let (out, n, stats) = whole;
    assert_eq!((stats.samples, stats.frames), (end as u64, n as u32));
    assert!(stats.frames <= stats.bursts && stats.bursts <= stats.places);
    for r in out.iter().flatten() {
        let sum = droneid_check(&r.decoded.bytes[..DRONEID_FRAME]).to_be_bytes();
        assert_eq!(r.decoded.bytes[DRONEID_FRAME..], sum[1..], "a frame whose check does not hold");
        assert!(r.first_sample < end as u64);
    }
    if sent && spread <= DRONEID_NOISE[2] && frame.iter().any(|b| *b != 0) {
        assert_eq!(n, 1, "one burst on air, and {n} read");
        let Some(r) = out[0] else { unreachable!() };
        assert_eq!(r.decoded.bytes.first_chunk(), Some(&frame), "another frame");
        // the second symbol, after the first one's 1104 samples
        let second = start + if nine { 1_104 } else { 0 };
        assert!(r.first_sample.abs_diff(second as u64) <= 24, "{} for {second}", r.first_sample);
        // 15 kHz is a turn in 1024 samples, or 1024 parts of 2^20 a sample
        let hz = off * 96 * 15_000 / 1_024;
        let within = if spread < DRONEID_NOISE[2] { 400 } else { 2_000 };
        assert!((r.offset_hz as i64 - hz).abs() <= within, "{} Hz for {hz}", r.offset_hz);
    }
    DroneIdRun { sent, places: stats.places, bursts: stats.bursts, frames: stats.frames }
}

/// Fuzz target `droneid_samples`: samples at 15.36 million a second through
/// `dji-droneid-signal`'s `burst`, either any at all or a burst put on air by the check.
///
/// What must hold:
///
/// - Nothing stops it, at either end of the range of a sample too.
/// - However the samples are cut into pieces, the same frames come out.
/// - A frame that comes out has the check of 24 bits a second account works out.
/// - **One burst on air is read, once**: of eight symbols or nine, wherever it begins, up
///   to 178 kHz off, with noise up to 5000 counts either way beside a signal of 3100; and where it began and how
///   far off it was are said to 24 samples and 400 Hz,
///   or 2 kHz with the most of that noise.
pub fn droneid_samples(data: &[u8]) {
    droneid_samples_run(data);
}

/// The steps of one [`navigation_health()`] run, and the bytes of its serial line.
pub const NAVIGATION_STEPS: usize = 64;
pub const NAVIGATION_LINE: usize = 8_192;
/// The gains and the times a run chooses from. The usual range of the gain is 3000 to 5000.
pub const NAVIGATION_GAINS: [u16; 8] = [4_000, 2_999, 3_000, 5_000, 5_001, 0, 8_191, 8_192];
pub const NAVIGATION_HOLD_US: [u64; 4] = [5_000_000, 0, 1_000_000, 3_000_000];
pub const NAVIGATION_GAP_US: [u64; 4] = [1_000_000, 0, 999_999, 4_000_000];
pub const NAVIGATION_STEP_US: [u64; 8] = [1_000_000, 0, 1, 999_999, 1_000_001, 4_000_000, 4_000_001, 1 << 60];
pub const NAVIGATION_STRONGEST: [u8; 4] = [4, 1, 12, 32];

/// What one [`navigation_health()`] run came to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NavigationRun {
    pub frames: u32,
    /// Reports read, and frames of one of the three messages refused.
    pub reports: u32,
    pub refused: u32,
    /// Facts said of reception, the fix and the antenna.
    pub said: [u32; 3],
}

/// The serial line of one run: its bytes, and when each stretch of them came.
struct Line {
    bytes: [u8; NAVIGATION_LINE],
    len: usize,
    came: [(usize, u64); NAVIGATION_LINE],
    pieces: usize,
    now: u64,
    /// Which byte of the next frame is spoiled.
    spoil: Option<u8>,
}

impl Line {
    /// `false` when the line is full.
    fn put(&mut self, bytes: &[u8]) -> bool {
        let Some(room) = self.bytes.get_mut(self.len..self.len + bytes.len()) else { return false };
        room.copy_from_slice(bytes);
        self.len += bytes.len();
        self.came[self.pieces] = (self.len, self.now);
        self.pieces += 1;
        true
    }

    fn frame(&mut self, class: u8, id: u8, payload: &[u8]) -> bool {
        let mut f = [0u8; 600];
        let end = 6 + payload.len();
        f[..6].copy_from_slice(&[0xB5, 0x62, class, id, payload.len() as u8, (payload.len() >> 8) as u8]);
        f[6..end].copy_from_slice(payload);
        [f[end], f[end + 1]] = fletcher(&f[2..end]);
        if let Some(at) = self.spoil.take() {
            f[at as usize % (end + 2)] ^= 0x40;
        }
        self.put(&f[..end + 2])
    }

    fn hardware(&mut self, gain: u16, antenna: u8, flags: u8) -> bool {
        let mut p = [flags; 60];
        p[18..20].copy_from_slice(&gain.to_le_bytes());
        p[20] = antenna;
        self.frame(0x0A, 0x09, &p)
    }

    /// An F10's gain: up to three blocks, the first band's among them or not.
    fn bands(&mut self, gain: u16, how: u8, flags: u8) -> bool {
        let mut p = [flags; 4 + 3 * 24];
        let count = how >> 4 & 3;
        (p[0], p[1]) = ((how == 255) as u8, count);
        for (i, b) in p[4..].as_chunks_mut::<24>().0.iter_mut().enumerate() {
            b[0] = i as u8 ^ how >> 6;
            b[2] = how & 7;
            b[14..16].copy_from_slice(&gain.wrapping_add(i as u16 * 300).to_le_bytes());
        }
        self.frame(0x0A, 0x38, &p[..4 + 24 * count as usize])
    }

    fn satellites(&mut self, count: u8, carrier: u8, mix: u8) -> bool {
        let mut p = [mix; 8 + 40 * 12];
        (p[4], p[5]) = (1, count);
        for (i, s) in p[8..].as_chunks_mut::<12>().0.iter_mut().enumerate() {
            s[0] = [0, 2, 0, 6][i & 3 & mix as usize];
            s[2] = carrier.saturating_add((i % 4) as u8);
            s[8] = 0xF8 | if i % 5 == 4 { mix >> 5 } else { 5 };
        }
        self.frame(0x01, 0x35, &p[..8 + 12 * count as usize])
    }

    fn status(&mut self, kind: u8, flags: u8, more: u8) -> bool {
        let mut p = [more; 16];
        (p[4], p[5]) = (kind, flags);
        self.frame(0x01, 0x03, &p)
    }
}

/// Where a hardware message has its noise, its gain, its antenna and its flag, and by how
/// much the flag is moved up: an M8's by its layout, an F10's in the block of band 0.
fn hardware_places(kind: [u8; 2], p: &[u8]) -> Option<[usize; 5]> {
    match kind {
        [10, 9] if p.len() == 60 => Some([16, 18, 20, 22, 4]),
        [10, 56] if p.len() >= 4 && p[0] == 0 && p.len() - 4 == p[1] as usize * 24 => {
            let at = (4..p.len()).step_by(24).find(|at| p[*at] == 0)?;
            Some([at + 12, at + 14, at + 2, at + 1, 1])
        }
        _ => None,
    }
}

/// Each field that is handed on, read a second time.
fn fields_are_those_of(message: &navigation_health::ubx::Message<'_>, kind: [u8; 2], p: &[u8]) {
    use navigation_health::ubx::{Antenna, Flag, Message};
    let flag = |f: Flag| [Flag::Unknown, Flag::No, Flag::Yes, Flag::Strongly].iter().position(|x| *x == f);
    match message {
        Message::Hardware(h) => {
            let Some([noise, gain, antenna, flags, up]) = hardware_places(kind, p) else { panic!("a gain out of a message without one") };
            assert_eq!((h.gain, h.noise), (p[gain] as u16 + 256 * p[gain + 1] as u16, p[noise] as u16 + 256 * p[noise + 1] as u16));
            assert_eq!(flag(h.disturbed), Some(p[flags] as usize / up % 4));
            let says = [Antenna::Unknown, Antenna::Unknown, Antenna::Fine, Antenna::Short, Antenna::Open];
            assert_eq!(h.antenna, *says.get(p[antenna] as usize).unwrap_or(&Antenna::Unknown));
        }
        Message::Status(s) => assert_eq!((s.fix, flag(s.doubtful)), (p[5] % 2 == 1 && [2, 3, 4].contains(&p[4]), Some((p[7] / 8 % 4) as usize))),
        Message::Satellites(list) => {
            assert_eq!(list.count(), p[5] as usize);
            for (s, b) in list.iter().zip(p[8..].as_chunks::<12>().0) {
                assert_eq!((s.system, s.carrier, s.quality), (b[0], b[2], b[8] % 8));
            }
        }
    }
}

/// The checksum of a frame, worked out another way: the second sum counts each byte as
/// often as there are bytes from it to the end.
fn fletcher(bytes: &[u8]) -> [u8; 2] {
    let a = bytes.iter().map(|b| *b as u32).sum::<u32>();
    let b = bytes.iter().rev().zip(1u32..).map(|(b, n)| *b as u32 * n % 256).sum::<u32>();
    [a as u8, b as u8]
}

/// A second account of one thing that is followed: every report of it, looked at from the
/// beginning each time.
struct Reports {
    of: [(u8, u64); 512],
    n: usize,
    said: Option<u8>,
}

impl Reports {
    const NEW: Self = Reports { of: [(0, 0); 512], n: 0, said: None };

    fn report(&mut self, value: u8, at: u64, longer_than: u64, gap: u64) -> Option<u64> {
        self.of[self.n] = (value, at);
        self.n += 1;
        let mut since = at;
        for pair in self.of[..self.n].windows(2).rev() {
            if pair[0].0 != value || pair[1].1 - pair[0].1 > gap {
                break;
            }
            since = pair[0].1;
        }
        if value == NEVER || self.said == Some(value) || at - since <= longer_than {
            return None;
        }
        self.said = Some(value);
        Some(since)
    }
}

/// A report that breaks a stretch and is never said.
const NEVER: u8 = 255;

/// The serial line of a navigation module through `navigation-health`, beside a second
/// account worked out here from the whole line and the list of all reports.
///
/// Byte 0 is the set-up: bits 0 and 1 how long out of the usual
/// ([`NAVIGATION_HOLD_US`]), 2 and 3 how long as usual (the same), 4 and 5 the longest gap
/// ([`NAVIGATION_GAP_US`]), 6 and 7 how many satellites ([`NAVIGATION_STRONGEST`]).
///
/// Then steps of four bytes, up to [`NAVIGATION_STEPS`]. The low three bits of the first
/// say what: 0 a hardware message, an M8's or, with bit 3 of the third byte, an F10's, 1 a satellite list, 2 a status, 3 time goes on (or, with
/// bit 3 of the second byte, back), 4 three bytes of anything, 5 the beginning of a frame
/// with no more behind it, 6 the next frame is spoiled in one byte, 7 whole seconds of all
/// three messages, one more than the upper five bits say.
///
/// # Panics
///
/// Panics where a property in [`navigation_health()`] does not hold.
pub fn navigation_under(data: &[u8]) -> NavigationRun {
    use navigation_health::ubx::{read, Reader};
    use navigation_health::{Change, Fact, Health, Picture, Setup};

    let Some((&first, steps)) = data.split_first() else { return NavigationRun::default() };
    let two = |shift: u8| (first >> shift & 3) as usize;
    let setup = Setup {
        gain: (3_000, 5_000),
        carrier_cdb: (3_500, 4_500),
        strongest: NAVIGATION_STRONGEST[two(6)],
        hold_us: NAVIGATION_HOLD_US[two(0)],
        clear_us: NAVIGATION_HOLD_US[two(2)],
        max_gap_us: NAVIGATION_GAP_US[two(4)],
        pair_us: 1_000_000,
    };

    let mut line = Line { bytes: [0; NAVIGATION_LINE], len: 0, came: [(0, 0); NAVIGATION_LINE], pieces: 0, now: 0, spoil: None };
    for &[what, a, b, c] in steps.as_chunks::<4>().0.iter().take(NAVIGATION_STEPS) {
        let room = match what & 7 {
            0 if b & 8 != 0 => line.bands(NAVIGATION_GAINS[a as usize & 7], b, c),
            0 => line.hardware(NAVIGATION_GAINS[a as usize & 7], b & 7, c),
            1 => line.satellites(a % 41, b, c),
            2 => line.status(a & 7, b, c),
            3 => {
                let by = NAVIGATION_STEP_US[a as usize & 7];
                line.now = if a & 8 == 0 { line.now.saturating_add(by) } else { line.now.saturating_sub(by) };
                true
            }
            4 => line.put(&[a, b, c]),
            5 => line.put(&[0xB5, 0x62, a, b, c, a & 0x0F]),
            6 => {
                line.spoil = Some(a);
                true
            }
            _ => (0..=what >> 3).all(|_| {
                let room = line.hardware(NAVIGATION_GAINS[a as usize & 7], a >> 3 & 7, c) && line.satellites(12, b, c) && line.status(3 * (a >> 7), a >> 7, c);
                line.now = line.now.saturating_add(1_000_000);
                room
            }),
        };
        if !room {
            break;
        }
    }
    let (bytes, came) = (&line.bytes[..line.len], &line.came[..line.pieces]);

    // the frames, by the whole line: where each payload lies, and up to where the line had
    // to be known before it could be given
    let mut frames = [(0usize, 0usize, 0usize); NAVIGATION_LINE / 8];
    let (mut n, mut at, mut known, mut bad, mut skipped) = (0, 0, 0, 0u64, 0u64);
    while at < bytes.len() {
        let rest = &bytes[at..];
        if rest[0] != 0xB5 || rest.get(1).is_some_and(|b| *b != 0x62) {
            (at, skipped) = (at + 1, skipped + 1);
            continue;
        }
        if rest.len() < 6 {
            break;
        }
        let payload = rest[4] as usize + 256 * rest[5] as usize;
        if payload > 3_068 {
            (at, skipped) = (at + 1, skipped + 1);
            continue;
        }
        let end = payload + 8;
        if rest.len() < end {
            break;
        }
        known = known.max(at + end);
        if fletcher(&rest[2..end - 2]) == rest[end - 2..end] {
            frames[n] = (at + 6, payload, known);
            n += 1;
            at += end;
        } else {
            (at, skipped, bad) = (at + 1, skipped + 1, bad + 1);
        }
    }
    let frames = &frames[..n];

    // however the line is cut, those frames come
    for piece in [1, 61, NAVIGATION_LINE] {
        let (mut reader, mut k) = (Reader::new(), 0);
        for part in bytes.chunks(piece) {
            reader.push(part, |f| {
                let (from, len, _) = frames[k];
                assert_eq!((f.class, f.id, f.payload), (bytes[from - 4], bytes[from - 3], &bytes[from..from + len]), "another frame");
                k += 1;
            });
        }
        assert_eq!(k, n, "frames missing");
        let s = reader.stats();
        assert_eq!((s.frames, s.bad_checksum, s.skipped, reader.held()), (n as u64, bad, skipped, bytes.len() - at));
    }

    // what is said, as the bytes come
    let Some(mut health) = Health::new(setup) else { unreachable!("a set-up that fits was refused") };
    let mut run = NavigationRun { frames: n as u32, ..NavigationRun::default() };
    let mut told = [None::<Change>; 512];
    let mut told_n = 0;
    let (mut reader, mut from) = (Reader::new(), 0);
    for &(to, now) in came {
        reader.push(&bytes[from..to], |f| match read(&f) {
            Ok(Some(m)) => {
                run.reports += 1;
                fields_are_those_of(&m, [f.class, f.id], f.payload);
                if let Some(change) = health.on(&m, now) {
                    told[told_n] = Some(change);
                    told_n += 1;
                }
            }
            Ok(None) => {}
            Err(_) => run.refused += 1,
        });
        from = to;
    }

    // and by the second account
    let (mut reception, mut fix, mut antenna) = (Reports::NEW, Reports::NEW, Reports::NEW);
    let (mut last, mut gain_then, mut k) = (0u64, None::<(u16, u64)>, 0);
    let (mut reports, mut refused, mut back, mut alone) = (0, 0, 0, 0);
    for &(from, len, known) in frames {
        let p = &bytes[from..from + len];
        let Some(&(_, now)) = came.iter().find(|(to, _)| *to >= known) else { unreachable!() };
        let kind = [bytes[from - 4], bytes[from - 3]];
        let fits = match kind {
            [10, 9 | 56] => hardware_places(kind, p).is_some_and(|[_, gain, ..]| p[gain + 1] < 32),
            [1, 53] => len >= 8 && p[4] == 1 && (len - 8) == p[5] as usize * 12,
            [1, 3] => len == 16,
            _ => continue,
        };
        if !fits {
            refused += 1;
            continue;
        }
        reports += 1;
        if now < last {
            back += 1;
            continue;
        }
        last = now;
        let time = |good: bool| if good { setup.clear_us } else { setup.hold_us };
        let expected = match kind {
            [10, _] => {
                let Some([_, gain, antenna_at, ..]) = hardware_places(kind, p) else { unreachable!() };
                gain_then = Some((p[gain] as u16 + 256 * p[gain + 1] as u16, now));
                if !(2..=4).contains(&p[antenna_at]) {
                    continue;
                }
                let good = p[antenna_at] == 2;
                antenna.report(good as u8, now, time(good), setup.max_gap_us).map(|since| (Fact::Antenna(good), since))
            }
            [1, 3] => {
                let good = p[5] % 2 == 1 && [2, 3, 4].contains(&p[4]);
                let value = if !good && fix.said.is_none() { NEVER } else { good as u8 };
                fix.report(value, now, time(good), setup.max_gap_us).map(|since| (Fact::Fix(good), since))
            }
            _ => {
                let Some((gain, _)) = gain_then.filter(|(_, then)| now - then <= setup.pair_us) else {
                    alone += 1;
                    continue;
                };
                // the strongest, one after another
                let mut left = [0u16; 255];
                for (l, s) in left.iter_mut().zip(p[8..].as_chunks::<12>().0) {
                    *l = if (s[0] == 0 || s[0] == 2) && s[8] % 8 > 3 { s[2] as u16 + 1 } else { 0 };
                }
                left.sort_unstable_by(|a, b| b.cmp(a));
                let of = &left[..setup.strongest as usize];
                let carrier = of.iter().all(|c| *c > 0).then(|| (of.iter().map(|c| (*c as u32 - 1) * 100).sum::<u32>() / of.len() as u32) as u16);
                let (low, high) = (carrier.unwrap_or(0) < 3_500, carrier.unwrap_or(0) > 4_500);
                let picture = if gain < 3_000 && low {
                    Picture::BothFell
                } else if gain < 3_000 && high {
                    Picture::GainFellCarrierRose
                } else if !(3_000..=5_000).contains(&gain) || low || high {
                    Picture::Other
                } else {
                    Picture::Usual
                };
                reception.report(picture as u8, now, time(picture == Picture::Usual), setup.max_gap_us).map(|since| (Fact::Reception { picture, gain, carrier_cdb: carrier }, since))
            }
        };
        if let Some((fact, since_us)) = expected {
            assert_eq!(told[k], Some(Change { fact, since_us, at_us: now }), "something else was said");
            let which = match fact {
                Fact::Reception { .. } => 0,
                Fact::Fix(_) => 1,
                Fact::Antenna(_) => 2,
            };
            run.said[which] += 1;
            k += 1;
        }
    }
    assert_eq!(told_n, k, "more was said");
    assert_eq!((run.reports, run.refused), (reports, refused));
    let s = health.stats();
    assert_eq!((s.reports, s.out_of_order, s.unpaired, s.changes), (reports as u64, back, alone, k as u64));
    let (r, f, a) = health.said();
    assert_eq!((r.map(|p| p as u8), f.map(u8::from), a.map(u8::from)), (reception.said, fix.said, antenna.said));
    run
}

/// Fuzz target `navigation_health`: the serial line of a navigation module, with text,
/// broken frames and clocks that go back, through `navigation-health`.
///
/// What must hold:
///
/// - Nothing stops it.
/// - **However the line is cut, the same frames come out**, and they are those a second
///   account finds in the whole line; every other byte is counted.
/// - A report is refused exactly when its length, its version or its gain does not fit.
/// - Every field handed on is the one a second reading of the payload gives.
/// - **What is said, when, and since when** is what a second account says that looks at the
///   list of all reports anew each time.
pub fn navigation_health(data: &[u8]) {
    navigation_under(data);
}
