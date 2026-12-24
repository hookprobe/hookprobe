// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # rid-ingest
//!
//! The Layer-1 front end: from what a Bluetooth controller and a Wi-Fi chip report
//! while scanning, to Remote ID evidence. Receive-only; it sends nothing and builds no
//! command.
//!
//! ```text
//! HCI LE Meta event ──► hci::le_reports ──► hci::ExtAssembler ─┐
//!                                                              ├─► remoteid-decoder ─► track::Reassembler ─► RfEvidence
//! escan result event ─► escan::bss_from_escan_result ─► IEs ──┘
//! ```
//!
//! The byte layouts are the ones heqk's own CYW43455 drivers already read on CM5
//! (`arch-aarch64` `bt.rs` and `cyw43.rs`), checked against the Linux headers they were
//! written from. **This crate is not called by the kernel.** Today `bt.rs` walks the
//! advertising reports and drops their data, and `cyw43.rs` reads each BSS's fixed
//! fields and not its elements; handing those bytes to [`Ingest`] is a kernel change
//! that has not been made.
//!
//! Limits:
//! - Only inputs built from the layouts have been parsed — no capture from a real
//!   controller, chip or aircraft.
//! - Extended advertising reports are parsed and a fragmented one is joined
//!   ([`hci::ExtAssembler`]), but `bt.rs` enables legacy scanning only, so Bluetooth 5
//!   long-range Remote ID would not reach this code on CM5 today.
//! - The pages of a multi-page Authentication message are joined per transmitter and
//!   **never verified**; see [`track`].
//! - Wi-Fi NAN Remote ID is carried in action frames, which a scan result does not
//!   deliver; only the beacon transport is reachable this way.
//!
//! `no_std`, no heap, no floating point.

pub mod escan;
pub mod hci;
pub mod track;

pub use escan::Bss;
pub use hci::{AdvReport, ExtAssembler, ExtStats};
pub use track::{Reassembler, Track, TransmitterKey, Transport};

use remoteid_decoder::Framed;
use rf_evidence::Provenance;

/// The Remote ID payload of one advertising report, if it carries one. A fragment of an
/// extended advertisement yields nothing here; [`Ingest`] joins fragments first.
pub fn remote_id_from_adv<'a>(report: &AdvReport<'a>) -> Option<Framed<'a>> {
    if !report.is_complete() {
        return None;
    }
    remoteid_decoder::from_bt_service_data(report.data)
}

/// The Remote ID payload of one scanned BSS, if its elements carry one.
pub fn remote_id_from_bss<'a>(bss: &Bss<'a>) -> Option<Framed<'a>> {
    remoteid_decoder::from_wifi_beacon_ies(bss.ies)
}

/// One sensor's Layer-1 front end: feed it scan events, get merged tracks.
///
/// `N` is the number of transmitters followed at once.
#[derive(Debug, Clone)]
pub struct Ingest<const N: usize> {
    sensor_id: u32,
    time_uncertainty_us: u32,
    table: Reassembler<N>,
    ext: ExtAssembler,
}

impl<const N: usize> Ingest<N> {
    /// `sensor_id` and `time_uncertainty_us` (how far off this sensor's receive times
    /// may be) go into every record's provenance; `ttl_us` is how long a transmitter is
    /// remembered after its last frame.
    pub const fn new(sensor_id: u32, time_uncertainty_us: u32, ttl_us: u64) -> Self {
        Ingest { sensor_id, time_uncertainty_us, table: Reassembler::new(ttl_us), ext: ExtAssembler::new(hci::EXT_FRAGMENT_TIMEOUT_US, hci::EXT_CHAIN_TIMEOUT_US) }
    }

    fn provenance(&self, rx_time_us: u64) -> Provenance {
        Provenance { sensor_id: self.sensor_id, rx_time_us, time_uncertainty_us: self.time_uncertainty_us }
    }

    /// Transmitters currently followed.
    pub fn tracked(&self) -> usize {
        self.table.len()
    }

    /// Forget transmitters not heard for longer than the time to live.
    pub fn expire(&mut self, now_us: u64) {
        self.table.expire(now_us);
    }

    /// The Authentication pages collected for one transmitter (see
    /// [`Reassembler::auth`]). Unverified.
    pub fn auth(&self, key: &TransmitterKey) -> Option<&remoteid_decoder::AuthAssembler> {
        self.table.auth(key)
    }

    /// What the joining of fragmented extended reports has done so far.
    pub fn ext_stats(&self) -> ExtStats {
        self.ext.stats()
    }

    /// Feed one HCI event (starting at the event code, as in [`hci::le_reports`]), in
    /// the order the controller sent it: a fragmented extended report is joined across
    /// events. `sink` is called once per Remote ID frame with that transmitter's merged
    /// track.
    /// Returns the number of Remote ID frames found; any other event returns 0.
    pub fn on_hci_event(&mut self, event: &[u8], rx_time_us: u64, mut sink: impl FnMut(&Track)) -> usize {
        let provenance = self.provenance(rx_time_us);
        let mut found = 0;
        for report in hci::le_reports(event) {
            let Some(data) = self.ext.push(&report, rx_time_us) else { continue };
            let Some(framed) = remoteid_decoder::from_bt_service_data(data) else { continue };
            let key = TransmitterKey { transport: Transport::Bluetooth, addr: report.addr };
            if let Some(track) = self.table.ingest(key, framed.payload, provenance) {
                found += 1;
                sink(&track);
            }
        }
        found
    }

    /// Feed one Wi-Fi scan result (a `brcmf_escan_result_le`, as in
    /// [`escan::bss_from_escan_result`]). `sink` is called if its BSS carried Remote ID.
    /// Returns 1 if it did, otherwise 0.
    pub fn on_escan_result(&mut self, escan_result: &[u8], rx_time_us: u64, mut sink: impl FnMut(&Track)) -> usize {
        let provenance = self.provenance(rx_time_us);
        let Some(bss) = escan::bss_from_escan_result(escan_result) else { return 0 };
        let Some(framed) = remote_id_from_bss(&bss) else { return 0 };
        let key = TransmitterKey { transport: Transport::WifiBeacon, addr: bss.bssid };
        match self.table.ingest(key, framed.payload, provenance) {
            Some(track) => {
                sink(&track);
                1
            }
            None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rf_evidence::{GeoE7, Source, Stage};

    // ---- Remote ID message builders (layouts as in remoteid-decoder) ----

    fn header(t: u8) -> u8 {
        (t << 4) | 2
    }

    fn basic_id(serial: &[u8]) -> [u8; 25] {
        let mut m = [0u8; 25];
        m[0] = header(0);
        m[1] = (1 << 4) | 2;
        m[2..2 + serial.len()].copy_from_slice(serial);
        m
    }

    fn location(lat_e7: i32, lon_e7: i32) -> [u8; 25] {
        let mut m = [0u8; 25];
        m[0] = header(1);
        m[5..9].copy_from_slice(&lat_e7.to_le_bytes());
        m[9..13].copy_from_slice(&lon_e7.to_le_bytes());
        m
    }

    fn self_id() -> [u8; 25] {
        let mut m = [0u8; 25];
        m[0] = header(3);
        m
    }

    fn pack(msgs: &[[u8; 25]]) -> Vec<u8> {
        let mut p = vec![header(0xF), 25, msgs.len() as u8];
        for m in msgs {
            p.extend_from_slice(m);
        }
        p
    }

    // ---- transport builders ----

    /// Service-data AD structure carrying one Remote ID payload.
    fn odid_ad(counter: u8, payload: &[u8]) -> Vec<u8> {
        let mut ad = vec![(4 + payload.len()) as u8 + 1, 0x16, 0xFA, 0xFF, 0x0D, counter];
        ad.extend_from_slice(payload);
        ad
    }

    fn legacy_report(addr: [u8; 6], rssi: i8, data: &[u8]) -> Vec<u8> {
        let mut r = vec![0x03, 0x01]; // ADV_NONCONN_IND, random address
        r.extend_from_slice(&addr);
        r.push(data.len() as u8);
        r.extend_from_slice(data);
        r.push(rssi as u8);
        r
    }

    fn ext_report(event_type: u16, addr: [u8; 6], rssi: i8, data: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&event_type.to_le_bytes());
        r.push(0x01);
        r.extend_from_slice(&addr);
        r.extend_from_slice(&[0x03, 0x03, 0x00, 0x7F]); // primary phy, secondary phy, sid, tx power
        r.push(rssi as u8);
        r.extend_from_slice(&[0, 0]); // interval
        r.push(0);
        r.extend_from_slice(&[0; 6]); // direct address
        r.push(data.len() as u8);
        r.extend_from_slice(data);
        assert_eq!(r.len(), 24 + data.len());
        r
    }

    fn le_meta(subevent: u8, reports: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![subevent, reports.len() as u8];
        for r in reports {
            body.extend_from_slice(r);
        }
        let mut ev = vec![hci::EV_LE_META, body.len() as u8];
        ev.extend_from_slice(&body);
        ev
    }

    /// A `brcmf_bss_info_le` (128-byte fixed part) followed by its elements.
    fn bss_info(version: u32, bssid: [u8; 6], chanspec: u16, rssi: i16, ies: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[0..4].copy_from_slice(&version.to_le_bytes());
        b[4..8].copy_from_slice(&((128 + ies.len()) as u32).to_le_bytes());
        b[8..14].copy_from_slice(&bssid);
        b[72..74].copy_from_slice(&chanspec.to_le_bytes());
        b[78..80].copy_from_slice(&rssi.to_le_bytes());
        b[116..118].copy_from_slice(&128u16.to_le_bytes());
        b[120..124].copy_from_slice(&(ies.len() as u32).to_le_bytes());
        b.extend_from_slice(ies);
        b
    }

    fn escan_result(bss_count: u16, bss: &[u8]) -> Vec<u8> {
        let mut e = vec![0u8; 12];
        e[0..4].copy_from_slice(&((12 + bss.len()) as u32).to_le_bytes());
        e[4..8].copy_from_slice(&109u32.to_le_bytes());
        e[10..12].copy_from_slice(&bss_count.to_le_bytes());
        e.extend_from_slice(bss);
        e
    }

    /// SSID element, then the Remote ID vendor element carrying `pack`.
    fn beacon_ies(counter: u8, pack: &[u8]) -> Vec<u8> {
        let mut ies = vec![0x00, 0x04, b'T', b'E', b'S', b'T'];
        ies.extend_from_slice(&[0xDD, (5 + pack.len()) as u8, 0xFA, 0x0B, 0xBC, 0x0D, counter]);
        ies.extend_from_slice(pack);
        ies
    }

    const A: [u8; 6] = [1, 2, 3, 4, 5, 6];
    const B: [u8; 6] = [9, 9, 9, 9, 9, 9];

    // ---- hci ----

    #[test]
    fn legacy_reports_are_walked_with_data_and_rssi() {
        let ad = odid_ad(7, &basic_id(b"SN1"));
        assert_eq!(ad.len(), 31, "one message fills a legacy advertisement exactly");
        let ev = le_meta(hci::SUBEV_ADV_REPORT, &[legacy_report(A, -60, &ad), legacy_report(B, -90, &[2, 0x01, 0x06])]);
        let reports: Vec<_> = hci::le_reports(&ev).collect();
        assert_eq!(reports.len(), 2);
        assert_eq!((reports[0].addr, reports[0].rssi_dbm, reports[0].addr_type), (A, -60, 1));
        assert_eq!(reports[0].data, &ad[..]);
        assert!(!reports[0].extended && reports[0].is_complete());
        assert_eq!((reports[1].addr, reports[1].rssi_dbm), (B, -90));
        assert_eq!(remote_id_from_adv(&reports[0]).unwrap().counter, 7);
        assert!(remote_id_from_adv(&reports[1]).is_none());
    }

    #[test]
    fn extended_reports_are_walked_and_fragments_are_refused() {
        let p = pack(&[basic_id(b"SN2"), location(450_000_000, 250_000_000)]);
        let ad = odid_ad(1, &p);
        let ev = le_meta(hci::SUBEV_EXT_ADV_REPORT, &[ext_report(0x0000, A, -70, &ad), ext_report(0x0020, B, -71, &ad)]);
        let reports: Vec<_> = hci::le_reports(&ev).collect();
        assert_eq!(reports.len(), 2);
        assert_eq!((reports[0].addr, reports[0].rssi_dbm, reports[0].event_type), (A, -70, 0));
        assert!(reports[0].extended && reports[0].is_complete());
        assert_eq!(reports[0].data, &ad[..]);
        assert!(remote_id_from_adv(&reports[0]).is_some());
        assert!(!reports[1].is_complete());
        assert!(remote_id_from_adv(&reports[1]).is_none(), "a fragment is not decoded");
    }

    #[test]
    fn other_events_and_truncated_reports_yield_nothing_past_the_break() {
        assert_eq!(hci::le_reports(&[0x0E, 4, 1, 0x0C, 0x20, 0]).count(), 0); // Command Complete
        assert_eq!(hci::le_reports(&le_meta(0x01, &[])).count(), 0); // LE Connection Complete
        assert_eq!(hci::le_reports(&[0x3E]).count(), 0);

        // the count says two reports, the bytes hold one and a half
        let good = legacy_report(A, -50, &[2, 0x01, 0x06]);
        let mut ev = le_meta(hci::SUBEV_ADV_REPORT, &[good.clone(), good.clone()]);
        let cut = ev.len() - 4;
        ev.truncate(cut);
        ev[1] = (cut - 2) as u8;
        assert_eq!(hci::le_reports(&ev).count(), 1);
    }

    #[test]
    fn the_walk_is_bounded_by_the_event_length_not_the_buffer() {
        // a reused buffer: one real report, then stale bytes of an older, longer event
        let real = legacy_report(A, -50, &[2, 0x01, 0x06]);
        let stale = legacy_report(B, -40, &odid_ad(1, &basic_id(b"OLD")));
        let mut ev = le_meta(hci::SUBEV_ADV_REPORT, std::slice::from_ref(&real));
        ev[3] = 2; // a count that lies
        ev.extend_from_slice(&stale);
        let reports: Vec<_> = hci::le_reports(&ev).collect();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].addr, A);
    }

    // ---- escan ----

    #[test]
    fn escan_result_gives_bss_fields_and_elements() {
        let ies = beacon_ies(3, &pack(&[basic_id(b"WIFI1"), location(471_000_000, 287_000_000)]));
        let er = escan_result(1, &bss_info(109, A, 0x1006, -67, &ies));
        let bss = escan::bss_from_escan_result(&er).unwrap();
        assert_eq!((bss.bssid, bss.chanspec, bss.rssi_dbm), (A, 0x1006, -67));
        assert_eq!(bss.ies, &ies[..]);
        assert_eq!(remote_id_from_bss(&bss).unwrap().counter, 3);
    }

    #[test]
    fn escan_result_refuses_what_it_cannot_trust() {
        let ies = beacon_ies(0, &pack(&[basic_id(b"X")]));
        let good = bss_info(109, A, 1, -50, &ies);
        assert!(escan::bss_from_escan_result(&escan_result(1, &good)).is_some());

        assert!(escan::bss_from_escan_result(&escan_result(0, &good)).is_none(), "no BSS announced");
        assert!(escan::bss_from_escan_result(&escan_result(1, &bss_info(108, A, 1, -50, &ies))).is_none());
        assert!(escan::bss_from_escan_result(&escan_result(1, &bss_info(113, A, 1, -50, &ies))).is_none());
        assert!(escan::bss_from_escan_result(&[0u8; 11]).is_none());

        // the record claims more bytes than were received
        let mut short = escan_result(1, &good);
        short.truncate(short.len() - 1);
        assert!(escan::bss_from_escan_result(&short).is_none());

        // elements that start inside the fixed fields, or run past the record
        let mut bad = good.clone();
        bad[116..118].copy_from_slice(&100u16.to_le_bytes());
        assert!(escan::bss_from_bss_info(&bad).is_none());
        let mut bad = good.clone();
        bad[120..124].copy_from_slice(&(ies.len() as u32 + 1).to_le_bytes());
        assert!(escan::bss_from_bss_info(&bad).is_none());
        let mut bad = good.clone();
        bad[120..124].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(escan::bss_from_bss_info(&bad).is_none());
    }

    // ---- reassembly ----

    fn bt(addr: [u8; 6]) -> TransmitterKey {
        TransmitterKey { transport: Transport::Bluetooth, addr }
    }

    fn at(t: u64) -> Provenance {
        Provenance { sensor_id: 7, rx_time_us: t, time_uncertainty_us: 1_000 }
    }

    #[test]
    fn single_message_frames_from_one_transmitter_are_joined() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        let first = table.ingest(bt(A), &basic_id(b"SN9"), at(1_000)).unwrap();
        assert_eq!(first.evidence.aircraft_id.unwrap().as_bytes(), b"SN9");
        assert!(first.evidence.drone_position.is_none());

        let second = table.ingest(bt(A), &location(470_000_000, 280_000_000), at(2_000)).unwrap();
        assert_eq!(second.evidence.aircraft_id.unwrap().as_bytes(), b"SN9");
        assert_eq!(second.evidence.drone_position, Some(GeoE7 { lat_e7: 470_000_000, lon_e7: 280_000_000 }));
        assert_eq!((second.first_seen_us, second.frames), (1_000, 2));
        assert_eq!(second.evidence.provenance, at(2_000));
        assert_eq!((second.evidence.source, second.evidence.stage), (Source::RemoteId, Stage::Observation));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn the_latest_position_replaces_the_older_one_and_a_lost_fix_keeps_it() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        table.ingest(bt(A), &location(470_000_000, 280_000_000), at(1)).unwrap();
        let moved = table.ingest(bt(A), &location(470_000_500, 280_000_500), at(2)).unwrap();
        assert_eq!(moved.evidence.drone_position, Some(GeoE7 { lat_e7: 470_000_500, lon_e7: 280_000_500 }));
        // a Location message with no fix (0, 0) carries nothing usable
        assert!(table.ingest(bt(A), &location(0, 0), at(3)).is_none());
        let again = table.ingest(bt(A), &basic_id(b"SN"), at(4)).unwrap();
        assert_eq!(again.evidence.drone_position, moved.evidence.drone_position);
    }

    #[test]
    fn transmitters_and_transports_are_kept_apart() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        table.ingest(bt(A), &basic_id(b"ONE"), at(1)).unwrap();
        let other = table.ingest(bt(B), &location(10, 20), at(2)).unwrap();
        assert!(other.evidence.aircraft_id.is_none());
        let wifi = TransmitterKey { transport: Transport::WifiBeacon, addr: A };
        let same_addr = table.ingest(wifi, &location(30, 40), at(3)).unwrap();
        assert!(same_addr.evidence.aircraft_id.is_none(), "same address on another transport is another entry");
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn unusable_payloads_create_no_entry() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        assert!(table.ingest(bt(A), &self_id(), at(1)).is_none());
        assert!(table.ingest(bt(A), &[0x60; 25], at(2)).is_none());
        assert!(table.is_empty());
    }

    #[test]
    fn entries_expire_and_the_oldest_is_replaced_when_full() {
        let mut table: Reassembler<2> = Reassembler::new(1_000);
        table.ingest(bt(A), &basic_id(b"A"), at(100)).unwrap();
        // heard again after the time to live: a fresh entry, the old identifier is gone
        let fresh = table.ingest(bt(A), &location(1, 2), at(5_000)).unwrap();
        assert!(fresh.evidence.aircraft_id.is_none());
        assert_eq!((fresh.first_seen_us, fresh.frames), (5_000, 1));

        table.ingest(bt(B), &basic_id(b"B"), at(5_100)).unwrap();
        assert_eq!(table.len(), 2);
        // a third transmitter replaces the one heard longest ago (A)
        let c = [3; 6];
        table.ingest(bt(c), &basic_id(b"C"), at(5_200)).unwrap();
        assert_eq!(table.len(), 2);
        let b_again = table.ingest(bt(B), &location(5, 6), at(5_300)).unwrap();
        assert_eq!(b_again.evidence.aircraft_id.unwrap().as_bytes(), b"B");
        let a_again = table.ingest(bt(A), &basic_id(b"A2"), at(5_400)).unwrap();
        assert_eq!(a_again.frames, 1, "A was evicted, so this is a new entry");
    }

    // ---- end to end ----

    #[test]
    fn bluetooth_events_become_one_merged_track() {
        let mut ingest: Ingest<8> = Ingest::new(42, 1_000, 10_000_000);
        let mut seen = Vec::new();

        let ev1 = le_meta(hci::SUBEV_ADV_REPORT, &[legacy_report(A, -60, &odid_ad(1, &basic_id(b"1581F5FA")))]);
        assert_eq!(ingest.on_hci_event(&ev1, 1_000, |t| seen.push(*t)), 1);
        let ev2 = le_meta(
            hci::SUBEV_ADV_REPORT,
            &[legacy_report(B, -80, &[2, 0x01, 0x06]), legacy_report(A, -61, &odid_ad(9, &location(471_234_567, 287_654_321)))],
        );
        assert_eq!(ingest.on_hci_event(&ev2, 2_000, |t| seen.push(*t)), 1);

        assert_eq!(seen.len(), 2);
        let last = seen[1].evidence;
        assert_eq!(last.aircraft_id.unwrap().as_bytes(), b"1581F5FA");
        assert_eq!(last.drone_position, Some(GeoE7 { lat_e7: 471_234_567, lon_e7: 287_654_321 }));
        assert_eq!(last.provenance, Provenance { sensor_id: 42, rx_time_us: 2_000, time_uncertainty_us: 1_000 });
        assert!(!last.integrity_verified && !last.raises_threat_alert_alone() && !last.establishes_identity());
        assert_eq!(ingest.tracked(), 1);

        assert_eq!(ingest.on_hci_event(&[0x0E, 4, 1, 0x0C, 0x20, 0], 3_000, |_| panic!("not a report")), 0);
        ingest.expire(1_000_000_000);
        assert_eq!(ingest.tracked(), 0);
    }

    #[test]
    fn a_wifi_scan_result_becomes_a_track() {
        let mut ingest: Ingest<8> = Ingest::new(42, 1_000, 10_000_000);
        let ies = beacon_ies(5, &pack(&[basic_id(b"WIFI-SN"), location(445_000_000, 261_000_000)]));
        let er = escan_result(1, &bss_info(109, B, 0x1006, -72, &ies));
        let mut got = None;
        assert_eq!(ingest.on_escan_result(&er, 9_000, |t| got = Some(*t)), 1);
        let ev = got.unwrap().evidence;
        assert_eq!(ev.aircraft_id.unwrap().as_bytes(), b"WIFI-SN");
        assert_eq!(ev.drone_position, Some(GeoE7 { lat_e7: 445_000_000, lon_e7: 261_000_000 }));

        // an ordinary access point: no Remote ID element
        let plain = escan_result(1, &bss_info(109, A, 0x1001, -40, &[0x00, 0x04, b'H', b'O', b'M', b'E']));
        assert_eq!(ingest.on_escan_result(&plain, 9_100, |_| panic!("no Remote ID here")), 0);
        assert_eq!(ingest.tracked(), 1);
    }

    // ---- multi-page authentication ----

    /// The pages of one authentication set: type 1, `sig` as its data.
    fn auth_pages(timestamp: u32, sig: &[u8]) -> Vec<[u8; 25]> {
        let last = if sig.len() <= 17 { 0 } else { (sig.len() - 17).div_ceil(23) };
        let mut area = vec![0u8; 17 + last * 23];
        area[..sig.len()].copy_from_slice(sig);
        (0..=last)
            .map(|p| {
                let mut m = [0u8; 25];
                m[0] = header(2);
                m[1] = (1 << 4) | p as u8;
                if p == 0 {
                    m[2] = last as u8;
                    m[3] = sig.len() as u8;
                    m[4..8].copy_from_slice(&timestamp.to_le_bytes());
                    m[8..25].copy_from_slice(&area[..17]);
                } else {
                    m[2..25].copy_from_slice(&area[17 + (p - 1) * 23..17 + p * 23]);
                }
                m
            })
            .collect()
    }

    fn sig(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 250) as u8 + 1).collect()
    }

    #[test]
    fn authentication_pages_sent_one_per_advertisement_are_joined_and_not_verified() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        let pages = auth_pages(123_456, &sig(60));
        assert_eq!(pages.len(), 3);

        let first = table.ingest(bt(A), &basic_id(b"SN-AUTH"), at(1_000)).unwrap();
        assert!(first.auth.is_none());
        let t = table.ingest(bt(A), &pages[1], at(2_000)).unwrap();
        let st = t.auth.unwrap();
        assert_eq!((st.auth_type, st.pages_received, st.last_page_index, st.complete), (1, 1, None, false));
        assert_eq!(t.frames, 2);
        assert_eq!(t.evidence.provenance.rx_time_us, 1_000, "a page writes nothing into the evidence");
        table.ingest(bt(A), &pages[0], at(3_000)).unwrap();
        assert!(table.auth(&bt(A)).unwrap().data().is_none());
        let t = table.ingest(bt(A), &pages[2], at(4_000)).unwrap();
        let st = t.auth.unwrap();
        assert_eq!((st.pages_received, st.last_page_index, st.length, st.timestamp, st.complete), (3, Some(2), Some(60), Some(123_456), true));
        assert!(!st.verified());
        assert!(!t.evidence.integrity_verified, "joining pages verifies nothing");
        assert_eq!(table.auth(&bt(A)).unwrap().data().unwrap(), &sig(60)[..]);

        // the same page again changes nothing and is not a usable frame
        assert!(table.ingest(bt(A), &pages[2], at(5_000)).is_none());
        // another transmitter has no pages
        assert!(table.auth(&bt(B)).is_none());
        // the joined bytes go when the entry does
        table.expire(1_000_000_000);
        assert!(table.auth(&bt(A)).is_none());
    }

    #[test]
    fn an_authentication_page_alone_creates_no_entry() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        let pages = auth_pages(1, &sig(30));
        assert!(table.ingest(bt(A), &pages[0], at(1_000)).is_none());
        assert!(table.is_empty());
        // once the transmitter is known, the repeated page is kept
        table.ingest(bt(A), &location(450_000_000, 250_000_000), at(2_000)).unwrap();
        assert!(table.ingest(bt(A), &pages[0], at(3_000)).unwrap().auth.is_some());
    }

    #[test]
    fn a_message_pack_with_every_page_gives_a_complete_set_at_once() {
        let mut table: Reassembler<4> = Reassembler::new(10_000_000);
        let pages = auth_pages(9, &sig(40));
        let p = pack(&[basic_id(b"PACKED"), location(1, 2), pages[0], pages[1]]);
        let t = table.ingest(bt(A), &p, at(1_000)).unwrap();
        assert!(t.auth.unwrap().complete);
        assert_eq!(table.auth(&bt(A)).unwrap().data().unwrap(), &sig(40)[..]);
    }

    // ---- fragmented extended reports ----

    const PARTIAL: u16 = (hci::DATA_PARTIAL as u16) << 5;
    const TRUNCATED: u16 = (hci::DATA_TRUNCATED as u16) << 5;

    fn report<'a>(event_type: u16, addr: [u8; 6], sid: u8, data: &'a [u8]) -> AdvReport<'a> {
        AdvReport { extended: true, event_type, addr_type: 1, addr, rssi_dbm: -70, primary_phy: hci::PHY_CODED, secondary_phy: hci::PHY_CODED, sid: Some(sid), data }
    }

    #[test]
    fn the_extended_report_fields_are_read_from_their_offsets() {
        let mut r = ext_report(PARTIAL, A, -70, &[2, 0x01, 0x06]);
        r[9] = 3; // primary PHY
        r[10] = 2; // secondary PHY
        r[11] = 5; // advertising set
        let ev = le_meta(hci::SUBEV_EXT_ADV_REPORT, &[r]);
        let got: Vec<_> = hci::le_reports(&ev).collect();
        assert_eq!((got[0].primary_phy, got[0].secondary_phy, got[0].sid), (3, 2, Some(5)));
        assert!(got[0].on_coded_phy() && !got[0].is_legacy_pdu());
        assert_eq!(got[0].data_status(), hci::DATA_PARTIAL);

        let legacy = le_meta(hci::SUBEV_ADV_REPORT, &[legacy_report(A, -50, &[2, 0x01, 0x06])]);
        let got: Vec<_> = hci::le_reports(&legacy).collect();
        assert_eq!((got[0].primary_phy, got[0].sid, got[0].data_status()), (0, None, hci::DATA_COMPLETE));
        assert!(!got[0].on_coded_phy());
    }

    #[test]
    fn fragments_of_one_advertisement_are_joined_in_order() {
        let whole: Vec<u8> = (0..150u8).collect();
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &whole[..60]), 1_000), None);
        assert_eq!(ext.joining(), 1);
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &whole[60..120]), 1_100), None);
        assert_eq!(ext.push(&report(0, A, 1, &whole[120..]), 1_200), Some(&whole[..]));
        assert_eq!(ext.joining(), 0);
        assert_eq!(ext.stats(), ExtStats { joined: 1, ..ExtStats::default() });
        // an unfragmented report is handed on as it is and is not counted as joined
        assert_eq!(ext.push(&report(0, A, 1, &whole[..10]), 1_300), Some(&whole[..10]));
        assert_eq!(ext.stats().joined, 1);
    }

    #[test]
    fn whole_reports_pass_while_another_advertisement_is_being_joined() {
        let whole: Vec<u8> = (0..100u8).collect();
        let other = [7u8; 20];
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &whole[..50]), 1_000), None);
        // a whole report from another advertiser, and a legacy one
        assert_eq!(ext.push(&report(0, B, 1, &other), 1_010), Some(&other[..]));
        let legacy = AdvReport { extended: false, event_type: 3, addr_type: 1, addr: B, rssi_dbm: -60, primary_phy: 0, secondary_phy: 0, sid: None, data: &other };
        assert_eq!(ext.push(&legacy, 1_020), Some(&other[..]));
        // a legacy advertisement inside an extended report, from the advertiser being joined
        assert_eq!(ext.push(&report(hci::EXT_EVT_LEGACY, A, 1, &other), 1_030), Some(&other[..]));
        assert_eq!(ext.push(&report(0, A, 1, &whole[50..]), 1_060), Some(&whole[..]));
    }

    #[test]
    fn interleaved_advertisements_are_each_joined() {
        // three at once: another advertiser, and another set of the same advertiser
        let a: Vec<u8> = (0..100u8).collect();
        let b: Vec<u8> = (100..180u8).collect();
        let a2: Vec<u8> = (200..250u8).collect();
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &a[..50]), 1_000), None);
        assert_eq!(ext.push(&report(PARTIAL, B, 1, &b[..30]), 1_010), None);
        assert_eq!(ext.push(&report(PARTIAL, A, 2, &a2[..20]), 1_020), None);
        assert_eq!(ext.joining(), 3);
        assert_eq!(ext.push(&report(PARTIAL, B, 1, &b[30..60]), 1_030), None);
        assert_eq!(ext.push(&report(0, A, 1, &a[50..]), 1_040), Some(&a[..]));
        assert_eq!(ext.push(&report(0, A, 2, &a2[20..]), 1_050), Some(&a2[..]));
        assert_eq!(ext.push(&report(0, B, 1, &b[60..]), 1_060), Some(&b[..]));
        assert_eq!(ext.stats(), ExtStats { joined: 3, ..ExtStats::default() });
        assert_eq!((ext.joining(), ext.dropping()), (0, 0));
    }

    fn sender(n: u8) -> [u8; 6] {
        [0xEE, 0, 0, 0, 0, n]
    }

    #[test]
    fn a_sender_of_endless_fragments_cannot_hold_the_joiner() {
        // review finding A: partial reports with no data, one every 150 ms, for 150 s
        let data = [7u8; 20];
        let mut ext = ExtAssembler::default();
        for i in 0..1000u64 {
            let t = i * 150_000;
            assert_eq!(ext.push(&report(PARTIAL, A, 1, &[]), t), None);
            assert_eq!(ext.push(&report(PARTIAL, B, 1, &data), t + 10), None);
            assert_eq!(ext.push(&report(0, B, 1, &data), t + 20).map(|d| d.len()), Some(40), "round {i}");
        }
        let s = ext.stats();
        assert_eq!((s.joined, s.evicted, s.forgotten), (1000, 0, 0));
        // A's endless advertisement is given up once a second or sooner and never comes out
        assert!(s.timed_out + s.too_long >= 1, "{s:?}");
        assert!(ext.joining() <= 1 && ext.dropping() <= 1);

        // the same with fragments that carry data, as fast as the fragment limit allows
        let mut ext = ExtAssembler::default();
        for i in 0..1000u64 {
            let t = i * 1_000;
            assert_eq!(ext.push(&report(PARTIAL, A, 1, &data[..1]), t), None);
            assert_eq!(ext.push(&report(PARTIAL, B, 1, &data), t + 10), None);
            assert_eq!(ext.push(&report(0, B, 1, &data), t + 20).map(|d| d.len()), Some(40), "round {i}");
        }
        assert_eq!(ext.stats().joined, 1000);
        assert!(ext.stats().too_long >= 1, "{} fragments is the most", hci::EXT_MAX_FRAGMENTS);
    }

    #[test]
    fn an_advertisement_is_given_up_a_fixed_time_after_its_first_fragment() {
        // fragments 150 ms apart never trip the 200 ms gap; the limit from the first one does
        let data = [1u8; 4];
        let mut ext = ExtAssembler::default();
        let mut t = 0;
        while t <= hci::EXT_CHAIN_TIMEOUT_US {
            assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), t), None);
            assert_eq!((ext.joining(), ext.stats().timed_out), (1, 0), "t={t}");
            t += 150_000;
        }
        // t is now past the limit: this fragment and the last one are dropped
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), t), None);
        assert_eq!((ext.joining(), ext.dropping(), ext.stats().timed_out), (0, 1, 1));
        assert_eq!(ext.push(&report(0, A, 1, &data), t + 10), None);
        assert_eq!((ext.dropping(), ext.stats().joined), (0, 0));
    }

    #[test]
    fn the_end_of_a_dropped_advertisement_is_not_handed_on() {
        // review finding B. All places taken, then one more advertisement starts: the one
        // begun longest ago gives way, and its last fragment must not pass as a whole one.
        let data = [9u8; 30];
        let mut ext = ExtAssembler::default();
        for n in 0..hci::EXT_CHAINS as u8 {
            assert_eq!(ext.push(&report(PARTIAL, sender(n), 1, &data), 1_000 + n as u64), None);
        }
        assert_eq!(ext.push(&report(PARTIAL, B, 1, &data), 2_000), None);
        assert_eq!((ext.joining(), ext.dropping(), ext.stats().evicted), (hci::EXT_CHAINS, 1, 1));
        // sender 0 was first: more of its advertisement, then its last fragment
        assert_eq!(ext.push(&report(PARTIAL, sender(0), 1, &data), 2_010), None);
        assert_eq!(ext.push(&report(0, sender(0), 1, &data[..5]), 2_020), None, "the tail alone is not an advertisement");
        assert_eq!(ext.dropping(), 0);
        // everyone else is whole
        assert_eq!(ext.push(&report(0, B, 1, &data), 2_030).map(|d| d.len()), Some(60));
        for n in 1..hci::EXT_CHAINS as u8 {
            assert_eq!(ext.push(&report(0, sender(n), 1, &data), 2_040).map(|d| d.len()), Some(60));
        }
        // and sender 0's next advertisement is joined from its start
        assert_eq!(ext.push(&report(PARTIAL, sender(0), 1, &data), 2_050), None);
        assert_eq!(ext.push(&report(0, sender(0), 1, &data), 2_060).map(|d| d.len()), Some(60));
        assert_eq!(ext.stats(), ExtStats { joined: hci::EXT_CHAINS as u32 + 1, evicted: 1, ..ExtStats::default() });
    }

    #[test]
    fn a_whole_report_long_after_a_timeout_is_not_lost() {
        // review finding C
        let data = [3u8; 30];
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), 0), None);
        assert_eq!(ext.push(&report(0, A, 1, &data[..20]), 1_000_000), Some(&data[..20]));
        assert_eq!((ext.stats().timed_out, ext.stats().joined, ext.joining(), ext.dropping()), (1, 0, 0, 0));
    }

    #[test]
    fn many_senders_cost_counted_drops_and_no_memory() {
        // more senders than the joiner has places, none of which ever finishes
        let data = [5u8; 10];
        let whole = [6u8; 12];
        let mut ext = ExtAssembler::default();
        for i in 0..10_000u64 {
            let n = (i % 200) as u8;
            assert_eq!(ext.push(&report(PARTIAL, sender(n), 1, &data), i * 50), None);
            assert!(ext.joining() <= hci::EXT_CHAINS && ext.dropping() <= hci::EXT_DROPS);
            // a report that was never fragmented, from someone else, always passes
            assert_eq!(ext.push(&report(0, B, 1, &whole), i * 50 + 1), Some(&whole[..]));
        }
        let s = ext.stats();
        assert_eq!(s.joined, 0);
        assert!(s.evicted > 9_000 && s.forgotten > 0, "{s:?}");
    }

    /// A small generator for the two tests below; the constants are the usual ones of a
    /// 64-bit linear congruential generator.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, below: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % below
        }
    }

    #[test]
    fn whatever_comes_out_is_one_whole_advertisement() {
        // Six senders, more than the joiner has places, send fragments in random order.
        // The model keeps what each has sent since its last advertisement ended. The
        // joiner may drop an advertisement; it may never hand on part of one.
        const SENDERS: usize = 6;
        let mut rng = Lcg(2026);
        let mut ext = ExtAssembler::default();
        let mut sent: Vec<Vec<u8>> = vec![Vec::new(); SENDERS];
        let mut fragmented = [false; SENDERS];
        let (mut whole_out, mut joined_out, mut dropped) = (0u32, 0u32, 0u32);
        for i in 0..300_000u64 {
            let who = rng.next(SENDERS as u64) as usize;
            let len = rng.next(200) as usize; // 0 to 199 bytes, empty fragments included
            let data: Vec<u8> = (0..len).map(|_| rng.next(256) as u8).collect();
            let status = match rng.next(20) {
                0 => TRUNCATED,
                1..=12 => PARTIAL,
                _ => 0,
            };
            // 300 000 reports in 0.15 s: nothing is ever late, so every drop is a limit
            let got = ext.push(&report(status, sender(who as u8), 1, &data), i / 2).map(|d| d.to_vec());
            sent[who].extend_from_slice(&data);
            if status == PARTIAL {
                fragmented[who] = true;
                assert_eq!(got, None);
                continue;
            }
            match got {
                Some(out) => {
                    assert_ne!(status, TRUNCATED);
                    assert_eq!(out, sent[who], "report {i}: part of an advertisement came out");
                    if fragmented[who] { joined_out += 1 } else { whole_out += 1 }
                }
                None => {
                    assert!(fragmented[who] || status == TRUNCATED, "report {i}: a whole report was lost");
                    dropped += 1;
                }
            }
            sent[who].clear();
            fragmented[who] = false;
        }
        let s = ext.stats();
        println!("whole {whole_out}, joined {joined_out}, dropped {dropped}; {s:?}");
        assert_eq!((s.joined, s.forgotten, s.timed_out), (joined_out, 0, 0));
        assert!(joined_out > 5_000 && whole_out > 5_000 && s.evicted > 1_000 && s.too_long > 100 && s.truncated > 1_000);
    }

    #[test]
    fn random_events_never_panic() {
        let mut rng = Lcg(7);
        let mut ingest: Ingest<4> = Ingest::new(1, 100, 1_000_000);
        let mut buf = [0u8; 300];
        for i in 0..200_000u64 {
            let len = rng.next(300) as usize;
            for b in buf[..len].iter_mut() {
                *b = rng.next(256) as u8;
            }
            if len >= 4 && rng.next(4) != 0 {
                // most of the time, a well-formed start so the walk reaches the reports
                buf[0] = hci::EV_LE_META;
                buf[2] = if rng.next(2) == 0 { hci::SUBEV_EXT_ADV_REPORT } else { hci::SUBEV_ADV_REPORT };
                buf[3] = rng.next(4) as u8;
            }
            let t = if rng.next(50) == 0 { rng.next(u64::MAX) } else { i * 1_000 };
            ingest.on_hci_event(&buf[..len], t, |_| {});
        }
        assert!(ingest.tracked() <= 4);
    }

    #[test]
    fn a_clock_that_steps_back_does_no_harm() {
        let data = [2u8; 10];
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), u64::MAX - 5), None);
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), 3), None);
        assert_eq!(ext.push(&report(0, A, 1, &data), 0).map(|d| d.len()), Some(30));
        assert_eq!(ext.push(&report(PARTIAL, B, 1, &data), u64::MAX), None);
        assert_eq!(ext.push(&report(0, B, 1, &data), u64::MAX).map(|d| d.len()), Some(20));
    }

    #[test]
    fn a_truncated_advertisement_is_dropped_whole() {
        let data = [5u8; 40];
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), 1_000), None);
        assert_eq!(ext.push(&report(TRUNCATED, A, 1, &data), 1_010), None);
        assert_eq!(ext.joining(), 0);
        assert_eq!(ext.stats().truncated, 1);
        // a truncated report with nothing held is dropped too
        assert_eq!(ext.push(&report(TRUNCATED, B, 1, &data), 1_020), None);
        assert_eq!(ext.stats().truncated, 2);
        // the next advertisement from the same advertiser is joined from its start
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data[..10]), 1_030), None);
        assert_eq!(ext.push(&report(0, A, 1, &data[..5]), 1_040).unwrap().len(), 15);
    }

    #[test]
    fn an_advertisement_longer_than_the_buffer_is_dropped_to_its_end() {
        let chunk = [1u8; 200];
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &chunk), 1_000), None);
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &chunk), 1_010), None);
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &chunk), 1_020), None, "600 bytes do not fit in {}", hci::EXT_JOIN_MAX);
        assert_eq!(ext.stats().too_long, 1);
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &chunk), 1_030), None);
        assert_eq!(ext.push(&report(0, A, 1, &chunk), 1_040), None, "its last fragment goes too");
        assert_eq!(ext.stats(), ExtStats { too_long: 1, ..ExtStats::default() });
        // and the one after it is whole again
        assert_eq!(ext.push(&report(0, A, 1, &chunk[..8]), 1_050), Some(&chunk[..8]));
    }

    #[test]
    fn an_overdue_advertisement_is_given_up() {
        let data = [3u8; 30];
        let late = 1_000 + hci::EXT_FRAGMENT_TIMEOUT_US + 1;
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), 1_000), None);
        // its next fragment comes too late: dropped, and so is the rest of it
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), late), None);
        assert_eq!(ext.stats().timed_out, 1);
        assert_eq!(ext.push(&report(0, A, 1, &data), late + 10), None);
        assert_eq!(ext.stats().joined, 0);
        // then a fresh advertisement is joined
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), late + 20), None);
        assert_eq!(ext.push(&report(0, A, 1, &data), late + 30).unwrap().len(), 60);

        // an overdue advertisement does not block another advertiser
        let mut ext = ExtAssembler::default();
        assert_eq!(ext.push(&report(PARTIAL, A, 1, &data), 1_000), None);
        assert_eq!(ext.push(&report(PARTIAL, B, 1, &data), late), None);
        assert_eq!(ext.push(&report(0, B, 1, &data), late + 10).unwrap().len(), 60);
        assert_eq!((ext.stats().timed_out, ext.stats().evicted, ext.stats().joined), (1, 0, 1));
    }

    #[test]
    fn a_long_range_message_pack_split_across_events_becomes_one_track() {
        let mut ingest: Ingest<8> = Ingest::new(42, 1_000, 10_000_000);
        let pages = auth_pages(77, &sig(40));
        let p = pack(&[basic_id(b"LR-SN"), location(471_000_000, 287_000_000), pages[0], pages[1]]);
        let ad = odid_ad(3, &p);
        assert!(ad.len() > 100);
        let (head, tail) = ad.split_at(60);

        let first = le_meta(hci::SUBEV_EXT_ADV_REPORT, &[ext_report(PARTIAL, A, -88, head)]);
        assert_eq!(ingest.on_hci_event(&first, 1_000, |_| panic!("half an advertisement is not a frame")), 0);
        assert_eq!(ingest.tracked(), 0);

        let second = le_meta(hci::SUBEV_EXT_ADV_REPORT, &[ext_report(0, A, -88, tail)]);
        let mut got = None;
        assert_eq!(ingest.on_hci_event(&second, 1_500, |t| got = Some(*t)), 1);
        let t = got.unwrap();
        assert_eq!(t.evidence.aircraft_id.unwrap().as_bytes(), b"LR-SN");
        assert_eq!(t.evidence.drone_position, Some(GeoE7 { lat_e7: 471_000_000, lon_e7: 287_000_000 }));
        assert!(t.auth.unwrap().complete && !t.evidence.integrity_verified);
        assert_eq!(ingest.auth(&bt(A)).unwrap().data().unwrap(), &sig(40)[..]);
        assert_eq!(ingest.ext_stats(), ExtStats { joined: 1, ..ExtStats::default() });

        // a truncated advertisement never reaches the decoder
        let cut = le_meta(hci::SUBEV_EXT_ADV_REPORT, &[ext_report(PARTIAL, B, -90, head), ext_report(TRUNCATED, B, -90, &tail[..10])]);
        assert_eq!(ingest.on_hci_event(&cut, 2_000, |_| panic!("truncated")), 0);
        assert_eq!((ingest.tracked(), ingest.ext_stats().truncated), (1, 1));
    }
}
