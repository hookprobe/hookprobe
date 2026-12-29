// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![allow(dead_code)] // shared by the tests and by `examples/seeds.rs`, which use different parts

//! The seed corpus: inputs that reach deep into each check, for a fuzzer to start
//! from. Built here every time, never stored.
//!
//! **Every seed is made up.** The Remote ID ones are the fixed replay sequence of
//! `rid-ingest` (itself built from the layouts its parsers read) and the pieces found
//! inside it; the DJI DroneID ones are laid out below at the offsets the decoder reads.
//! Names, positions and serial numbers are invented.

use rid_ingest::replay::{Source as From, Step, STEPS};
use rid_ingest::{escan, hci, nan};

pub struct Seed {
    /// The fuzz target it is for, as in `rf_fuzz::TARGETS`.
    pub target: &'static str,
    pub name: String,
    pub bytes: Vec<u8>,
}

/// One event in the form `rf_fuzz::events` reads.
pub fn event(kind: u8, step: u16, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&step.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

pub fn entry_of(source: From) -> u8 {
    match source {
        From::Hci => 0,
        From::Escan => 1,
        From::NanFrame => 2,
    }
}

/// Steps of the replay as one input, each at its own time. `from_us` is the time the
/// clock stands at before the first of them.
pub fn replay_events(steps: &[Step], from_us: u64) -> Vec<u8> {
    let (mut out, mut now) = (Vec::new(), from_us);
    for s in steps {
        let step = (s.t_us - now) / 100;
        assert!((s.t_us - now) % 100 == 0 && step <= u16::MAX as u64, "a step this form cannot hold");
        out.extend(event(entry_of(s.source), step as u16, s.bytes));
        now = s.t_us;
    }
    out
}

/// A DJI DroneID version 2 frame of 91 bytes, at the offsets `dji_droneid_decoder::decode`
/// reads. Positions are in the frame's own unit (1e-7 radian).
pub fn dji_frame(serial: &[u8], lat_raw: i32, lon_raw: i32, operator: (i32, i32), home: (i32, i32)) -> Vec<u8> {
    let mut f = vec![0u8; dji_droneid_decoder::FULL_PAYLOAD_LEN];
    f[0] = 88;
    f[1] = 16;
    f[2] = dji_droneid_decoder::VERSION_2;
    f[3..5].copy_from_slice(&417u16.to_le_bytes());
    f[7..7 + serial.len()].copy_from_slice(serial);
    f[23..27].copy_from_slice(&lon_raw.to_le_bytes());
    f[27..31].copy_from_slice(&lat_raw.to_le_bytes());
    f[31..33].copy_from_slice(&120u16.to_le_bytes());
    f[33..35].copy_from_slice(&310u16.to_le_bytes());
    f[41..43].copy_from_slice(&(-4_500i16).to_le_bytes());
    f[51..55].copy_from_slice(&operator.0.to_le_bytes());
    f[55..59].copy_from_slice(&operator.1.to_le_bytes());
    f[59..63].copy_from_slice(&home.1.to_le_bytes());
    f[63..67].copy_from_slice(&home.0.to_le_bytes());
    f[67] = 0x10;
    f[68] = 8;
    f[69..77].copy_from_slice(b"HP-SEED0");
    let sum = dji_droneid_decoder::checksum(&f[..89]);
    f[89..91].copy_from_slice(&sum.to_le_bytes());
    f
}

/// The greatest latitude and longitude, in the frame's unit, that are still on the
/// globe: 90 and 180 degrees are 15 707 963.27 and 31 415 926.54 of them.
pub const DJI_LAT_MAX_RAW: i32 = 15_707_963;
pub const DJI_LON_MAX_RAW: i32 = 31_415_926;

/// The type numbers `remoteid_decoder::message_type` reads from the high half of a
/// message's first byte.
mod kind {
    pub const BASIC_ID: u8 = 0;
    pub const LOCATION: u8 = 1;
    pub const AUTH: u8 = 2;
    pub const SELF_ID: u8 = 3;
    pub const SYSTEM: u8 = 4;
    pub const OPERATOR_ID: u8 = 5;
    pub const PACK: u8 = 0xF;
}

/// One 25-byte Remote ID message of type `kind`, at the offsets
/// `remoteid_decoder::decode` reads, with `put` filling in the rest.
fn message(kind: u8, put: impl FnOnce(&mut [u8; 25])) -> [u8; 25] {
    let mut m = [0u8; 25];
    m[0] = (kind << 4) | remoteid_decoder::PROTOCOL_VERSION;
    put(&mut m);
    m
}

/// A message pack that holds one message of every kind the decoder knows, and an
/// authentication set of two pages. The replay sends only three of the kinds.
pub fn pack_of_every_kind() -> Vec<u8> {
    let members = [
        message(kind::BASIC_ID, |m| {
            m[1] = (1 << 4) | 2;
            m[2..15].copy_from_slice(b"HP-SEED-EVERY");
        }),
        message(kind::LOCATION, |m| {
            m[1] = 2 << 4;
            m[2] = 90;
            m[3] = 40;
            m[5..9].copy_from_slice(&444_310_000i32.to_le_bytes());
            m[9..13].copy_from_slice(&261_070_000i32.to_le_bytes());
            m[13..15].copy_from_slice(&2_300u16.to_le_bytes());
            m[21..23].copy_from_slice(&1_200u16.to_le_bytes());
        }),
        message(kind::AUTH, |m| {
            m[1] = 1 << 4; // type 1, page 0
            m[2] = 1; // last page is page 1
            m[3] = 30; // 30 bytes of data: 17 here, 13 on page 1
            m[4..8].copy_from_slice(&250_000_000u32.to_le_bytes());
            m[8..25].fill(0xA5);
        }),
        message(kind::AUTH, |m| {
            m[1] = (1 << 4) | 1; // type 1, page 1
            m[2..15].fill(0x5A);
        }),
        message(kind::SELF_ID, |m| m[2..18].copy_from_slice(b"made-up seed run")),
        message(kind::SYSTEM, |m| {
            m[2..6].copy_from_slice(&444_300_000i32.to_le_bytes());
            m[6..10].copy_from_slice(&261_060_000i32.to_le_bytes());
            m[10..12].copy_from_slice(&1u16.to_le_bytes());
        }),
        message(kind::OPERATOR_ID, |m| m[2..14].copy_from_slice(b"HP-SEED-OPER")),
    ];
    let mut pack = vec![(kind::PACK << 4) | remoteid_decoder::PROTOCOL_VERSION, 25, members.len() as u8];
    for m in members {
        pack.extend_from_slice(&m);
    }
    pack
}

/// Message packs that carry more than one value of a kind: two different ones of each of
/// the four kinds a record takes a value from, and one where a value comes again
/// unchanged between two others.
pub fn packs_with_values_beside() -> [Vec<u8>; 2] {
    let id = |serial: &[u8]| {
        message(kind::BASIC_ID, |m| {
            m[1] = (1 << 4) | 2;
            m[2..2 + serial.len()].copy_from_slice(serial);
        })
    };
    let place = |lat: i32, lon: i32| {
        message(kind::LOCATION, |m| {
            m[1] = 2 << 4;
            m[5..9].copy_from_slice(&lat.to_le_bytes());
            m[9..13].copy_from_slice(&lon.to_le_bytes());
        })
    };
    let operator_at = |lat: i32, lon: i32| {
        message(kind::SYSTEM, |m| {
            m[2..6].copy_from_slice(&lat.to_le_bytes());
            m[6..10].copy_from_slice(&lon.to_le_bytes());
        })
    };
    let operator = |name: &[u8]| message(kind::OPERATOR_ID, |m| m[2..2 + name.len()].copy_from_slice(name));
    let pack = |members: &[[u8; 25]]| [&[(kind::PACK << 4) | remoteid_decoder::PROTOCOL_VERSION, 25, members.len() as u8][..], members.as_flattened()].concat();
    [
        pack(&[
            id(b"HP-SEED-FIRST"),
            id(b"HP-SEED-OTHER"),
            place(444_310_000, 261_070_000),
            place(444_320_000, 261_070_000),
            operator_at(444_300_000, 261_060_000),
            operator_at(444_300_000, 261_050_000),
            operator(b"HP-SEED-OPER"),
            operator(b"HP-SEED-OPER-2"),
        ]),
        pack(&[id(b"HP-SEED-FIRST"), place(444_310_000, 261_070_000), place(444_320_000, 261_070_000), place(444_310_000, 261_070_000), place(444_330_000, 261_070_000), id(b"HP-SEED-FIRST")]),
    ]
}

/// Signature pages that come before the identifier of their sender.
fn early_seeds(out: &mut Vec<Seed>) {
    let id = message(kind::BASIC_ID, |m| {
        m[1] = (1 << 4) | 2;
        m[2..14].copy_from_slice(b"HP-SEED-LATE");
    });
    // three pages of 60 bytes, one byte repeated so that a sender's can be told apart
    let page = |sender: u8, p: u8| {
        message(kind::AUTH, |m| {
            m[1] = (1 << 4) | p;
            m[2..25].fill(0x10 * sender + p);
            if p == 0 {
                m[2..4].copy_from_slice(&[2, 60]);
                m[4..8].copy_from_slice(&250_000_000u32.to_le_bytes());
            }
        })
    };
    // one message in a legacy report from sender `n`, `step` tenths of a millisecond on
    let heard = |step: u16, n: u8, m: [u8; 25]| {
        let mut e = vec![hci::EV_LE_META, 43, hci::SUBEV_ADV_REPORT, 1, 0x03, 1, 0xE0 + n, 2, 3, 4, 5, 0xC6, 31];
        e.extend_from_slice(&[30, remoteid_decoder::AD_TYPE_SERVICE_DATA_16]);
        e.extend_from_slice(&remoteid_decoder::BT_SERVICE_UUID.to_le_bytes());
        e.extend_from_slice(&[remoteid_decoder::ODID_APP_CODE, 7]);
        e.extend_from_slice(&m);
        e.push(0xC4);
        e[1] = (e.len() - 2) as u8;
        event(0, step, &e)
    };
    let mut scene = |name: &str, events: &[Vec<u8>]| add(out, "rid_ingest", name.into(), &events.concat());
    scene("pages-before-the-identifier", &[heard(10, 1, page(1, 2)), heard(10, 1, page(1, 0)), heard(10, 1, page(1, 1)), heard(10, 1, id)]);
    scene("pages-of-two-senders-mixed", &[heard(10, 1, page(1, 0)), heard(10, 2, page(2, 1)), heard(10, 1, page(1, 1)), heard(10, 2, page(2, 0)), heard(10, 2, id), heard(10, 1, id), heard(10, 1, page(1, 2))]);
    // the first adds a page after the second, so the second's go when a fifth comes;
    // a page the third repeats adds nothing
    let mut five: Vec<_> = (1..=4).map(|n| heard(10, n, page(n, 0))).collect();
    five.extend([heard(10, 1, page(1, 1)), heard(10, 2, page(2, 0)), heard(10, 5, page(5, 0))]);
    five.extend((1..=5).map(|n| heard(10, n, id)));
    scene("pages-of-five-senders", &five);
    // two seconds is the time to live: one set waits just that long, one longer
    scene("pages-that-waited-as-long-as-they-may", &[heard(10, 1, page(1, 0)), heard(20_000, 1, id)]);
    scene("pages-that-waited-too-long", &[heard(10, 1, page(1, 0)), heard(20_001, 1, id)]);
}

fn add(out: &mut Vec<Seed>, target: &'static str, name: String, bytes: &[u8]) {
    if !bytes.is_empty() && !out.iter().any(|s| s.target == target && s.bytes == bytes) {
        out.push(Seed { target, name, bytes: bytes.to_vec() });
    }
}

/// A Remote ID payload, and each message of it if it is a pack.
fn add_payload(out: &mut Vec<Seed>, from: &str, payload: &[u8]) {
    add(out, "rid_message", format!("payload-{from}"), payload);
    if remoteid_decoder::pack_messages(payload).is_ok() {
        for (k, m) in payload[3..].as_chunks::<{ remoteid_decoder::MESSAGE_SIZE }>().0.iter().take(payload[2] as usize).enumerate() {
            add(out, "rid_message", format!("message-{from}-{k}"), m);
        }
    }
}

pub fn seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    list_seeds(&mut out);
    spectra_seeds(&mut out);
    correlate_seeds(&mut out);
    iq_seeds(&mut out);
    area_seeds(&mut out);
    update_seeds(&mut out);
    track_seeds(&mut out);
    clock_seeds(&mut out);
    airtime_seeds(&mut out);
    meter_seeds(&mut out);
    ledger_seeds(&mut out);
    span_seeds(&mut out);
    exchange_seeds(&mut out);
    both_seeds(&mut out);
    link_seeds(&mut out);
    pair_seeds(&mut out);
    restart_seeds(&mut out);
    peers_seeds(&mut out);
    channel_seeds(&mut out);
    change_seeds(&mut out);
    several_seeds(&mut out);
    pulse_seeds(&mut out);
    ship_signal_seeds(&mut out);
    cut_seeds(&mut out);
    droneid_seeds(&mut out);
    navigation_seeds(&mut out);

    // ---- the ingest path: the replay, whole and in parts, and clocks that misbehave ----
    add(&mut out, "rid_ingest", "replay".into(), &replay_events(&STEPS, 0));
    add(&mut out, "rid_ingest", "replay-bluetooth".into(), &replay_events(&STEPS[..8], 0));
    add(&mut out, "rid_ingest", "replay-wifi".into(), &replay_events(&STEPS[8..], 0));
    // the two halves of the fragmented advertisement, the second 300 ms late
    let mut late = event(0, 0, STEPS[4].bytes);
    late.extend(event(0x04, 3, STEPS[6].bytes));
    add(&mut out, "rid_ingest", "fragment-late".into(), &late);
    // a sender heard once, then nothing for three seconds
    let mut gone = event(0, 0, STEPS[0].bytes);
    gone.extend(event(0x04 | 3, 30, &[]));
    add(&mut out, "rid_ingest", "sender-forgotten".into(), &gone);
    // the clock goes back between a sender's two frames
    let mut back = event(0, 500, STEPS[0].bytes);
    back.extend(event(0x08, 400, STEPS[2].bytes));
    add(&mut out, "rid_ingest", "clock-back".into(), &back);
    // the clock at the end of its range
    let mut end = event(1 | 0x10, 1, STEPS[8].bytes);
    end.extend(event(2, 1, STEPS[11].bytes));
    add(&mut out, "rid_ingest", "clock-at-its-end".into(), &end);

    // ---- the readers: each replay event as it is, and each layer inside it ----
    let mut joiner = hci::ExtAssembler::default();
    for (n, s) in STEPS.iter().enumerate() {
        match s.source {
            From::Hci => {
                add(&mut out, "rid_framing", format!("hci-{n:02}"), s.bytes);
                for (k, r) in hci::le_reports(s.bytes).enumerate() {
                    add(&mut out, "rid_framing", format!("advertisement-{n:02}-{k}"), r.data);
                    // whole advertisements, the fragmented one joined
                    let Some(whole) = joiner.push(&r, s.t_us).map(|d| d.to_vec()) else { continue };
                    add(&mut out, "rid_framing", format!("advertisement-{n:02}-{k}-whole"), &whole);
                    if let Some(f) = remoteid_decoder::from_bt_service_data(&whole) {
                        add_payload(&mut out, &format!("{n:02}-{k}"), f.payload);
                    }
                }
            }
            From::Escan => {
                add(&mut out, "rid_framing", format!("scan-result-{n:02}"), s.bytes);
                add(&mut out, "rid_framing", format!("bss-info-{n:02}"), &s.bytes[escan::ESCAN_FIXED..]);
                let Some(bss) = escan::bss_from_escan_result(s.bytes) else { continue };
                add(&mut out, "rid_framing", format!("elements-{n:02}"), bss.ies);
                if let Some(f) = remoteid_decoder::from_wifi_beacon_ies(bss.ies) {
                    add_payload(&mut out, &format!("{n:02}"), f.payload);
                }
            }
            From::NanFrame => {
                add(&mut out, "rid_framing", format!("nan-frame-{n:02}"), s.bytes);
                let Some(frame) = nan::action_frame(s.bytes) else { continue };
                add(&mut out, "rid_framing", format!("nan-body-{n:02}"), frame.body);
                let Some(info) = nan::service_info(frame.body) else { continue };
                add(&mut out, "rid_framing", format!("nan-service-info-{n:02}"), info);
                if let Some(f) = remoteid_decoder::from_nan_service_info(info) {
                    add_payload(&mut out, &format!("{n:02}"), f.payload);
                }
            }
        }
    }

    // ---- every kind of message, alone, in a pack, and in each transport's wrapping ----
    let pack = pack_of_every_kind();
    let [two_of_each, again_between] = packs_with_values_beside();
    add(&mut out, "rid_message", "payload-two-of-each-kind".into(), &two_of_each);
    add(&mut out, "rid_message", "payload-a-value-again-between-two-others".into(), &again_between);
    add_payload(&mut out, "every-kind", &pack);
    let mut advertisement = vec![(pack.len() + 5) as u8, remoteid_decoder::AD_TYPE_SERVICE_DATA_16];
    advertisement.extend_from_slice(&remoteid_decoder::BT_SERVICE_UUID.to_le_bytes());
    advertisement.extend_from_slice(&[remoteid_decoder::ODID_APP_CODE, 7]);
    advertisement.extend_from_slice(&pack);
    add(&mut out, "rid_framing", "advertisement-every-kind".into(), &advertisement);
    let mut element = vec![remoteid_decoder::WIFI_IE_VENDOR, (pack.len() + 5) as u8];
    element.extend_from_slice(&remoteid_decoder::WIFI_OUI);
    element.extend_from_slice(&[remoteid_decoder::ODID_APP_CODE, 7]);
    element.extend_from_slice(&pack);
    add(&mut out, "rid_framing", "element-every-kind".into(), &element);
    let mut info = vec![7];
    info.extend_from_slice(&pack);
    add(&mut out, "rid_framing", "nan-service-info-every-kind".into(), &info);
    // the same advertisement as a legacy report in an HCI event, for the ingest path
    let mut hci_event = vec![hci::EV_LE_META, 0, hci::SUBEV_ADV_REPORT, 1, 0, 1, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6];
    hci_event.push(advertisement.len() as u8);
    hci_event.extend_from_slice(&advertisement);
    hci_event.push(0xC4); // signal strength
    hci_event[1] = (hci_event.len() - 2) as u8;
    add(&mut out, "rid_framing", "hci-every-kind".into(), &hci_event);
    let mut twice = event(0, 10, &hci_event);
    twice.extend(event(0, 1_000, &hci_event));
    add(&mut out, "rid_ingest", "every-kind-twice".into(), &twice);
    early_seeds(&mut out);

    // ---- DJI DroneID ----
    // an invented aircraft near 44.43 N, 26.10 E; operator and home a little way off
    let full = dji_frame(b"HPSEEDDJI0000001", 7_753_939, 4_555_746, (7_753_900, 4_555_700), (7_753_880, 4_555_690));
    add(&mut out, "dji_droneid", "frame".into(), &full);
    add(&mut out, "dji_droneid", "frame-without-check-word".into(), &full[..dji_droneid_decoder::MIN_PAYLOAD_LEN]);
    add(&mut out, "dji_droneid", "frame-no-position".into(), &dji_frame(b"HPSEEDDJI0000002", 0, 0, (0, 0), (0, 0)));
    // a serial number that cannot be printed, as frames on air have been seen to have
    let odd = dji_frame(&[0xFF; 14], 7_753_939, 4_555_746, (0, 0), (0, 0));
    add(&mut out, "dji_droneid", "frame-with-an-unprintable-serial".into(), &odd);
    add(&mut out, "dji_droneid", "frame-without-serial-or-check-word".into(), &odd[..dji_droneid_decoder::MIN_PAYLOAD_LEN]);
    let mut changed = full.clone();
    changed[31] ^= 1;
    add(&mut out, "dji_droneid", "frame-with-a-bit-changed".into(), &changed);
    let (lat, lon) = (DJI_LAT_MAX_RAW, DJI_LON_MAX_RAW);
    add(&mut out, "dji_droneid", "frame-at-the-pole".into(), &dji_frame(b"HPSEEDDJI0000003", lat, lon, (-lat, -lon), (lat, -lon)));
    // one unit further is off the globe, and must not come out as a position
    add(&mut out, "dji_droneid", "frame-past-the-pole".into(), &dji_frame(b"HPSEEDDJI0000004", lat + 1, lon + 1, (-lat - 1, 0), (0, -lon - 1)));
    // ---- the count of what the scans see: scan passes of made-up senders ----
    let pass = |senders: &[(u8, [u8; 6])], networks: &[(u8, u16)]| {
        let mut p = if senders.is_empty() { Vec::new() } else { event(0, 1, &adv_event(senders)) };
        for (n, chanspec) in networks {
            p.extend(event(1, 1, &scan_result(*n, *chanspec)));
        }
        p.extend(event(3 | 0x04, 4, &[])); // the pass ends 400 ms later
        p
    };
    let some = |top: u8, numbers: core::ops::Range<u16>| numbers.map(|n| (1u8, sender(top, n))).collect::<Vec<_>>();
    let times = |n: usize, p: &[u8]| p.repeat(n);
    let (two_four, five) = (0x1006u16, 0xD024u16);

    let mut steady = some(STATIC, 0..6);
    steady.extend((0..3).map(|n| (0u8, sender(0, n))));
    add(&mut out, "radio_environment", "steady".into(), &times(4, &pass(&steady, &[(1, two_four), (2, five)])));
    let public = |numbers: core::ops::Range<u16>| numbers.map(|n| (0u8, sender(0, n))).collect::<Vec<_>>();
    let mut arrivals = times(2, &pass(&public(0..3), &[]));
    arrivals.extend(times(3, &pass(&public(0..10), &[])));
    add(&mut out, "radio_environment", "arrivals".into(), &arrivals);
    let mut departures = times(3, &pass(&some(STATIC, 0..10), &[]));
    departures.extend(times(3, &pass(&some(STATIC, 0..2), &[])));
    add(&mut out, "radio_environment", "departures".into(), &departures);
    let mut others = times(3, &pass(&some(STATIC, 0..6), &[]));
    others.extend(times(3, &pass(&some(STATIC, 6..12), &[])));
    add(&mut out, "radio_environment", "as-many-others".into(), &others);
    // private addresses: new ones in every pass, eight at a time and then twenty
    let mut rotating = Vec::new();
    for p in 0..3u16 {
        rotating.extend(pass(&some(RESOLVABLE, p * 8..p * 8 + 8), &[]));
    }
    for p in 0..3u16 {
        rotating.extend(pass(&some(RESOLVABLE, 100 + p * 20..120 + p * 20), &[]));
    }
    add(&mut out, "radio_environment", "rotating".into(), &rotating);
    let mut networks = times(2, &pass(&[], &[(1, two_four), (2, two_four)]));
    networks.extend(times(2, &pass(&[], &[(1, two_four), (2, two_four), (3, five), (4, five)])));
    add(&mut out, "radio_environment", "networks".into(), &networks);
    // a pass given up after two senders, between whole ones
    let mut given_up = pass(&public(0..5), &[]);
    given_up.extend(event(0, 1, &adv_event(&public(0..2))));
    given_up.extend(event(2, 1, &[]));
    given_up.extend(times(2, &pass(&public(0..5), &[])));
    add(&mut out, "radio_environment", "given-up".into(), &given_up);
    // senders with no address to count, among ones that have
    let odd = [(0xFFu8, [0u8; 6]), (1, sender(0x80, 1)), (2, sender(0, 2)), (3, sender(STATIC, 3)), (0x04, sender(0, 4)), (1, sender(0, 5))];
    add(&mut out, "radio_environment", "nothing-to-count".into(), &times(3, &pass(&odd, &[(9, 0x4001)])));
    // the Bluetooth and Wi-Fi steps of the replay as two scan passes, the second with no time between its events
    let mut replayed = replay_events(&STEPS[..11], 0);
    replayed.extend(event(3, 0, &[]));
    for s in &STEPS[..11] {
        replayed.extend(event(entry_of(s.source), 0, s.bytes));
    }
    replayed.extend(event(3, 10, &[]));
    add(&mut out, "radio_environment", "replay".into(), &replayed);
    // a pass that ends before it began
    let mut back = pass(&public(0..4), &[]);
    back.extend(event(0, 1, &adv_event(&public(0..4))));
    back.extend(event(3 | 0x08, 900, &[]));
    add(&mut out, "radio_environment", "clock-back".into(), &back);

    sensor_seeds(&mut out);
    command_seeds(&mut out);
    detect_seeds(&mut out);
    // ---- lines from a receiver of ships' position broadcasts: built here, no recording ----
    let under_way = ais_class_a(219_000_001, 16_839_000, 26_410_500, 87);
    let moved_on = ais_class_a(219_000_001, 16_839_000, 26_412_500, 87);
    let jumped = ais_class_a(219_000_001, 17_139_000, 26_410_500, 87);
    add(&mut out, "ais_line", "large-vessel".into(), ais_line(b'A', &under_way, 1, 1).as_bytes());
    add(&mut out, "ais_line", "small-craft".into(), ais_line(b'B', &ais_class_b(219_000_002, -3_120_000, 31_000_000), 1, 1).as_bytes());
    add(&mut out, "ais_line", "no-position".into(), ais_line(b'A', &ais_class_a(219_000_003, 181 * 600_000, 91 * 600_000, 1_023), 1, 1).as_bytes());
    add(&mut out, "ais_line", "past-the-pole".into(), ais_line(b'A', &ais_class_a(219_000_004, 0, 90 * 600_000 + 1, 0), 1, 1).as_bytes());
    add(&mut out, "ais_line", "another-message".into(), ais_line(b'B', &[(5, 6), (0, 54), (0, 54), (0, 54)], 2, 1).as_bytes());
    add(&mut out, "ais_line", "report-in-two-lines".into(), ais_line(b'A', &under_way, 2, 2).as_bytes());
    add(&mut out, "ais_line", "report-too-short".into(), ais_line(b'A', &under_way[..under_way.len() - 1], 1, 1).as_bytes());
    let track = [ais_line(b'A', &under_way, 1, 1), ais_line(b'B', &moved_on, 1, 1), ais_line(b'A', &jumped, 1, 1)].concat();
    add(&mut out, "ais_line", "track-with-a-jump".into(), track.as_bytes());
    for (name, lines) in ais_several() {
        add(&mut out, "ais_line", name.into(), lines.as_bytes());
    }
    let mut wrong_sum = ais_line(b'A', &under_way, 1, 1).into_bytes();
    wrong_sum[20] ^= 1;
    add(&mut out, "ais_line", "wrong-checksum".into(), &wrong_sum);

    // ---- frames aircraft broadcast: built here from the layout, no recording, a made-up address ----
    let pair = |lat: f64, lon: f64| [adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(11, 0xC38, lat, lon, false)), adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(11, 0xC38, lat, lon, true))].concat();
    add(&mut out, "adsb_frame", "position-pair".into(), &pair(52.2572, 3.9194));
    add(&mut out, "adsb_frame", "pair-then-three-kilometres-on".into(), &[pair(52.2572, 3.9194), pair(52.2842, 3.9194)].concat());
    add(&mut out, "adsb_frame", "pair-then-a-jump".into(), &[pair(52.2572, 3.9194), pair(48.1, 11.5)].concat());
    // the frames of two aircraft mixed, a made-up address each: an even of each, then an
    // odd of each; and one aircraft's pair with four frames of another between its two
    let of = |address: u32, lat: f64, lon: f64, odd: bool| adsb_frame(ADSB_DF17, address, adsb_position(11, 0xC38, lat, lon, odd));
    add(&mut out, "adsb_frame", "two-aircraft-mixed".into(), &[of(0x00_0101, 52.2572, 3.9194, false), of(0x00_0102, 46.5, 9.8, false), of(0x00_0102, 46.5, 9.8, true), of(0x00_0101, 52.2572, 3.9194, true), of(0x00_0102, 46.502, 9.8, false)].concat());
    // a sender that is not a transponder (format 18, control field 0) under the address of
    // one that is, their frames in turn: two senders, each with its own pair
    let other = |address: u32, lat: f64, lon: f64, odd: bool| adsb_frame(18 << 3, address, adsb_position(11, 0xC38, lat, lon, odd));
    add(&mut out, "adsb_frame", "a-transponder-and-another-sender-under-one-address".into(), &[of(0x00_0101, 52.2572, 3.9194, false), other(0x00_0101, 46.5, 9.8, false), of(0x00_0101, 52.2572, 3.9194, true), other(0x00_0101, 46.5, 9.8, true)].concat());
    // three aircraft and then a fourth, an odd report first: more senders than a table of two holds
    add(&mut out, "adsb_frame", "more-aircraft-than-a-small-table-holds".into(), &[of(0x00_0101, 52.2572, 3.9194, false), of(0x00_0102, 46.5, 9.8, false), of(0x00_0103, 40.0, 20.0, true), of(0x00_0104, 52.2572, 3.9194, true), of(0x00_0101, 52.2572, 3.9194, true)].concat());
    // one aircraft that is a tenth of a degree north a second later: more than a pair
    // allows, and the place it gives is a zone off
    add(&mut out, "adsb_frame", "a-pair-from-an-aircraft-that-moved-too-far".into(), &[of(0x00_0102, 46.5, 9.8, true), of(0x00_0102, 46.6, 9.8, false)].concat());
    add(&mut out, "adsb_frame", "a-pair-too-far-apart-with-another-aircraft-between".into(), &[of(0x00_0101, 52.2572, 3.9194, false), of(0x00_0102, 46.5, 9.8, false), of(0x00_0102, 46.5, 9.8, true), of(0x00_0102, 46.5, 9.8, false), of(0x00_0102, 46.5, 9.8, true), of(0x00_0101, 52.2572, 3.9194, true), of(0x00_0101, 52.2572, 3.9194, false)].concat());
    add(&mut out, "adsb_frame", "pair-in-the-south".into(), &pair(-33.9, -151.2));
    add(&mut out, "adsb_frame", "pair-beyond-87-north".into(), &pair(89.5, 100.0));
    let straddle = [adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(11, 0xC38, 86.9999, 10.0, false)), adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(11, 0xC38, 87.0001, 10.0, true))].concat();
    add(&mut out, "adsb_frame", "pair-across-a-zone-change".into(), &straddle);
    add(&mut out, "adsb_frame", "height-from-navigation".into(), &adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(20, 3_500, 10.0, 20.0, false)));
    add(&mut out, "adsb_frame", "velocity-over-ground".into(), &adsb_frame(ADSB_DF17, 0x00_0101, adsb_velocity(1, (1, 9), (1, 160), (1, 14), (0, 23))));
    add(&mut out, "adsb_frame", "velocity-supersonic-full-fields".into(), &adsb_frame(ADSB_DF17, 0x00_0101, adsb_velocity(2, (0, 1023), (1, 0), (0, 511), (1, 127))));
    add(&mut out, "adsb_frame", "velocity-through-air".into(), &adsb_frame(ADSB_DF17, 0x00_0101, adsb_velocity(3, (1, 694), (1, 376), (1, 37), (0, 0))));
    add(&mut out, "adsb_frame", "another-message".into(), &adsb_frame(ADSB_DF17, 0x00_0101, 28 << 51 | 1 << 48));
    add(&mut out, "adsb_frame", "format-18-own-address".into(), &adsb_frame(18 << 3, 0x00_0102, adsb_position(12, 0x010, 1.0, 2.0, true)));
    add(&mut out, "adsb_frame", "format-18-not-read".into(), &adsb_frame(18 << 3 | 2, 0x00_0102, adsb_position(12, 0x010, 1.0, 2.0, true)));
    add(&mut out, "adsb_frame", "another-format".into(), &adsb_frame(20 << 3, 0x00_0101, 0));
    let mut wrong_parity = adsb_frame(ADSB_DF17, 0x00_0101, adsb_position(11, 0xC38, 52.2572, 3.9194, false));
    wrong_parity[8] ^= 0x04;
    add(&mut out, "adsb_frame", "wrong-parity".into(), &wrong_parity);
    add(&mut out, "adsb_frame", "half-a-frame".into(), &wrong_parity[..7]);

    out
}

/// A made-up sensor unit: numbers its records as the telemetry contract says and writes
/// them with `sensor-ingest`'s own writer. No unit firmware exists.
pub struct SensorUnit {
    pub key: u32,
    pub boot: u32,
    pub seq: u64,
    pub minor: u8,
    pub synchronised: bool,
    /// The monotonic time of the next record, in place of ten milliseconds a record.
    pub at_us: Option<u64>,
}

impl SensorUnit {
    pub fn new(slot: usize) -> Self {
        SensorUnit { key: rf_fuzz::SENSOR_KEYS[slot], boot: 1, seq: 0, minor: 0, synchronised: true, at_us: None }
    }

    pub fn record(&mut self, body: sensor_ingest::Body<'_>) -> Vec<u8> {
        use sensor_ingest::{Header, Record, TimeSource, UnitTime};
        let mono_us = self.at_us.take().unwrap_or(self.seq * 10_000);
        let time = if self.synchronised {
            UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000u64.saturating_add(mono_us)), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
        } else {
            UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None }
        };
        let header = Header { minor: self.minor, key_ref: self.key, boot: self.boot, seq: self.seq, time };
        self.seq += 1;
        let mut buf = [0u8; sensor_ingest::MAX_RECORD];
        let n = sensor_ingest::encode(&Record { header, body }, &mut buf).expect("the record fits the layout");
        buf[..n].to_vec()
    }

    pub fn boot_report(&mut self, measurement: [u8; 32], reason: sensor_ingest::Reason) -> Vec<u8> {
        self.record(sensor_ingest::Body::Boot(sensor_ingest::BootReport { firmware_version: 0x0001_0000, version_counter: 3, measurement, reason }))
    }
    pub fn heartbeat(&mut self, dropped: u32) -> Vec<u8> {
        self.record(sensor_ingest::Body::Heartbeat(sensor_ingest::Heartbeat { dropped, buffered: 1 }))
    }
    pub fn health(&mut self, conditions: sensor_ingest::OpSet) -> Vec<u8> {
        self.record(sensor_ingest::Body::Health(sensor_ingest::Health { conditions, temperature_dc: 412, band_plan: 2, gain_mode: 1 }))
    }
    pub fn observation(&mut self, detail: sensor_ingest::Detail<'_>) -> Vec<u8> {
        self.record(sensor_ingest::Body::Observation(sensor_ingest::Observation {
            gain: 1,
            uncertainty_cdb: 200,
            centre_khz: 868_300,
            width_khz: 600,
            window_us: 1_000_000,
            value_cdb: -10_400,
            unit: sensor_ingest::Unit::CentiDbfs,
            detail,
        }))
    }
    pub fn aggregate(&mut self) -> Vec<u8> {
        self.observation(sensor_ingest::Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: 12 })
    }
    /// One record of every kind: a boot report, a heartbeat, a health record, the three
    /// kinds of observation and an update status.
    pub fn session(&mut self) -> Vec<Vec<u8>> {
        use sensor_ingest::{Body, Detail, OpSet, Reason, UpdateState, UpdateStatus};
        vec![
            self.boot_report(rf_fuzz::SENSOR_MEASUREMENT, Reason::PowerOn),
            self.heartbeat(0),
            self.health(OpSet::EMPTY),
            self.aggregate(),
            self.observation(Detail::Burst { offset_us: 1_000, duration_us: 4_000 }),
            self.observation(Detail::Message { protocol: 1, bytes: &pack_of_every_kind() }),
            self.record(Body::Update(UpdateStatus { state: UpdateState::Kept, slot: 1, version_counter: 3 })),
        ]
    }
}

/// Records as events through one slot's channel, 100 ms apart.
pub fn through(slot: u8, records: &[Vec<u8>]) -> Vec<u8> {
    records.iter().flat_map(|r| event(slot, 1_000, r)).collect()
}

fn sensor_seeds(out: &mut Vec<Seed>) {
    use sensor_ingest::{Op, OpSet, Reason};
    const T: &str = "sensor_ingest";
    // ---- records from a sensor unit: one of every kind, then what a table must refuse ----
    let session = SensorUnit::new(0).session();
    add(out, T, "session".into(), &through(0, &session));
    // the same recording played again
    add(out, T, "replayed".into(), &[through(0, &session), through(0, &session)].concat());
    // a restart, then the earlier boot's records once more
    let mut unit = SensorUnit::new(0);
    let earlier = unit.session();
    unit.boot = 2;
    unit.seq = 0;
    let later = vec![unit.boot_report(rf_fuzz::SENSOR_MEASUREMENT, Reason::Watchdog), unit.aggregate()];
    add(out, T, "restart".into(), &[through(0, &earlier), through(0, &later), through(0, &earlier[1..4])].concat());
    // two sensors, and a record of one through the channel of the other
    let other = SensorUnit::new(1).session();
    add(out, T, "two-sensors".into(), &[through(0, &session[..3]), through(1, &other), through(0, &other[3..4])].concat());
    // seventy records with two held back: one comes ten late, one sixty-seven late
    let mut unit = SensorUnit::new(0);
    let numbered: Vec<_> = (0..70).map(|_| unit.heartbeat(0)).collect();
    let mut late: Vec<_> = numbered.iter().enumerate().filter(|(i, _)| *i != 2 && *i != 59).map(|(_, r)| r.clone()).collect();
    late.push(numbered[59].clone());
    late.push(numbered[2].clone());
    add(out, T, "out-of-order".into(), &through(0, &late));
    // sixty records at one moment, against a burst of twenty
    let mut unit = SensorUnit::new(1);
    let flood: Vec<u8> = (0..60).flat_map(|_| event(1, 0, &unit.heartbeat(0))).collect();
    add(out, T, "flood".into(), &flood);
    // a heartbeat, five seconds of nothing, a datagram no channel could open, a heartbeat
    let mut unit = SensorUnit::new(0);
    let mut silence = event(0, 0, &unit.heartbeat(0));
    silence.extend(event(0x04 | 3, 50, &[]));
    silence.extend(event(2, 1, &[0]));
    silence.extend(event(2, 1, &[3]));
    silence.extend(event(0, 1, &unit.heartbeat(0)));
    silence.extend(event(3, 1, &[]));
    add(out, T, "silence".into(), &silence);
    // what records can state: every health condition, another measurement, drops, a clock never set
    let mut unit = SensorUnit::new(0);
    let all = sensor_ingest::HEALTH_CONDITIONS.iter().fold(OpSet::EMPTY, |set, op| set.with(*op));
    let mut stated = vec![unit.boot_report([0x77; 32], Reason::Update), unit.health(all), unit.heartbeat(5), unit.heartbeat(9)];
    unit.synchronised = false;
    stated.push(unit.heartbeat(9));
    stated.push(unit.health(OpSet::of(Op::Tamper)));
    add(out, T, "conditions".into(), &through(0, &stated));
    // a later minor version: a reserved byte in use and a longer body
    let mut unit = SensorUnit::new(0);
    unit.minor = 2;
    let mut newer = unit.heartbeat(1);
    newer[3] = 0x80;
    newer.extend_from_slice(&[1, 2, 3, 4]);
    newer[42..44].copy_from_slice(&12u16.to_le_bytes());
    add(out, T, "later-minor".into(), &through(0, &[newer, unit.aggregate()]));
    // lists of bursts: one of six, one as long as the first table's limit allows, one of
    // a single burst; then lists no table takes: half a burst cut off, half a burst more,
    // a burst of no length, one that began before the one before it, and one longer than
    // the limit
    let mut unit = SensorUnit::new(0);
    let hops = |n: u32| (0..n).map(|i| (i * 4_000, 868_250 + (i % 12) * 500)).collect::<Vec<_>>();
    let good = unit.burst_list(100_000, &hops(6));
    let most = unit.burst_list(200_000, &hops(16));
    let one = unit.burst_list(300_000, &hops(1));
    let resized = |record: &[u8], len: usize| {
        let mut bytes = record.to_vec();
        bytes.resize(len, 0);
        bytes[42..44].copy_from_slice(&((len - 44) as u16).to_le_bytes());
        bytes
    };
    let entries = 44 + 20;
    let cut = resized(&unit.burst_list(400_000, &hops(3)), entries + 40);
    let more = resized(&unit.burst_list(500_000, &hops(3)), entries + 56);
    let mut empty = unit.burst_list(600_000, &hops(3));
    empty[entries + 16 + 4..entries + 16 + 8].fill(0);
    let mut backwards = unit.burst_list(700_000, &hops(3));
    backwards[entries + 16..entries + 20].copy_from_slice(&9_000u32.to_le_bytes());
    let long = unit.burst_list(800_000, &hops(17));
    add(out, T, "lists".into(), &through(0, &[good, most, one, cut, more, empty, backwards, long]));
    // a band's noise floor: one reading; then readings no table takes: from none of the
    // window, from more than all of it, with a reserved byte set, a byte short and a byte
    // long; then one more that is taken
    let mut unit = SensorUnit::new(0);
    let good = unit.floor(0, -10_400, 900);
    let with = |record: Vec<u8>, at: usize, bytes: &[u8]| {
        let mut record = record;
        record[at..at + bytes.len()].copy_from_slice(bytes);
        record
    };
    let none = with(unit.floor(100_000, -10_400, 900), entries, &[0, 0]);
    let over = with(unit.floor(200_000, -10_400, 900), entries, &1_001u16.to_le_bytes());
    let reserved = with(unit.floor(300_000, -10_400, 900), entries + 3, &[1]);
    let short = resized(&unit.floor(400_000, -10_400, 900), entries + 3);
    let longer = resized(&unit.floor(500_000, -10_400, 900), entries + 5);
    let again = unit.floor(600_000, -9_000, 1_000);
    add(out, T, "floor".into(), &through(0, &[good, none, over, reserved, short, longer, again]));
    // a span that stays on air: one that is taken; then ones no table takes: on air for
    // more than all of its window, with a flag that has no meaning, with a period as long
    // as the window, a byte short and a byte long; then one whose time on air was not
    // measured, which is taken
    let mut unit = SensorUnit::new(0);
    let good = unit.span(0, 5_801_000, Some(1_000), 0, None);
    let over = with(unit.span(400_000, 5_801_000, Some(1_000), 0, None), entries + 2, &1_001u16.to_le_bytes());
    let flag = with(unit.span(800_000, 5_801_000, Some(1_000), 0, None), entries + 4, &[2]);
    let period = with(unit.span(1_200_000, 5_801_000, Some(500), 500, Some(800)), entries + 8, &400_000u32.to_le_bytes());
    let short = resized(&unit.span(1_600_000, 5_801_000, Some(1_000), 0, None), entries + 11);
    let longer = resized(&unit.span(2_000_000, 5_801_000, Some(1_000), 0, None), entries + 13);
    let unmeasured = unit.span(2_400_000, 5_801_000, None, 0, None);
    add(out, T, "span".into(), &through(0, &[good, over, flag, period, short, longer, unmeasured]));
}

impl SensorUnit {
    /// A burst record: one millisecond of energy that began at `t_us` of the unit's
    /// clock, `offset_us` into the stretch the record is over, on `khz`.
    pub fn burst(&mut self, t_us: u64, offset_us: u32, khz: u32) -> Vec<u8> {
        self.at_us = Some(t_us - offset_us as u64);
        self.record(sensor_ingest::Body::Observation(sensor_ingest::Observation {
            gain: 1,
            uncertainty_cdb: 150,
            centre_khz: khz,
            width_khz: 200,
            window_us: offset_us + 1_000,
            value_cdb: -6_200,
            unit: sensor_ingest::Unit::CentiDbm,
            detail: sensor_ingest::Detail::Burst { offset_us, duration_us: 1_000 },
        }))
    }
    /// A reading of the noise floor of the band [`SensorUnit::observation`] names, over
    /// the 100 ms from `t_us` of the unit's clock.
    pub fn floor(&mut self, t_us: u64, floor_cdb: i16, covered_pm: u16) -> Vec<u8> {
        self.at_us = Some(t_us);
        self.record(sensor_ingest::Body::Observation(sensor_ingest::Observation {
            gain: 1,
            uncertainty_cdb: 200,
            centre_khz: 868_300,
            width_khz: 600,
            window_us: 100_000,
            value_cdb: floor_cdb,
            unit: sensor_ingest::Unit::CentiDbfs,
            detail: sensor_ingest::Detail::Floor { covered_pm },
        }))
    }
    /// A span 6 MHz wide on `khz`, 15 dB over the floor, as measured over the 400 ms
    /// from `t_us` of the unit's clock.
    pub fn span(&mut self, t_us: u64, khz: u32, on_air_pm: Option<u16>, starts: u16, period_us: Option<u32>) -> Vec<u8> {
        self.at_us = Some(t_us);
        self.record(sensor_ingest::Body::Observation(sensor_ingest::Observation {
            gain: 1,
            uncertainty_cdb: 200,
            centre_khz: khz,
            width_khz: 6_000,
            window_us: 400_000,
            value_cdb: -6_150,
            unit: sensor_ingest::Unit::CentiDbfs,
            detail: sensor_ingest::Detail::Span { above_floor_cdb: 1_500, on_air_pm, clipped: false, starts, period_us },
        }))
    }
    /// One record with a list of bursts: each one millisecond of energy, `(start, kHz)`
    /// with the start counted from `t_us` of the unit's clock, in the order they began.
    pub fn burst_list(&mut self, t_us: u64, bursts: &[(u32, u32)]) -> Vec<u8> {
        use sensor_ingest::{BurstList, ListedBurst};
        let listed: Vec<ListedBurst> =
            bursts.iter().map(|(offset_us, khz)| ListedBurst { offset_us: *offset_us, duration_us: 1_000, centre_khz: *khz, width_khz: 200, value_cdb: -6_200 }).collect();
        let (low, high) = (bursts.iter().map(|b| b.1).min().unwrap() - 100, bursts.iter().map(|b| b.1).max().unwrap() + 100);
        let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
        self.at_us = Some(t_us);
        self.record(sensor_ingest::Body::Observation(sensor_ingest::Observation {
            gain: 1,
            uncertainty_cdb: 150,
            centre_khz: low + (high - low) / 2,
            width_khz: high - low,
            window_us: bursts.iter().map(|b| b.0).max().unwrap() + 1_000,
            value_cdb: -6_200,
            unit: sensor_ingest::Unit::CentiDbm,
            detail: sensor_ingest::Detail::Bursts(BurstList::pack(&listed, &mut packed).expect("a list the layout holds")),
        }))
    }
    /// The packets of [`SensorUnit::hopper`], `per_record` to a list.
    pub fn hopper_lists(&mut self, seed: u64, t0_us: u64, per_record: usize) -> Vec<Vec<u8>> {
        let mut x = seed;
        let packets: Vec<(u64, u32)> = (0..20u64)
            .map(|n| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (t0_us + n * 4_000, 868_250 + ((x >> 33) % 12) as u32 * 500)
            })
            .collect();
        packets
            .chunks(per_record)
            .map(|chunk| {
                let t_us = chunk[0].0;
                let bursts: Vec<(u32, u32)> = chunk.iter().map(|(t, khz)| ((t - t_us) as u32, *khz)).collect();
                self.burst_list(t_us, &bursts)
            })
            .collect()
    }
    /// A heartbeat at `t_us` that says the unit holds nothing back.
    pub fn idle_heartbeat(&mut self, t_us: u64) -> Vec<u8> {
        self.at_us = Some(t_us);
        self.record(sensor_ingest::Body::Heartbeat(sensor_ingest::Heartbeat { dropped: 0, buffered: 0 }))
    }
    /// Twenty packets of a made-up hopper from `t0_us`: one every 4 ms, on one of twelve
    /// channels 500 kHz apart from 868.25 MHz.
    pub fn hopper(&mut self, seed: u64, t0_us: u64) -> Vec<Vec<u8>> {
        let mut x = seed;
        (0..20u64)
            .map(|n| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                self.burst(t0_us + n * 4_000, (n % 3) as u32 * 500, 868_250 + ((x >> 33) % 12) as u32 * 500)
            })
            .collect()
    }
}

/// Seeds for the path from a unit's records to events: every record is through the
/// channel of the one sensor a `sensor_detect` run enrols.
fn detect_seeds(out: &mut Vec<Seed>) {
    use sensor_ingest::{Detail, Reason};
    const T: &str = "sensor_detect";
    let then_end = |records: &[Vec<u8>]| [through(0, records), event(3, 1, &[])].concat();
    // a link in one window, ended by a heartbeat a window later
    let mut unit = SensorUnit::new(0);
    let mut link = vec![unit.boot_report(rf_fuzz::SENSOR_MEASUREMENT, Reason::PowerOn)];
    link.extend(unit.hopper(1, 400_000));
    link.push(unit.idle_heartbeat(1_200_000));
    add(out, T, "link".into(), &through(0, &link));
    // the same link with every second pair of records swapped, and the sensor then silent
    let mut swapped = link[1..21].to_vec();
    swapped.chunks_mut(2).for_each(|pair| pair.swap(0, 1));
    add(out, T, "swapped".into(), &then_end(&swapped));
    // a link over the end of a window, then two records the link held back
    let mut unit = SensorUnit::new(0);
    let mut late = unit.hopper(2, 760_000);
    late.push(unit.burst(799_000, 0, 870_250));
    late.push(unit.burst(2_100_000, 0, 870_250));
    late.push(unit.burst(1_700_000, 0, 870_250));
    add(out, T, "late".into(), &then_end(&late));
    // a link, a restart, and the new boot's clock back near zero
    let mut unit = SensorUnit::new(0);
    let mut restart = unit.hopper(3, 60_000_000);
    (unit.boot, unit.seq) = (2, 0);
    restart.push(unit.boot_report(rf_fuzz::SENSOR_MEASUREMENT, Reason::Watchdog));
    restart.extend(unit.hopper(4, 12_000));
    add(out, T, "restart".into(), &then_end(&restart));
    // a unit whose clock was never set, but for one record
    let mut unit = SensorUnit::new(0);
    unit.synchronised = false;
    let mut unset = unit.hopper(5, 400_000);
    unit.synchronised = true;
    unset.push(unit.burst(480_000, 0, 868_250)); // the link's next packet
    unit.synchronised = false;
    unset.extend(unit.hopper(6, 800_000));
    add(out, T, "no-clock".into(), &then_end(&unset));
    // a link whose records do not all arrive: three numbers are passed over in the first
    // window, and during the second a heartbeat counts nine observations the unit dropped
    let mut unit = SensorUnit::new(0);
    let mut thinned = unit.hopper(7, 400_000);
    thinned.drain(5..8);
    unit.at_us = Some(600_000);
    thinned.push(unit.heartbeat(0));
    thinned.extend(unit.hopper(8, 800_000));
    unit.at_us = Some(1_000_000);
    thinned.push(unit.heartbeat(9));
    thinned.push(unit.burst(1_200_000, 0, 868_250));
    add(out, T, "thinned".into(), &then_end(&thinned));
    // the first link again, its twenty packets in three records: a list of nine, a list
    // of nine that the link held back until after the last, and a list of two
    let mut unit = SensorUnit::new(0);
    let mut lists = vec![unit.boot_report(rf_fuzz::SENSOR_MEASUREMENT, Reason::PowerOn)];
    lists.extend(unit.hopper_lists(1, 400_000, 9));
    lists.swap(2, 3);
    lists.push(unit.idle_heartbeat(1_200_000));
    add(out, T, "lists".into(), &through(0, &lists));
    // A band's noise floor, read every 100 ms: twice where it belongs, four times 24 dB
    // up, once from a tenth of its window, once for another band, four times where it
    // belongs again, and once more for a moment already passed.
    let mut unit = SensorUnit::new(0);
    let mut floor: Vec<Vec<u8>> = [-10_400, -10_350, -8_000, -8_000, -7_950, -8_000].iter().enumerate().map(|(i, f)| unit.floor(i as u64 * 100_000, *f, 1_000)).collect();
    floor.push(unit.floor(600_000, -10_400, 100));
    let mut elsewhere = unit.floor(600_000, -8_000, 1_000);
    elsewhere[44 + 4..44 + 8].copy_from_slice(&915_000u32.to_le_bytes());
    floor.push(elsewhere);
    floor.extend((7..11u64).map(|i| unit.floor(i * 100_000, -10_400, 1_000)));
    floor.push(unit.floor(300_000, -8_000, 1_000));
    add(out, T, "floor".into(), &then_end(&floor));
    // What stays on air, in windows of 400 ms. A carrier: seen, then on air all of five
    // windows. Beside it from the second window something that is on half the time with a
    // period of 800 µs. The carrier's seventh window never comes; its eighth does. Last, a
    // span of a window long passed.
    let mut unit = SensorUnit::new(0);
    let mut spans = Vec::new();
    for k in 0..6u64 {
        spans.push(unit.span(k * 400_000, 5_801_000, (k > 0).then_some(1_000), 0, None));
        if k >= 1 {
            let measured = k > 1;
            spans.push(unit.span(k * 400_000, 5_820_000, measured.then_some(500), if measured { 500 } else { 0 }, measured.then_some(800)));
        }
    }
    spans.push(unit.span(7 * 400_000, 5_801_000, Some(1_000), 0, None));
    spans.push(unit.span(2 * 400_000, 5_801_000, Some(1_000), 0, None));
    add(out, T, "stays-on-air".into(), &then_end(&spans));
    // one list over three windows, and a list that begins inside a window already ended
    let mut unit = SensorUnit::new(0);
    let over = vec![
        unit.burst_list(390_000, &[(0, 868_250), (5_000, 868_750), (15_000, 869_250), (415_000, 869_750), (900_000, 870_250)]),
        unit.burst_list(700_000, &[(0, 868_250), (95_000, 868_750), (600_000, 869_250)]),
    ];
    add(out, T, "list-over-windows".into(), &then_end(&over));
    // what a unit received and decoded, and what it could not
    let mut unit = SensorUnit::new(0);
    let frame = dji_frame(b"HP-SEED-DJI-0001", 8_203_047, 4_886_922, (8_203_100, 4_886_900), (8_203_200, 4_887_000));
    let broadcasts = vec![
        unit.observation(Detail::Message { protocol: 1, bytes: &pack_of_every_kind() }),
        unit.observation(Detail::Message { protocol: 2, bytes: &frame }),
        unit.observation(Detail::Message { protocol: 1, bytes: &pack_of_every_kind()[3..28] }),
        unit.observation(Detail::Message { protocol: 2, bytes: &frame[..40] }),
        unit.aggregate(),
    ];
    add(out, T, "broadcasts".into(), &through(0, &broadcasts));
    // bursts as near the end of the clock's range as a record can state: the stretch a
    // record is over has to end inside the range
    let mut unit = SensorUnit::new(0);
    let end: Vec<_> = (0..6u64).map(|n| unit.burst(u64::MAX - 1_000 - 5 + n, (n as u32 % 2) * 3, 868_250)).collect();
    add(out, T, "end-of-range".into(), &then_end(&end));
}

/// One command for the unit a `sensor_command` run starts with, as its node would write it.
pub fn command(boot: u32, seq: u64, order: sensor_command::Order) -> Vec<u8> {
    use sensor_command::{Command, Header};
    let header = Header { minor: 0, key_ref: rf_fuzz::SENSOR_KEYS[0], boot, seq };
    let mut buf = [0u8; sensor_command::MAX_COMMAND];
    let n = sensor_command::encode(&Command { header, order }, &mut buf).expect("the command fits the layout");
    buf[..n].to_vec()
}

/// A moment late in 2026, microseconds since the Unix epoch.
pub const NOON: u64 = 1_798_200_000_000_000;

/// The unit sends what it has, 1 ms on. With nothing else set it is a boot report,
/// number 0, and a heartbeat, number 1; a second later, a heartbeat alone.
pub fn unit_sends() -> Vec<u8> {
    event(1, 10, &[])
}

/// Each datagram to the unit, 1 ms apart.
pub fn to_unit(commands: &[Vec<u8>]) -> Vec<u8> {
    commands.iter().flat_map(|c| event(0, 10, c)).collect()
}

fn command_seeds(out: &mut Vec<Seed>) {
    use sensor_command::Order;
    use sensor_ingest::TimeSource;
    const T: &str = "sensor_command";
    const BOOT: u32 = rf_fuzz::COMMAND_BOOT;
    let time = |echo_seq: u64, uncertainty_us: u32| Order::Time { echo_seq, wall_us: NOON, uncertainty_us, source: TimeSource::Sntp };
    let offer = |version_counter: u32| Order::OfferUpdate { version_counter, length: 900_000, measurement: [0x77; 32] };
    // ---- commands to a sensor unit: one of every kind, then what a unit must refuse ----
    let session = vec![
        command(BOOT, 0, time(1, 20_000)),
        command(BOOT, 1, Order::BandPlan { index: 2 }),
        command(BOOT, 2, Order::GainMode { mode: 1 }),
        command(BOOT, 3, Order::SelfTest),
        command(BOOT, 4, offer(4)),
    ];
    add(out, T, "session".into(), &[unit_sends(), to_unit(&session)].concat());
    // the same recording played again
    add(out, T, "replayed".into(), &[unit_sends(), to_unit(&session), to_unit(&session)].concat());
    // a commanded restart; the earlier boot's commands once more; then the new boot's
    let after = vec![command(BOOT + 1, 0, Order::BandPlan { index: 3 }), command(BOOT + 1, 1, time(1, 20_000))];
    add(
        out,
        T,
        "restart".into(),
        &[unit_sends(), to_unit(&session[..2]), to_unit(&[command(BOOT, 9, Order::Restart)]), to_unit(&session[2..]), unit_sends(), to_unit(&after)].concat(),
    );
    // the unit starts again on its own; a command for the boot that is over
    add(out, T, "own-restart".into(), &[to_unit(&session[1..2]), event(3, 10, &[]), to_unit(&session[2..3]), to_unit(&after[..1])].concat());
    // no channel: nothing is taken; a heartbeat of the old channel is not answered on the new
    add(
        out,
        T,
        "channel".into(),
        &[unit_sends(), event(2, 10, &[0]), to_unit(&session[1..2]), event(2, 10, &[1]), to_unit(&session[..2])].concat(),
    );
    // what a unit refuses for what it asks: outside the table, an older image, another sensor, a late number
    let mut other = command(BOOT, 0, Order::SelfTest);
    other[4] ^= 3;
    let asks = vec![
        command(BOOT, 0, Order::BandPlan { index: 4 }),
        command(BOOT, 0, Order::GainMode { mode: 200 }),
        command(BOOT, 0, offer(2)),
        other,
        command(BOOT, 5, Order::SelfTest),
        command(BOOT, 3, Order::SelfTest),
    ];
    add(out, T, "refused".into(), &to_unit(&asks));
    // time: an answer to a record that is no heartbeat, one that comes after 200 ms, a second answer to one heartbeat
    let late = [unit_sends(), event(0x04, 2, &command(BOOT, 0, time(1, 20_000)))].concat();
    add(out, T, "time-late".into(), &late);
    add(
        out,
        T,
        "time-answers".into(),
        &[unit_sends(), to_unit(&[command(BOOT, 0, time(0, 20_000)), command(BOOT, 0, time(1, 20_000)), command(BOOT, 1, time(1, 20_000))])].concat(),
    );
    // the highest number uses up the boot's numbers
    add(out, T, "numbers-used-up".into(), &to_unit(&[command(BOOT, u64::MAX, Order::SelfTest), command(BOOT, 0, Order::Restart)]));
    // a later minor version: a reserved byte in use and a longer body
    let mut newer = command(BOOT, 0, Order::BandPlan { index: 1 });
    newer[1] = 2;
    newer[3] = 0x80;
    newer.extend_from_slice(&[1, 2, 3, 4]);
    newer[20..22].copy_from_slice(&8u16.to_le_bytes());
    add(out, T, "later-minor".into(), &to_unit(&[newer, command(BOOT, 1, Order::SelfTest)]));
}

/// The two top bits of the last byte of a random Bluetooth address: a static one, and a
/// resolvable private one.
pub const STATIC: u8 = 0xC0;
pub const RESOLVABLE: u8 = 0x40;

/// The `n`th made-up Bluetooth address with these top bits.
pub fn sender(top: u8, n: u16) -> [u8; 6] {
    [n as u8, (n >> 8) as u8, 0x5E, 0xED, 0x00, top | 0x05]
}

/// One Bluetooth event with a legacy advertising report per sender, each with no data:
/// event type, address type, address, data length, RSSI, as `rid_ingest::hci` walks
/// them.
pub fn adv_event(senders: &[(u8, [u8; 6])]) -> Vec<u8> {
    let mut e = vec![hci::EV_LE_META, 0, hci::SUBEV_ADV_REPORT, senders.len() as u8];
    for (addr_type, addr) in senders {
        e.extend_from_slice(&[0x03, *addr_type]);
        e.extend_from_slice(addr);
        e.extend_from_slice(&[0, 0xB0]);
    }
    e[1] = (e.len() - 2) as u8;
    e
}

/// A scan result for a made-up network: the replay's one without Remote ID, with the
/// BSSID and the chanspec replaced at the offsets `rid_ingest::escan` reads them.
pub fn scan_result(n: u8, chanspec: u16) -> Vec<u8> {
    let (mut r, bss) = (STEPS[9].bytes.to_vec(), escan::ESCAN_FIXED);
    r[bss + 8..bss + 14].copy_from_slice(&[0x02, 0x00, 0x5E, 0xED, 0x00, n]);
    r[bss + 72..bss + 74].copy_from_slice(&chanspec.to_le_bytes());
    r
}

/// One line of text round a payload given as fields `(value, bits)` in order, each of
/// at most 63 bits: six bits a character, the fill that makes them whole, and the checksum.
pub fn ais_line(channel: u8, fields: &[(i64, u32)], fragments: u8, fragment: u8) -> String {
    let mut bits = Vec::new();
    for (value, count) in fields {
        assert!(*count < 64, "a field of {count} bits");
        bits.extend((0..*count).rev().map(|at| (value >> at) & 1 == 1));
    }
    let fill = (6 - bits.len() % 6) % 6;
    let chars: String = bits
        .chunks(6)
        .map(|six| {
            let v = six.iter().fold(0u8, |v, bit| v << 1 | *bit as u8) << (6 - six.len());
            (if v < 40 { v + 48 } else { v + 56 }) as char
        })
        .collect();
    let body = format!("AIVDM,{fragments},{fragment},,{},{chars},{fill}", channel as char);
    format!("!{body}*{:02X}\r\n", body.bytes().fold(0u8, |sum, c| sum ^ c))
}

/// A large vessel's position report: type 1, under way, the fields in the layout's order.
pub fn ais_class_a(mmsi: i64, lon: i64, lat: i64, speed: i64) -> Vec<(i64, u32)> {
    vec![(1, 6), (0, 2), (mmsi, 30), (0, 4), (12, 8), (speed, 10), (1, 1), (lon, 28), (lat, 27), (1_234, 12), (121, 9), (17, 6), (1, 2), (0, 3), (1, 1), (0x2_4f31, 19)]
}

/// A small craft's position report: type 18 from a carrier-sense unit.
pub fn ais_class_b(mmsi: i64, lon: i64, lat: i64) -> Vec<(i64, u32)> {
    vec![(18, 6), (0, 2), (mmsi, 30), (0, 8), (51, 10), (1, 1), (lon, 28), (lat, 27), (3_490, 12), (511, 9), (17, 6), (0, 2), (0b1011101, 7), (1, 1), (0b110_0000_0000_0000_0110, 19)]
}

/// The first byte of a frame of downlink format 17 from a transponder that says it is airborne.
pub const ADSB_DF17: u8 = 17 << 3 | 5;

/// A frame aircraft broadcast: the first byte, a 24-bit address, the 56-bit message, and
/// the parity that is right, worked out here by long division on the bits.
pub fn adsb_frame(first: u8, address: u32, me: u64) -> Vec<u8> {
    let mut frame = vec![first];
    frame.extend_from_slice(&address.to_be_bytes()[1..]);
    frame.extend_from_slice(&me.to_be_bytes()[1..]);
    let mut bits: Vec<bool> = frame.iter().flat_map(|byte| (0..8).rev().map(move |at| byte >> at & 1 == 1)).collect();
    bits.extend([false; 24]);
    // x²⁴ + x²³ + … + x¹² + x¹⁰ + x³ + 1, the highest power first
    let generator: Vec<bool> = (0..=24).rev().map(|power| power >= 12 || matches!(power, 10 | 3 | 0)).collect();
    for at in 0..bits.len() - 24 {
        if bits[at] {
            for (k, g) in generator.iter().enumerate() {
                bits[at + k] ^= g;
            }
        }
    }
    let rest = bits[bits.len() - 24..].iter().fold(0u32, |rest, bit| rest << 1 | *bit as u32);
    frame.extend_from_slice(&rest.to_be_bytes()[1..]);
    frame
}

/// The message of an airborne position report for a place in degrees, with the position
/// coded as the sources write it, in floating point.
pub fn adsb_position(type_code: u64, altitude: u64, lat: f64, lon: f64, odd: bool) -> u64 {
    let modulo = |x: f64, y: f64| x - y * (x / y).floor();
    let i = odd as u8 as f64;
    let zone = 360.0 / (60.0 - i);
    let yz = (131_072.0 * modulo(lat, zone) / zone + 0.5).floor();
    let recovered = zone * (yz / 131_072.0 + (lat / zone).floor());
    let zones = adsb_decoder::cpr::longitude_zones((recovered * 1e9).round() as i64) as f64;
    let wide = 360.0 / (zones - i).max(1.0);
    let xz = (131_072.0 * modulo(lon, wide) / wide + 0.5).floor();
    type_code << 51 | altitude << 36 | (odd as u64) << 34 | (yz as u64 % 131_072) << 17 | (xz as u64 % 131_072)
}

/// The message of an airborne velocity report: the subtype, two pairs of a direction or
/// status bit with ten bits, the rate of climb as sign and nine bits, the height
/// difference as sign and seven bits.
pub fn adsb_velocity(subtype: u64, first: (u64, u64), second: (u64, u64), rate: (u64, u64), difference: (u64, u64)) -> u64 {
    19 << 51 | subtype << 48 | first.0 << 42 | first.1 << 32 | second.0 << 31 | second.1 << 21 | rate.0 << 19 | rate.1 << 10 | difference.0 << 7 | difference.1
}

/// A list of bursts in the form `rf_fuzz::bursts_of` reads: the set-up byte, then each
/// burst as (time in µs, frequency byte), put in order of time here. Bursts at one
/// moment keep the order they were given in.
pub fn burst_list(setup: u8, bursts: &[(u64, u8)]) -> Vec<u8> {
    let unit = if setup & 0x08 != 0 { 16 } else { 2 };
    let mut in_order = bursts.to_vec();
    in_order.sort_by_key(|b| b.0);
    let (mut out, mut last) = (vec![setup], 0);
    for (t_us, n) in in_order {
        let step = u16::try_from((t_us - last) / unit).expect("a step fits sixteen bits");
        out.extend_from_slice(&step.to_le_bytes());
        out.push(n);
        last += step as u64 * unit;
    }
    out
}

/// `packets` of a stand-in link on the ExpressLRS 2.4 GHz plan, as (time, channel): one
/// every `interval` µs from `t0`, a new channel every four.
pub fn link_packets(seed: u32, interval: u64, packets: u64, t0: u64) -> Vec<(u64, u8)> {
    let plan = elrs_detector::DOMAINS.iter().find(|d| d.name == "ISM2G4").expect("the plan is in the table");
    (0..packets).map(|n| (t0 + n * interval, elrs_detector::sim::hop_channel(seed, n / 4, plan.channels))).collect()
}

/// A burst every `interval` µs from `t0` on one frequency byte.
pub fn train(n: u8, interval: u64, count: u64, t0: u64) -> Vec<(u64, u8)> {
    (0..count).map(|k| (t0 + k * interval, n)).collect()
}

/// A hopper on no known plan: twelve frequency bytes five apart, visited in an order
/// that is no ramp, a packet every `interval` µs.
pub fn hopper(interval: u64, packets: core::ops::Range<u64>) -> Vec<(u64, u8)> {
    packets.map(|n| (n * interval, (n * 7 % 12) as u8 * 5)).collect()
}

fn list_seeds(out: &mut Vec<Seed>) {
    const PLAN: u8 = 0; // channels of the ExpressLRS 2.4 GHz plan
    const SUB_GHZ: u8 = 1; // 868 MHz and steps of 100 kHz
    const FINE: u8 = 2; // 2 400 MHz and steps of 50 kHz
    const BANDS: u8 = 3; // steps of 40 MHz from zero
    const LATE: u8 = 0x04;
    const SLOW: u8 = 0x08;
    let mut list = |name: &str, setup: u8, parts: &[Vec<(u64, u8)>]| add(out, "burst_list", name.into(), &burst_list(setup, &parts.concat()));

    let link = link_packets(0x00C0_FFEE, 4_000, 100, 0);
    list("link", PLAN, std::slice::from_ref(&link));
    // a burst every 2.5 ms on one channel beside it: every 20 ms the two start together
    list("link-and-train", PLAN, &[link.clone(), train(79, 2_500, 156, 0)]);
    // the same with the train's burst first in the list where they do
    list("train-and-link", PLAN, &[train(79, 2_500, 156, 0), link.clone()]);
    list("two-links", PLAN, &[link_packets(0x1111, 4_000, 120, 0), link_packets(0x2222, 6_666, 72, 1_700)]);
    // a hopper that stays sixteen packets on a channel of its own, in the middle of the list
    list("hopper-with-a-stay", SUB_GHZ, &[hopper(2_000, 0..60), train(200, 2_000, 16, 120_000), hopper(2_000, 76..136)]);
    // a train of twice a hopper's interval, in step with it
    list("train-in-step", SUB_GHZ, &[hopper(4_000, 0..100), train(200, 8_000, 50, 0)]);
    // and one of the hopper's own interval, exactly between its packets
    list("train-between", SUB_GHZ, &[hopper(4_000, 0..100), train(200, 4_000, 100, 2_000)]);
    // traffic on three frequencies at no regular times
    let mut state = 9u64;
    let mut t = 0;
    let traffic: Vec<(u64, u8)> = (0..150)
        .map(|_| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            t += 400 + (state >> 33) % 12_000;
            (t, [40u8, 120, 200][(state >> 20) as usize % 3])
        })
        .collect();
    list("traffic", FINE, &[traffic]);
    list("link-at-the-end-of-the-counter", PLAN | LATE, std::slice::from_ref(&link));
    // 270 bursts: the sorter examines 256
    list("more-than-the-sorter-examines", PLAN, &[link_packets(0x00C0_FFEE, 4_000, 114, 0), train(79, 2_500, 156, 0)]);
    // two hoppers 800 MHz apart, each on four frequencies 40 MHz apart
    let low: Vec<(u64, u8)> = (0..80u64).map(|n| (n * 5_000, (n * 3 % 4) as u8)).collect();
    let high: Vec<(u64, u8)> = (0..60u64).map(|n| (1_300 + n * 6_667, 20 + (n * 3 % 4) as u8)).collect();
    list("two-bands", BANDS, &[low, high]);
    // a packet every 50 ms, with the coarse unit of time
    list("slow-hopper", SUB_GHZ | SLOW, &[hopper(50_000, 0..40)]);
}

/// One step of the form `rf_fuzz::frames_of` reads: an emitter set, and frames going by.
/// `level` is 0 to 3 (15, 20, 30 or 6 dB), `on` 1 to 31 frames or 32 for "stays",
/// `then` 0, 2, 8 or 16 frames, `odd` what is odd about the next frame's time.
fn emitter(slot: u8, bin: u8, level: u8, width: u8, on: u8, then: u8, odd: u8) -> [u8; 3] {
    let go_by = [0u8, 2, 8, 16].iter().position(|n| *n == then).expect("0, 2, 8 or 16 frames") as u8;
    assert!(slot < 4 && bin < 64 && level < 4 && (1..=8).contains(&width) && (1..=32).contains(&on) && odd < 4);
    [0x80 | slot << 4 | go_by << 2 | odd, level << 6 | bin, (on - 1) << 3 | (width - 1)]
}

/// `frames` frames going by, in as few steps as the form allows.
fn go_by(mut frames: u32) -> Vec<u8> {
    let mut out = Vec::new();
    while frames > 0 {
        if frames >= 8 {
            let eights = (frames / 8).min(64);
            out.push(0x40 | (eights - 1) as u8);
            frames -= eights * 8;
        } else {
            out.push((frames - 1) as u8);
            frames = 0;
        }
    }
    out
}

/// Packets of a made-up link every sixteen frames (4 ms), four frames long, on channels
/// of the plan the set-up's bins are laid on: `bin_of` gives a channel's bin.
fn link_frames(seed: u32, channels: u8, packets: u64, bin_of: impl Fn(u8) -> u8, odd: impl Fn(u64) -> u8) -> Vec<u8> {
    (0..packets).flat_map(|n| emitter(0, bin_of(elrs_detector::sim::hop_channel(seed, n, channels)), 1, 1, 4, 16, odd(n))).collect()
}

/// The same with a packet every twenty frames (5 ms).
fn slow_link_frames(seed: u32, channels: u8, packets: u64, bin_of: impl Fn(u8) -> u8) -> Vec<u8> {
    (0..packets).flat_map(|n| [emitter(0, bin_of(elrs_detector::sim::hop_channel(seed, n, channels)), 1, 1, 4, 16, 0).to_vec(), go_by(4)].concat()).collect()
}

fn spectra_seeds(out: &mut Vec<Seed>) {
    const SUB_GHZ: u8 = 0x01; // 105 kHz bins, every fifth a channel of the 868 MHz plan
    const RANGE: u8 = 0x02; // the floor has a calibrated range
    const LATE: u8 = 0x04; // two seconds before the end of the counter
    const RAISED: u8 = 0x08; // every level 5 dB up after 1 000 frames
    let mut spectra = |name: &str, setup: u8, parts: &[Vec<u8>]| add(out, "spectra", name.into(), &[vec![setup], parts.concat()].concat());
    let (plain, at_868) = (|ch: u8| ch % 64, |ch: u8| 2 + 5 * ch);
    let none = |_: u64| 0u8;

    spectra("nothing-on-air", 0, &[go_by(2_400)]);
    // a link on the 2.4 GHz plan's first 64 channels, and one on the 868 MHz plan
    spectra("link", 0, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, none)]);
    spectra("link-at-868", SUB_GHZ, &[go_by(64), slow_link_frames(0x1234, 13, 120, at_868)]);
    // a carrier four bins wide that stays, and nothing else
    spectra("carrier", 0, &[go_by(64), emitter(2, 20, 2, 4, 32, 0, 0).to_vec(), go_by(2_400)]);
    // on for 12 frames of every 40 (3 ms of 10 ms)
    let pulses: Vec<u8> = (0..60).flat_map(|_| [emitter(1, 40, 2, 4, 12, 16, 0).to_vec(), go_by(24)].concat()).collect();
    spectra("on-and-off", 0, &[go_by(64), pulses.clone()]);
    // a hopper on five channels of the 868 MHz plan at 4 ms, which is no rate of that
    // plan, with a carrier beside it
    spectra("hopper-and-carrier", SUB_GHZ, &[go_by(64), emitter(2, 30, 2, 4, 32, 0, 0).to_vec(), link_frames(0x1234, 13, 150, |ch| 2 + 5 * (ch % 5), none)]);
    // a floor that rises 5 dB out of its range and stays there
    spectra("floor-leaves-its-range", RANGE | RAISED, &[go_by(2_900)]);
    // and one inside its range throughout
    spectra("floor-in-its-range", RANGE, &[go_by(64), link_frames(7, 64, 100, plain, none)]);
    // times that are not a frame apart: the same again, 300 ms on, 2.5 ms back
    spectra("same-time-twice", 0, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, |n| (n % 10 == 3) as u8)]);
    spectra("a-gap", 0, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, |n| if n == 70 { 2 } else { 0 })]);
    spectra("time-goes-back", 0, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, |n| if n % 25 == 12 { 3 } else { 0 })]);
    spectra("link-at-the-end-of-the-counter", LATE, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, none)]);
    spectra("gaps-at-the-end-of-the-counter", LATE | RANGE, &[go_by(64), link_frames(0x00C0_FFEE, 64, 150, plain, |n| if n % 15 == 7 { 2 } else { 0 })]);
    // four emitters on at once, each a burst every other step: more open bursts than a window holds
    let crowd: Vec<u8> = (0..400u32).flat_map(|n| emitter((n % 4) as u8, ((n * 7) % 60) as u8, 1, 1, 3, 2, 0)).collect();
    spectra("crowd", 0, &[go_by(64), crowd]);
    // four carriers of eight bins, the last against the edge of the band
    spectra("four-carriers", 0, &[go_by(64), (0..4).flat_map(|s| emitter(s, s * 16 + 8, 2, 8, 32, 0, 0)).collect(), go_by(1_600)]);
    // packets of eight frames, and the clock set back 2.5 ms in the third frame of every fifth
    let stepped: Vec<u8> = (0..150u64)
        .flat_map(|n| {
            let bin = elrs_detector::sim::hop_channel(0x00C0_FFEE, n, 64);
            if n % 5 == 2 {
                // the packet, two frames; a step too weak to see, whose next frame is stamped earlier; the rest
                [emitter(0, bin, 1, 1, 8, 2, 0), emitter(3, 0, 3, 1, 1, 8, 3)].concat().into_iter().chain(go_by(6)).collect::<Vec<u8>>()
            } else {
                emitter(0, bin, 1, 1, 8, 16, 0).to_vec()
            }
        })
        .collect();
    spectra("time-goes-back-in-a-burst", 0, &[go_by(64), stepped]);
    // under every threshold
    spectra("too-weak", 0, &[go_by(64), emitter(0, 10, 3, 4, 32, 0, 0).to_vec(), go_by(1_600)]);
    // what a fuzzer made of the seeds above within seconds: emitters over half the band
    // from the first frame, a time that goes back and gaps up to the end of the counter,
    // and a floor that is learned outside its range
    let found = [0xFF, 0x16, 0xFF, 0xC2, 0xF8, 0x84, 0x99, 0x75, 0xE5].into_iter().chain([0xE6; 21]).chain([0x00, 0x00, 0xFB, 0xFF, 0xFF]).collect();
    spectra("times-and-floor-at-odds", 0xFF, &[found]);
}

/// One step of a `correlate` input: what is told, by which receiver, with which bound
/// (an index into `rf_fuzz::CORRELATE_BOUNDS_US`), which of its kind, and how much
/// later than the step before in units of 20 ms.
fn told(what: u8, receiver: u8, bound: u8, which: u8, later: u8) -> Vec<u8> {
    vec![what | receiver << 3 | bound << 5, which, later]
}

#[allow(non_snake_case)]
fn correlate_seeds(out: &mut Vec<Seed>) {
    let (ELRS, HOPPER, AGAIN, FRAME, STEADY, PERIODIC, TICK, BACK): (u8, u8, u8, u8, u8, u8, u8, u8) = (0, 1, 2, 3, 4, 5, 6, 7);
    const QUICK: u8 = 0x01; // the set-up that decides sooner
    const LATE: u8 = 0x02; // a minute before the end of the counter, and bounds as wide as it
    let (EXACT, MS2, S5): (u8, u8, u8) = (0, 2, 7); // bounds
    const WINDOW: u8 = 20; // 400 ms
    let mut correlate = |name: &str, setup: u8, steps: Vec<Vec<u8>>| add(out, "correlate", name.into(), &[vec![setup], steps.concat()].concat());
    let times = |n: usize, each: &dyn Fn(usize) -> Vec<Vec<u8>>| (0..n).flat_map(each).collect::<Vec<_>>();

    // one receiver, one link, window after window
    correlate("one-link", 0, times(12, &|_| vec![told(ELRS, 0, EXACT, 0, WINDOW)]));
    // the same with a broadcast frame in each window, and with none for twelve seconds
    correlate("link-and-broadcast", 0, times(12, &|_| vec![told(ELRS, 0, EXACT, 0, WINDOW), told(FRAME, 0, EXACT, 1, 0)]));
    correlate("link-without-broadcast", 0, times(30, &|_| vec![told(ELRS, 0, EXACT, 0, WINDOW)]));
    // one transmitter's frames stop, and seven seconds on another's begin
    correlate("a-second-broadcast-after-the-first", 0, times(40, &|n| [Some(told(ELRS, 0, EXACT, 0, WINDOW)), (n < 9).then(|| told(FRAME, 0, EXACT, 1, 0)), (n >= 26).then(|| told(FRAME, 0, EXACT, 2, 0))].into_iter().flatten().collect()));
    // a hopper of unknown protocol is no control link, whatever is broadcast beside it
    correlate("a-hopper-and-a-broadcast", QUICK, times(12, &|_| vec![told(HOPPER, 0, EXACT, 0, WINDOW), told(FRAME, 0, EXACT, 1, 0)]));
    // a frame from a source that is no broadcast is not one
    correlate("no-broadcast-but-other-frames", QUICK, times(8, &|_| vec![told(ELRS, 0, EXACT, 0, WINDOW), told(FRAME, 0, EXACT, 8 | 1, 0)]));
    // two receivers hear one link 140 ms apart, times good to 2 ms; then three; then two
    // whose times are good to five seconds
    let two = |rule: u8, bound: u8| move |_: usize| vec![told(rule, 1, bound, 0, 13), told(rule, 2, bound, 0, 7)];
    correlate("two-receivers", 0, times(12, &two(ELRS, MS2)));
    correlate("three-receivers", 0, times(12, &|_| vec![told(ELRS, 1, MS2, 0, 10), told(ELRS, 2, MS2, 0, 5), told(ELRS, 3, MS2, 0, 5)]));
    correlate("two-receivers-with-wide-bounds", 0, times(20, &two(ELRS, S5)));
    correlate("a-hopper-at-two-receivers", 0, times(12, &two(HOPPER, MS2)));
    // one of the two has two firings with these settings in each window
    correlate("two-in-one-window", 0, times(12, &|_| vec![told(ELRS, 1, MS2, 0, 13), told(AGAIN, 0, 0, 0, 0), told(ELRS, 2, MS2, 0, 7)]));
    // packet intervals within the tolerance are one link, others are another
    correlate("nearly-the-same-interval", 0, times(12, &|n| vec![told(ELRS, 1, MS2, (n % 2) as u8, 13), told(ELRS, 2, MS2, 2, 7)]));
    // both stop for three seconds and are heard again
    correlate("a-link-stops-and-returns", 0, times(24, &|n| vec![told(ELRS, 1, MS2, 0, if n == 12 { 163 } else { 13 }), told(ELRS, 2, MS2, 0, 7)]));
    // a link every 500 ms and, from 2.5 s, a span told once a second: first seen now,
    // one, two and three seconds ago
    let beside = |rule: u8, receiver: u8, bound: u8, which: u8, from: usize| {
        move |n: usize| {
            let span = (n >= from && (n - from).is_multiple_of(2) && (n - from) / 2 < 4).then(|| told(rule, receiver, bound, which | (((n - from) / 2) as u8) << 2, 0));
            [Some(told(ELRS, 0, EXACT, 0, 25)), span].into_iter().flatten().collect::<Vec<_>>()
        }
    };
    let watching = |steps: Vec<Vec<u8>>| [vec![told(TICK, 0, 0, 0, 0)], steps].concat();
    correlate("link-and-steady-emitter", 0, watching(times(14, &beside(STEADY, 0, EXACT, 0, 4))));
    correlate("link-and-periodic-emitter", 0, watching(times(14, &beside(PERIODIC, 0, EXACT, 0, 4))));
    // there when watching began: never beside the link
    correlate("steady-emitter-from-the-start", 0, watching(times(14, &beside(STEADY, 0, EXACT, 0, 0))));
    // measured by another receiver, whose reports are whole since the start; and by one
    // that does not say since when
    correlate("a-span-another-receiver-measured", 0, watching(times(14, &beside(STEADY, 1, MS2, 1 << 5, 4))));
    correlate("a-span-of-a-receiver-that-does-not-say", 0, watching(times(14, &beside(STEADY, 1, MS2, 0, 4))));
    // two links and one broadcast, in the set-up that decides sooner
    correlate("two-links-and-a-broadcast", QUICK, times(8, &|_| vec![told(ELRS, 0, EXACT, 0, WINDOW), told(ELRS, 0, EXACT, 2, 0), told(FRAME, 0, EXACT, 4 | 2, 0)]));
    // one of the two stops for four seconds and is heard again, while the other goes on
    correlate("one-of-two-stops-and-returns", 0, times(40, &|n| [Some(told(ELRS, 1, MS2, 0, 13)), Some(if (10..20).contains(&n) { told(TICK, 0, 0, 0, 7) } else { told(ELRS, 2, MS2, 0, 7) })].into_iter().flatten().collect()));
    // the clock is set back 600 ms after every third window: a window that ends before
    // the one before it did
    correlate("the-clock-goes-back", 0, times(16, &|n| if n % 3 == 2 { vec![told(ELRS, 1, MS2, 0, 13), told(ELRS, 2, MS2, 0, 7), told(BACK, 0, 0, 60, 0)] } else { two(ELRS, MS2)(n) }));
    // a frame another receiver places two seconds on, good to five seconds, says of
    // nothing that it has stopped: the link that goes on is the same one
    correlate(
        "not-surely-stopped",
        0,
        [times(6, &|_| vec![told(ELRS, 1, MS2, 0, WINDOW)]), vec![told(FRAME, 2, S5, 1, 100), told(BACK, 0, 0, 180, 0)], times(6, &|_| vec![told(ELRS, 1, MS2, 0, WINDOW)])].concat(),
    );
    // more settings at once than there are slots
    correlate("more-than-the-table-holds", QUICK, times(36, &|n| vec![told((n % 2) as u8, (n % 3) as u8 + 1, MS2, [0, 2, 3][n / 2 % 3] | ((n / 6 % 2) as u8) << 2, 2)]));
    // at the end of the counter: two receivers, then steps of five seconds that run
    // into it, with bounds of half the counter and all of it
    let end: Vec<Vec<u8>> = (0..24).map(|n| told([ELRS, FRAME, STEADY, PERIODIC, TICK, HOPPER][n % 6], (n % 4) as u8, 6 + (n % 2) as u8, (n * 37) as u8, 250)).collect();
    correlate("at-the-end-of-the-counter", LATE, [times(12, &two(ELRS, MS2)), end].concat());
}

/// A recording's bytes in one of the four formats (0 unsigned bytes, 1 signed bytes,
/// 2 16-bit integers, 3 32-bit floating point), from samples given at the scale of a
/// signed byte.
fn recording(format: u8, samples: &[[i8; 2]]) -> Vec<u8> {
    let one = |v: i8| match format {
        0 => vec![(v as i16 + 128) as u8],
        1 => vec![v as u8],
        2 => (v as i16 * 256).to_le_bytes().to_vec(),
        _ => (v as f32 / 128.0).to_le_bytes().to_vec(),
    };
    samples.iter().flat_map(|s| [one(s[0]), one(s[1])].concat()).collect()
}

/// `n` samples of noise of a few counts, with a tone a quarter of the sample rate above
/// the tuned frequency wherever `on` says so.
fn tone_in_noise(n: usize, on: impl Fn(usize) -> bool) -> Vec<[i8; 2]> {
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    (0..n)
        .map(|k| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let noise = [((x >> 33) % 7) as i8 - 3, ((x >> 43) % 7) as i8 - 3];
            let tone = if on(k) { [[60, 0], [0, 60], [-60, 0], [0, -60]][k % 4] } else { [0, 0] };
            [noise[0] + tone[0], noise[1] + tone[1]]
        })
        .collect()
}

fn iq_seeds(out: &mut Vec<Seed>) {
    let (u8s, i8s, i16s, f32s) = (0u8, 1u8, 2u8, 3u8);
    let (half_hop, no_window, late, slow) = (0x04u8, 0x08u8, 0x10u8, 0x60u8);
    let mut iq = |name: &str, setup: u8, bytes: Vec<u8>| add(out, "iq_samples", name.into(), &[vec![setup], bytes].concat());
    let (always, never) = (|_: usize| true, |_: usize| false);
    let bursts = |k: usize| k % 400 < 200;

    iq("no-recording", i8s, vec![]);
    iq("less-than-a-frame", i8s, recording(i8s, &tone_in_noise(10, always)));
    iq("noise", i8s, recording(i8s, &tone_in_noise(1_024, never)));
    // one tone throughout, in each format
    iq("tone-in-unsigned-bytes", u8s, recording(u8s, &tone_in_noise(1_024, always)));
    iq("tone-in-signed-bytes", i8s, recording(i8s, &tone_in_noise(1_024, always)));
    // (500 samples: a seed is at most 4096 bytes, and a floating-point sample is eight)
    iq("tone-in-16-bit", i16s, recording(i16s, &tone_in_noise(500, always)));
    iq("tone-in-floating-point", f32s, recording(f32s, &tone_in_noise(500, always)));
    // the tone on for 200 samples of every 400
    iq("tone-in-bursts", i8s, recording(i8s, &tone_in_noise(2_000, bursts)));
    iq("frames-overlap-by-half", i8s | half_hop, recording(i8s, &tone_in_noise(2_000, bursts)));
    iq("no-window", i8s | no_window, recording(i8s, &tone_in_noise(2_000, bursts)));
    iq("slowest-rate", i8s | slow, recording(i8s, &tone_in_noise(2_000, bursts)));
    // (at the slowest rate, so that its 8 ms pass the end, 300 µs after its start)
    iq("begins-at-the-end-of-the-counter", i8s | late | slow, recording(i8s, &tone_in_noise(2_000, bursts)));
    // nothing at all, and both branches at the end of their range in every sample
    iq("nothing-but-zeros", i16s, vec![0; 4 * 512]);
    iq("lowest-value-throughout", i16s, [0x00u8, 0x80].repeat(2 * 512));
    iq("end-to-end-of-the-range", i8s, [0x7Fu8, 0x80, 0x80, 0x7F].repeat(512));
    // floating point that is no number, infinite, far out of range and too small to count
    let odd: Vec<u8> = [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e30, -1e30, 1e-40, -0.0, 0.999_999, -1.0, 2.0].iter().flat_map(|v| v.to_le_bytes()).collect();
    iq("floating-point-that-is-no-number", f32s, [recording(f32s, &tone_in_noise(64, always)), odd.repeat(8), recording(f32s, &tone_in_noise(64, always))].concat());
    // a file that ends inside a sample
    iq("ends-inside-a-16-bit-sample", i16s, [recording(i16s, &tone_in_noise(100, always)), vec![1, 2, 3]].concat());
    iq("ends-inside-a-floating-point-sample", f32s, [recording(f32s, &tone_in_noise(100, always)), vec![1, 2, 3, 4, 5, 6, 7]].concat());
    // a receiver whose Q branch has half the gain of its I branch, and an offset in I
    let unequal: Vec<[i8; 2]> = tone_in_noise(1_024, always).iter().map(|s| [s[0] + 9, s[1] / 2]).collect();
    iq("one-branch-weaker", i8s, recording(i8s, &unequal));
    // a receiver whose branches are not a quarter turn apart: a quarter of I is in Q
    let leaking: Vec<[i8; 2]> = tone_in_noise(1_024, always).iter().map(|s| [s[0], s[1] + s[0] / 4]).collect();
    iq("one-branch-leaks-into-the-other", i8s, recording(i8s, &leaking));
    // Q at a sixteenth of I, which is past what a correction is for, and Q a copy of I
    let far: Vec<[i8; 2]> = tone_in_noise(1_024, always).iter().map(|s| [s[0], s[1] / 16]).collect();
    iq("branches-too-far-apart-to-correct", i8s, recording(i8s, &far));
    let copy: Vec<[i8; 2]> = tone_in_noise(1_024, always).iter().map(|s| [s[0], s[0]]).collect();
    iq("one-branch-a-copy-of-the-other", i8s, recording(i8s, &copy));
    // 16-bit samples: I at 20,000 either way, Q at 3,000 with one sample in a hundred at
    // 30,000, which the correction for the rest moves out of range
    let peaks: Vec<u8> = (0..500i32).flat_map(|k| [[20_000i16, -20_000][(k / 2 % 2) as usize], if k % 100 == 7 { 30_000 } else { [3_000i16, -3_000][((k + 1) / 2 % 2) as usize] }]).flat_map(i16::to_le_bytes).collect();
    iq("a-correction-that-moves-samples-out-of-range", i16s, peaks);
}

/// A scene in the form `rf_fuzz::area_under` reads. `unit` and `slower` are places in
/// `AREA_UNITS_MM` and `AREA_SLOWER_PPM`; a station is (x, y, z, bound in quarter
/// counts); a burst is (x, y, z, when in steps of 50 µs with the clock bound of the
/// stations of odd number in its top two bits, heard by, flags).
#[allow(clippy::too_many_arguments)]
fn area_scene(unit: u8, slower: u8, half: u8, high: u8, depth: u8, tuning: u8, stations: &[(i16, i16, i8, u8)], bursts: &[(i16, i16, i8, u8, u8, u8)]) -> Vec<u8> {
    let mut b = vec![(stations.len() as u8 - 1) | unit << 3 | slower << 5, half, high, depth, tuning];
    for s in stations {
        b.extend_from_slice(&[s.0.to_le_bytes(), s.1.to_le_bytes()].concat());
        b.extend_from_slice(&[s.2 as u8, s.3]);
    }
    for e in bursts {
        b.extend_from_slice(&[e.0.to_le_bytes(), e.1.to_le_bytes()].concat());
        b.extend_from_slice(&[e.2 as u8, e.3, e.4, e.5]);
    }
    b
}

fn area_seeds(out: &mut Vec<Seed>) {
    let mut scene = |name: &str, bytes: Vec<u8>| add(out, "emitter_area", name.into(), &bytes);
    // a count is a metre unless a seed says otherwise; the searched square is 2048 m
    // either way from the origin and an emitter is at most 100 m up or down
    let (metres, half, high, depth) = (1u8, 15u8, 100u8, 20u8);
    // cells down to a metre, any width given, centres within 1 kHz of each other
    let tuning = 2 | 1 << 4;
    let (widest_1_km, widest_100_m, any_offset, no_offset, cells_of_100_m) = (1 << 2, 2 << 2, 3 << 4, 0, 3);
    // a burst's clock bounds: (when, flags) with every station's clock the same
    let clocks = |code: u8| (code << 6, code);
    let (exact, c10ns, c1us, c100us) = (clocks(0), clocks(1), clocks(2), clocks(3));
    // further flags of a burst
    let (slowest, off_its_place, channel_2, stated_apart, made_up) = (4u8, 8u8, 1u8 << 4, 0x40u8, 0x80u8);
    let square = [(-1000i16, -1000i16, 10i8, 0u8), (1000, -1000, 12, 0), (1000, 1000, 8, 0), (-1000, 1000, 15, 0)];
    let ring = [(1500i16, 0i16, 10i8, 0u8), (1060, 1060, 12, 0), (0, 1500, 8, 0), (-1060, 1060, 15, 0), (-1500, 0, 10, 0), (-1060, -1060, 5, 0), (0, -1500, 20, 0), (1060, -1060, 10, 0)];
    // one burst from (200, 300, 50) heard by the stations of `heard`
    let one = |heard: u8, clock: (u8, u8), flags: u8| [(200i16, 300i16, 50i8, clock.0, heard, clock.1 | flags)];

    scene("three-stations", area_scene(metres, 0, half, high, depth, tuning, &square[..3], &one(0x07, c10ns, 0)));
    scene("four-stations", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, c10ns, 0)));
    scene("eight-stations", area_scene(metres, 0, half, high, depth, tuning, &ring, &one(0xFF, c10ns, 0)));
    scene("two-stations", area_scene(metres, 0, half, high, depth, tuning, &square[..2], &one(0x03, c10ns, 0)));
    scene("heard-by-two-of-four", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x05, c10ns, 0)));
    scene("clocks-that-are-exact", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, exact, 0)));
    scene("clocks-good-to-a-microsecond", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, c1us, 0)));
    scene("clocks-good-to-100-microseconds", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, c100us, 0)));
    // every other station's clock exact, the rest good to 100 µs
    scene("clocks-of-unlike-quality", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, (3 << 6, 0), 0)));
    scene("wider-than-the-limit", area_scene(metres, 0, half, high, depth, tuning | widest_1_km, &square, &one(0x0F, c1us, 0)));
    // three stations nearly in a line: the area is long one way and short the other
    let line = [(-1000i16, 0i16, 10i8, 0u8), (0, 60, 12, 0), (1000, 0, 8, 0)];
    scene("long-one-way-and-within-the-limit", area_scene(metres, 0, half, high, depth, tuning, &line, &one(0x07, exact, 0)));
    scene("long-one-way-and-over-the-limit", area_scene(metres, 0, half, high, depth, tuning | widest_100_m, &line, &one(0x07, exact, 0)));
    scene("emitter-outside-the-area", area_scene(metres, 0, half, high, depth, tuning, &square, &[(3000, 300, 50, c10ns.0, 0x0F, c10ns.1)]));
    scene("emitter-at-the-north-edge", area_scene(metres, 0, half, high, depth, tuning, &square, &[(0, 2040, 50, exact.0, 0x0F, exact.1)]));
    scene("emitter-above-the-height-range", area_scene(metres, 0, half, 20, depth, tuning, &square, &one(0x0F, c10ns, 0)));
    // emitters within 5 m of the ground, stations on masts of 100 m and more
    let masts: Vec<_> = square.iter().map(|s| (s.0 / 4, s.1 / 4, 100 + s.2, 0u8)).collect();
    scene("stations-above-the-height-range", area_scene(metres, 0, 3, 5, depth, tuning, &masts, &[(60, 90, 3, exact.0, 0x0F, exact.1)]));
    // two stations 100 m apart on the ground and 100 m apart in height, and an emitter
    // on the line through both: the times differ by all a signal needs between them
    let slope = [(0i16, 0i16, 0i8, 0u8), (100, 0, 100, 0), (0, 300, 10, 0)];
    scene("stations-at-unlike-heights", area_scene(metres, 0, half, 127, depth, tuning, &slope, &[(120, 0, 120, exact.0, 0x03, exact.1)]));
    scene("a-signal-as-slow-as-allowed", area_scene(metres, 3, half, high, depth, tuning, &square, &one(0x0F, c10ns, slowest)));
    scene("slowness-allowed-and-not-used", area_scene(metres, 2, half, high, depth, tuning, &square, &one(0x0F, c10ns, 0)));
    let unsure: Vec<_> = square.iter().map(|s| (s.0, s.1, s.2, 40u8)).collect();
    scene("antennas-off-their-stated-places", area_scene(metres, 0, half, high, depth, tuning, &unsure, &one(0x0F, c10ns, off_its_place)));
    scene("antennas-that-may-be-off-and-are-not", area_scene(metres, 0, half, high, depth, tuning, &unsure, &one(0x0F, c10ns, 0)));
    // an emitter on the line through two stations, beyond the second, whose antenna is
    // 10 m further along than stated: the times differ by more than the stated places allow
    let on_a_line = [(-1000i16, 0i16, 0i8, 0u8), (1000, 0, 0, 40), (0, 1500, 0, 0)];
    scene("antennas-off-on-a-line", area_scene(metres, 0, 31, high, depth, tuning, &on_a_line, &[(2000, 0, 0, exact.0, 0x03, exact.1 | off_its_place)]));
    // two bursts: 3 ms apart; at once on one channel from two places; at once on two channels
    scene("two-bursts-apart-in-time", area_scene(metres, 0, half, high, depth, tuning, &square, &[(200, 300, 50, c10ns.0, 0x0F, c10ns.1), (-400, 100, 20, c10ns.0 | 60, 0x0F, c10ns.1)]));
    scene("two-bursts-at-once-on-one-channel", area_scene(metres, 0, half, high, depth, tuning, &square, &[(200, 300, 50, c10ns.0, 0x0F, c10ns.1), (-400, 100, 20, c10ns.0, 0x0F, c10ns.1)]));
    scene("two-bursts-at-once-on-two-channels", area_scene(metres, 0, half, high, depth, tuning, &square, &[(200, 300, 50, c10ns.0, 0x0F, c10ns.1), (-400, 100, 20, c10ns.0, 0x0F, c10ns.1 | channel_2)]));
    // receivers that state one burst's centre 300 Hz apart from one to the next
    scene("centres-stated-apart-and-allowed", area_scene(metres, 0, half, high, depth, 2 | any_offset, &square, &one(0x0F, c10ns, stated_apart)));
    scene("centres-stated-apart-and-not-allowed", area_scene(metres, 0, half, high, depth, 2 | no_offset, &square, &one(0x0F, c10ns, stated_apart)));
    scene("no-offset-allowed-and-none-stated", area_scene(metres, 0, half, high, depth, 2 | no_offset, &square, &one(0x0F, c10ns, 0)));
    scene("times-from-no-place", area_scene(metres, 0, half, high, depth, tuning, &square, &one(0x0F, c10ns, made_up)));
    // (an area of 128 m either way, small against the stations' spacing: no place in it fits, cut or not)
    scene("times-from-no-place-and-not-cut", area_scene(metres, 0, 0, high, 0, tuning, &square, &one(0x0F, exact, made_up)));
    scene("not-cut-at-all", area_scene(metres, 0, half, high, 0, tuning, &square, &one(0x0F, c10ns, 0)));
    scene("cut-as-deep-as-may-be", area_scene(metres, 0, half, high, 24, 1 << 4, &square, &one(0x0F, c10ns, 0)));
    // an area twice as far north and south as east and west, with the emitter in the
    // part a square would not have; and the same with cells no smaller than 100 m
    let tall = [(-1000i16, -3000i16, 10i8, 0u8), (1000, -3000, 12, 0), (1000, 3000, 8, 0), (-1000, 3000, 15, 0)];
    let not_square = |tuning: u8| [vec![0x83 | metres << 3], area_scene(metres, 0, half, high, depth, tuning, &tall, &[(200, 2500, 50, c10ns.0, 0x0F, c10ns.1)])[1..].to_vec()].concat();
    scene("an-area-that-is-not-square", not_square(tuning));
    scene("not-square-with-cells-of-100-m", not_square(cells_of_100_m | 1 << 4));
    // counts of a millimetre and of a hundred metres
    scene("a-bench-in-millimetres", area_scene(0, 0, half, high, depth, 1 | 1 << 4, &square, &one(0x0F, exact, 0)));
    scene("a-region-in-hundreds-of-metres", area_scene(3, 0, half, high, depth, tuning, &square, &one(0x0F, c1us, 0)));
    // eight bursts, each heard by some of eight stations
    let many: Vec<_> = (0..8i16).map(|k| (k * 150 - 500, 400 - k * 110, (k * 9) as i8, c10ns.0 | (k * 7) as u8, [0xFFu8, 0x0F, 0xF0, 0x55, 0xAA, 0x07, 0x81, 0x7E][k as usize], c10ns.1)).collect();
    scene("eight-bursts-heard-by-some", area_scene(metres, 0, half, high, depth, tuning, &ring, &many));
}

fn update_seeds(out: &mut Vec<Seed>) {
    use sensor_update::store::encode;
    use sensor_update::{Stored, Trial};
    // steps of a unit's life, in the form `rf_fuzz::update_under` reads
    let (start, report, fail, settle) = ([0u8, 0u8], |handshake: bool, self_test: bool| [2u8, handshake as u8 | (self_test as u8) << 1], [3u8, 0u8], [6u8, 0u8]);
    let cut = |after: u8| [4u8, after];
    let damage = |slot: u8| [5u8, slot];
    // an image offered with a version counter of 97 to 112 and so many starts
    let offer = |version: u8, starts: u8| [1u8, (version - 97) | starts << 4];
    let (refused_by_the_verifier, older_than_it_says) = (0x40u8, 0x80u8);
    let with = |step: [u8; 2], flag: u8| [step[0], step[1] | flag];
    let mut life = |name: &str, setup: u8, found: &[u8], steps: &[[u8; 2]]| add(out, "update_store", name.into(), &[vec![setup], found.to_vec(), steps.concat()].concat());
    let keep_105 = [offer(105, 2), start, report(true, true), start];

    life("as-it-left-the-factory", 0, &[], &[start, start, settle]);
    life("an-update-kept", 0, &[], &keep_105);
    life("an-update-never-confirmed", 0, &[], &[offer(105, 2), start, start, start, start]);
    life("an-update-that-fails-its-self-test", 0, &[], &[offer(105, 3), start, fail, start, start]);
    life("a-handshake-and-no-self-test", 0, &[], &[offer(105, 1), start, report(true, false), report(false, true), start, start]);
    life("a-report-from-an-image-not-on-trial", 0, &[], &[report(true, true), fail, start]);
    life("no-starts-given", 0, &[], &[offer(105, 0), start]);
    life("an-offer-during-a-trial", 0, &[], &[offer(105, 2), offer(106, 2), start, offer(107, 1), report(true, true), offer(107, 1)]);
    life("an-older-image-after-one-was-kept", 0, &[], &[keep_105.to_vec(), vec![offer(101, 2), offer(104, 2), start, offer(105, 1), start]].concat());
    life("two-updates-one-after-the-other", 0, &[], &[keep_105.to_vec(), vec![offer(110, 1), start, report(true, true), start, offer(105, 2), start]].concat());
    life("an-image-the-verifier-refuses", 0, &[], &[with(offer(105, 2), refused_by_the_verifier), start, start]);
    life("an-image-older-than-it-says", 0, &[], &[keep_105.to_vec(), vec![with(offer(105, 2), older_than_it_says), start, start]].concat());
    life("older-than-it-says-and-not-below-the-floor", 0, &[], &[keep_105.to_vec(), vec![with(offer(107, 1), older_than_it_says), start, start, start]].concat());
    life("the-kept-image-is-damaged", 0, &[], &[damage(0), start, start, offer(105, 1), start, report(true, true), start]);
    // an image written to its slot and given no starts: it is not started in the kept one's place
    life("the-kept-image-is-damaged-and-an-image-never-staged-does-not-run", 0, &[], &[offer(105, 0), damage(0), start, start, offer(108, 1), start]);
    life("damaged-during-a-trial", 0, &[], &[offer(105, 2), start, damage(0), start, start, start]);
    // the kept image goes after a trial was given up: the image that gave up is not started in its place
    life("an-image-that-gave-its-trial-up-and-the-kept-one-is-damaged", 0, &[], &[offer(105, 3), start, fail, damage(0), start, start]);
    life("the-trial-image-is-damaged", 0, &[], &[offer(105, 3), start, damage(1), start, start]);
    // power lost during a write, at the first byte, inside each field and at the last
    // byte: of every kind of write in turn (the count of a trial's starts, the keeping,
    // a settling), and of the staging
    let at = [0u8, 1, 4, 5, 6, 7, 9, 13, 17, 19, 20, 23];
    let cuts: Vec<[u8; 2]> = at.iter().zip(101u8..).flat_map(|(k, version)| [offer(version, 3), cut(*k), start, cut(*k), report(true, true), report(true, true), cut(*k), settle]).collect();
    life("every-kind-of-write-cut-at-every-field", 0, &[], &cuts);
    let cut_stagings: Vec<[u8; 2]> = at.iter().flat_map(|k| [cut(*k), offer(105, 2), settle]).collect();
    life("stagings-cut-at-every-field", 0, &[], &[cut_stagings, vec![offer(105, 2), start, report(true, true)]].concat());
    life("the-keeping-cut-short", 0, &[], &[offer(105, 2), start, cut(10), report(true, true), report(true, true), start]);
    life("the-keeping-cut-after-its-last-byte", 0, &[], &[offer(105, 2), start, cut(24), report(true, true), start]);
    life("the-staging-cut-short", 0, &[], &[cut(3), offer(105, 2), start, offer(105, 2), start]);
    life("a-start-cut-short", 0, &[], &[offer(105, 1), cut(8), start, start, start]);
    life("settled-twice", 0, &[], &[keep_105.to_vec(), vec![settle, settle, cut(12), settle, start]].concat());
    // three writes before the store is spent
    life("a-store-nearly-spent", 2, &[], &[offer(105, 2), start, report(true, true), start, offer(108, 2), start, settle]);

    // stores as found: nothing, erased, one whole copy, and pairs this code did not write
    let copy = |number: u32, state: Stored| encode(number, &state).expect("a state of the seeds' own").to_vec();
    let kept = |floor: u32| Stored { active: 0, floor, trial: None, unproven: false };
    let on_trial = Stored { active: 0, floor: 100, trial: Some(Trial { slot: 1, starts_left: 2, offered: 100 }), unproven: true };
    let life_as_found = [start, offer(105, 2), start, report(true, true), start];
    life("a-store-of-zeros", 1, &[0; 48], &life_as_found);
    life("a-store-erased-to-ones", 1, &[0xFF; 48], &life_as_found);
    life("one-whole-copy-and-one-erased", 1, &[copy(7, kept(100)), vec![0xFF; 24]].concat(), &life_as_found);
    life("one-erased-and-one-whole-copy", 1, &[vec![0xFF; 24], copy(7, kept(100))].concat(), &life_as_found);
    life("a-trial-as-found", 1, &[copy(7, kept(100)), copy(8, on_trial)].concat(), &life_as_found);
    life("two-copies-whose-numbers-are-not-neighbours", 1, &[copy(5, kept(100)), copy(9, kept(100))].concat(), &life_as_found);
    life("the-newer-copy-has-the-lower-floor", 1, &[copy(8, kept(99)), copy(7, kept(100))].concat(), &life_as_found);
    life("a-floor-above-every-image", 1, &[copy(7, kept(200)), copy(8, kept(200))].concat(), &life_as_found);
    let mut one_bit_off = copy(8, kept(105));
    one_bit_off[9] ^= 0x10;
    life("a-copy-with-one-bit-changed", 1, &[copy(7, kept(100)), one_bit_off].concat(), &life_as_found);
    // copies with a right checksum that are not the one form of any state: a slot that
    // is not there, starts left where there is no trial, and the numbers no write has
    let summed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = copy(8, kept(105));
        change(&mut bytes);
        let sum = crc32_of(&bytes[..20]).to_le_bytes();
        bytes[20..].copy_from_slice(&sum);
        bytes
    };
    life("a-right-checksum-over-a-slot-that-is-not-there", 1, &[copy(7, kept(100)), summed(&|b| b[5] = 2)].concat(), &life_as_found);
    life("a-right-checksum-over-starts-left-and-no-trial", 1, &[copy(7, kept(100)), summed(&|b| b[7] = 2)].concat(), &life_as_found);
    life("a-right-checksum-over-the-number-zero", 1, &[copy(7, kept(100)), summed(&|b| (b[0], b[16]) = (0, 0))].concat(), &life_as_found);
    life("a-right-checksum-over-a-trial-in-the-kept-slot", 1, &[copy(7, kept(100)), summed(&|b| b[6] = 1)].concat(), &life_as_found);
    life("a-right-checksum-over-another-layout", 1, &[copy(7, kept(100)), summed(&|b| b[4] = 3)].concat(), &life_as_found);
    life("a-right-checksum-over-the-layout-before-this-one", 1, &[copy(7, kept(100)), summed(&|b| b[4] = 1)].concat(), &life_as_found);
    life("a-right-checksum-over-a-mark-that-is-not-one", 1, &[copy(7, kept(100)), summed(&|b| b[6] = 4)].concat(), &life_as_found);
    life("a-right-checksum-and-the-number-not-the-same-at-both-ends", 1, &[copy(7, kept(100)), summed(&|b| b[16] = 9)].concat(), &life_as_found);
    // copies written out here byte by byte from the layout, not by the crate: the write's
    // number, the layout, the kept slot, the trial (or 3 for none and the other slot
    // marked as holding nothing proven) and its starts, the floor, the version the trial
    // was offered with, the number again, the checksum
    let by_hand = |number: u8, trial: u8, starts: u8, offered: u8| {
        let mut bytes = vec![number, 0, 0, 0, 2, 0, trial, starts, 100, 0, 0, 0, offered, 0, 0, 0, number, 0, 0, 0];
        let sum = crc32_of(&bytes).to_le_bytes();
        bytes.extend(sum);
        bytes
    };
    // (other numbers than the copies above have: a seed with the bytes of another is left out)
    life("a-copy-written-out-byte-by-byte", 1, &[by_hand(9, 0, 0, 0), vec![0xFF; 24]].concat(), &life_as_found);
    life("a-trial-written-out-byte-by-byte", 1, &[by_hand(9, 0, 0, 0), by_hand(10, 2, 2, 100)].concat(), &life_as_found);
    // Both slots hold the factory's image and the kept one is damaged: the second copy
    // runs. The same with the other slot marked as holding nothing proven: it does not.
    life("a-second-copy-of-the-factory-image-runs", 1, &[by_hand(11, 0, 0, 0), vec![0xFF; 24]].concat(), &[damage(0), start, start]);
    life("a-marked-slot-written-out-byte-by-byte", 1, &[by_hand(11, 0, 0, 0), by_hand(12, 3, 0, 0)].concat(), &[damage(0), start, start]);
    // a store with nothing in it, written for the first time; and that write cut short
    life("a-store-written-for-the-first-time", 1, &[0xFF; 48], &[settle, offer(105, 2), start, report(true, true), start]);
    life("the-first-write-cut-short", 1, &[0xA5; 48], &[cut(17), settle, settle, settle, start]);
}

/// CRC-32 with the reflected polynomial `EDB88320`, started and finished with all ones:
/// the sum a copy of the update store ends with, worked out here bit by bit.
fn crc32_of(bytes: &[u8]) -> u32 {
    let mut sum = u32::MAX;
    for byte in bytes {
        sum ^= *byte as u32;
        for _ in 0..8 {
            sum = (sum >> 1) ^ (0xEDB8_8320 * (sum & 1));
        }
    }
    !sum
}

fn track_seeds(out: &mut Vec<Seed>) {
    // two reports in the form `rf_fuzz::track_under` reads: places in thousandths of a
    // degree north and east (north in threes, east in sixes), and the longest time between
    let place = |north: i32, east: i32| [((north / 3 + 32_768) as u16).to_le_bytes(), ((east / 6 + 32_768) as u16).to_le_bytes()].concat();
    let (error_10_m, error_1852_m, ship, airliner, seconds) = (1u8 << 1, 3u8 << 1, 0u8, 2u8 << 3, 1u8 << 5);
    let mut pair = |name: &str, setup: u8, from: (i32, i32), to: (i32, i32), time: u32| add(out, "track_pair", name.into(), &[vec![setup], place(from.0, from.1), place(to.0, to.1), time.to_le_bytes().to_vec()].concat());
    let harbour = (45_000, 9_000);
    pair("the-same-place", ship, harbour, harbour, 1_000);
    pair("six-degrees-along-the-equator", ship | seconds, (0, 0), (0, 6_000), 86_400);
    pair("three-degrees-along-a-meridian", ship | seconds, (30_000, 12_000), (33_000, 12_000), 86_400);
    pair("pole-to-pole", airliner | seconds, (90_000, 0), (-90_000, 0), 86_400);
    pair("half-way-round-the-equator", airliner | seconds, (0, 0), (0, 180_000), 86_400);
    pair("the-other-side-of-the-earth", airliner | seconds, (30_000, 60_000), (-30_000, -120_000), 86_400);
    pair("across-the-date-line", ship | seconds, (10_002, 179_994), (10_002, -179_994), 600);
    pair("across-the-date-line-on-the-equator", ship | seconds, (0, 179_994), (0, -179_994), 600);
    pair("across-the-prime-meridian-on-the-equator", ship | seconds, (0, -3_000), (0, 3_000), 86_400);
    pair("from-the-equator-to-60-north-half-way-round", airliner | seconds, (0, 0), (60_000, 180_000), 86_400);
    pair("the-other-side-of-the-earth-in-a-millisecond", airliner, (30_000, 60_000), (-30_000, -120_000), 1);
    pair("round-a-pole", ship | seconds, (89_700, 0), (89_700, 180_000), 86_400);
    pair("off-the-globe-to-the-north", ship, (93_000, 0), (0, 0), 1_000);
    pair("off-the-globe-to-the-east", ship, (0, 0), (0, 186_000), 1_000);
    pair("no-time-can-have-passed", ship, harbour, (45_003, 9_000), 0);
    pair("the-longest-time", ship | seconds, harbour, (45_900, 9_000), u32::MAX);
    pair("a-ship-that-jumps", ship | error_10_m | seconds, harbour, (45_900, 9_000), 60);
    pair("a-ship-that-takes-a-day-over-it", ship | error_10_m | seconds, harbour, (45_900, 9_000), 86_400);
    // the second place a step or two from the first: (set-up, place, steps north and east, two bytes not read, time)
    let mut near = |name: &str, setup: u8, steps: (i8, i8), time: u32| add(out, "track_pair", name.into(), &[vec![setup | 1], place(harbour.0, harbour.1), vec![steps.0 as u8, steps.1 as u8, 0, 0], time.to_le_bytes().to_vec()].concat());
    near("a-ship-under-way", ship | error_10_m | seconds, (3, 0), 60);
    near("a-step-north-and-a-step-east", ship | seconds, (1, 1), 10);
    near("an-airliner", airliner | error_10_m | seconds, (23, 0), 10);
    near("an-airliner-that-jumps", airliner | error_10_m | seconds, (120, 0), 10);
    near("an-error-larger-than-the-distance", ship | error_1852_m | seconds, (1, 0), 1);
    near("a-millisecond-apart", ship, (0, -6), 1);
}

fn clock_seeds(out: &mut Vec<Seed>) {
    // lives of one clock in the form `rf_fuzz::clock_under` reads: a set-up byte (the
    // drift stated, the largest step, the limit, where the life starts), then steps
    let setup = |drift: u8, step: u8, limit: u8, start: u8| drift | step << 2 | limit << 4 | start << 5;
    // time passes: what the oscillator counts (1 µs, 999 µs, a second, a minute, an hour,
    // a day, a year) while it runs true, slow or fast
    let pass = |counted: u8, rate: u8| [0u8, counted | rate << 3];
    let (micro, second, minute, hour, day, year, slow, fast) = (1u8, 3u8, 4u8, 5u8, 6u8, 7u8, 1u8, 2u8);
    // a true, authenticated reading: what it states (1 µs, 500 µs, 20 ms, 2 s, …), where
    // in that it lies (early by all of it, exact, late by all of it, late by half), its source
    let reading = |within: u8, lies: u8, source: u8| [1u8, within | lies << 3 | source << 5];
    let (within_0, within_1, within_500, within_20_ms, within_2_s, within_2_50, within_nearly_all) = (0u8, 1u8, 2u8, 3u8, 4u8, 6u8, 7u8);
    let (early, exact, late, half_late) = (0u8, 1u8, 2u8, 3u8);
    let (sntp, ptp, gnss) = (0u8, 1u8, 2u8);
    // a true reading from the board's own clock, not authenticated
    let unauthenticated = [1u8, within_2_s | exact << 3 | 3 << 5 | 0x80];
    // an authenticated reading that is off by more than it states (by 1 ms or by an hour more)
    let untrue = |within: u8, by: u8, is_early: bool| [2u8, within | by << 3 | (is_early as u8) << 5 | 0x80];
    let (no_bound, no_source) = ([2u8, 0xC0], [3u8, 1]);
    let mut life = |name: &str, setup: u8, steps: &[[u8; 2]]| add(out, "clock_life", name.into(), &[vec![setup], steps.concat()].concat());
    // 100 parts in a million, steps up to an hour, a limit of 250 ms, from a count of ten seconds
    let usual = setup(1, 2, 0, 1);
    let any_step = setup(1, 3, 0, 1);
    life("never-set", usual, &[pass(second, 0), pass(hour, slow), no_source]);
    life("set-once-and-left-for-a-year", usual, &[pass(second, 0), reading(within_20_ms, exact, sntp), pass(minute, slow), pass(day, fast), pass(year, slow), pass(hour, 0)]);
    life("a-reading-early-by-all-it-states", usual, &[reading(within_20_ms, early, sntp), pass(hour, slow), pass(hour, fast)]);
    life("a-reading-late-by-all-it-states", usual, &[reading(within_20_ms, late, sntp), pass(hour, fast), pass(hour, slow)]);
    life("dated-back-from-when-it-was-set", usual, &[pass(hour, slow), pass(day, fast), pass(minute, slow), reading(within_20_ms, half_late, gnss)]);
    life("set-again-and-narrower", usual, &[reading(within_2_s, late, sntp), pass(minute, slow), reading(within_20_ms, early, ptp), pass(second, 0)]);
    life("no-better-and-refused", usual, &[reading(within_20_ms, exact, sntp), pass(micro, 0), reading(within_2_s, exact, sntp), pass(second, 0)]);
    life("an-estimate-with-no-bound-then-a-bound", usual, &[unauthenticated, pass(second, 0), unauthenticated, reading(within_20_ms, exact, sntp), unauthenticated, no_bound]);
    life("a-true-clock-and-an-untrue-reading-found-apart", any_step, &[reading(within_20_ms, exact, sntp), pass(second, 0), untrue(within_500, 2, false), pass(hour, slow)]);
    life("an-untrue-reading-first-and-a-true-one-found-apart", any_step, &[untrue(within_500, 2, true), pass(second, 0), reading(within_20_ms, exact, sntp), pass(hour, fast)]);
    life("an-untrue-reading-taken-unnoticed", usual, &[reading(within_2_s, exact, sntp), pass(second, 0), untrue(within_500, 1, false), pass(second, 0)]);
    life("an-untrue-reading-taken-unnoticed-and-found-by-the-next", usual, &[reading(within_2_s, exact, sntp), pass(second, 0), untrue(within_500, 1, false), pass(second, 0), reading(within_1, exact, sntp)]);
    life("too-large-a-step", setup(1, 1, 0, 1), &[reading(within_20_ms, exact, sntp), pass(hour, slow), reading(within_1, exact, sntp)]);
    life("no-step-allowed", setup(1, 0, 0, 1), &[reading(within_20_ms, exact, sntp), reading(within_1, exact, sntp), pass(minute, slow), reading(within_0, exact, sntp)]);
    life("the-most-drift-a-configuration-may-state", setup(3, 3, 1, 0), &[reading(within_0, exact, sntp), pass(hour, slow), pass(hour, fast), pass(day, slow), reading(within_500, late, ptp)]);
    life("the-least-drift", setup(0, 2, 0, 0), &[reading(within_1, exact, sntp), pass(year, slow), pass(year, fast)]);
    life("five-microseconds-after-the-epoch", setup(1, 3, 1, 2), &[reading(within_2_50, early, sntp), pass(second, slow), reading(within_20_ms, early, sntp), pass(day, fast)]);
    life("to-the-last-time-there-is", setup(1, 3, 1, 3), &[reading(within_20_ms, late, sntp), pass(year, slow), pass(year, slow), pass(year, slow), pass(year, slow)]);
    life("a-reading-that-states-almost-no-bound", usual, &[reading(within_nearly_all, half_late, sntp), pass(second, 0), reading(within_20_ms, exact, sntp)]);
    life("a-reading-that-states-no-bound-at-all", usual, &[no_bound, pass(second, 0), reading(within_20_ms, exact, sntp), no_bound]);
    life("the-limit-is-passed", usual, &[reading(within_20_ms, exact, sntp), pass(hour, 0), pass(hour, 0)]);
    // a limit of a minute, a reading within 2 s, and an oscillator that may lose a tenth:
    // after it counts 8 min 42 s the drift is 58 s and the bound is the limit, not above it
    let to_the_limit = [vec![reading(within_2_s, exact, sntp)], vec![pass(minute, 0); 8], vec![pass(second, 0); 42]].concat();
    life("a-bound-that-is-exactly-the-limit", setup(3, 3, 1, 0), &to_the_limit);
}

fn airtime_seeds(out: &mut Vec<Seed>) {
    // lives of one receiver's slices in the form `rf_fuzz::airtime_under` reads: a set-up
    // byte (how many times one device's limit is reported: 1, 2, 5 or 9; what is truly on
    // air: a thousandth of the time, a tenth, half in long stretches, all of it), then steps
    let setup = |factor: u8, on_air: u8| factor | on_air << 2;
    let (once, twice, nine_times, a_thousandth, a_tenth, half, always) = (0u8, 1u8, 3u8, 0u8, 1u8, 2u8, 3u8);
    // the slices: one device may be on air 1 %, 0.1 % and 10 % of the hour
    let (one_percent, tenth_percent, ten_percent) = (0u8, 1u8, 2u8);
    // a window that begins now: its length (1 s, 10 s, 30 s, 60 s, a microsecond more, none),
    // how the share is stated (as it is, cut to a whole per cent, a thousandth less), and
    // the time to the next window (none, 1 µs, a minute, twenty minutes)
    let window = |slice: u8, length: u8, cut: u8, gap: u8| [slice << 3, length | cut << 3 | gap << 6];
    let (s_1, s_10, s_30, s_60, too_long, no_length) = (2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    let unmeasured = |slice: u8, length: u8| [slice << 3, length | 0x20];
    let again = |slice: u8, length: u8, cut: u8| [slice << 3 | 1, length | cut << 3];
    let inside_the_last = |slice: u8, length: u8| [slice << 3 | 2, length];
    // time passes unreported: a minute, ten, 59, two hours
    let tick = |by: u8| [3u8, by];
    let (tick_of_another_boot, restart) = ([3u8, 4], [4u8, 1]);
    let from_the_boot_before = |slice: u8| [slice << 3 | 5, 0];
    // over the slice's edge, in no slice, a share above the whole; and the whole slice as a unit reports it
    let for_nothing = |slice: u8, kind: u8| [slice << 3 | 6, kind];
    let whole_slice = |slice: u8| [slice << 3 | 6, 3];
    // a window that began 2, 30, 58 or 61 minutes ago
    let late = |slice: u8, length: u8, ago: u8| [slice << 3 | 7, length | ago << 6];
    let mut life = |name: &str, setup: u8, steps: &[[u8; 2]]| add(out, "airtime", name.into(), &[vec![setup], steps.concat()].concat());

    // a thousandth of 59 minutes is 3.54 s, under the 3.6 s of the tightest slice
    life("a-thousandth-on-air-is-never-above", setup(once, a_thousandth), &[window(tenth_percent, s_60, 0, 0); 70]);
    life("always-on-air-is-above-after-one-window", setup(once, always), &[window(tenth_percent, s_10, 0, 0)]);
    life("above-until-the-hour-has-passed", setup(once, always), &[window(tenth_percent, s_10, 0, 0), tick(2), tick(0), tick(0)]);
    life("above-and-the-unit-starts-again", setup(once, always), &[window(tenth_percent, s_10, 0, 0), restart, window(tenth_percent, s_1, 0, 0)]);
    life("two-spans-of-one-window-count-once", setup(once, always), &[window(one_percent, s_10, 1, 0), again(one_percent, s_10, 0), again(one_percent, s_30, 2), again(one_percent, s_1, 0)]);
    life("a-window-that-began-inside-the-last", setup(once, always), &[window(one_percent, s_10, 0, 0), inside_the_last(one_percent, s_1), window(one_percent, s_1, 0, 0)]);
    life("a-reading-from-the-boot-before", setup(once, always), &[restart, window(one_percent, s_1, 0, 0), from_the_boot_before(one_percent)]);
    life(
        "readings-that-count-for-nothing",
        setup(once, always),
        &[for_nothing(one_percent, 0), for_nothing(one_percent, 1), for_nothing(one_percent, 2), window(one_percent, too_long, 0, 0), window(one_percent, no_length, 0, 0), unmeasured(one_percent, s_1), whole_slice(one_percent)],
    );
    life("reported-late-and-counted-where-it-began", setup(once, a_tenth), &[window(one_percent, s_10, 0, 0), tick(1), late(one_percent, s_10, 0), late(one_percent, s_10, 1)]);
    life("reported-later-than-the-hour-keeps", setup(once, a_tenth), &[window(one_percent, s_10, 0, 0), tick(3), late(one_percent, s_10, 3), late(one_percent, s_10, 2)]);
    // nine times 360 s is 3 240 s: the 55th minute on air passes it
    life("nine-times-the-limit-of-the-widest-slice", setup(nine_times, always), &[window(ten_percent, s_60, 0, 0); 58]);
    life("half-on-air-in-stretches-cut-to-whole-per-cents", setup(twice, half), &[window(one_percent, s_10, 1, 1); 24]);
    life("the-time-of-another-boot-changes-nothing", setup(once, always), &[window(tenth_percent, s_10, 0, 0), tick_of_another_boot, tick(0)]);
    let three: Vec<[u8; 2]> = (0..20).flat_map(|_| [window(one_percent, s_60, 0, 0), window(tenth_percent, s_60, 2, 0), window(ten_percent, s_60, 0, 0)]).collect();
    life("three-slices-a-tenth-of-the-time-on-air", setup(once, a_tenth), &three);
    life("windows-twenty-minutes-apart", setup(once, always), &[window(one_percent, s_30, 0, 3); 6]);
    // 1 999 µs with a share of 999 in a thousand is 1 997.001 µs: cut to 1 997, not raised to 1 998
    life("windows-that-are-not-whole-milliseconds", setup(once, always), &[window(one_percent, 0, 2, 0); 3]);
    // a second on air, and half an hour later 36 windows of 100 ms: 4.6 s, above the 3.6 s
    // of the tightest slice. When the first second is an hour old the sum is the limit
    // itself, which is no longer above it.
    let to_the_limit = [vec![window(tenth_percent, s_1, 0, 0)], vec![tick(1); 3], vec![window(tenth_percent, 1, 0, 0); 36], vec![tick(1); 3]].concat();
    life("back-to-exactly-the-limit", setup(once, always), &to_the_limit);
    // reported at twice the limit: 4 s and half an hour later 4 s more are above 7.2 s; with
    // the first 4 s an hour old the sum is 4 s, under twice the limit and still above the
    // limit, and nothing is said
    let between = [vec![window(tenth_percent, s_1, 0, 0); 4], vec![tick(1); 3], vec![window(tenth_percent, s_1, 0, 0); 4], vec![tick(1); 3]].concat();
    life("between-the-limit-and-twice-the-limit", setup(twice, always), &between);
}

fn meter_seeds(out: &mut Vec<Seed>) {
    // lives of a meter in the form `rf_fuzz::meter_under` reads: a set-up byte (the spectra,
    // the threshold, the frames of a window), then for each window one byte and its frames
    let setup = |spectra: u8, threshold: u8, frames: u8| spectra | threshold << 2 | frames << 4;
    // spectra: bins that end on the slices' edges; half a bin off; one bin in the widest
    // slice and none in the others; edges on half hertz
    let (on_the_edges, half_a_bin_off, one_wide_bin, on_half_hertz) = (0u8, 1u8, 2u8, 3u8);
    // on air is 6 dB or 15 dB above the floor, at the floor itself, or as far above as a level goes
    let (db_6, db_15, at_the_floor, furthest) = (0u8, 1u8, 2u8, 3u8);
    let (frames_1, frames_3, frames_8, frames_40) = (0u8, 1u8, 2u8, 3u8);
    // the floor a window's report states: -90 dB, -89.5 dB, -60 dB, as high as a level goes
    let (low, a_little_higher, high, highest) = (0u8, 1u8, 2u8, 3u8);
    let (floor_moved, one_frame_more, another_length, one_frame_less, a_minute_after, restart_after) = (0x04u8, 0x08u8, 0x10u8, 0x20u8, 0x40u8, 0x80u8);
    // a frame: where something is on air in each slice (nowhere, the lowest whole bin, the
    // highest, the bin below the lowest) and how loud (at the limit, a tenth of a decibel
    // under it, 30 dB over, as loud as a level goes)
    let frame = |a: u8, b: u8, c: u8, loud: u8| a | b << 2 | c << 4 | loud << 6;
    let (off, lowest, highest_bin, below) = (0u8, 1u8, 2u8, 3u8);
    let (at_the_limit, just_under, well_over, loudest) = (0u8, 1u8, 2u8, 3u8);
    let window = |about: u8, frames: &[u8]| [&[about][..], frames].concat();
    let mut life = |name: &str, setup: u8, windows: &[Vec<u8>]| add(out, "airtime_meter", name.into(), &[vec![setup], windows.concat()].concat());

    let all_on = [frame(lowest, lowest, lowest, well_over); 3];
    life("no-share-before-a-floor", setup(on_the_edges, db_6, frames_3), &[window(low, &all_on)]);
    life("on-air-in-the-lowest-bin-of-each-slice", setup(on_the_edges, db_6, frames_3), &[window(low, &all_on), window(low, &all_on)]);
    life("on-air-in-the-highest-bin-of-each-slice", setup(on_the_edges, db_6, frames_3), &[window(low, &[0; 3]), window(low, &[frame(highest_bin, highest_bin, highest_bin, loudest); 3])]);
    let at_and_under = [[frame(lowest, highest_bin, lowest, at_the_limit); 4], [frame(lowest, highest_bin, lowest, just_under); 4]].concat();
    life("at-the-limit-is-on-air-and-a-tenth-under-is-not", setup(on_the_edges, db_15, frames_8), &[window(low, &[0; 8]), window(low, &at_and_under)]);
    // half a bin off, the bin below the lowest reaches into the slice: on air there, and not counted
    life("the-bin-below-reaches-over-the-edge", setup(half_a_bin_off, db_6, frames_3), &[window(low, &[0; 3]), window(low, &[frame(below, below, below, well_over); 3])]);
    // on the edges it ends where the slice begins: nothing was on air in the slice
    life("the-bin-below-ends-on-the-edge", setup(on_the_edges, db_6, frames_3), &[window(low, &[0; 3]), window(low, &[frame(below, below, below, well_over); 3])]);
    life("a-floor-that-moved", setup(on_the_edges, db_6, frames_3), &[window(low, &all_on), window(a_little_higher | floor_moved, &all_on), window(a_little_higher, &all_on)]);
    life(
        "frames-that-are-not-the-ones-counted",
        setup(on_the_edges, db_6, frames_3),
        &[window(low, &all_on), window(low | one_frame_more, &all_on), window(low | one_frame_less, &all_on), window(low | one_frame_more | one_frame_less, &all_on), window(low, &all_on)],
    );
    life("spectra-of-another-length-in-between", setup(on_the_edges, db_6, frames_3), &[window(low | another_length, &[0; 3]), window(low | another_length, &[frame(lowest, off, off, well_over), 0, 0])]);
    // the limit is the floor of the window before: what is under the old limit is over the new
    let one_on = [frame(lowest, lowest, lowest, at_the_limit), 0, 0];
    life("a-floor-that-drops", setup(on_the_edges, db_6, frames_3), &[window(high, &one_on), window(low, &one_on), window(low, &one_on)]);
    life("a-floor-that-rises", setup(on_the_edges, db_6, frames_3), &[window(low, &one_on), window(high, &one_on), window(high, &one_on)]);
    life("a-floor-as-high-as-a-level-goes", setup(on_the_edges, db_6, frames_3), &[window(highest, &all_on), window(low, &[frame(lowest, lowest, lowest, loudest); 3]), window(low, &all_on)]);
    // from the highest floor nothing reaches it; from a low one the loudest level does
    life("a-threshold-nothing-reaches", setup(on_the_edges, furthest, frames_3), &[window(highest, &all_on), window(low, &[frame(lowest, lowest, lowest, loudest); 3])]);
    life("a-threshold-only-the-loudest-reaches", setup(on_the_edges, furthest, frames_3), &[window(low, &all_on), window(low, &[frame(lowest, off, off, loudest), frame(off, lowest, off, just_under), 0])]);
    life("on-air-at-the-floor-itself", setup(on_the_edges, at_the_floor, frames_3), &[window(low, &all_on), window(low, &[frame(lowest, off, highest_bin, at_the_limit), frame(lowest, off, highest_bin, just_under), 0])]);
    life("one-bin-in-the-widest-slice-and-none-in-the-others", setup(one_wide_bin, db_6, frames_3), &[window(low, &all_on), window(low, &all_on), window(low, &[frame(below, lowest, highest_bin, well_over); 3])]);
    life("edges-on-half-hertz", setup(on_half_hertz, db_6, frames_3), &[window(low, &all_on), window(low, &[frame(lowest, lowest, lowest, well_over), frame(highest_bin, off, off, well_over), frame(below, below, below, well_over)])]);
    // one frame in three is 333 thousandths, cut and not raised; one in forty is 25
    life("one-frame-in-three", setup(on_the_edges, db_6, frames_3), &[window(low, &[0; 3]), window(low, &one_on)]);
    let one_in_forty = [vec![frame(off, highest_bin, off, well_over)], vec![0; 39]].concat();
    life("one-frame-in-forty", setup(on_the_edges, db_6, frames_40), &[window(low, &[0; 40]), window(low, &one_in_forty)]);
    life("a-window-of-one-frame", setup(half_a_bin_off, db_6, frames_1), &[window(low, &[0]), window(low, &[frame(lowest, lowest, lowest, at_the_limit)]), window(low, &[frame(lowest, lowest, lowest, just_under)])]);
    let on = window(low | a_minute_after, &[frame(lowest, highest_bin, lowest, well_over); 8]);
    life("a-minute-between-windows-and-the-unit-starts-again", setup(on_the_edges, db_6, frames_8), &[on.clone(), on.clone(), window(low | restart_after, &[frame(lowest, lowest, lowest, well_over); 8]), on.clone(), on]);
}

fn ledger_seeds(out: &mut Vec<Seed>) {
    // lives of the graph ledger in the form `rf_fuzz::ledger_under` reads: a set-up byte
    // (the places for nodes and edges, whose quota is whose, the window), then three bytes
    // a step: the writer, the record and the time since the last step; then two that name
    let setup = |places: u8, quotas: u8, window: u8| places | quotas << 2 | window << 4;
    // 16 places are two buckets or two sets: everything is in reach of everything
    let (all_16, nodes_16, edges_16, all_64) = (0u8, 1u8, 2u8, 3u8);
    let (a_second, s_100, an_hour, seven_days) = (0u8, 1u8, 2u8, 3u8);
    // with the quotas in their own order: 64 of both; 4 nodes; 3 edges; 6 nodes and 5 edges
    let (free, few_nodes, few_edges, few_of_both) = (0u8, 1u8, 2u8, 3u8);
    let (every_window, on_use, change, remote_id, detection, hypothesis, operational, other) = (0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    // the time since the last step
    let (at_once, second, half, second_early, whole, second_late) = (0u8, 2u8, 4u8, 5u8, 6u8, 7u8);
    let step = |writer: u8, record: u8, after: u8, a: u8, b: u8| [writer | record << 2 | after << 5, a, b];
    let edge = |writer: u8, after: u8, from: u8, to: u8| [writer | other << 2 | after << 5, from | to << 4, 1];
    let sweep = |after: u8| [other << 2 | after << 5, 0, 0];
    // sixteen edges over eight nodes, a second apart: 0 to 3, each to 4 to 7
    let grid = |i: u8| edge(free, second, i % 4, 4 + i / 4);
    let mut life = |name: &str, setup: u8, steps: &[[u8; 3]]| add(out, "graph_ledger", name.into(), &[vec![setup], steps.concat()].concat());

    life("every-window-a-node", setup(all_64, 0, s_100), &(0..12).map(|w| step(free, every_window, second, 1, w)).collect::<Vec<_>>());
    life("on-use-one-standing-edge", setup(all_64, 0, s_100), &(0..12).map(|w| step(free, on_use, second, 1, w)).collect::<Vec<_>>());
    life(
        "every-kind-of-record",
        setup(all_64, 0, an_hour),
        &[
            step(free, every_window, at_once, 5, 1),
            step(free, on_use, second, 5, 2),
            step(free, change, second, 5, 3),
            step(free, change, second, 5, 0x84),
            step(free, remote_id, second, 1, 6),
            step(free, detection, second, 0x35, 0x21),
            step(free, hypothesis, second, 0x26, 3),
            step(free, operational, second, 5, 1),
            step(free, operational, second, 5, 0x42),
        ],
    );
    life("again-a-second-before-the-window-ends", setup(all_64, 0, s_100), &[step(free, every_window, at_once, 1, 1), step(free, every_window, second_early, 1, 1)]);
    life("again-when-the-window-has-passed", setup(all_64, 0, s_100), &[step(free, every_window, at_once, 1, 1), step(few_nodes, every_window, whole, 1, 1)]);
    life("a-sweep-a-second-early-takes-nothing", setup(all_64, 0, seven_days), &[step(free, every_window, at_once, 1, 1), sweep(second_early)]);
    life("a-sweep-at-the-window-takes-it", setup(all_64, 0, seven_days), &[step(free, every_window, at_once, 1, 1), step(free, every_window, second, 1, 2), sweep(second_early)]);
    life("a-writer-at-its-node-quota", setup(all_64, 0, s_100), &(0..8).map(|w| step(few_nodes, every_window, second, 1, w)).collect::<Vec<_>>());
    life("a-writer-at-its-edge-quota-replaces-its-own", setup(edges_16, 0, s_100), &[grid(0), grid(1), edge(few_edges, second, 0, 5), edge(few_edges, second, 1, 5), edge(few_edges, second, 0, 6), edge(few_edges, second, 1, 6)]);
    life("a-writer-at-its-edge-quota-with-none-in-reach", setup(all_64, 0, s_100), &(0..16).map(|i| edge(few_edges, second, i % 4, 4 + i / 4)).collect::<Vec<_>>());
    let full: Vec<[u8; 3]> = (0..16).map(grid).collect();
    life("two-full-sets-lose-the-oldest", setup(all_16, 0, s_100), &[full.clone(), vec![edge(few_nodes, second, 8, 9)]].concat());
    life("two-full-sets-lose-one-past-the-window", setup(all_16, 0, s_100), &[full.clone(), vec![edge(few_nodes, second_late, 8, 9)]].concat());
    // the oldest edge is the only one at node 8, and the write needs node 8
    let needed: Vec<[u8; 3]> = [vec![edge(free, at_once, 8, 9)], full[..15].to_vec(), vec![edge(few_nodes, second, 8, 0)]].concat();
    life("the-edge-that-makes-room-is-the-last-at-a-node-that-is-needed", setup(all_16, 0, s_100), &needed);
    // sixteen edges over fifteen nodes, and a record that brings two more
    let star = [vec![edge(free, at_once, 0, 1), edge(free, second, 1, 0)], (0..14).map(|i| edge(free, second, i, 14)).collect()].concat();
    life("no-place-for-two-nodes-and-nobody-pays", setup(all_16, 0, s_100), &[star, vec![step(few_nodes, remote_id, second, 1, 1)]].concat());
    life("a-node-table-that-is-full", setup(nodes_16, 0, s_100), &(0..20).map(|w| step(free, every_window, second, 1 | (w >> 4) << 2, w & 15)).collect::<Vec<_>>());
    life("an-edge-from-a-node-to-itself", setup(all_64, 0, s_100), &[edge(few_nodes, at_once, 3, 3), edge(few_nodes, second, 3, 3), sweep(whole)]);
    // the node stays charged to the writer that brought it after that writer's edge is gone
    life("a-node-outlives-the-edge-that-brought-it", setup(all_64, 0, s_100), &[edge(free, at_once, 1, 2), edge(few_nodes, half, 3, 2), sweep(half)]);
    let [w, a, _] = edge(few_nodes, second, 1, 2);
    life("two-kinds-of-edge-between-the-same-nodes", setup(all_16, 0, s_100), &[edge(free, at_once, 1, 2), [w, a, 3], [w, a, 3], sweep(second_early)]);
    // twelve nodes of another writer's, four of its own: no place for a node, whatever edge could go
    let no_place = [(0..11).map(|i| step(free, every_window, at_once, 1, i)).collect(), (0..3).map(|i| edge(few_edges, second, i, 3)).collect(), (0..10).map(|i| edge(few_edges, second, 4 + i, i % 4)).collect::<Vec<_>>()].concat();
    life("no-place-for-a-node-is-said-before-the-edge-quota", setup(nodes_16, 0, s_100), &no_place);
    life("a-window-of-a-second", setup(all_16, 0, a_second), &[grid(0), grid(0), step(free, on_use, at_once, 1, 1), step(free, on_use, at_once, 1, 1), sweep(second)]);
    let four: Vec<[u8; 3]> = (0..60u8).map(|i| step(i % 4, i.wrapping_mul(5) % 8, second, i.wrapping_mul(37), i.wrapping_mul(29) | 1)).collect();
    life("four-writers-over-one-storage", setup(all_16, 1, s_100), &four);
    life("four-writers-with-room", setup(all_64, few_of_both, an_hour), &four);
}

fn span_seeds(out: &mut Vec<Seed>) {
    // spans in the form `rf_fuzz::spans_under` reads, four bytes each: how the others are
    // read, then two bands (their places in the table) or two shifts, then two offsets
    let place = |low_khz: u64, high_khz: u64| band_plan::BANDS.iter().position(|b| (b.low_hz, b.high_hz) == (low_khz * 1_000, high_khz * 1_000)).expect("a band of the plan") as u8;
    let (short_range, alarms) = (place(863_000, 870_000), place(868_600, 868_700));
    // edges, and how far from each: on it, 1 Hz below, 1 Hz above, 40 MHz below, 300 MHz above
    let (low, high) = (0u8, 1u8);
    let (on, below, above, far_below, far_above) = (0u8, 1u8, 2u8, 6u8, 7u8);
    let between = |a: u8, a_edge: u8, a_off: u8, b: u8, b_edge: u8, b_off: u8| [a_edge << 2 | b_edge << 3, a, b, a_off | b_off << 3];
    let one = |a: u8, edge: u8, off: u8| [1 | edge << 2, a, 0, off];
    let around = |a: u8, shift: u8| [2, a, shift, 0];
    let powers = |centre: u8, width: u8| [3, centre, width, 0];
    let mut spans = |name: &str, list: &[[u8; 4]]| add(out, "band_lookup", name.into(), &list.concat());

    spans("a-band-edge-to-edge", &[between(alarms, low, on, alarms, high, on)]);
    spans("a-hertz-over-either-edge", &[between(alarms, low, below, alarms, high, on), between(alarms, low, on, alarms, high, above)]);
    spans("a-hertz-inside-both-edges", &[between(alarms, low, above, alarms, high, below)]);
    spans("the-widest-band-of-the-slices", &[between(short_range, low, on, short_range, high, on)]);
    spans("one-frequency-on-each-edge", &[one(alarms, low, on), one(alarms, high, on), one(alarms, low, below), one(alarms, high, above)]);
    // from a stated frequency to a band's edge: the frequency itself is in it, and a hertz off it is not
    let calling = 0x80 | band_plan::CENTRES.iter().position(|c| c.hz == 156_525_000).expect("a frequency of the plan") as u8;
    spans("a-stated-frequency-by-itself", &[one(calling, low, on), one(calling, low, below), one(calling, low, above)]);
    spans("a-stated-frequency-as-the-lower-edge", &[between(calling, low, on, 0, low, on), between(calling, low, above, 0, low, on)]);
    spans("a-stated-frequency-as-the-upper-edge", &[between(calling, low, on, 0x80, low, above), between(calling, low, below, 0x80, low, above)]);
    spans("far-under-and-far-over", &[between(short_range, low, far_below, short_range, high, far_above)]);
    let every: Vec<[u8; 4]> = (0..band_plan::BANDS.len() as u8).map(|at| between(at, low, on, at, high, on)).collect();
    spans("every-band-by-itself", &every);
    // 2 to the power of 30, 29 and 28 hertz wide around the lowest band: cut at zero when
    // the half is more than its centre
    spans("cut-at-zero", &[around(0, 34), around(0, 35), around(0, 36)]);
    spans("half-of-everything-around-one-band", &[around(alarms, 0), around(alarms, 1)]);
    spans("the-highest-centre-there-is", &[powers(0, 63), powers(0, 0), powers(0, 40)]);
    spans("the-lowest-centres", &[powers(63, 63), powers(63, 0), powers(40, 34), powers(62, 62)]);
}

fn exchange_seeds(out: &mut Vec<Seed>) {
    // lives of two nodes in the form `rf_fuzz::exchange_under` reads: a set-up, then two
    // bytes a step: what happens, and how
    let setup = |room: u8, waits: u8, slow: bool| room | waits << 2 | (slow as u8) << 4;
    let (room_1, room_4, room_16) = (0u8, 1u8, 3u8);
    let (long, short, even) = (0u8, 1u8, 2u8);
    // kinds: a floor, an occupancy and spans; how far the time may be off, and to which side
    let measure = |kind: u8, off: u8, late: bool| [0u8, 1 | off << 2 | (late as u8) << 4 | kind << 5];
    let pass = |how: u8| [2u8, how];
    let (half_a_second, second, two_seconds, minute, five_minutes, hour) = (2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    let send = [3u8, 0];
    let arrives = [4u8, 0];
    let arrives_and_stays = [4u8, 0x80];
    let arrives_from = |place: u8| [5u8, place];
    let lose_frames = [6u8, 0];
    let answer = [7u8, 0];
    let answer_from = |place: u8, stays: bool| [8u8, place | (stays as u8) << 7];
    let lose_answers = [9u8, 0];
    let whole = [10u8, 0];
    let first_restarts = |more: u8| [11u8, more];
    // the second starts again: 0 knows where it stood, 1 forgot; its clock: none, right, behind, ahead
    let second_restarts = |forgot: u8, clock: u8| [12u8, forgot | clock << 1];
    let lie = |epoch: u8, number: u8, oldest_below: u8| [13u8, epoch | number << 2 | oldest_below << 5];
    let turn_bit = |byte: u8, bit: u8| [14u8, byte | (bit / 2) << 6];
    let through_the_other = |len: u8| [15u8, len - 1];
    let claims = |next: u8, other: bool| [15u8, 0x80 | next | (other as u8) << 6];
    let mut life = |name: &str, setup: u8, steps: &[&[[u8; 2]]]| add(out, "node_exchange", name.into(), &[&[setup][..], &steps.concat().concat()].concat());

    let plain = measure(0, 1, false);
    let normal = setup(room_16, long, false);
    let kinds: Vec<[u8; 2]> = (0..8).map(|k| measure(k, 1, k & 1 == 1)).collect();
    life("one-of-each-kind-arrives", normal, &[&kinds, &[whole]]);
    life("more-than-may-be-on-their-way-at-once", normal, &[&[plain; 12], &[send, whole, whole]]);
    life("a-frame-is-lost-and-the-rest-is-early", normal, &[&[plain; 4], &[send, arrives_from(1), arrives, arrives_from(2), answer, pass(second), whole, whole]]);
    life("the-answers-are-lost", normal, &[&[plain; 3], &[send, arrives, arrives, arrives, lose_answers, pass(second), send, arrives, answer]]);
    life("a-frame-comes-twice", normal, &[&[plain; 2], &[send, arrives_and_stays, arrives, arrives, answer, answer, answer]]);
    life("an-answer-comes-twice-and-out-of-order", normal, &[&[plain; 3], &[send, arrives, arrives, arrives, answer_from(2, true), answer, answer_from(1, false), answer_from(2, false)]]);
    let quiet_hour: Vec<[u8; 2]> = (0..24).flat_map(|_| [plain, pass(minute), send, lose_frames]).collect();
    life("a-break-longer-than-the-buffer", normal, &[&[plain, whole], &quiet_hour, &[pass(five_minutes), whole, whole]]);
    life("a-break-shorter-than-the-buffer", normal, &[&[plain, whole], &quiet_hour[..40], &[pass(five_minutes), whole, whole]]);
    let waits: Vec<[u8; 2]> = [half_a_second, half_a_second, second, two_seconds, two_seconds, two_seconds, minute, minute, hour].iter().flat_map(|t| [pass(*t), send, lose_frames]).collect();
    life("the-waits-double-up-to-the-longest", setup(room_4, even, false), &[&[plain, send, lose_frames], &waits]);
    life("the-waits-stay-as-they-are", setup(room_4, short, false), &[&[plain, send, lose_frames], &waits]);
    life("room-for-one-overwritten-on-its-way", setup(room_1, short, false), &[&[plain, whole, plain, send, plain, arrives, answer, send, whole]]);
    life("the-answer-to-one-overwritten-ends-the-wait", setup(room_4, long, false), &[&[plain; 4], &[send, arrives, pass(second), send, plain, plain, answer, send]]);
    life("the-first-node-starts-again", normal, &[&[plain; 3], &[whole, plain, plain, send, first_restarts(0), plain, send, arrives_from(2), arrives, arrives, answer]]);
    life("it-starts-again-and-overwrites-before-it-is-heard", setup(room_4, short, false), &[&[plain, whole, first_restarts(3)], &[plain; 6], &[whole]]);
    life("an-answer-to-an-earlier-life", normal, &[&[plain, send, arrives, first_restarts(1), plain, answer, whole]]);
    life("the-second-node-starts-again-and-knows-where-it-stood", normal, &[&[plain; 3], &[send, arrives_and_stays, second_restarts(0, 0), arrives, arrives, whole]]);
    life("the-second-node-forgot", setup(room_4, long, false), &[&[plain; 3], &[send, arrives, second_restarts(1, 0), pass(second), plain, whole, pass(second), whole]]);
    life("it-forgot-and-the-first-to-come-is-not-its-turn", setup(room_4, long, false), &[&[plain; 2], &[send, arrives, second_restarts(1, 0), plain, plain, send, arrives, plain, plain, pass(second), whole]]);
    let edges = [measure(0, 2, true), measure(1, 3, false), measure(2, 2, false), measure(3, 0, true)];
    life("times-as-far-off-as-they-may-be-and-further", normal, &[&edges, &[second_restarts(0, 2), whole]]);
    life("a-clock-ahead-and-one-that-is-right", normal, &[&[second_restarts(0, 3)], &edges, &[whole, second_restarts(0, 1)], &edges, &[whole]]);
    life("over-the-rate-and-sent-again", setup(room_16, short, true), &[&[plain; 6], &[send, arrives, arrives, arrives, arrives, pass(half_a_second), pass(half_a_second), whole, pass(second), whole]]);
    life("a-lie-is-taken-as-a-lie", normal, &[&[second_restarts(0, 1), lie(1, 0, 0), lie(1, 1, 0), lie(1, 1, 0), lie(0, 0, 0), lie(1, 2, 0), lie(2, 4, 2)]]);
    life("a-lie-with-the-highest-numbers", normal, &[&[lie(1, 0, 0), lie(1, 6, 0), lie(1, 6, 6), lie(1, 7, 0), lie(2, 5, 3), lie(3, 3, 7)]]);
    life("a-window-past-the-end-of-either-clock", normal, &[&[lie(2, 3, 0), lie(3, 2, 0), lie(3, 3, 0)]]);
    // a record that states no common time while a source is named for it, and one that names none
    life("a-source-of-time-turned-to-none", normal, &[&[lie(1, 0, 0), turn_bit(57, 0), lie(1, 1, 0), turn_bit(57, 0)]]);
    life("a-lie-from-the-future", normal, &[&[second_restarts(0, 2), lie(1, 0, 0), lie(1, 1, 1), lie(1, 2, 1), lie(1, 3, 1), second_restarts(0, 0), lie(2, 2, 0), lie(2, 3, 1)]]);
    let heads: Vec<[u8; 2]> = [0, 4, 8, 16, 24].iter().flat_map(|b| [lie(1, 0, 0), turn_bit(*b, 0), turn_bit(*b, 2)]).collect();
    life("a-bit-turned-in-the-head", normal, &[&heads]);
    // a repeated record is not read, so the bit is turned first and the epoch raised after
    // it; last, a flag no span has
    let fields = [(1, 0), (1, 2), (12, 0), (42, 2), (44, 0), (48, 0), (56, 0), (56, 2), (57, 0), (57, 2), (58, 0), (59, 2), (60, 0), (62, 0), (63, 0)];
    let bodies: Vec<[u8; 2]> = fields.iter().enumerate().flat_map(|(n, (byte, bit))| [turn_bit(*byte, *bit), turn_bit(8 + n as u8 / 4, n as u8 % 4 * 2), turn_bit(*byte, *bit)]).collect();
    life("a-bit-turned-in-each-field-of-the-body", normal, &[&[lie(0, 0, 0)], &bodies, &[turn_bit(1, 0), turn_bit(62, 2), turn_bit(11, 6)]]);
    life("the-first-nodes-record-through-the-other-channel", normal, &[&[plain, send, through_the_other(64), through_the_other(63), through_the_other(1), through_the_other(65), arrives, answer]]);
    life("a-peer-that-claims-what-it-was-not-sent", normal, &[&[claims(5, false), claims(1, true), claims(1, false), claims(1, false), claims(4, false), claims(0, false), claims(4, false), pass(second), claims(63, false)]]);
}

fn both_seeds(out: &mut Vec<Seed>) {
    // two nodes' windows in the form `rf_fuzz::both_under` reads: a set-up, then three bytes
    // a window
    let setup = |asks: u8, shift: u8, off: u8, little: bool| asks | shift << 2 | off << 4 | (little as u8) << 6;
    let (own, peer) = (0u8, 1u8);
    let (lower, upper, two, wide) = (0u8, 1u8, 2u8, 3u8);
    let (half_a_second, second, two_seconds, longest) = (0u8, 1u8, 2u8, 3u8);
    let (at_once, tick, later, much_later) = (0u8, 1u8, 2u8, 3u8);
    #[derive(Clone, Copy)]
    struct W {
        side: u8,
        receiver: u8,
        what: u8,
        len: u8,
        pause: u8,
        duty: u8,
        phase: u8,
        inward: u8,
        error: u8,
        share: u8,
        own_off: u8,
        floor: u8,
    }
    let w = |side: u8| W { side, receiver: 0, what: lower, len: two_seconds, pause: at_once, duty: 0, phase: 0, inward: 0, error: 0, share: 0, own_off: 0, floor: 0 };
    let bytes = |w: W| [w.side | w.receiver << 1 | w.what << 2 | w.len << 4 | w.pause << 6, w.duty | w.phase << 3 | w.inward << 6, w.error | w.share << 2 | w.own_off << 4 | w.floor << 6];
    let mut air = |name: &str, setup: u8, windows: &[W]| add(out, "heard_by_both", name.into(), &[&[setup][..], &windows.iter().flat_map(|w| bytes(*w)).collect::<Vec<u8>>()].concat());
    // `n` windows of each, one after the other
    let turns = |n: usize, a: W, b: W| -> Vec<W> { (0..n).flat_map(|_| [a, b]).collect() };

    air("one-emitter-both-nodes-hear", setup(1, 0, 0, false), &turns(4, w(own), w(peer)));
    air("at-the-least-a-proposal-asks", setup(0, 0, 0, false), &turns(1, w(own), w(peer)));
    air("the-peers-records-come-after-a-break", setup(3, 0, 1, false), &[vec![w(own); 8], vec![w(peer); 8]].concat());
    air("the-nodes-own-come-last", setup(3, 0, 1, false), &[vec![w(peer); 8], vec![w(own); 8]].concat());
    air("clocks-a-tenth-of-a-second-off-either-way", setup(2, 0, 2, false), &turns(5, W { own_off: 2, error: 3, ..w(own) }, w(peer)));
    air("clocks-too-far-off-to-be-sure", setup(0, 0, 3, false), &turns(6, W { len: second, own_off: 3, error: 3, ..w(own) }, W { len: second, ..w(peer) }));
    air("windows-of-different-length", setup(2, 0, 1, false), &[[W { len: longest, ..w(own) }; 4].to_vec(), [W { len: half_a_second, ..w(peer) }; 20].to_vec()].concat());
    air("on-nine-tenths-of-the-time", setup(2, 0, 0, false), &turns(5, W { duty: 3, share: 1, ..w(own) }, W { duty: 3, share: 2, ..w(peer) }));
    air("on-half-the-time-and-never-at-once", setup(0, 0, 0, false), &turns(5, W { duty: 5, ..w(own) }, W { duty: 5, phase: 2, ..w(peer) }));
    air("on-seven-tenths-each-so-four-at-least", setup(1, 0, 0, false), &turns(5, W { duty: 4, ..w(own) }, W { duty: 4, phase: 2, ..w(peer) }));
    air("a-share-not-measured", setup(0, 0, 0, false), &turns(3, w(own), W { share: 3, ..w(peer) }));
    air("nothing-on-air", setup(0, 0, 0, false), &turns(3, W { duty: 7, ..w(own) }, w(peer)));
    air("frequencies-a-little-apart", setup(1, 1, 0, false), &turns(3, W { inward: 1, ..w(own) }, W { inward: 2, ..w(peer) }));
    air("frequencies-just-under-half-apart", setup(1, 3, 0, false), &turns(3, w(own), w(peer)));
    air("a-narrow-span-in-a-wide-one", setup(1, 0, 0, false), &turns(3, W { what: wide, ..w(own) }, W { what: lower, ..w(peer) }));
    air("two-spans-side-by-side", setup(1, 0, 0, false), &turns(3, W { what: two, ..w(own) }, W { what: two, ..w(peer) }));
    air("the-upper-and-the-lower", setup(0, 2, 0, false), &turns(3, W { what: upper, ..w(own) }, W { what: lower, ..w(peer) }));
    air("two-receivers-at-each-node", setup(1, 0, 0, false), &[turns(2, w(own), w(peer)), turns(2, W { receiver: 1, ..w(own) }, W { receiver: 1, ..w(peer) })].concat());
    air("a-silence-begins-another-series", setup(1, 0, 0, false), &[turns(2, w(own), w(peer)), turns(1, W { pause: much_later, ..w(own) }, W { pause: much_later, ..w(peer) }), turns(2, w(own), w(peer))].concat());
    air("a-short-silence-does-not", setup(1, 0, 0, false), &[turns(2, w(own), w(peer)), turns(1, W { pause: later, ..w(own) }, W { pause: later, ..w(peer) }), turns(2, w(own), w(peer))].concat());
    air("no-gap-allowed-and-a-tick-between", setup(0, 0, 0, false), &turns(4, W { pause: tick, ..w(own) }, W { pause: tick, ..w(peer) }));
    air("little-kept-and-a-late-peer", setup(1, 0, 0, true), &[vec![w(own); 8], vec![w(peer); 8]].concat());
    air("more-series-than-places", setup(1, 0, 0, true), &[turns(1, W { what: two, ..w(own) }, W { what: two, ..w(peer) }), turns(2, W { receiver: 1, ..w(own) }, W { receiver: 1, ..w(peer) }), turns(2, w(own), w(peer))].concat());
    // the last three windows of the node are kept, the oldest of them in the last place
    let late = [vec![W { len: half_a_second, pause: tick, ..w(own) }; 5], vec![W { len: longest, ..w(peer) }]].concat();
    air("an-earlier-window-is-met-last", setup(2, 0, 0, true), &late);
    air("an-earlier-window-is-met-last-and-stands-apart", setup(0, 0, 0, true), &late);
    // one node's span has more than half in common with either of the other's, and they have
    // not with each other
    air("the-nodes-span-slips-and-the-peers-stays", setup(0, 2, 0, false), &[turns(1, w(own), w(peer)), turns(1, W { inward: 3, ..w(own) }, w(peer))].concat());
    air("the-peers-span-slips-and-the-nodes-stays", setup(0, 2, 0, false), &[turns(1, W { inward: 3, ..w(own) }, w(peer)), turns(1, W { inward: 3, ..w(own) }, W { inward: 3, ..w(peer) })].concat());
    air("told-by-steady-clocks", setup(1, 0, 2, false) | 0x80, &turns(4, W { own_off: 1, ..w(own) }, w(peer)));
    air("noise-floors-are-not-spans", setup(0, 0, 0, false), &turns(3, W { floor: 1, ..w(own) }, w(peer)));
}

fn link_seeds(out: &mut Vec<Seed>) {
    // two clocks and a link in the form `rf_fuzz::link_under` reads: a set-up, then steps of
    // three bytes
    let setup = |drift: u8, own_from: u8, peer_from: u8, worse: bool| drift | own_from << 2 | peer_from << 4 | (worse as u8) << 6;
    let (microsecond, far_less, while_on_its_way, a_while, second, minute, hour, day) = (3u8, 0u8, 6u8, 8u8, 10u8, 12u8, 14u8, 15u8);
    // both rates: 0 the least, 1 the most, 2 none, for this node and for the peer
    let pass = |how_long: u8, own: u8, peer: u8| [0, how_long, own | peer << 3];
    let ask = |place: u8| [2, place, 0];
    let comes = |place: u8| [3, place, 0];
    let answers = |place: u8| [4, place, 0];
    let back = |place: u8| [5, place, 0];
    let turned = |byte: u8, bits: u8| [5, 0x80 | byte << 2, bits];
    let measures = |place: u8, within: u8, off: u8| [6, place, within | off << 2];
    let (peer_starts, own_starts) = (|from: u8| [7, from, 0], [8u8, 0, 0]);
    let once = |on_its_way: u8| [ask(0), pass(on_its_way, 2, 2), comes(0), pass(microsecond, 2, 2), answers(0), pass(on_its_way, 2, 2), back(0)].to_vec();
    let mut link = |name: &str, setup: u8, steps: &[Vec<[u8; 3]>]| add(out, "peer_clock", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());

    link("one-question-and-a-record", setup(1, 1, 0, false), &[once(while_on_its_way), vec![measures(0, 0, 1)]]);
    link("a-record-from-before-the-answer", setup(1, 1, 0, false), &[vec![measures(0, 1, 2), pass(minute, 0, 1)], once(while_on_its_way)]);
    link("no-time-passes-at-all", setup(0, 1, 1, false), &[once(far_less), vec![measures(0, 0, 1)]]);
    link("an-hour-with-the-clocks-running-apart", setup(2, 1, 1, false), &[once(while_on_its_way), vec![measures(0, 0, 1), pass(hour, 0, 1), measures(1, 0, 1), pass(hour, 1, 0), measures(2, 0, 1)]]);
    link("a-day-at-the-largest-drift", setup(3, 1, 1, false), &[once(while_on_its_way), vec![pass(day, 1, 0), measures(0, 3, 0)], once(a_while), vec![pass(day, 0, 1), measures(1, 3, 2)]]);
    link("a-day-the-other-way", setup(3, 2, 0, false), &[once(while_on_its_way), vec![pass(day, 0, 1), measures(0, 2, 0)], once(a_while), vec![pass(day, 1, 0), measures(1, 2, 2)]]);
    link("the-question-is-held-up", setup(1, 1, 1, false), &[vec![ask(0), pass(second, 2, 2), comes(0), answers(0), back(0), measures(0, 0, 1)]]);
    link("the-answer-is-held-up", setup(1, 1, 1, false), &[vec![ask(0), comes(0), answers(0), pass(second, 2, 2), back(0), measures(0, 0, 1)]]);
    link("the-peer-keeps-it-for-a-minute", setup(2, 1, 1, false), &[vec![ask(0), comes(0), pass(minute, 0, 1), answers(0), back(0), measures(0, 0, 1)], vec![ask(1), comes(1), pass(minute, 1, 0), answers(1), back(1), measures(1, 0, 1)]]);
    link("a-poor-answer-and-then-a-good-one", setup(1, 1, 1, false), &[once(second), once(microsecond), vec![measures(0, 0, 1)]]);
    link("a-good-answer-and-then-a-poor-one", setup(1, 1, 1, false), &[once(microsecond), once(second), vec![measures(0, 0, 1)]]);
    link("an-answer-that-comes-twice", setup(1, 1, 1, false), &[once(while_on_its_way), vec![back(0), pass(second, 2, 2), back(0), measures(0, 0, 1)]]);
    link("an-answer-to-a-question-given-up", setup(1, 1, 1, false), &[vec![ask(0), comes(0), answers(0), ask(1), pass(second, 2, 2), back(0), comes(1), answers(1), back(1), measures(0, 0, 1)]]);
    link("the-peer-starts-again", setup(1, 1, 2, false), &[once(while_on_its_way), vec![measures(0, 0, 1), peer_starts(1), measures(1, 0, 1)], once(while_on_its_way)]);
    link("an-answer-from-the-peers-life-before", setup(1, 1, 1, false), &[vec![ask(0), comes(0), answers(0)], vec![peer_starts(1), ask(1), comes(1), answers(1), back(1), ask(2), comes(2), answers(2), measures(1, 0, 1)], vec![back(0), back(2)]]);
    link("an-old-lifes-answer-in-its-turn", setup(1, 1, 1, false), &[vec![ask(0), comes(0), answers(0), back(0), ask(1), comes(1), answers(1), peer_starts(0), back(1), measures(0, 0, 1)], once(while_on_its_way)]);
    link("this-node-starts-again", setup(1, 1, 1, false), &[vec![ask(0), comes(0), answers(0)], vec![own_starts, ask(1), back(0), pass(second, 2, 2), comes(1), answers(1), back(1), pass(minute, 2, 2), measures(0, 0, 1)]]);
    link("a-record-from-before-this-node-began", setup(1, 0, 2, false), &[vec![measures(0, 3, 0)], once(microsecond), vec![pass(a_while, 2, 2), measures(1, 3, 0)]]);
    link("clocks-late-in-their-count", setup(2, 3, 3, false), &[once(while_on_its_way), vec![measures(0, 1, 0), pass(day, 0, 1), measures(1, 1, 2)]]);
    link("oscillators-worse-than-stated", setup(2, 1, 1, true), &[once(microsecond), vec![pass(hour, 0, 1), measures(0, 0, 1)], once(microsecond), vec![pass(hour, 1, 0)], once(microsecond)]);
    link("a-peer-that-had-it-for-longer-than-we-waited", setup(0, 1, 1, true), &[vec![ask(0), comes(0), pass(day, 0, 1), answers(0), back(0), measures(0, 0, 1)]]);
    let mut every_byte = vec![once(while_on_its_way)];
    for byte in 0..32 {
        // the third byte's bit 3 reaches the last eight
        every_byte.push(vec![ask(0), comes(0), answers(0), turned(byte, if byte >= 24 { 0x0A } else { 0x02 })]);
    }
    every_byte.push(vec![measures(0, 0, 1)]);
    link("a-bit-turned-in-each-byte-one", setup(1, 1, 1, false), &every_byte[..18]);
    link("a-bit-turned-in-each-byte-two", setup(1, 1, 1, false), &[&every_byte[..1], &every_byte[18..]].concat());
}

fn pair_seeds(out: &mut Vec<Seed>) {
    // two whole nodes in the form `rf_fuzz::pair_under` reads: a set-up, then steps of two
    // bytes
    let setup = |much: bool, drift: u8, untimed: bool, from: u8, strict: bool| much as u8 | drift << 1 | (untimed as u8) << 3 | from << 4 | (strict as u8) << 6;
    let (tick, half, second, three, six) = (0u8, 3u8, 4u8, 6u8, 7u8);
    let pass = |ticks: u8| [0u8, ticks];
    // how much of the time each hears an emitter: 0 all, 1 none, 2 nine tenths, 3 half
    let air = |first: u8, second: u8, out_of_step: bool, freq: u8| [2, first | second << 2 | (out_of_step as u8) << 4 | freq << 5];
    let measures = |node: u8, freq: u8, window: u8| [3, node | freq << 1 | window << 2];
    let (sends, sends_all) = (|node: u8| [4u8, node], |node: u8| [5u8, node]);
    let (arrives, arrives_and_stays, any) = (|node: u8| [6u8, node], |node: u8| [6u8, node | 0x80], |node: u8, place: u8| [7u8, node | place << 1]);
    let (lost, whole) = ([8u8, 0], [9u8, 0]);
    let starts_again = |node: u8, forgets: bool| [10, node | (forgets as u8) << 1];
    let lies = |what: u8, much: u8| [11, what | much << 3];
    // three seconds of air, measured by both
    let both = |freq: u8| [pass(three), measures(0, freq, 3), measures(1, freq, 3)].to_vec();
    let mut pair = |name: &str, setup: u8, steps: &[Vec<[u8; 2]>]| add(out, "two_nodes", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());
    let normal = setup(true, 0, false, 1, false);

    pair("both-hear-one-emitter", normal, &[both(0), vec![whole], both(0), vec![whole]]);
    pair("one-was-never-told-the-time", setup(true, 1, true, 1, false), &[both(0), vec![whole], both(0), vec![whole]]);
    pair("little-room", setup(false, 2, false, 2, true), &[both(0), both(0), both(0), both(0), both(0), both(0), vec![whole], both(0), vec![whole]]);
    pair("a-break-in-the-link", setup(true, 1, false, 1, false), &[vec![whole], both(0), vec![sends_all(0), sends_all(1), lost], both(0), vec![sends_all(0), sends_all(1), lost], both(0), vec![sends_all(0), sends_all(1), lost], both(0), vec![whole]]);
    pair("a-break-longer-than-there-is-room-for", setup(false, 3, false, 1, false), &[vec![whole], both(0), both(0), both(0), both(0), both(0), both(0), vec![lost, whole], both(0), both(0), vec![whole]]);
    pair("records-before-the-clock-is-known", normal, &[both(0), both(0), vec![sends_all(1), arrives(0), arrives(0), arrives(0), arrives(0), pass(tick), sends_all(0), arrives(1), arrives(0), whole]]);
    pair("a-poor-answer-and-spans-that-wait", setup(false, 0, false, 1, false), &[both(0), vec![sends(0), sends(1), pass(half), arrives(1), arrives(0), pass(half), arrives(0), arrives(0), sends_all(1), arrives(0), arrives(0)], both(0), vec![sends_all(1), arrives(0), arrives(0), arrives(0), arrives(0)], both(0), vec![sends_all(1), arrives(0), arrives(0), arrives(0), arrives(0), whole]]);
    pair("everything-arrives-twice", normal, &[both(0), both(0), vec![sends_all(0), sends_all(1), arrives_and_stays(1), arrives(1), arrives_and_stays(1), arrives(1), arrives_and_stays(1), arrives(1), arrives_and_stays(0), arrives(0), arrives_and_stays(0), arrives(0), arrives_and_stays(0), arrives(0)], both(0), vec![whole]]);
    pair("everything-out-of-order", normal, &[both(0), both(0), both(0), vec![sends_all(0), sends_all(1), any(1, 3), any(1, 2), any(1, 1), any(1, 0), any(0, 3), any(0, 2), any(0, 1), any(0, 0)], both(0), vec![whole]]);
    pair("the-first-starts-again", normal, &[both(0), vec![whole], both(0), vec![whole, starts_again(0, false)], both(0), both(0), vec![whole]]);
    pair("the-second-starts-again-with-records-on-their-way", normal, &[both(0), both(0), vec![sends_all(1), starts_again(1, false)], both(0), vec![sends_all(1), arrives(0), arrives(0), arrives(0), arrives(0), arrives(0), arrives(0), whole], both(0), vec![whole]]);
    pair("one-forgets-everything", normal, &[both(0), both(0), vec![whole, starts_again(0, true)], both(0), both(0), vec![whole, starts_again(1, true)], both(0), both(0), vec![whole]]);
    pair("one-hears-it-and-one-does-not", normal, &[vec![air(0, 1, false, 0)], both(0), both(0), both(0), vec![whole]]);
    pair("on-half-the-time-out-of-step", normal, &[vec![air(3, 3, true, 0)], both(0), both(0), both(0), vec![whole]]);
    pair("on-nine-tenths-of-the-time", normal, &[vec![air(2, 2, false, 0)], both(0), both(0), both(0), vec![whole]]);
    pair("two-frequencies", normal, &[vec![air(0, 0, false, 1)], both(0), vec![measures(0, 1, 3), measures(1, 1, 3)], both(0), vec![measures(0, 1, 3), measures(1, 1, 3), whole]]);
    pair("different-frequencies", normal, &[vec![air(0, 0, false, 1), pass(three), measures(0, 0, 3), measures(1, 1, 3), pass(three), measures(0, 0, 3), measures(1, 1, 3), whole]]);
    pair("a-silence-and-then-again", normal, &[both(0), both(0), vec![whole, pass(six), pass(six)], both(0), both(0), vec![whole]]);
    pair("a-peer-that-says-it-heard-it-too", normal, &[vec![pass(second), sends_all(0), lies(4, 0)], both(0), vec![lies(0, 0)], both(0), vec![lies(0, 0), whole], both(0), vec![lies(0, 0), whole]]);
    pair("a-peer-that-floods", setup(false, 0, false, 1, false), &[vec![pass(second), sends_all(0), lies(4, 0)], both(0), vec![lies(1, 3); 12], both(0), vec![lies(1, 3); 12], vec![whole], both(0), vec![whole]]);
    pair("a-peer-that-speaks-for-another", normal, &[both(0), vec![lies(3, 0), sends_all(1), lies(7, 0), lies(6, 1), lies(6, 9), lies(5, 7)], both(0), vec![whole]]);
    // the first answer took half a second, and so did the second: what waits is told late or poorly
    let poor_answer = || vec![sends(0), arrives(1), pass(half), arrives(0)];
    let four_spans = || [vec![pass(second), measures(1, 0, 3), measures(1, 1, 3), pass(half), measures(1, 0, 3), measures(1, 1, 3), sends_all(1)], vec![arrives(0); 6]].concat();
    pair("two-poor-answers-and-no-room", setup(false, 1, false, 1, true), &[poor_answer(), four_spans(), vec![lost, pass(three)], poor_answer(), four_spans(), vec![whole], both(0), vec![whole]]);
    pair("spans-after-the-clock-was-measured", setup(true, 1, false, 1, true), &[vec![whole], both(0), both(0), vec![sends_all(1)], vec![arrives(0); 4], both(0), vec![whole]]);
    pair("a-new-life-after-questions-that-were-lost", normal, &[both(0), vec![whole], both(0), vec![sends_all(0), lost, pass(2), sends_all(0), lost, pass(half), sends_all(0), lost, starts_again(1, false), pass(half), measures(1, 0, 3), sends_all(1)], vec![arrives(0); 3], vec![sends_all(0), lost, pass(2), sends_all(0), whole]]);
    pair("an-answer-that-comes-again-is-no-answer", normal, &[vec![sends(0), arrives(1), arrives_and_stays(0), pass(half), arrives(0), sends_all(0), pass(second), pass(half), sends_all(0), whole], both(0), vec![whole]]);
    pair("a-noise-floor-is-no-span", normal, &[vec![pass(three), [3, 0x1C], [3, 0x1D], whole], both(0), vec![whole], both(0), vec![whole]]);
    pair("long-silence-of-the-other", normal, &[vec![sends_all(0), pass(six), sends_all(0), lost, pass(six), sends_all(0), lost, pass(six), sends_all(0), lost], both(0), both(0), vec![whole]]);
}

fn restart_seeds(out: &mut Vec<Seed>) {
    // a node that loses its power in the form `rf_fuzz::restart_under` reads: a set-up, then
    // steps of two bytes
    let setup = |much: bool, place: u8| much as u8 | place << 1;
    let pass = |how_long: u8| [0u8, how_long];
    let (a_moment, a_while, two_seconds) = (pass(1), pass(4), pass(7));
    let (it_measures, other_measures) = ([2u8, 0], [3u8, 0]);
    let (other_sends, it_sends) = ([4u8, 0], [5u8, 0]);
    let (comes, comes_and_stays, any_comes) = ([6u8, 0], [6u8, 0x80], |place: u8| [6u8, 1 | place << 1]);
    // the later ones of what is on its way, and not the first record among them
    let later_ones_come = [any_comes(2), any_comes(3), any_comes(4)];
    let other_hears = [7u8, 0];
    let keeps = [8u8, 0];
    // the power goes after so many 256ths of the write
    let cut = |after: u8| [9u8, after];
    let power_goes = [10u8, 0];
    let (lost, whole) = ([11u8, 0], [11u8, 1]);
    // a copy to zeros, to ones, or with one bit turned
    let (zeros, ones, a_bit) = (0u8, 1u8, 2u8);
    let copy_lost = |copy: u8, how: u8| [12u8, copy | how << 1 | 5 << 3];
    let both_lost = [13u8, 0];
    let other_starts_again = [14u8, 0];
    let enrolled_anew = [15u8, 0];
    let mut life = |name: &str, setup: u8, steps: &[Vec<[u8; 2]>]| add(out, "node_restarts", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());
    let normal = setup(true, 0);
    // the other measures so many records and sends them, and they arrive
    let arrive = |n: usize| [vec![other_measures; n], vec![other_sends], vec![comes; n]].concat();

    life("it-takes-and-keeps", normal, &[vec![whole], arrive(3), vec![keeps, whole]]);
    life("in-the-other-place", setup(false, 1), &[vec![whole], arrive(3), vec![keeps, it_measures, it_sends, other_hears, whole]]);
    life("an-answer-waits-for-the-store", normal, &[vec![whole], arrive(2), vec![a_while, other_hears, keeps, it_sends, other_hears, whole]]);
    life("the-power-goes-with-a-record-in-no-place", normal, &[vec![whole], arrive(2), vec![power_goes, whole]]);
    life("the-power-goes-after-the-record-and-before-the-place", normal, &[vec![whole], arrive(2), vec![cut(0), a_while, other_sends, comes, comes, whole]]);
    life("a-write-cut-in-its-middle", normal, &[vec![whole], arrive(2), vec![cut(128), whole], arrive(1), vec![whole]]);
    life("a-write-cut-before-its-last-byte", normal, &[vec![whole], arrive(2), vec![cut(255), whole]]);
    life("a-start-cut-in-its-first-write", normal, &[vec![cut(40), cut(200), whole], arrive(1), vec![whole]]);
    life("a-start-cut-in-its-second-write", normal, &[vec![keeps, cut(40), keeps, cut(250), whole], arrive(1), vec![whole]]);
    life("lives-that-never-get-to-speak", normal, &[vec![whole, it_measures, power_goes, it_measures, power_goes, keeps, power_goes, it_measures, it_sends, whole]]);
    life("a-word-in-every-life", normal, &[vec![whole, it_measures, it_sends, other_hears, power_goes, whole, it_measures, it_sends, other_hears, power_goes, whole, it_measures, whole]]);
    life("records-overwritten-while-the-power-was-off", setup(false, 0), &[vec![whole], arrive(2), vec![keeps, power_goes], vec![other_measures; 7], vec![whole]]);
    // one record is taken and its place kept; the other overwrites three, and the record that
    // shows it comes out of its turn; that place is kept, and the power goes
    life("what-is-owed-outlasts-the-power", setup(false, 0), &[vec![whole], arrive(1), vec![keeps, it_sends, other_hears], vec![other_measures; 7], [&[two_seconds, other_sends][..], &later_ones_come, &[keeps, power_goes, whole]].concat()]);
    life("the-same-without-keeping-the-place", setup(false, 0), &[vec![whole], arrive(1), vec![keeps, it_sends, other_hears], vec![other_measures; 7], [&[two_seconds, other_sends][..], &later_ones_come, &[power_goes, whole]].concat()]);
    life("one-copy-lost-to-zeros", normal, &[vec![whole], arrive(2), vec![keeps, copy_lost(0, zeros), whole], arrive(1), vec![whole]]);
    life("the-other-copy-lost-to-ones", normal, &[vec![whole], arrive(2), vec![keeps, copy_lost(1, ones), whole], arrive(1), vec![whole]]);
    life("the-newer-copy-lost-with-records-kept", normal, &[vec![whole], arrive(2), vec![keeps, it_sends, other_hears], arrive(2), vec![keeps, it_sends, other_hears, copy_lost(0, ones), copy_lost(1, a_bit), whole], arrive(1), vec![whole]]);
    life("a-bit-turned-and-a-write-cut-over-it", normal, &[vec![whole], arrive(1), vec![keeps, copy_lost(0, a_bit), cut(200), copy_lost(1, a_bit), cut(200), whole]]);
    life("both-copies-lost", normal, &[vec![whole], arrive(2), vec![it_measures, whole, both_lost], arrive(2), vec![it_measures, whole]]);
    life("both-lost-one-after-the-other", normal, &[vec![whole], arrive(2), vec![whole, copy_lost(0, zeros), copy_lost(1, ones)], arrive(1), vec![whole]]);
    life("everything-twice-and-out-of-its-turn", normal, &[vec![whole], vec![other_measures; 4], vec![other_sends, any_comes(3), any_comes(2), comes_and_stays, comes, comes_and_stays, comes, comes, keeps, it_sends, other_hears, other_hears, whole]]);
    life("the-link-is-down-through-three-lives", setup(false, 0), &[vec![whole], vec![other_measures, it_measures, other_sends, it_sends, lost, power_goes, keeps, keeps, other_measures, it_measures, other_sends, it_sends, lost, power_goes, keeps, cut(100), other_measures, a_moment, whole]]);
    life("it-keeps-after-every-record", normal, &[vec![whole], vec![other_measures, other_sends, comes, keeps, it_sends, other_hears, other_measures, other_sends, comes, keeps, it_sends, other_hears, power_goes, other_measures, whole]]);
    life("the-other-starts-again", normal, &[vec![whole], arrive(2), vec![whole, other_starts_again], arrive(2), vec![whole]]);
    // its new life shows in a record out of its turn; that place is kept, and the power goes
    life("the-other-starts-again-and-the-power-goes-before-its-first-record", normal, &[vec![whole], arrive(2), vec![whole, other_starts_again], vec![other_measures; 3], [&[other_sends][..], &later_ones_come, &[keeps, power_goes, whole]].concat()]);
    life("the-same-with-records-overwritten", setup(false, 0), &[vec![whole], arrive(2), vec![whole, other_starts_again], vec![other_measures; 7], [&[other_sends][..], &later_ones_come, &[keeps, power_goes, whole]].concat()]);
    life("the-other-starts-again-while-the-power-is-off", normal, &[vec![whole], arrive(2), vec![keeps, power_goes, other_starts_again], arrive(1), vec![cut(100), other_starts_again], arrive(1), vec![whole]]);
    life("both-start-again-with-records-on-their-way", normal, &[vec![whole], vec![other_measures; 3], vec![other_sends, comes, other_starts_again, power_goes, comes, comes, keeps, whole], arrive(1), vec![whole]]);
    // two records of its new life are kept and their place is not, and the place in the store is
    // further on in the old life than they are in the new
    life("the-other-starts-again-and-the-place-of-its-new-life-is-not-kept", normal, &[vec![whole], arrive(3), vec![keeps, it_sends, other_hears, other_starts_again], arrive(2), vec![cut(0), whole], arrive(1), vec![whole]]);
    life("enrolled-anew-before-it-spoke", normal, &[vec![keeps, keeps, enrolled_anew], arrive(1), vec![whole]]);
    life("enrolled-anew-after-it-spoke", normal, &[vec![whole], arrive(2), vec![whole, enrolled_anew], arrive(1), vec![whole]]);
    // a record was taken and its answer waits for the store
    life("enrolled-anew-with-an-answer-held", normal, &[vec![whole], arrive(1), vec![enrolled_anew, keeps, keeps, it_sends, whole]]);
    life("enrolled-anew-and-the-power-goes-before-it-is-kept", normal, &[vec![whole], arrive(2), vec![whole, enrolled_anew, power_goes], arrive(1), vec![whole]]);
    life("enrolled-anew-and-the-power-goes-after-one-write", normal, &[vec![whole], arrive(1), vec![whole, enrolled_anew, keeps, power_goes, whole], arrive(1), vec![whole]]);
    life("enrolled-anew-twice-with-records-of-the-first-kept", normal, &[vec![whole, enrolled_anew], arrive(2), vec![enrolled_anew, keeps], arrive(1), vec![whole]]);
    life("enrolled-anew-and-a-write-cut", setup(false, 1), &[vec![whole], arrive(1), vec![whole, enrolled_anew, cut(120), whole], arrive(1), vec![whole]]);
    // The store stands at the one record that was kept after it: the node begins behind
    // that record, and not at it.
    life("one-record-kept-after-the-place-and-the-power-goes", normal, &[vec![whole], arrive(1), vec![keeps], arrive(1), vec![cut(10), whole]]);
    // In a new life nothing has left but the answer to a record that came a second time,
    // which goes back at once: the enrolment anew still takes another epoch.
    life("enrolled-anew-after-only-an-answer-left", normal, &[vec![whole, other_measures, other_sends, comes_and_stays, keeps, power_goes, keeps, keeps, comes, enrolled_anew, whole]]);
    // the records it took, in the places of a store: the power goes after so many 256ths of
    // a record's write, or after one was handed on and before its place is erased
    let cut_in_its_place = |after: u8| [16u8, after];
    let handed_on_and_the_power_goes = [17u8, 0];
    // the oldest record is handed on, if it may go; or the one thing that is due is done
    let (handed_on, one_thing) = ([18u8, 0], [18u8, 1]);
    for (name, after) in [("a-record-cut-in-its-place", 128), ("a-record-cut-before-its-last-byte", 255), ("a-record-cut-before-its-first-byte", 0)] {
        life(name, normal, &[vec![whole], arrive(2), vec![cut_in_its_place(after), whole]]);
    }
    life("handed-on-once-both-copies-stand-past-it", normal, &[vec![whole], arrive(3), vec![keeps, handed_on, keeps, handed_on, handed_on, handed_on, keeps]]);
    // the older copy stands at the second record, not past it: the first goes and the second stays
    life("handed-on-while-one-copy-stands-at-it", normal, &[vec![whole], arrive(1), vec![keeps], arrive(1), vec![keeps, handed_on, handed_on, keeps, handed_on, keeps]]);
    let all_handed_on = [keeps, handed_on, keeps, handed_on, handed_on, handed_on, keeps];
    life("handed-on-and-the-power-goes-before-its-place-is-erased", normal, &[vec![whole], arrive(2), vec![keeps, handed_on, keeps, handed_on_and_the_power_goes], arrive(1), vec![whole]]);
    life("the-same-with-a-copy-lost-then", normal, &[vec![whole], arrive(2), vec![keeps, handed_on, keeps, handed_on_and_the_power_goes, copy_lost(0, ones)], arrive(1), vec![whole]]);
    life("no-place-is-left", normal, &[vec![whole], arrive(8), vec![keeps, it_sends, other_hears], arrive(3), vec![keeps, whole]]);
    life("enrolled-anew-with-every-place-taken", normal, &[vec![whole], arrive(8), vec![keeps, enrolled_anew], arrive(2), vec![keeps, power_goes, whole]]);
    life("enrolled-anew-with-records-held-and-the-power-goes", setup(false, 1), &[vec![whole], arrive(2), vec![keeps, enrolled_anew], arrive(2), vec![keeps, power_goes], arrive(1), vec![whole]]);
    life("both-copies-lost-with-records-held", normal, &[vec![whole], arrive(3), vec![keeps, both_lost], arrive(2), vec![whole]]);
    for (name, copy) in [("a-copy-lost-after-records-were-handed-on", 0), ("the-other-copy-lost-after-records-were-handed-on", 1)] {
        life(name, normal, &[vec![whole], arrive(3), all_handed_on.to_vec(), vec![copy_lost(copy, zeros)], arrive(2), vec![whole]]);
    }
    // one thing at a time, and the power gone between any two
    life("a-record-in-its-place-and-the-power-goes-before-any-copy", normal, &[vec![whole], arrive(1), vec![one_thing, power_goes, whole]]);
    life("enrolled-anew-and-the-power-goes-before-the-mark", normal, &[vec![whole], arrive(2), vec![keeps, enrolled_anew, power_goes], arrive(1), vec![whole]]);
    life("enrolled-anew-and-the-power-goes-after-the-mark", normal, &[vec![whole], arrive(2), vec![keeps, enrolled_anew, one_thing, power_goes], arrive(1), vec![whole]]);
    life("a-mark-cut-in-its-place", normal, &[vec![whole], arrive(2), vec![keeps, enrolled_anew, cut_in_its_place(128)], arrive(1), vec![whole]]);
    // the record a mark was owed for goes before the mark is written: none is, then or later
    life("a-mark-that-is-owed-no-longer", normal, &[vec![whole], arrive(1), vec![keeps, handed_on, keeps, enrolled_anew, handed_on, keeps], arrive(2), vec![keeps, power_goes, whole]]);
    // a life that has written nothing yet lets go of the enrolment before, and of nothing else
    life("let-go-of-before-a-life-knows-both-copies", normal, &[vec![whole], arrive(1), vec![keeps, enrolled_anew, keeps, keeps], arrive(1), vec![keeps, power_goes, handed_on, handed_on, handed_on, whole]]);
    // what was written does not read back: it counts for nothing, and the place is erased first
    let misses = [18u8, 2];
    life("a-record-does-not-read-back", normal, &[vec![whole], arrive(1), vec![misses, keeps, whole]]);
    life("a-mark-does-not-read-back", normal, &[vec![whole], arrive(2), vec![keeps, enrolled_anew, misses, keeps], arrive(1), vec![whole]]);
    life("an-erasure-leaves-a-bit", normal, &[vec![whole], arrive(1), vec![keeps, handed_on, keeps, handed_on, misses, one_thing], arrive(1), vec![whole]]);
    // places taken again: the newest records are in the lowest places when the power goes,
    // before the store was written, and the start is told them first
    life("newer-records-in-lower-places-and-the-power-goes", normal, &[vec![whole], arrive(3), vec![keeps, handed_on, keeps, handed_on, handed_on], arrive(2), vec![one_thing, power_goes, whole]]);
    // a mark in a lower place than the records it sets apart, all let go of, and the power
    // gone after one place was erased
    life("a-mark-in-a-lower-place-than-its-records", normal, &[vec![whole], arrive(3), vec![keeps, handed_on, keeps, handed_on, one_thing, enrolled_anew, keeps, keeps, handed_on, handed_on, handed_on, one_thing, power_goes, whole]]);
    // a record handed in, and a peer enrolled anew, while the record before is in no place
    life("enrolled-anew-with-a-record-in-no-place", normal, &[vec![whole], arrive(2), vec![enrolled_anew], arrive(1), vec![whole]]);
    life("nothing-at-all", normal, &[]);
}

fn peers_seeds(out: &mut Vec<Seed>) {
    // a node with three peers in the form `rf_fuzz::peers_under` reads: which peers are enrolled
    // at the start, then steps of two bytes whose second names a peer and a choice
    let of = |peer: u8, choice: u8| peer + 3 * choice;
    let measures = |peer: u8| [0u8, peer];
    // the record so many after the oldest it holds
    let sends = |peer: u8, which: u8| [1u8, of(peer, which)];
    let lets_go = |peer: u8| [2u8, peer];
    let starts_again = |peer: u8| [3u8, peer];
    let (one_thing, misses, keeps, hands_on) = ([4u8, 0], [5u8, 0], [6u8, 0], [7u8, 0]);
    let enrolled = |peer: u8| [8u8, of(peer, 0)];
    let withdrawn = |peer: u8| [9u8, peer];
    let power_goes = [10u8, 0];
    // the power goes after so many 256ths of the write
    let cut = |after: u8| [11u8, after];
    let copy_lost = |copy: u8, ones: bool| [12u8, copy | (ones as u8) << 1];
    let both_lost = [12u8, 0b1100];
    let node_sends = [13u8, 0];
    let (all, none) = (0b111u8, 0u8);
    let mut life = |name: &str, at_start: u8, steps: &[Vec<[u8; 2]>]| add(out, "station_peers", name.into(), &[&[at_start][..], steps.concat().as_flattened()].concat());
    // a peer measures so many records and sends them, and they arrive
    let arrive = |peer: u8, n: u8| [vec![measures(peer); n as usize], (0..n).map(|k| sends(peer, k)).collect()].concat();
    // everything due is written: each place, and both copies
    let all_kept = vec![keeps, keeps, keeps];

    life("nothing-at-all", none, &[]);
    life("three-peers-take-turns", all, &[vec![measures(0), measures(1), measures(2), sends(0, 0), sends(1, 0), sends(2, 0), measures(2), measures(0), sends(2, 1), sends(0, 1)], all_kept.clone()]);
    life("one-peer-of-three", 0b010, &[arrive(0, 2), arrive(1, 2), arrive(2, 2), all_kept.clone()]);
    life("enrolled-after-the-start", none, &[vec![enrolled(2)], arrive(2, 2), all_kept.clone()]);
    // handed in at once, with the peer in no copy of the store yet
    life("a-record-while-one-copy-names-the-peer", 0b001, &[all_kept.clone(), vec![enrolled(1), one_thing], arrive(1, 1), all_kept.clone()]);
    life("enrolled-twice-with-nothing-held", 0b001, &[all_kept.clone(), vec![enrolled(0)], all_kept.clone(), vec![enrolled(0)], arrive(0, 1)]);
    life("a-place-changes-hands-with-records-held", all, &[arrive(0, 2), arrive(1, 1), all_kept.clone(), vec![enrolled(0)], arrive(0, 1), arrive(1, 1), all_kept.clone()]);
    life("a-peer-withdrawn-with-records-held", all, &[arrive(1, 2), arrive(2, 1), all_kept.clone(), vec![withdrawn(1)], arrive(1, 1), arrive(2, 1), all_kept.clone()]);
    life("withdrawn-and-enrolled-again", all, &[arrive(1, 2), all_kept.clone(), vec![withdrawn(1)], all_kept.clone(), vec![enrolled(1)], arrive(1, 2), all_kept.clone()]);
    life("two-places-change-hands-and-records-between", all, &[arrive(0, 1), arrive(2, 1), all_kept.clone(), vec![enrolled(0)], arrive(1, 1), vec![enrolled(2)], arrive(0, 1), arrive(2, 1), all_kept.clone()]);
    life("the-power-goes-before-an-enrolment-is-kept", 0b001, &[all_kept.clone(), vec![enrolled(1), power_goes], arrive(1, 1), all_kept.clone()]);
    life("the-power-goes-with-an-enrolment-in-one-copy", 0b001, &[all_kept.clone(), vec![enrolled(1), keeps, power_goes], arrive(1, 1), all_kept.clone()]);
    life("an-enrolment-in-one-copy-and-that-copy-lost", 0b001, &[all_kept.clone(), vec![enrolled(1), keeps, copy_lost(0, false)], arrive(1, 1), all_kept.clone()]);
    life("the-same-with-the-other-copy-lost", 0b001, &[all_kept.clone(), vec![enrolled(1), keeps, copy_lost(1, true)], arrive(1, 1), all_kept.clone()]);
    life("a-withdrawal-the-power-took", all, &[arrive(2, 1), all_kept.clone(), vec![withdrawn(2), power_goes], arrive(2, 1), all_kept.clone()]);
    life("a-copy-cut-after-a-place-changed-hands", 0b011, &[all_kept.clone(), vec![enrolled(2), cut(128)], arrive(2, 1), all_kept.clone()]);
    life("a-mark-cut-in-its-place", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![enrolled(0), cut(128)], arrive(0, 1), all_kept.clone()]);
    life("a-mark-cut-before-its-last-byte", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![enrolled(0), cut(255)], arrive(0, 1), all_kept.clone()]);
    life("the-power-goes-after-the-mark-and-before-the-copy", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![enrolled(0), one_thing, power_goes], arrive(0, 1), arrive(1, 1), all_kept.clone()]);
    life("a-mark-does-not-read-back", all, &[arrive(0, 1), all_kept.clone(), vec![enrolled(0), misses, misses], arrive(0, 1), all_kept.clone()]);
    life("a-record-does-not-read-back", all, &[arrive(1, 1), vec![misses, misses], arrive(2, 1), all_kept.clone()]);
    life("a-record-cut-in-its-place", all, &[arrive(1, 1), vec![cut(100)], arrive(1, 1), arrive(2, 1), all_kept.clone()]);
    life("the-power-goes-with-a-record-in-no-place", all, &[arrive(0, 1), arrive(2, 1), vec![power_goes, sends(0, 0), sends(2, 0)], all_kept.clone()]);
    // seven records for six places
    life("more-records-than-places", all, &[arrive(0, 3), arrive(1, 2), arrive(2, 2), all_kept.clone(), vec![sends(2, 1)]]);
    life("a-place-changes-hands-with-every-place-taken", all, &[arrive(0, 2), arrive(1, 2), arrive(2, 2), all_kept.clone(), vec![enrolled(1)], arrive(1, 1), all_kept.clone()]);
    life("handed-on-across-three-peers", all, &[arrive(0, 1), arrive(1, 1), arrive(2, 1), arrive(0, 1), all_kept.clone(), vec![hands_on, one_thing, hands_on, one_thing, hands_on, one_thing, hands_on, one_thing]]);
    // the first asks for the other copy; with both written the oldest is let go of, and the
    // power goes before its place is erased
    life("handed-on-and-the-power-goes", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![hands_on, keeps, hands_on, power_goes, keeps, keeps, hands_on, one_thing, hands_on, one_thing]]);
    life("an-erasure-cut-by-the-power", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![hands_on, keeps, hands_on, cut(100), keeps, keeps, hands_on, one_thing]]);
    life("an-erasure-leaves-a-bit", all, &[arrive(2, 1), arrive(1, 1), all_kept.clone(), vec![hands_on, keeps, hands_on, misses, misses, one_thing, hands_on, one_thing]]);
    life("the-oldest-has-to-stay", all, &[arrive(1, 2), vec![one_thing, hands_on, keeps, hands_on, keeps, hands_on]]);
    life("a-mark-is-the-oldest-entry", all, &[arrive(0, 1), all_kept.clone(), vec![enrolled(0)], arrive(1, 1), all_kept.clone(), vec![hands_on, one_thing, hands_on, one_thing, hands_on, one_thing]]);
    life("handed-on-while-a-place-changes-hands", all, &[arrive(0, 2), arrive(1, 1), all_kept.clone(), vec![enrolled(0), hands_on, one_thing, one_thing, hands_on, one_thing, hands_on], all_kept.clone()]);
    life("both-copies-lost-with-records-of-three", all, &[arrive(0, 1), arrive(1, 1), arrive(2, 1), all_kept.clone(), vec![both_lost], arrive(0, 1), arrive(1, 1), all_kept.clone()]);
    life("both-copies-lost-and-one-peer-withdrawn", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![withdrawn(1)], all_kept.clone(), vec![both_lost], arrive(0, 1), arrive(1, 1)]);
    life("a-copy-lost-and-nothing-else", all, &[arrive(0, 1), arrive(1, 1), all_kept.clone(), vec![copy_lost(0, true)], arrive(0, 1), arrive(1, 1), all_kept.clone()]);
    life("a-peer-starts-again", all, &[arrive(1, 2), all_kept.clone(), vec![starts_again(1)], arrive(1, 2), arrive(2, 1), all_kept.clone()]);
    life("a-peer-starts-again-while-the-power-is-off", all, &[arrive(1, 2), all_kept.clone(), vec![power_goes, starts_again(1)], arrive(1, 1), arrive(0, 1), all_kept.clone()]);
    life("records-out-of-their-turn-of-two-peers", all, &[vec![measures(0), measures(0), measures(1), measures(1), sends(0, 1), sends(1, 1), sends(0, 0), sends(1, 0), sends(0, 1), sends(0, 0), sends(1, 1)], all_kept.clone()]);
    life("a-peer-lets-go-of-records-before-they-come", all, &[vec![measures(2), measures(2), measures(2), lets_go(2), lets_go(2), sends(2, 0)], arrive(0, 1), all_kept.clone()]);
    life("the-node-answers-three-peers", all, &[arrive(0, 1), arrive(1, 1), arrive(2, 1), all_kept.clone(), vec![node_sends, node_sends, node_sends, node_sends]]);
    // the store stands further on with one peer than the answer to another speaks of
    life("an-answer-waits-though-another-peer-is-further-on", all, &[arrive(0, 3), all_kept.clone(), arrive(1, 1), vec![one_thing, node_sends, one_thing, node_sends], all_kept.clone(), vec![node_sends]]);
    life("withdrawn-with-its-answer-waiting", all, &[arrive(2, 1), vec![one_thing, withdrawn(2)], all_kept.clone(), vec![node_sends]]);
    life("three-lives-and-a-change-of-hands-in-each", all, &[arrive(0, 1), all_kept.clone(), vec![enrolled(0), power_goes], arrive(1, 1), vec![withdrawn(1), keeps, power_goes, enrolled(2), one_thing, power_goes], arrive(0, 1), arrive(2, 1), all_kept.clone()]);
    life("every-place-spent-and-erased-again", all, &[arrive(0, 1), vec![misses, misses], arrive(1, 1), vec![misses, cut(60)], arrive(2, 1), vec![cut(200)], arrive(0, 1), arrive(1, 1), arrive(2, 1), all_kept.clone()]);
}

fn channel_seeds(out: &mut Vec<Seed>) {
    // readings of the sixteen channels in the form `rf_fuzz::channels_under` reads: a
    // set-up, then steps of six bytes
    let setup = |window: u8, longest: u8, least: u8, many_samples: bool, level_zero: bool| window | longest << 2 | least << 4 | (many_samples as u8) << 6 | (level_zero as u8) << 7;
    // how long after the last reading the next begins
    let (at_once, a_moment, half_a_window, a_window, three_windows) = (0u8, 3u8, 5u8, 6u8, 7u8);
    // a dwell, and the samples taken in it
    let (shortest, ten_ms, longest, one_too_long, no_time, a_whole_window) = (0u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    let (one, three, sixteen, hundred, thousand, most, none) = (0u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    // a reading that fits: the channel, when, how long, how many samples, how many
    // sixteenths of them at or above the level, and how far the levels lie from it
    let reading = |channel: u8, when: u8, dwell: u8, samples: u8, sixteenths: u8, far: u8| [channel - 11, when, dwell, samples, sixteenths, far];
    let heard = |channel: u8, sixteenths: u8| reading(channel, at_once, ten_ms, hundred, sixteenths, 2);
    // what does not fit, by its number
    let unfit = |channel: u8, sixteenths: u8, what: u8| [channel - 11, at_once, ten_ms, hundred, sixteenths, 0x80 | what << 3 | 2];
    let asked = |when: u8| [0u8, 0x40 | when, 0, 0, 0, 0];
    let mut life = |name: &str, setup: u8, steps: &[Vec<[u8; 6]>]| add(out, "channel_occupancy", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());
    // a second, dwells of 20 ms at most, and any share of the window is enough
    let usual = setup(1, 1, 0, false, false);
    let round = |busy: &dyn Fn(u8) -> u8| (11..=26).map(|c| heard(c, busy(c))).collect::<Vec<_>>();
    let quiet = |_: u8| 0u8;

    life("nothing-at-all", usual, &[]);
    life("one-reading", usual, &[vec![heard(11, 0)]]);
    life("rounds-of-the-sixteen-channels", usual, &vec![round(&|c| if c == 15 { 4 } else if c == 20 { 16 } else { 0 }); 4]);
    life("a-channel-heard-too-little", setup(1, 1, 2, false, false), &[vec![heard(11, 0)], vec![heard(12, 8); 12]]);
    life("too-few-samples", setup(1, 1, 0, true, false), &[vec![heard(13, 0)], vec![heard(14, 8); 3], vec![heard(15, 0); 2]]);
    life("busy-all-the-while", usual, &[vec![heard(19, 16); 5], vec![heard(20, 15); 5]]);
    life("never-busy", usual, &[round(&quiet), round(&quiet)]);
    life("a-window-closed-by-the-next-reading", usual, &[round(&quiet), vec![reading(11, a_window, ten_ms, hundred, 8, 2)], round(&quiet)]);
    life("a-window-closed-when-asked", usual, &[round(&quiet), vec![asked(at_once), asked(half_a_window), asked(a_window), asked(a_window)], round(&|_| 16)]);
    life("asked-with-no-window-open", usual, &[vec![asked(three_windows), asked(at_once)], round(&quiet), vec![asked(three_windows), asked(three_windows)]]);
    life("a-dwell-that-runs-past-the-end", setup(0, 2, 1, false, false), &[vec![heard(11, 0), reading(12, half_a_window, a_whole_window, thousand, 8, 2), heard(13, 0)]]);
    life("one-channel-the-whole-window", setup(0, 3, 3, false, false), &[vec![reading(18, at_once, a_whole_window, thousand, 16, 2), reading(18, at_once, a_whole_window, thousand, 0, 2), reading(18, at_once, a_whole_window, thousand, 5, 2)]]);
    life("three-channels-share-the-window", setup(0, 1, 2, false, false), &[vec![reading(18, at_once, longest, thousand, 16, 2); 2], vec![reading(19, at_once, longest, thousand, 0, 2); 2], vec![heard(20, 4), heard(21, 4)]]);
    life("three-windows-in-a-row", usual, &[round(&quiet), vec![reading(11, a_window, ten_ms, hundred, 16, 1)], round(&|c| c - 11), vec![reading(26, a_window, ten_ms, hundred, 1, 3)], round(&|_| 16)]);
    life("a-long-silence-and-then-a-window", usual, &[round(&quiet), vec![reading(16, three_windows, ten_ms, hundred, 4, 2)], round(&quiet)]);
    life("no-such-channel", usual, &[vec![heard(11, 0), [224, at_once, ten_ms, hundred, 0, 2], [239, at_once, ten_ms, hundred, 0, 2], [240, at_once, ten_ms, hundred, 0, 2], [255, at_once, ten_ms, hundred, 0, 2], heard(26, 0)]]);
    life("readings-of-nothing", usual, &[vec![heard(11, 0), reading(12, at_once, ten_ms, none, 0, 2), reading(12, at_once, no_time, hundred, 0, 2), reading(12, at_once, no_time, none, 0, 2), heard(12, 0)]]);
    life("a-dwell-too-long", usual, &[vec![heard(11, 0), reading(12, at_once, one_too_long, hundred, 0, 2), reading(12, at_once, a_whole_window, hundred, 0, 2), reading(12, at_once, longest, hundred, 0, 2)]]);
    life("more-above-the-level-than-were-taken", usual, &[vec![heard(11, 0), unfit(12, 16, 1), unfit(12, 0, 1), heard(12, 16)]]);
    life("a-mean-outside-its-levels", usual, &[vec![heard(11, 0), unfit(12, 8, 2), unfit(12, 8, 3), unfit(12, 0, 2), unfit(12, 16, 3), heard(12, 8)]]);
    life("counts-the-levels-deny", usual, &[vec![heard(11, 0), unfit(12, 8, 4), unfit(12, 0, 5), unfit(12, 8, 6), unfit(12, 16, 7), unfit(12, 16, 4), unfit(12, 0, 6), heard(12, 8)]]);
    // what is named as not fitting, and fits all the same
    life("said-not-to-fit-and-fits", usual, &[vec![unfit(12, 8, 0), unfit(12, 8, 5), unfit(12, 8, 7), unfit(12, 0, 4), unfit(12, 16, 6)]]);
    life("a-reading-before-the-last-ended", usual, &[vec![heard(11, 0), [1, 0x80, ten_ms, hundred, 0, 2], [1, 0x87, ten_ms, hundred, 0, 2], heard(12, 0), [2, 0x83, shortest, one, 0, 2], heard(13, 0)]]);
    life("a-reading-that-ends-after-the-clock", usual, &[vec![heard(11, 0), [1, 0x20, ten_ms, hundred, 0, 2], [1, 0x27, ten_ms, hundred, 0, 2], heard(12, 0)]]);
    life("a-window-at-the-end-of-the-clock", usual, &[vec![heard(11, 0), [1, 0x23, shortest, hundred, 8, 2], [1, 0x21, shortest, hundred, 8, 2], heard(12, 0), asked(three_windows)]]);
    // each with two things wrong: the first that applies is the one counted
    life("every-refusal-in-its-order", usual, &[vec![heard(11, 0), [230, at_once, no_time, none, 0, 2], [1, at_once, one_too_long, none, 0, 2], [1, at_once, one_too_long, hundred, 8, 0x80 | 2 << 3 | 2], [1, 0x80, ten_ms, hundred, 8, 0x80 | 3 << 3 | 2], [1, 0x80, ten_ms, hundred, 8, 2]]]);
    life("refused-readings-between-good-ones", usual, &[vec![heard(11, 4), unfit(11, 8, 2), heard(11, 4), [250, at_once, ten_ms, hundred, 0, 2], heard(11, 4), reading(11, at_once, no_time, hundred, 0, 2), heard(11, 4), [0, 0x81, ten_ms, hundred, 0, 2], heard(11, 4)]]);
    life("levels-near-the-level-and-far-from-it", usual, &[(0..8).map(|far| reading(11 + far, at_once, ten_ms, hundred, 8, far)).collect(), (0..8).map(|far| reading(19 + far, at_once, ten_ms, hundred, if far < 4 { 0 } else { 16 }, far)).collect()]);
    life("a-level-of-nothing", setup(1, 1, 0, false, true), &[round(&|c| c - 11), vec![unfit(12, 8, 4), unfit(12, 8, 6)]]);
    life("dwells-of-one-sample", usual, &[(0..32).map(|k| reading(11 + k % 4, a_moment, ten_ms, one, if k % 3 == 0 { 16 } else { 0 }, 1)).collect()]);
    life("the-most-samples-there-are", usual, &[vec![reading(21, at_once, ten_ms, most, 16, 3); 8], vec![reading(22, at_once, ten_ms, most, 1, 3); 8]]);
    life("shares-that-do-not-divide", usual, &[vec![reading(11, at_once, ten_ms, three, 6, 2); 3], vec![reading(12, at_once, ten_ms, sixteen, 5, 2); 3], vec![reading(13, at_once, ten_ms, three, 11, 0); 3]]);
    life("the-shortest-dwells-are-too-little", setup(0, 0, 0, false, false), &[(0..48).map(|k| reading(11 + k % 16, at_once, shortest, sixteen, (k % 5) * 4, 1)).collect()]);
    life("the-longest-window-and-the-least-share", setup(3, 2, 0, true, false), &[round(&|c| c % 3 * 8), round(&|c| c % 2 * 16), vec![asked(a_window)]]);
}

fn change_seeds(out: &mut Vec<Seed>) {
    // shares of the sixteen channels in the form `rf_fuzz::changes_under` reads: a set-up,
    // then steps of three bytes
    let setup = |shares: u8, hold: u8, clear: u8, gap: u8| shares | hold << 2 | clear << 4 | gap << 6;
    // occupied from a quarter and quiet up to a twentieth; occupied for longer than 3 s,
    // quiet for longer than 5 s; shares no more than 1.5 s apart
    let usual = setup(0, 0, 0, 0);
    // when a share begins after the channel's last one ended, and how long its window was
    let (at_once, a_moment, the_gap, past_the_gap, a_long_silence, before, far) = (0u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    let (a_second, a_quarter, four_seconds, the_longest, no_time) = (0u8, 4u8, 5u8, 6u8, 7u8);
    // what share it has
    let (nothing, quiet, over_quiet, under_busy, busy, whole, over_the_whole) = (0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8);
    let share = |channel: u8, when: u8, window: u8, share: u8| [channel - 11, when | window << 3, share];
    let next = |channel: u8, what: u8| share(channel, at_once, a_second, what);
    // whatever measures starts again before this share; and a share said to be of the boot before
    let restarted = |step: [u8; 3]| [step[0] | 0x20, step[1], step[2]];
    let of_before = |step: [u8; 3]| [step[0] | 0x40, step[1], step[2]];
    let mut life = |name: &str, setup: u8, steps: &[Vec<[u8; 3]>]| add(out, "channel_change", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());

    life("nothing-at-all", usual, &[]);
    life("one-share", usual, &[vec![next(11, nothing)]]);
    life("quiet-and-then-occupied", usual, &[vec![next(15, quiet); 6], vec![next(15, busy); 6]]);
    life("first-seen-occupied-and-then-quiet", usual, &[vec![next(20, whole); 6], vec![next(20, nothing); 8]]);
    life("occupied-quiet-and-occupied-again", usual, &[vec![next(12, nothing); 6], vec![next(12, busy); 4], vec![next(12, quiet); 6], vec![next(12, whole); 4]]);
    life("three-seconds-are-not-longer-than-three", usual, &[vec![next(13, nothing); 6], vec![next(13, busy); 3], vec![next(13, nothing)], vec![next(13, busy); 3]]);
    life("a-share-between-the-two-ends-a-stretch", usual, &[vec![next(11, nothing); 6], vec![next(11, busy); 3], vec![next(11, under_busy)], vec![next(11, busy); 3], vec![next(11, over_quiet)], vec![next(11, busy); 4]]);
    life("a-quiet-share-ends-a-stretch", usual, &[vec![next(14, nothing); 6], vec![next(14, busy); 3], vec![next(14, quiet)], vec![next(14, busy); 4]]);
    life("an-occupied-share-ends-a-quiet-stretch", usual, &[vec![next(14, whole); 4], vec![next(14, nothing); 5], vec![next(14, busy)], vec![next(14, nothing); 6]]);
    life("a-gap-that-is-passed-over", usual, &[vec![next(16, nothing); 6], vec![next(16, busy); 2], vec![share(16, the_gap, a_second, busy), next(16, busy)]]);
    life("a-gap-too-long", usual, &[vec![next(16, nothing); 6], vec![next(16, busy); 2], vec![share(16, past_the_gap, a_second, busy), next(16, busy), next(16, busy), next(16, busy)]]);
    life("a-long-silence-and-what-was-shown-stands", usual, &[vec![next(17, nothing); 6], vec![next(17, busy); 4], vec![share(17, a_long_silence, a_second, busy)], vec![next(17, nothing); 6]]);
    life("a-restart-in-a-stretch", usual, &[vec![next(18, nothing); 6], vec![next(18, busy); 3], vec![restarted(next(18, busy))], vec![next(18, busy); 3]]);
    life("a-change-across-a-restart", usual, &[vec![next(18, nothing); 6], vec![restarted(next(18, busy))], vec![next(18, busy); 3], vec![next(18, nothing); 6]]);
    life("a-share-of-the-boot-before", usual, &[vec![next(19, nothing); 6], vec![restarted(next(19, busy)), next(19, busy)], vec![of_before(next(19, busy)), of_before(share(19, far, a_second, busy))], vec![next(19, busy); 2]]);
    life("the-boot-before-on-a-channel-not-seen-since", usual, &[vec![next(19, nothing); 6], vec![restarted(next(20, nothing))], vec![of_before(next(19, nothing)), of_before(share(19, before, a_second, nothing)), next(19, busy)]]);
    life("a-share-before-the-last-ended", usual, &[vec![next(21, nothing); 6], vec![next(21, busy); 3], vec![share(21, before, a_second, busy); 2], vec![next(21, busy)]]);
    life("no-such-channel", usual, &[vec![[16, 0, 4], [17, 0, 4], [18, 0, 4], [19, 0, 4], [31, 0, 0]], vec![next(11, nothing)]]);
    life("shares-that-do-not-fit", usual, &[vec![next(22, nothing); 6], vec![next(22, busy); 3], vec![next(22, over_the_whole), share(22, at_once, no_time, busy), share(22, at_once, no_time, over_the_whole)], vec![next(22, busy)]]);
    // each with two things wrong: the first that applies is the one counted
    life("every-refusal-in-its-order", usual, &[vec![next(23, nothing); 2], vec![[16, before | no_time << 3, over_the_whole], share(23, before, no_time, busy), share(23, before, a_second, over_the_whole), share(23, before, a_second, busy)]]);
    life("refused-shares-in-a-stretch", usual, &[vec![next(24, nothing); 6], vec![next(24, busy), [17, 0, 4], next(24, busy), next(24, over_the_whole), next(24, busy), share(24, before, a_second, nothing), next(24, busy)]]);
    life("all-sixteen-channels-at-once", usual, &[(0..6).flat_map(|_| (11..=26).map(|c| next(c, nothing))).collect(), (0..4).flat_map(|_| (11..=26).map(|c| next(c, whole))).collect(), (0..6).flat_map(|_| (11..=26).map(|c| next(c, quiet))).collect()]);
    life("two-channels-take-turns", usual, &[(0..6).flat_map(|_| [next(11, nothing), next(26, whole)]).collect(), (0..6).flat_map(|_| [next(11, whole), next(26, nothing)]).collect(), (0..6).flat_map(|_| [next(11, nothing), next(26, whole)]).collect()]);
    life("windows-of-a-quarter-second", usual, &[vec![share(25, at_once, a_quarter, nothing); 21], vec![share(25, at_once, a_quarter, busy); 12], vec![share(25, at_once, a_quarter, busy)]]);
    life("one-window-longer-than-the-time", usual, &[vec![share(26, at_once, four_seconds, nothing); 2], vec![share(26, at_once, four_seconds, busy), share(26, at_once, four_seconds, nothing), share(26, at_once, four_seconds, quiet)]]);
    life("the-longest-window-there-is", usual, &[vec![share(11, at_once, the_longest, nothing), share(11, at_once, the_longest, busy), share(11, a_moment, the_longest, quiet)]]);
    life("no-time-to-wait", setup(0, 1, 1, 0), &[vec![next(12, nothing), next(12, busy), next(12, under_busy), next(12, quiet), next(12, busy), next(12, busy), next(12, nothing)]]);
    life("no-gap-allowed", setup(0, 0, 0, 1), &[vec![next(13, nothing); 6], vec![next(13, busy); 2], vec![share(13, a_moment, a_second, busy)], vec![next(13, busy); 3]]);
    life("the-two-shares-one-apart", setup(3, 2, 2, 0), &[vec![next(14, quiet); 2], vec![next(14, busy); 2], vec![next(14, under_busy); 2], vec![next(14, over_quiet); 2]]);
    life("the-whole-or-nothing", setup(1, 2, 2, 0), &[vec![next(15, nothing); 2], vec![next(15, whole); 2], vec![next(15, under_busy); 3], vec![next(15, quiet); 2]]);
    life("any-sample-at-the-level-is-occupied", setup(2, 2, 2, 0), &[vec![next(16, nothing); 2], vec![next(16, busy); 2], vec![next(16, nothing); 2]]);
    life("long-times-and-long-windows", setup(0, 3, 3, 3), &[vec![share(17, a_long_silence, four_seconds, nothing)], vec![share(17, the_gap, four_seconds, nothing); 2], vec![share(17, the_gap, four_seconds, busy); 2], vec![share(17, past_the_gap, four_seconds, nothing)], vec![next(17, nothing); 2], vec![share(17, at_once, four_seconds, nothing); 2]]);
    life("the-end-of-the-clock", usual, &[vec![next(18, nothing); 6], vec![share(18, far, a_second, busy); 5], vec![next(18, busy); 2], vec![share(18, before, a_second, busy)]]);
    life("shares-by-the-byte", usual, &[[0x07u8, 0x0F, 0x17, 0x27, 0x2F, 0x37].iter().map(|b| next(19, *b)).collect(), [0x3Fu8, 0x47, 0x7F, 0xF7, 0xFF, 0x4F].iter().map(|b| next(19, *b)).collect()]);
}

fn pulse_seeds(out: &mut Vec<Seed>) {
    let (mhz_2, mhz_4, mhz_6, mhz_8) = (0u8, 1u8, 2u8, 3u8);
    let (scene, loud, noise_8, noise_60, noise_400) = (4u8, 8u8, 0x10u8, 0x20u8, 0x30u8);
    // a frame of made-up content; the check puts the format and the parity right
    let on_air = |gap: u8, strength: u8, carrier: u8, flags: u8, n: u8| {
        let mut b = vec![gap, strength, carrier, flags, 5, 0x00, 0x10, n, 11 << 3];
        b.extend((0..9u8).map(|k| k.wrapping_mul(37).wrapping_add(n.wrapping_mul(91))));
        b
    };
    let late = |quarters: u8| quarters << 2;
    let (as_it_is, not_a_transponder, over_the_last) = (1u8, 2u8, 4u8);
    let mut add = |name: &str, setup: u8, steps: &[Vec<u8>]| add(out, "aircraft_samples", name.into(), &[vec![setup], steps.concat()].concat());
    add("one-frame-one-sample-a-half", mhz_2 | scene, &[on_air(20, 9, 1, 0, 1)]);
    add("one-frame-four-samples-a-half", mhz_8 | scene, &[on_air(20, 9, 1, 0, 1)]);
    add("frames-one-after-another", mhz_4 | scene, &[on_air(0, 9, 1, 0, 1), on_air(0, 255, 0, 0, 2), on_air(0, 0, 3, 0, 3), on_air(3, 9, 2, not_a_transponder, 4)]);
    add("samples-that-begin-inside-a-pulse", mhz_4 | scene, &[on_air(9, 9, 1 | late(1), 0, 1), on_air(9, 9, 1 | late(2), 0, 2), on_air(9, 9, late(3), 0, 3)]);
    add("one-sample-a-half-in-the-middle-of-a-pulse", mhz_2 | scene, &[on_air(9, 9, late(2), 0, 1)]);
    add("one-sample-a-half-near-the-edge-of-a-pulse", mhz_2 | scene, &[on_air(9, 9, late(1), 0, 1), on_air(9, 9, late(3), 0, 2)]);
    add("two-frames-on-top-of-each-other", mhz_4 | scene, &[on_air(9, 9, 1, 0, 1), on_air(100, 9, 1, over_the_last, 2)]);
    add("a-weak-frame-under-a-strong-one", mhz_4 | scene, &[on_air(9, 99, 1, 0, 1), on_air(100, 0, 1, over_the_last, 2)]);
    add("a-frame-whose-parity-does-not-hold", mhz_6 | scene, &[on_air(9, 9, 1, as_it_is, 1), on_air(9, 9, 1, 0, 2)]);
    add("a-frame-in-little-noise", mhz_8 | scene | noise_8, &[on_air(200, 1, 1, 0, 1), on_air(200, 1, 1, 0, 2)]);
    add("a-frame-in-noise", mhz_8 | scene | noise_60, &[on_air(200, 1, 1, 0, 1), on_air(200, 4, 1, 0, 2)]);
    add("a-frame-lost-in-noise", mhz_8 | scene | noise_400, &[on_air(200, 1, 1, 0, 1), on_air(200, 4, 1, 0, 2)]);
    // samples as they are
    let mut x = 0x0F1E_2D3C_4B5A_6978u64;
    let bytes: Vec<u8> = (0..4_000)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (x >> 40) as u8
        })
        .collect();
    add("samples-of-noise-alone", mhz_2, &[bytes]);
    add("samples-at-the-end-of-the-range", mhz_8 | loud, &[vec![0x80; 4_000]]);
    add("samples-of-nothing", mhz_2, &[vec![0; 600]]);
    // a frame's pulses in samples, one to a half microsecond: all ones, so the parity fails
    let ones: Vec<u8> = (0..240).flat_map(|k| if [0, 2, 7, 9].contains(&k) || k >= 16 && k % 2 == 0 { [90, 0] } else { [1, 2] }).collect();
    add("samples-with-a-preamble-and-no-frame", mhz_2, &[ones]);
    add("samples-one-short-of-a-frame", mhz_2, &[vec![7; 478]]);
    // whole frames in samples, one to a half microsecond, whose parity ends in a 1: the
    // last half microsecond is empty
    let whole = |from: u8| {
        let frame = (from..=255)
            .map(|n| {
                let mut f = [17 << 3 | 5, 0x00, 0x20, n, 11 << 3, 1, 2, 3, 4, 5, 6, 0, 0, 0];
                let parity = adsb_decoder::parity(&f[..11]);
                f[11..].copy_from_slice(&parity.to_be_bytes()[1..]);
                f
            })
            .find(|f| f[13] & 1 == 1)
            .expect("half of all parities end in a 1");
        let mut on = vec![[0u8; 2]; 240];
        [0, 2, 7, 9].into_iter().for_each(|k| on[k] = [90, 0]);
        (0..112).for_each(|bit| on[16 + 2 * bit + (frame[bit / 8] & 0x80 >> (bit % 8) == 0) as usize] = [90, 0]);
        on
    };
    // the fourth bit of format 17 is a 0; with its two halves alike it still reads as one
    let mut alike = whole(1);
    alike[16 + 2 * 3] = [0, 90];
    add("a-bit-with-two-equal-halves-is-a-0", mhz_2, &[alike.concat()]);
    // the second frame, a weaker one, begins in the last, empty half of the first, and is
    // lost
    let (first, second) = (whole(1), whole(100).into_iter().map(|[i, q]| [i / 3 * 2, q]).collect::<Vec<_>>());
    add("a-weaker-frame-that-begins-in-the-last-half-of-another", mhz_2, &[first[..239].concat(), second.concat()]);
}

fn ship_signal_seeds(out: &mut Vec<Seed>) {
    let (four, five, eight, ten) = (0u8, 1u8, 2u8, 3u8);
    let (scene, loud, noise_100, noise_1000, noise_4000) = (4u8, 8u8, 0x10u8, 0x20u8, 0x30u8);
    let (wrong_check, no_first_flag, a_byte_more, not_stuffed, a_1_more) = (1u8, 2u8, 4u8, 8u8, 16u8);
    // a message of made-up content after its type
    let typed = |kind: u8, n: u8| {
        let mut m = vec![kind << 2, 0x08, 0x10, 0x20, n];
        m.extend((0..16u8).map(|k| k.wrapping_mul(29).wrapping_add(n.wrapping_mul(83))));
        m
    };
    let on_air = |gap: u8, strength: u8, off: i8, flags: u8, message: Vec<u8>| [vec![gap, strength, off as u8, flags], message].concat();
    let mut add = |name: &str, setup: u8, steps: &[Vec<u8>]| add(out, "ship_samples", name.into(), &[vec![setup], steps.concat()].concat());
    add("one-message-at-four-samples-a-bit", four | scene, &[on_air(9, 40, 0, 0, typed(1, 1))]);
    add("one-message-at-ten-samples-a-bit", ten | scene, &[on_air(9, 40, 0, 0, typed(18, 1))]);
    add("three-messages-strong-and-weak", four | scene, &[on_air(0, 255, 10, 0, typed(1, 1)), on_air(30, 0, -10, 0, typed(3, 2)), on_air(1, 100, 50, 0, typed(18, 3))]);
    add("carriers-as-far-off-as-they-go", five | scene, &[on_air(9, 40, 127, 0, typed(1, 1)), on_air(9, 40, -128, 0, typed(2, 2))]);
    add("one-flag-between-two-messages", four | scene, &[on_air(9, 40, 0, 0, typed(1, 1)), on_air(0, 40, 0, no_first_flag, typed(2, 2))]);
    add("a-message-with-no-flag-before-it", four | scene, &[on_air(9, 40, 0, no_first_flag, typed(1, 1))]);
    add("a-check-sequence-with-a-wrong-bit", five | scene, &[on_air(9, 40, 0, wrong_check, typed(1, 1)), on_air(9, 40, 0, 0, typed(1, 2))]);
    add("a-message-a-byte-too-long", five | scene, &[on_air(9, 40, 0, a_byte_more, typed(1, 1)), on_air(9, 40, 0, 0, typed(1, 2))]);
    // every bit a 1 after the type: many stuffed 0s, and without them no message
    let ones = [vec![1 << 2], vec![0xff; 20]].concat();
    add("a-message-full-of-ones", five | scene, &[on_air(9, 40, 0, 0, ones.clone())]);
    add("a-message-full-of-ones-and-not-stuffed", five | scene, &[on_air(9, 40, 0, not_stuffed, ones)]);
    // the check sequence ends in a 0 and four 1s, and the 1 more makes five before the
    // flag: the flag's first 0 must not be taken for a stuffed one
    let four_ones = (0..=255).map(|n| typed(1, n)).find(|m| ais_decoder::signal::check_sequence(m) >> 11 == 0b11110).expect("one in 32 ends so");
    add("five-ones-before-the-flag-and-nothing-stuffed", five | scene, &[on_air(9, 40, 0, a_1_more, four_ones)]);
    add("a-message-of-another-type", eight | scene, &[on_air(9, 40, 0, 0, typed(24, 1))]);
    add("a-message-in-little-noise", ten | scene | noise_100, &[on_air(200, 10, 9, 0, typed(1, 1))]);
    add("a-message-in-noise", ten | scene | noise_1000, &[on_air(200, 20, 9, 0, typed(1, 1))]);
    add("a-message-lost-in-noise", ten | scene | noise_4000, &[on_air(200, 20, 9, 0, typed(1, 1))]);
    let mut x = 0x0F1E_2D3C_4B5A_6978u64;
    let bytes: Vec<u8> = (0..4_000)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (x >> 40) as u8
        })
        .collect();
    add("samples-of-noise-alone", four, &[bytes]);
    add("samples-at-the-end-of-the-range", five | loud, &[(0..1_000).flat_map(|k| if k % 9 < 5 { [0x80, 0x80] } else { [0x7f, 0x80] }).collect()]);
    add("samples-of-nothing", four, &[vec![0; 600]]);
}

fn cut_seeds(out: &mut Vec<Seed>) {
    // averages of 1, 5, 24 and 64 samples; the lowest output rates left out; the gain
    let setup = |average: u8, passed_over: u8, gain: u8| average | passed_over << 2 | gain << 4;
    let quarters = |n: i8| [(n + 2) as u8 * 4, 0];
    let fine = |steps_of_15_hz: i16| (steps_of_15_hz | 1).to_le_bytes();
    let mut x = 0x0F1E_2D3C_4B5A_6978u64;
    let mut noise = |bytes: usize| -> Vec<u8> {
        (0..bytes)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (x >> 40) as u8
            })
            .collect()
    };
    let steady = |i: i8, q: i8, samples: usize| [i as u8, q as u8].repeat(samples);
    // a carrier a quarter of the sample rate up: a quarter turn a sample
    let quarter_up: Vec<u8> = (0..400).flat_map(|n| [[100u8, 0], [0, 100], [156, 0], [0, 156]][n % 4]).collect();
    let mut add = |name: &str, first: u8, middle: [u8; 2], samples: &[u8]| add(out, "channel_cut", name.into(), &[&[first][..], &middle, samples].concat());
    add("a-steady-value-in-the-middle", setup(2, 0, 0), quarters(0), &steady(50, -50, 400));
    add("a-carrier-a-quarter-up-in-its-channel", setup(2, 0, 0), quarters(1), &quarter_up);
    add("the-same-carrier-looked-for-a-quarter-down", setup(2, 0, 0), quarters(-1), &quarter_up);
    add("the-same-carrier-and-a-channel-at-nought", setup(3, 1, 0), quarters(0), &quarter_up);
    add("the-same-carrier-near-the-channels-middle", setup(3, 0, 0), fine(16_100), &quarter_up);
    add("noise-every-sample-out", setup(0, 0, 0), quarters(2), &noise(1_000));
    add("noise-averages-of-five", setup(1, 1, 3), quarters(-2), &noise(1_500));
    add("noise-averages-of-64-raised-by-all-there-is", setup(3, 0, 8), quarters(1), &noise(3_000));
    add("noise-in-a-channel-at-no-round-place", setup(2, 2, 2), fine(-12_345), &noise(3_000));
    add("raised-past-the-edge", setup(2, 0, 3), quarters(0), &steady(100, 20, 300));
    // forty samples each at the end of the range, I and Q both
    let ends: Vec<u8> = (0..24).flat_map(|k| if k % 3 == 2 { [0x7f, 0x7f] } else { [0x80, 0x80] }).collect();
    add("the-end-of-the-range", setup(3, 0, 8), [2 | quarters(0)[0], 0], &ends);
    add("the-end-of-the-range-turned", setup(1, 0, 0), [2 | fine(8_000)[0], fine(8_000)[1]], &ends);
    add("a-gain-that-is-refused", setup(0, 0, 9), quarters(0), &steady(1, 1, 9));
    add("fewer-samples-than-one-that-goes-out", setup(3, 0, 0), quarters(0), &steady(9, 9, 60));
}

fn droneid_seeds(out: &mut Vec<Seed>) {
    // levels and samples in the forms `rf_fuzz::droneid_levels_run` and
    // `rf_fuzz::droneid_samples_run` read
    let frame = dji_frame(b"HP-SEED-DJI-0002", 8_203_047, 4_886_922, (8_203_100, 4_886_900), (8_203_200, 4_887_000));
    let noise = |bytes: usize| -> Vec<u8> {
        let mut x = 5u64;
        (0..bytes).map(|_| { x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407); (x >> 40) as u8 }).collect()
    };
    let mut level = |name: &str, setup: [u8; 5], frame: &[u8]| add(out, "droneid_levels", name.into(), &[&setup[..], frame].concat());
    level("a-frame-as-coded", [1, 39, 0, 0, 0], &frame);
    level("a-single-level-a-bit", [1, 0, 0, 0, 0], &frame);
    level("the-highest-levels", [1, 126, 0, 0, 0], &frame);
    level("two-thousand-taken-away", [1, 39, 255, 0, 1], &frame);
    level("a-thousand-turned-over", [1, 39, 0, 167, 2], &frame);
    level("both-at-once", [1, 39, 255, 167, 3], &frame);
    level("too-many-turned-over", [1, 39, 255, 255, 3], &frame);
    level("a-frame-of-noughts", [1, 39, 0, 0, 0], &[0]);
    level("a-frame-of-ones", [1, 39, 0, 0, 0], &[0xFF]);
    level("any-levels", [0, 7, 200, 90, 130], &noise(700));
    level("the-ends-of-the-range", [0, 0x80, 0x7F, 0x80, 0x80], &[0x7F]);
    level("no-levels", [0; 5], &[]);
    let mut air = |name: &str, setup: [u8; 4], rest: &[u8]| add(out, "droneid_samples", name.into(), &[&setup[..], rest].concat());
    air("a-burst-of-nine", [0b0011, 10, 0, 0], &frame);
    air("a-burst-of-eight-from-the-first-sample", [0b0001, 0, 0, 0], &frame);
    air("as-far-above-as-it-goes", [0b0011, 3, 127, 0], &frame);
    air("as-far-below-as-it-goes", [0b0001, 200, 128, 0], &frame);
    air("half-a-carrier-off", [0b0011, 30, 5, 0], &frame);
    air("little-noise", [0b0111, 77, 20, 1], &frame);
    air("more-noise", [0b1011, 78, 236, 2], &frame);
    air("too-much-noise", [0b1111, 79, 0, 3], &frame);
    air("a-burst-of-noughts", [0b0011, 10, 0, 0], &[0]);
    air("noise-alone", [0b1100, 0, 0, 4], &[]);
    air("any-samples", [0, 0, 0, 0], &noise(2_000));
    air("the-end-of-the-range", [0, 0, 0, 0], &[0x80, 0x80]);
    air("nothing", [0, 0, 0, 0], &[]);
}

fn several_seeds(out: &mut Vec<Seed>) {
    // position reports of several senders in the form `rf_fuzz::several_under` reads: a
    // set-up, then steps of four bytes
    let setup = |speed: u8, off_by_50_m: bool, clock_2_s: bool, forget: u8, together: u8| speed | (off_by_50_m as u8) << 2 | (clock_2_s as u8) << 3 | forget << 4 | together << 6;
    // 60 knots, a sender forgotten after ten minutes, steps within a minute together
    let usual = setup(0, false, false, 0, 0);
    // how long after the last report this one was received
    let (at_once, a_second, ten_seconds, a_minute, past_a_minute, ten_minutes, past_ten_minutes, before) = (0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8);
    // a report near the harbour mouth, a thousandth of a degree a step (some 110 m); one
    // far off, 0.7 degrees north and 1.4 east a step; and one north of the pole
    let near = |sender: u8, when: u8, north: i8, east: i8| [sender, when, north as u8, east as u8];
    let far = |sender: u8, when: u8, north: i8, east: i8| [sender | 0x40, when, north as u8, east as u8];
    let off = |sender: u8, when: u8| [sender | 0x80, when, 0, 0];
    let mut life = |name: &str, setup: u8, steps: &[Vec<[u8; 4]>]| add(out, "tracks_several", name.into(), &[&[setup][..], steps.concat().as_flattened()].concat());
    // every sender of `these` heard at the harbour mouth, at one moment
    let all_here = |these: core::ops::RangeInclusive<u8>| these.map(|s| near(s, at_once, 0, 0)).collect::<Vec<_>>();

    life("nothing-at-all", usual, &[]);
    life("one-report", usual, &[vec![near(1, at_once, 0, 0)]]);
    life("a-ship-under-way", usual, &[(0..9).map(|i| near(1, ten_seconds, i, 0)).collect()]);
    life("two-steps-in-ten-seconds-are-under-sixty-knots-and-three-are-not", usual, &[vec![near(1, at_once, 0, 0), near(1, ten_seconds, 2, 0), near(1, ten_seconds, 5, 0), near(1, ten_seconds, 5, 2), near(1, ten_seconds, 5, 5)]]);
    life("one-jump-and-on-from-there", usual, &[vec![near(1, at_once, 0, 0), near(1, ten_seconds, 1, 0), far(1, ten_seconds, 64, 20), far(1, a_minute, 64, 20), far(1, ten_minutes, 64, 20)]]);
    life("a-jump-and-back-is-one-sender", usual, &[vec![near(1, at_once, 0, 0), far(1, ten_seconds, 60, 20), near(1, ten_seconds, 0, 0), far(1, ten_seconds, 60, 20)]]);
    life("three-of-five-jump-within-a-minute", usual, &[all_here(1..=5), vec![far(1, ten_seconds, 60, 20), far(2, ten_seconds, 61, 20), far(3, ten_seconds, 62, 20)], vec![near(4, ten_seconds, 0, 0), near(5, at_once, 0, 0)]]);
    life("jumps-more-than-a-minute-apart-are-not-together", usual, &[all_here(1..=3), vec![far(1, ten_seconds, 60, 20), far(2, past_a_minute, 61, 20), far(3, past_a_minute, 62, 20)]]);
    life("a-jump-exactly-a-minute-after-is-together", usual, &[all_here(1..=3), vec![far(1, ten_seconds, 60, 20), far(2, a_minute, 61, 20), far(3, a_minute, 62, 20)]]);
    life("all-six-places-jump-at-one-moment", usual, &[all_here(1..=6), (1..=6).map(|s| far(s, if s == 1 { ten_seconds } else { at_once }, 60, s as i8)).collect()]);
    life("a-seventh-sender-and-the-one-heard-longest-ago-goes", usual, &[all_here(1..=6), vec![near(1, a_second, 0, 0), near(7, a_second, 0, 0), far(2, ten_seconds, 60, 20), far(1, at_once, 60, 20)]]);
    life("a-sender-that-jumped-is-given-up-and-the-count-is-lower", usual, &[all_here(1..=6), vec![far(1, ten_seconds, 60, 20), far(2, at_once, 61, 20)], (3..=6).map(|s| near(s, a_second, 0, 0)).collect(), vec![near(7, at_once, 0, 0), near(8, at_once, 0, 0), far(3, ten_seconds, 62, 20)]]);
    life("sixteen-senders-in-six-places", usual, &[(0..48).map(|i| near(i % 16, a_second, 0, 0)).collect()]);
    life("ten-minutes-exactly-is-not-forgotten", usual, &[vec![near(1, at_once, 0, 0), near(2, at_once, 0, 0), near(1, ten_minutes, 0, 0), far(2, at_once, 60, 20)]]);
    life("forgotten-after-ten-minutes", usual, &[vec![near(1, at_once, 0, 0), near(2, at_once, 0, 0), near(1, past_ten_minutes, 0, 0), far(2, at_once, 60, 20), far(2, ten_minutes, 60, 20)]]);
    life("a-jump-that-is-forgotten-is-not-together", usual, &[all_here(1..=2), vec![far(1, ten_seconds, 60, 20), near(2, past_ten_minutes, 0, 0), far(2, ten_seconds, 61, 20)]]);
    life("two-reports-at-one-moment-have-no-verdict", usual, &[vec![near(1, at_once, 0, 0), far(1, at_once, 60, 20), near(1, at_once, 0, 0), near(1, a_second, 0, 0)]]);
    life("north-of-the-pole", usual, &[vec![near(1, at_once, 0, 0), off(1, ten_seconds), off(2, at_once), near(1, ten_seconds, 1, 0)]]);
    life("received-before-the-last", usual, &[vec![near(1, ten_seconds, 0, 0), near(1, before, 0, 0), far(2, before, 60, 20), near(1, ten_seconds, 1, 0)]]);
    // with two things wrong, the first that applies
    life("off-the-globe-and-out-of-order", usual, &[vec![near(1, ten_seconds, 0, 0), off(1, before), near(1, before, 0, 0)]]);
    life("refused-reports-between-two-of-a-jump", usual, &[vec![near(1, ten_seconds, 0, 0), off(1, ten_seconds), near(1, before, 0, 0), far(1, ten_seconds, 60, 20)]]);
    life("the-short-way-round-the-date-line", usual, &[vec![far(1, at_once, 0, 127), far(1, a_minute, 0, -127), far(1, ten_minutes, 0, 127)]]);
    life("near-both-poles", usual, &[vec![far(1, at_once, 127, 0), far(1, a_minute, 127, 100), far(1, a_minute, -127, 100), far(1, ten_minutes, -128, -128)]]);
    life("any-movement-is-too-fast", setup(1, false, false, 0, 0), &[(0..5).map(|i| near(1, ten_minutes, i, 0)).collect(), vec![near(1, ten_minutes, 4, 0)]]);
    life("an-airliner-is-not-too-fast-for-an-airliner", setup(2, false, false, 0, 0), &[(0..6).map(|i| near(1, ten_seconds, i * 20, 0)).collect(), (0..3).map(|i| near(1, ten_seconds, 127, i * 40)).collect()]);
    life("fifty-metres-and-two-seconds-make-a-step-possible", setup(0, true, true, 0, 0), &[vec![near(1, at_once, 0, 0), near(1, ten_seconds, 3, 0), near(1, ten_seconds, 7, 0), near(1, ten_seconds, 12, 0)]]);
    life("the-same-steps-without-the-allowances", usual, &[vec![near(1, at_once, 0, 0), near(1, ten_seconds, 3, 0), near(1, ten_seconds, 7, 0), near(1, ten_seconds, 12, 0)]]);
    life("forgotten-at-once", setup(0, false, false, 2, 0), &[vec![near(1, at_once, 0, 0), far(1, at_once, 60, 20), near(1, a_second, 0, 0), far(1, a_second, 60, 20), near(2, at_once, 0, 0)]]);
    life("never-forgotten-and-always-together", setup(0, false, false, 3, 3), &[all_here(1..=3), vec![far(1, ten_minutes, 60, 20), far(2, past_ten_minutes, 61, 20), far(3, past_ten_minutes, 62, 20), near(1, past_ten_minutes, 0, 0)]]);
    life("together-only-at-the-same-moment", setup(0, false, false, 0, 1), &[all_here(1..=3), vec![far(1, ten_seconds, 60, 20), far(2, at_once, 61, 20), far(3, a_second, 62, 20)]]);
}

/// Lines of several ships mixed, a second a line: three ships of which two are reported
/// half a degree east within a few seconds; one ship that jumps between the lines of two
/// others, with a line that is no report among them; and a ship that says it has no
/// position between two of its own reports.
pub fn ais_several() -> [(&'static str, String); 3] {
    let (lon, lat) = (16_839_000i64, 26_410_500i64);
    let a = |ship: i64, east: i64, north: i64| ais_line(b'A', &ais_class_a(219_000_010 + ship, lon + ship * 2_000 + east, lat + north, 87), 1, 1);
    let b = |ship: i64, east: i64, north: i64| ais_line(b'B', &ais_class_b(219_000_010 + ship, lon + ship * 2_000 + east, lat + north), 1, 1);
    let other = ais_line(b'B', &[(5, 6), (0, 54), (0, 54), (0, 54)], 1, 1);
    let nowhere = ais_line(b'A', &ais_class_a(219_000_011, 181 * 600_000, 91 * 600_000, 1_023), 1, 1);
    [
        ("three-ships-two-jump-together", [a(1, 0, 0), b(2, 0, 0), a(3, 0, 0), a(1, 0, 50), b(2, 0, 50), a(3, 0, 50), a(1, 300_000, 100), b(2, 300_000, 100), a(3, 0, 100), a(1, 300_000, 150)].concat()),
        ("one-ship-jumps-between-the-lines-of-two-others", [a(1, 0, 0), a(2, 0, 0), other.clone(), a(3, 0, 0), a(2, 300_000, 0), a(1, 0, 50), a(3, 0, 50), a(2, 300_000, 50)].concat()),
        ("no-position-between-two-reports", [a(1, 0, 0), nowhere, a(1, 0, 100), b(2, 0, 0)].concat()),
    ]
}

/// Serial lines of a navigation module, in the form `rf_fuzz::navigation_under` reads.
fn navigation_seeds(out: &mut Vec<Seed>) {
    // more than five seconds, gaps of a second, four satellites
    let usual = 0u8;
    // so many seconds of a gain (by its number), a carrier, an antenna and a fix
    let seconds = |n: u8, gain: u8, carrier: u8, antenna: u8, fix: bool| [(n - 1) << 3 | 7, gain | antenna << 3 | (fix as u8) << 7, carrier, 0];
    let (good, fallen) = (seconds(8, 0, 38, 2, true), seconds(8, 1, 20, 2, true));
    let wait = |which: u8| [3, which, 0, 0];
    let mut line = |name: &str, setup: u8, steps: &[[u8; 4]]| add(out, "navigation_health", name.into(), &[&[setup][..], steps.as_flattened()].concat());
    line("as-usual", usual, &[good]);
    line("both-fall-and-come-back", usual, &[seconds(7, 0, 38, 2, true), seconds(7, 1, 20, 2, true), seconds(7, 0, 38, 2, true)]);
    line("the-gain-falls-and-the-carrier-rises", usual, &[seconds(7, 0, 38, 2, true), seconds(7, 1, 47, 2, true)]);
    line("a-roof", usual, &[seconds(7, 0, 38, 2, true), seconds(7, 0, 20, 2, true)]);
    line("the-fix-goes", usual, &[seconds(7, 0, 38, 1, true), seconds(7, 0, 38, 1, false)]);
    line("never-a-fix", usual, &[seconds(8, 0, 38, 1, false)]);
    line("the-antenna-comes-off", usual, &[seconds(7, 0, 38, 2, true), seconds(7, 0, 38, 4, true)]);
    line("at-once", 1 | 1 << 2, &[good, fallen]);
    line("two-stretches-that-join", usual, &[seconds(3, 1, 20, 2, true), seconds(4, 1, 20, 2, true)]);
    line("a-gap-too-long", usual, &[seconds(4, 1, 20, 2, true), wait(2), seconds(4, 1, 20, 2, true)]);
    line("time-goes-back", usual, &[seconds(4, 1, 20, 2, true), wait(8 | 5), seconds(8, 1, 20, 2, true)]);
    line("the-end-of-the-clock", usual, &[&[wait(7); 17][..], &[fallen]].concat());
    line("text-between", usual, &[[4, b'$', b'G', b'N'], [0, 0, 2, 0], [4, 13, 10, 0xB5], [1, 12, 38, 0], [4, 0xB5, 0x62, 1], [2, 3, 1, 0]]);
    // the last byte of a beginning is the low half of its second: a length of 60 with 0x10
    line("a-beginning-that-swallows", usual, &[[5, 0x10, 0x35, 60], [0, 1, 2, 0], [1, 12, 20, 0], [2, 3, 1, 0]]);
    line("a-beginning-too-long", usual, &[[5, 0x0F, 0x35, 0], [0, 1, 2, 0], [1, 12, 20, 0]]);
    line("a-byte-spoiled-in-each-place", usual, &(0..12).flat_map(|k| [[6, k, 0, 0], [2, 3, 1, 0]]).collect::<Vec<_>>());
    line("a-list-without-a-gain", usual, &[[1, 12, 38, 0], [0, 0, 2, 0], wait(0), [1, 12, 38, 0], wait(2), [1, 12, 38, 0]]);
    line("every-gain", 1 | 1 << 2, &(0..8).flat_map(|g| [[0, g, 2, 0], wait(2), [1, 12, 38, 0], wait(2), [0, g, 2, 0], [1, 12, 38, 0]]).collect::<Vec<_>>());
    line("every-antenna-and-every-fix", 1 | 1 << 2, &(0..8).flat_map(|k| [[0, 0, k, 0xFF], [2, k, 1, 0xFF], wait(2), [0, 0, k, 0], [2, k, 1, 0], wait(2)]).collect::<Vec<_>>());
    // an F10: one block, the first band second, no first band, none at all, another version
    line("an-f10", 1 | 1 << 2, &[8 | 2 | 1 << 4, 8 | 3 | 2 << 4 | 1 << 6, 8 | 4 | 1 << 4 | 1 << 6, 8, 255].iter().flat_map(|how| [[0, 1, *how, 0], [1, 12, 20, 0], wait(2), [0, 1, *how, 2], [1, 12, 20, 0], wait(2)]).collect::<Vec<_>>());
    line("few-satellites-and-many", 1 | 1 << 2 | 2 << 6, &[[0, 1, 2, 0], [1, 11, 38, 0], wait(2), [1, 11, 38, 0], wait(2), [1, 12, 38, 0], [1, 40, 47, 3], wait(2), [1, 40, 47, 3], [1, 0, 0, 0]]);
    line("others-between", 1 | 1 << 2, &[[0, 0, 2, 0], [1, 40, 44, 0x7F], wait(2), [1, 40, 44, 0x9F], wait(2), [1, 40, 44, 0xFF]]);
}
