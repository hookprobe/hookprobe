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
    f[59..63].copy_from_slice(&home.0.to_le_bytes());
    f[63..67].copy_from_slice(&home.1.to_le_bytes());
    f[67] = 0x10;
    f[68] = 8;
    f[69..77].copy_from_slice(b"HP-SEED0");
    f[89..91].copy_from_slice(&0x1234i16.to_le_bytes());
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

    // ---- DJI DroneID ----
    // an invented aircraft near 44.43 N, 26.10 E; operator and home a little way off
    let full = dji_frame(b"HPSEEDDJI0000001", 7_753_939, 4_555_746, (7_753_900, 4_555_700), (7_753_880, 4_555_690));
    add(&mut out, "dji_droneid", "frame".into(), &full);
    add(&mut out, "dji_droneid", "frame-without-check-word".into(), &full[..dji_droneid_decoder::MIN_PAYLOAD_LEN]);
    add(&mut out, "dji_droneid", "frame-no-position".into(), &dji_frame(b"HPSEEDDJI0000002", 0, 0, (0, 0), (0, 0)));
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

    out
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
