// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From the bytes a driver holds to a count: Bluetooth events and Wi-Fi scan results go
//! through `rid-ingest`'s readers and what they hand back is counted.
//!
//! Every byte here is made up: the fixed replay sequence of `rid-ingest`, and events
//! laid out below the way its readers walk them. Nothing is a recording.

use radio_environment::own_name::{self, Sighting, Watch};
use radio_environment::{Census, Change, Class, Config, Environment, Event, Key, BT_ADDR_PUBLIC, BT_ADDR_RANDOM};
use rid_ingest::replay::{Source, STEPS};
use rid_ingest::{escan, hci};

fn environment() -> Environment {
    Environment::new(Config::default(), Key::new(0x5ca9_0000_0000_0001, 0x5ca9_0000_0000_0002), 3, 100).unwrap()
}

fn close(env: &mut Environment, pass: u64) -> (Vec<Change>, Census) {
    let (mut changes, mut census) = (Vec::new(), None);
    env.close(pass * 60_000_000, pass * 60_000_000 + 1_500_000, |e| match e {
        Event::Change(c) => changes.push(c),
        Event::Census(c) => census = Some(c),
        Event::Baseline(_) => {}
    });
    (changes, census.unwrap())
}

/// One Bluetooth event with a legacy advertising report per sender: event type, address
/// type, address, data length, data, RSSI.
fn adv_event(senders: &[(u8, [u8; 6])]) -> Vec<u8> {
    let mut e = vec![hci::EV_LE_META, 0, hci::SUBEV_ADV_REPORT, senders.len() as u8];
    for (addr_type, addr) in senders {
        e.extend_from_slice(&[0x00, *addr_type]);
        e.extend_from_slice(addr);
        e.extend_from_slice(&[3, 0x02, 0x01, 0x06, 0xC8]); // flags, then the RSSI
    }
    e[1] = (e.len() - 2) as u8;
    e
}

/// A scan result for a made-up network: the replay's one without Remote ID, with the
/// BSSID and the chanspec replaced at the offsets `rid_ingest::escan` reads them.
fn scan_result(n: u8, chanspec: u16) -> Vec<u8> {
    let (mut r, bss) = (STEPS[9].bytes.to_vec(), escan::ESCAN_FIXED);
    r[bss + 8..bss + 14].copy_from_slice(&[0x02, 0x00, 0x5E, 0xED, 0x01, n]);
    r[bss + 72..bss + 74].copy_from_slice(&chanspec.to_le_bytes());
    r
}

#[test]
fn the_replay_is_counted_by_kind() {
    let mut env = environment();
    for step in &STEPS {
        match step.source {
            Source::Hci => hci::le_reports(step.bytes).for_each(|r| env.on_advertising_report(&r)),
            Source::Escan => {
                if let Some(bss) = escan::bss_from_escan_result(step.bytes) {
                    env.on_bss(&bss)
                }
            }
            Source::NanFrame => {} // no heqk driver delivers these, and a NAN frame is not a scan result
        }
    }
    let (changes, census) = close(&mut env, 0);
    assert!(changes.is_empty());
    // Bluetooth: senders A, B, C and D, each under a random address whose two top bits are
    // 00, in eight reports (A twice, B and D in two fragments); and one sender whose
    // address is of the reserved kind. Wi-Fi: two access points on channels 6 and 1.
    let seen = census.seen.map(|c| c.addresses);
    assert_eq!(seen[Class::BtNonResolvable.index()], 4);
    assert_eq!(seen[Class::Wifi2G4.index()], 2);
    assert_eq!(seen.iter().map(|n| *n as u32).sum::<u32>(), 6);
    assert_eq!((census.reports, census.uncounted), (10, 1));
    assert_eq!((census.window_us, census.provenance.sensor_id, census.provenance.time_uncertainty_us), (1_500_000, 3, 100));
}

#[test]
fn a_fragment_counts_its_sender_like_a_whole_report() {
    // step 4 is the first fragment of sender B's advertisement and nothing else
    let fragment = hci::le_reports(STEPS[4].bytes).next().unwrap();
    assert!(fragment.extended && !fragment.is_complete());
    let mut env = environment();
    env.on_advertising_report(&fragment);
    let (_, census) = close(&mut env, 0);
    assert_eq!((census.seen[Class::BtNonResolvable.index()].addresses, census.reports, census.uncounted), (1, 1, 0));
}

#[test]
fn new_neighbours_are_reported_from_the_bytes_up() {
    let public = |n: u8| (BT_ADDR_PUBLIC, [n, 0x10, 0x5E, 0xED, 0x00, 0x02]);
    let private = |pass: u64, n: u8| (BT_ADDR_RANDOM, [n, pass as u8, 0x5E, 0xED, 0x00, 0x45]);
    let mut env = environment();
    let mut found = Vec::new();
    for pass in 0..12u64 {
        // four fixed devices, later eleven; three networks, later nine; and six phones
        // that show another private address in every pass
        let (devices, networks) = if pass < 6 { (4, 3) } else { (11, 9) };
        let mut senders: Vec<(u8, [u8; 6])> = (0..devices).map(public).collect();
        senders.extend((0..6).map(|n| private(pass, n)));
        // as a scan reports them: a few senders to an event, every sender more than once
        for _ in 0..3 {
            for chunk in senders.chunks(5) {
                let event = adv_event(chunk);
                assert_eq!(hci::le_reports(&event).count(), chunk.len(), "the event is laid out as the reader walks it");
                hci::le_reports(&event).for_each(|r| env.on_advertising_report(&r));
            }
        }
        for n in 0..networks {
            let result = scan_result(n, if n % 3 == 0 { 0xD024 } else { 0x100B });
            env.on_bss(&escan::bss_from_escan_result(&result).expect("a scan result the reader takes"));
        }
        let (changes, census) = close(&mut env, pass);
        assert_eq!(census.reports, 3 * (devices as u32 + 6) + networks as u32);
        assert_eq!(census.uncounted, 0);
        let seen = census.seen.map(|c| c.addresses);
        let want = if pass < 6 { [4, 0, 6, 0, 2, 1, 0] } else { [11, 0, 6, 0, 6, 3, 0] };
        assert_eq!(seen, want, "pass {pass}");
        found.extend(changes.into_iter().map(|c| (pass, c)));
    }
    // the fixed devices went from four to eleven, and that is said once they had stayed
    // for three passes. The networks went from two to six and from one to three, both
    // under the threshold of five: the census shows them and no change is reported. The
    // phones were six all along, under other addresses every time.
    let got: Vec<_> = found.iter().map(|(pass, c)| (*pass, c.class, c.before, c.now, c.appeared, c.vanished)).collect();
    assert_eq!(got, [(8, Class::BtPublic, 4, 11, Some(7), Some(0))]);
}

/// [`scan_result`] with a network name, at the offsets `rid_ingest::escan` reads it.
fn named_scan_result(n: u8, chanspec: u16, name: &[u8]) -> Vec<u8> {
    let (mut r, bss) = (scan_result(n, chanspec), escan::ESCAN_FIXED);
    r[bss + 18] = name.len() as u8;
    r[bss + 19..bss + 19 + name.len()].copy_from_slice(name);
    r
}

#[test]
fn our_name_on_an_address_outside_our_set_is_found_from_the_bytes_up() {
    const NAME: &[u8] = b"harbour-lane";
    // the node serves its name from the addresses of networks 0 and 1
    let ours = [[0x02, 0x00, 0x5E, 0xED, 0x01, 0], [0x02, 0x00, 0x5E, 0xED, 0x01, 1]];
    let mut watch: Watch<1, 2> = Watch::new(own_name::Config::default(), Key::new(0x5ca9_0000_0000_0003, 0x5ca9_0000_0000_0004), &[NAME], &ours).unwrap();
    let mut env = environment();
    let mut said = Vec::new();
    for pass in 0..14u64 {
        // our two, three neighbours under their own names, one network that hides its
        // name, and from pass 4 to pass 8 a network 7 that carries our name
        let mut results = vec![named_scan_result(0, 0x1006, NAME), named_scan_result(1, 0xD024, NAME)];
        results.extend((2..5).map(|n| named_scan_result(n, 0x100B, format!("neighbour-{n}").as_bytes())));
        results.push(named_scan_result(5, 0x100B, b""));
        if (4..=8).contains(&pass) {
            results.push(named_scan_result(7, 0xD024, NAME));
        }
        let mut sightings = Vec::new();
        for result in &results {
            let bss = escan::bss_from_escan_result(result).expect("a scan result the reader takes");
            let name = escan::name_from_escan_result(result).expect("and its name");
            sightings.push(watch.on_network(name, &bss.bssid, bss.chanspec));
            // the count by kind goes on beside it, and does not read the name
            env.on_bss(&bss);
        }
        let ours_seen = sightings.iter().filter(|s| **s == Sighting::Ours { name: 0 }).count();
        let outside = sightings.iter().filter(|s| **s == Sighting::Outside { name: 0 }).count();
        assert_eq!((ours_seen, outside), (2, (4..=8).contains(&pass) as usize), "pass {pass}");
        watch.close(|c| said.push((pass, c)));
        let (_, census) = close(&mut env, pass);
        assert_eq!(census.reports as usize, results.len());
    }
    // said at the third pass it was there, on 5 GHz, and taken back four passes after
    // the last one it was seen in
    let outside = own_name::Outside { name: 0, seen_in: 3, of_passes: 4, places_held: 1, places_now: 1, on_2g4: false, on_5g: true, on_other: false };
    assert_eq!(said, [(6, own_name::Change::Outside(outside)), (12, own_name::Change::NoLonger(own_name::NoLonger { name: 0, of_passes: 4 }))]);
    let stats = watch.stats();
    assert_eq!((stats.passes, stats.networks, stats.ours, stats.outside), (14, 14 * 6 + 5, 28, 5));
}
