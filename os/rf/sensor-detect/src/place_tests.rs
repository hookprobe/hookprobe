// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Places against the table as it stands, and the stretch each kind of event states.
//! What a row of the table says is read from the table; nothing here restates a plan.

use super::*;
use crate::tests::{feed, hopper, message, path, remote_id_pack, set, WINDOW};
use crate::{Band as Aggregate, Dropped, Floor, OnAir, Path, Source, Stamp, Unit, PROTOCOL_REMOTE_ID};
use band_plan::{BANDS, CENTRES};

const MHZ: u64 = 1_000_000;

fn stamp() -> Stamp {
    Stamp { mono_us: 5_000_000, wall_us: None, uncertainty_us: crate::UNBOUNDED, source: Source::None }
}

/// The table's row with these edges.
fn row(low_hz: u64, high_hz: u64) -> &'static Band {
    BANDS.iter().find(|b| (b.low_hz, b.high_hz) == (low_hz, high_hz)).expect("a row of the table")
}

/// A place worked out again, straight from the table's rows.
fn by_hand(low: u64, high: u64) -> (Option<&'static Band>, usize, usize, usize) {
    let holding: Vec<&Band> = BANDS.iter().filter(|b| b.low_hz <= low && high <= b.high_hz).collect();
    let narrowest = holding.iter().min_by_key(|b| b.high_hz - b.low_hz).copied();
    let meeting = BANDS.iter().filter(|b| if low == high { b.low_hz <= low && low <= b.high_hz } else { b.low_hz < high && low < b.high_hz }).count();
    let stated = CENTRES.iter().filter(|c| low <= c.hz && c.hz <= high).count();
    (narrowest, holding.len(), meeting, stated)
}

#[test]
fn a_stretch_is_the_same_whether_stated_by_edges_or_by_centre_and_width() {
    assert_eq!(Extent::of_khz(869_275, 50), Extent { centre_hz: 869_275_000, width_hz: 50_000 });
    assert_eq!(Extent::of_khz(u32::MAX, u32::MAX), Extent { centre_hz: 4_294_967_295_000, width_hz: 4_294_967_295_000 });
    assert_eq!(Extent::of_edges(869_250_000, 869_300_000), Extent::of_khz(869_275, 50));
    // an odd width: the lower edge is the centre less half the width, rounded down
    assert_eq!(Extent::of_edges(1_001, 1_004), Extent { centre_hz: 1_002, width_hz: 3 });
    assert_eq!(Extent::of_edges(7, 7), Extent { centre_hz: 7, width_hz: 0 });
    // the wrong way round, and the top of what 64 bits hold
    assert_eq!(Extent::of_edges(9, 3), Extent { centre_hz: 9, width_hz: 0 });
    assert_eq!(Extent::of_edges(u64::MAX - 4, u64::MAX), Extent { centre_hz: u64::MAX - 2, width_hz: 4 });
    // every row of the table, stated by its own edges, is the narrowest band holding it
    for band in BANDS {
        assert_eq!(Place::of(Extent::of_edges(band.low_hz, band.high_hz)).within, Some(band));
    }
}

#[test]
fn a_place_is_the_narrowest_band_that_holds_the_whole_stretch() {
    // a 25 kHz span in the middle of the row from 869.25 to 869.3 MHz
    let alarms = row(869_250_000, 869_300_000);
    let p = Place::of(Extent::of_khz(869_275, 25));
    assert_eq!((p.within, p.holding, p.meeting, p.stated, p.over_an_edge()), (Some(alarms), 2, 2, 0, false));
    // the limit is carried as the row has it; nothing here sets a window beside it
    assert_eq!(p.within.unwrap().duty_limit_pm, alarms.duty_limit_pm);
    assert!(alarms.duty_limit_pm.is_some());
    let mut bands = p.extent.bands();
    assert_eq!((bands.next(), bands.next(), bands.next()), (Some(alarms), Some(row(863 * MHZ, 870 * MHZ)), None));

    // one frequency in three rows at once, and on one of the table's stated frequencies
    let p = Place::of(Extent::of_khz(868_300, 0));
    assert_eq!((p.within, p.holding, p.meeting, p.stated), (Some(row(868_200_000, 868_400_000)), 3, 3, 1));
    assert_eq!(p.extent.stated().next().map(|c| c.hz), Some(868_300_000));

    // a wide span in a wide row
    let p = Place::of(Extent { centre_hz: 5_800 * MHZ, width_hz: 20 * MHZ });
    assert_eq!((p.within, p.holding, p.over_an_edge()), (Some(row(5_725 * MHZ, 5_875 * MHZ)), 1, false));

    // over an edge: it meets a row and lies in none
    let p = Place::of(Extent { centre_hz: 2_483 * MHZ, width_hz: 2 * MHZ });
    assert_eq!((p.within, p.holding, p.meeting, p.over_an_edge()), (None, 0, 1, true));
    assert_eq!(p.extent.meets().next(), Some(row(2_400 * MHZ, 2_483_500_000)));
    // over the edge of a narrow row, inside the wide one round it
    let p = Place::of(Extent::of_khz(869_300, 50));
    assert_eq!((p.within, p.holding, p.meeting, p.over_an_edge()), (Some(row(863 * MHZ, 870 * MHZ)), 1, 3, true));

    // a gap of the table: no band, and nothing more is said
    let p = Place::of(Extent { centre_hz: 100 * MHZ, width_hz: 200_000 });
    assert_eq!((p.within, p.holding, p.meeting, p.stated, p.over_an_edge()), (None, 0, 0, 0, false));
    // a stated frequency outside every band
    let p = Place::of(Extent { centre_hz: 1_090 * MHZ, width_hz: 2 * MHZ });
    assert_eq!((p.within, p.holding, p.meeting, p.stated), (None, 0, 0, 1));
}

#[test]
fn every_place_agrees_with_the_table_read_row_by_row() {
    let mut seen_within = 0;
    for band in BANDS {
        let width = band.high_hz - band.low_hz;
        // the row, its middle half, its two edges as single frequencies, a stretch over
        // each edge, and one a hertz outside
        let stretches = [
            (band.low_hz, band.high_hz),
            (band.low_hz + width / 4, band.high_hz - width / 4),
            (band.low_hz, band.low_hz),
            (band.high_hz, band.high_hz),
            (band.low_hz - width / 8 - 1, band.low_hz + width / 8),
            (band.high_hz - width / 8, band.high_hz + width / 8 + 1),
            (band.high_hz + 1, band.high_hz + 1),
        ];
        for (low, high) in stretches {
            let place = Place::of(Extent::of_edges(low, high));
            let (within, holding, meeting, stated) = by_hand(low, high);
            assert_eq!((place.within, place.holding as usize, place.meeting as usize, place.stated as usize), (within, holding, meeting, stated), "{low} to {high} Hz");
            assert_eq!(place.over_an_edge(), meeting > holding);
            assert_eq!(place.extent.bands().count(), holding);
            seen_within += within.is_some() as u32;
        }
    }
    assert!(seen_within as usize >= 3 * BANDS.len());
}

#[test]
fn each_kind_of_event_states_its_own_stretch() {
    // a rule that fired on bursts: the band its record says the emitter occupies
    let mut p: Path<64> = path();
    let events = feed(&mut p, 1, &hopper(5, 400, WINDOW), set);
    let fired: Vec<&Event> = events.iter().filter(|e| matches!(e, Event::Detection(_))).collect();
    assert!(!fired.is_empty());
    for event in &fired {
        let Event::Detection(f) = event else { unreachable!() };
        let emitter = f.detection.evidence.emitter.unwrap();
        assert!(emitter.band_low_hz < emitter.band_high_hz);
        assert_eq!(extent(event), Some(Extent::of_edges(emitter.band_low_hz, emitter.band_high_hz)));
        // twelve made-up channels from 868 MHz reach past 870 MHz: in no row, over an edge
        let place = place(event).unwrap();
        let (within, holding, meeting, _) = by_hand(emitter.band_low_hz, emitter.band_high_hz);
        assert_eq!((place.within, place.holding as usize, place.meeting as usize), (within, holding, meeting));
        assert_eq!((place.within, place.over_an_edge()), (None, true));
    }
    // the same firing with no emitter in its record states nothing
    let Event::Detection(mut bare) = *fired[0] else { unreachable!() };
    bare.detection.evidence.emitter = None;
    assert_eq!((extent(&Event::Detection(bare)), place(&Event::Detection(bare))), (None, None));
    // a window's summary and dropped observations state nothing
    let summary = events.iter().find(|e| matches!(e, Event::Window(_))).unwrap();
    assert_eq!((extent(summary), place(summary)), (None, None));
    let dropped = Event::Dropped(Dropped { boot: 1, from_us: 0, until_us: 9, observations: 2, stamp: stamp() });
    assert_eq!((extent(&dropped), place(&dropped)), (None, None));

    // a broadcast: the one frequency the unit received it on
    let mut p: Path<8> = path();
    let heard = message(&mut p, PROTOCOL_REMOTE_ID, &remote_id_pack()).unwrap();
    let event = Event::Broadcast(heard);
    assert_eq!(extent(&event), Some(Extent { centre_hz: heard.centre_khz as u64 * 1_000, width_hz: 0 }));
    assert_eq!(place(&event).unwrap().within, Some(row(2_400 * MHZ, 2_483_500_000)));

    // a band aggregate and a noise floor: centre and width in kilohertz
    let aggregate = Aggregate {
        boot: 1,
        centre_khz: 869_275,
        width_khz: 50,
        window_us: 400_000,
        mean_cdb: -9_000,
        peak_cdb: -6_000,
        occupancy_pm: 12,
        unit: Unit::CentiDbm,
        gain: 1,
        uncertainty_cdb: 150,
        stamp: stamp(),
    };
    let event = Event::Band(aggregate);
    assert_eq!(extent(&event), Some(Extent { centre_hz: 869_275_000, width_hz: 50_000 }));
    assert_eq!(place(&event).unwrap().within, Some(row(869_250_000, 869_300_000)));
    let floor = Floor { boot: 1, centre_khz: 433_920, width_khz: 1_000, window_us: 400_000, floor_cdb: -10_500, covered_pm: 900, unit: Unit::CentiDbm, gain: 1, uncertainty_cdb: 150, stamp: stamp() };
    let event = Event::Floor(floor);
    assert_eq!(extent(&event), Some(Extent { centre_hz: 433_920_000, width_hz: 1_000_000 }));
    assert_eq!(place(&event).unwrap().within, Some(row(433_050_000, 434_790_000)));

    // a span a unit measured: centre and width in hertz
    let span = steady_detector::Span { window_start_us: 0, centre_hz: 868_650_000, width_hz: 25_000, level_db10: 200, duty_pct: Some(40), clipped: false, windows: 3, starts: 1, period_us: None };
    let event = Event::Span(OnAir { boot: 1, span, window_us: 400_000, level_cdb: -7_000, unit: Unit::CentiDbm, gain: 1, uncertainty_cdb: 150, followed: true, stamp: stamp() });
    assert_eq!(extent(&event), Some(Extent { centre_hz: 868_650_000, width_hz: 25_000 }));
    assert_eq!(place(&event).unwrap().within, Some(row(868_600_000, 868_700_000)));
}
