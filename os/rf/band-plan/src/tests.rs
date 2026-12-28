// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;

const KHZ: u64 = 1_000;
const MHZ: u64 = 1_000_000;

/// No lookup can give more than every band and every stated frequency. A test takes
/// one more than that and no further, so a lookup that never ends fails its test by a
/// wrong answer and does not fill the machine's memory first.
const MOST: usize = BANDS.len() + CENTRES.len() + 1;

/// Each band as a person is shown it: what it is for, and its edges in megahertz.
fn names(found: impl Iterator<Item = &'static Band>) -> Vec<String> {
    found.take(MOST).map(|b| format!("{}, {} to {}", b.name, Mhz(b.low_hz), Mhz(b.high_hz))).collect()
}

#[test]
fn the_table_is_in_order_and_every_band_is_a_band() {
    for b in BANDS {
        assert!(b.low_hz < b.high_hz, "{}", b.name);
        assert!(b.tier == 1 || b.tier == 2, "{}", b.name);
        assert!(!b.name.is_empty() && !b.source.citation().is_empty());
        assert!(b.duty_limit_pm.is_none_or(|pm| (1..=1_000).contains(&pm)), "{}", b.name);
    }
    for pair in BANDS.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        assert!(a.low_hz < b.low_hz || (a.low_hz == b.low_hz && a.width_hz() > b.width_hz()), "{} before {}", a.name, b.name);
    }
    for pair in CENTRES.windows(2) {
        assert!(pair[0].hz < pair[1].hz);
    }
    assert!(CENTRES.iter().all(|c| (c.tier == 1 || c.tier == 2) && !c.name.is_empty() && !c.source.citation().is_empty()));
    // no two rows are the same band
    for (at, b) in BANDS.iter().enumerate() {
        assert!(BANDS[at + 1..].iter().all(|other| (other.low_hz, other.high_hz) != (b.low_hz, b.high_hz)), "{b}");
    }
}

#[test]
fn every_band_of_the_matrix_first_tier_is_there_with_the_edges_that_were_read() {
    let band = |low_khz: u64, high_khz: u64| BANDS.iter().find(|b| (b.low_hz, b.high_hz) == (low_khz * KHZ, high_khz * KHZ)).unwrap_or_else(|| panic!("{low_khz} to {high_khz} kHz"));
    for (low, high, source) in [
        (433_050, 434_790, Source::Erc7003Annex1),
        (863_000, 870_000, Source::Erc7003Annex1),
        (2_400_000, 2_483_500, Source::Erc7003Annex3),
        (5_725_000, 5_875_000, Source::Erc7003Annex1),
    ] {
        let b = band(low, high);
        assert_eq!((b.tier, b.source), (1, source), "{}", b.name);
    }
    for hz in [161_975_000, 162_025_000, 1_090_000_000, 1_575_420_000] {
        assert_eq!(CENTRES.iter().find(|c| c.hz == hz).map(|c| c.tier), Some(1), "{hz}");
    }
    // The alarm slices, each with the share of time the plan allows one device, per mille.
    for (low, high, service, pm) in [
        (868_600, 868_700, Service::Alarm, 10),
        (869_200, 869_250, Service::SocialAlarm, 1),
        (869_250, 869_300, Service::Alarm, 1),
        (869_300, 869_400, Service::Alarm, 10),
        (869_650, 869_700, Service::Alarm, 100),
    ] {
        let b = band(low, high);
        assert_eq!((b.service, b.duty_limit_pm, b.source, b.tier), (service, Some(pm), Source::Erc7003Annex7, 1), "{}", b.name);
    }
    // only the alarm slices state a limit here: the others' depend on power, or were not read
    assert_eq!(BANDS.iter().filter(|b| b.duty_limit_pm.is_some()).count(), 5);
    // the slices of the 863 to 870 MHz plan lie inside it and do not overlap, the light-aircraft one apart
    let plan = band(863_000, 870_000);
    let slices: Vec<&Band> =
        BANDS.iter().filter(|b| b.low_hz >= plan.low_hz && b.high_hz <= plan.high_hz && b.width_hz() < plan.width_hz() && b.service != Service::LightAircraft).collect();
    // eleven slices, edge to edge, fill the plan
    assert_eq!(slices.len(), 11);
    assert_eq!(slices[0].low_hz, plan.low_hz);
    assert_eq!(slices.last().unwrap().high_hz, plan.high_hz);
    for pair in slices.windows(2) {
        assert_eq!(pair[0].high_hz, pair[1].low_hz, "{} then {}", pair[0].name, pair[1].name);
    }
}

#[test]
fn a_span_is_in_every_band_that_holds_all_of_it_the_narrowest_first() {
    // 25 kHz in an alarm slice: the slice, then the plan it is a slice of
    assert_eq!(names(containing(868_650 * KHZ, 25 * KHZ)), ["alarms, 868.6 to 868.7", "short-range devices, 863 to 870"]);
    assert_eq!(names(containing(869_225 * KHZ, 25 * KHZ)), ["social alarms, 869.2 to 869.25", "short-range devices, 863 to 870"]);
    // 125 kHz on 868.3 MHz: three bands hold it, and none of them says what it is
    assert_eq!(
        names(containing(868_300 * KHZ, 125 * KHZ)),
        ["light-aircraft position broadcasts, 868.2 to 868.4", "short-range devices, 868 to 868.6", "short-range devices, 863 to 870"]
    );
    // over the edge between two slices: only the plan holds it
    assert_eq!(names(containing(868_600 * KHZ, 50 * KHZ)), ["short-range devices, 863 to 870"]);
    // a span that fills a band exactly is in it; one hertz wider is not
    assert_eq!(names(containing(869_675 * KHZ, 50 * KHZ)).first().map(String::as_str), Some("alarms, 869.65 to 869.7"));
    assert_eq!(names(containing(869_675 * KHZ, 50 * KHZ + 2)), ["short-range devices, 863 to 870"]);
    // a video downlink 6 MHz wide on 5801 MHz, and one at the top of the band
    assert_eq!(names(containing(5_801 * MHZ, 6 * MHZ)), ["short-range devices, 5725 to 5875"]);
    assert_eq!(names(containing(5_865 * MHZ, 6 * MHZ)), ["vehicle messages, non-safety, 5855 to 5875", "short-range devices, 5725 to 5875"]);
    // 433.92 MHz, as a frequency and as a span
    assert_eq!(names(containing(433_920 * KHZ, 0)), ["short-range devices, 433.05 to 434.79"]);
    assert_eq!(names(containing(433_920 * KHZ, 200 * KHZ)), ["short-range devices, 433.05 to 434.79"]);
    // the two parts of the vehicle-message band meet at 5875 MHz and neither holds a span across it
    assert_eq!(names(containing(5_900 * MHZ, 10 * MHZ)), ["vehicle messages, safety, 5875 to 5935"]);
    assert_eq!(names(containing(5_875 * MHZ, 10 * MHZ)), [""; 0]);
    // a plan of another region is named as that: a control link on 915 MHz, and 926 MHz where a mobile downlink lies too
    assert_eq!(names(containing(915 * MHZ, 500 * KHZ)), ["short-range devices (United States), 902 to 928"]);
    assert_eq!(names(containing(926 * MHZ, MHZ)), ["short-range devices (United States), 902 to 928", "mobile downlink, band 8, 925 to 960"]);
    // where two mobile bands overlap, both hold it, the narrower first
    assert_eq!(names(containing(795 * MHZ, 5 * MHZ)), ["mobile downlink, band 20, 791 to 821", "mobile downlink, band 28, 758 to 803"]);
}

#[test]
fn once_the_bands_are_given_no_more_come() {
    let mut found = containing(868_650 * KHZ, 25 * KHZ);
    assert_eq!(found.by_ref().take(MOST).count(), 2);
    assert!(found.next().is_none() && found.next().is_none());
}

/// However often it is asked, a lookup gives no more bands than the table holds.
#[test]
fn a_lookup_ends_after_at_most_the_whole_table() {
    // one frequency that many bands hold, and the widest span there is
    for (centre, width) in [(868_300 * KHZ, 0), (868_650 * KHZ, 0), (3 * 1_000 * MHZ, 12 * 1_000 * MHZ), (0, u64::MAX)] {
        let mut found = containing(centre, width);
        let given = found.by_ref().take(MOST).count();
        assert!(given <= BANDS.len(), "{centre} {width}: {given}");
        assert!((0..MOST).all(|_| found.next().is_none()));
    }
    assert_eq!(containing(868_300 * KHZ, 0).take(MOST).count(), 3);
}

/// The published table has no two bands of one width over the same span, so the order
/// between such a pair is shown on a table that has.
#[test]
fn two_bands_of_one_width_over_a_span_are_both_given_in_the_tables_order() {
    const fn row(low_khz: u64, high_khz: u64, name: &'static str) -> Band {
        Band { low_hz: low_khz * 1_000, high_hz: high_khz * 1_000, tier: 2, service: Service::ShortRange, name, duty_limit_pm: None, source: Source::Erc7003Annex1 }
    }
    static TABLE: [Band; 5] = [row(100, 400, "wide"), row(100, 300, "first"), row(150, 350, "second"), row(200, 400, "third"), row(240, 260, "narrow")];
    let found: Vec<&str> = containing_in(&TABLE, 250_000, 10_000).take(MOST).map(|b| b.name).collect();
    assert_eq!(found, ["narrow", "first", "second", "third", "wide"]);
    let found: Vec<&str> = containing_in(&TABLE, 320_000, 0).take(MOST).map(|b| b.name).collect();
    assert_eq!(found, ["second", "third", "wide"]);
}

#[test]
fn a_frequency_the_table_does_not_know_is_in_no_band() {
    for (centre, width) in [(100 * MHZ, 200 * KHZ), (1_000 * MHZ, 500 * KHZ), (7_987_200 * KHZ, 500 * MHZ), (0, 0), (u64::MAX, u64::MAX), (u64::MAX, 0), (0, u64::MAX)] {
        assert_eq!(containing(centre, width).take(MOST).count(), 0, "{centre} {width}");
    }
    // wider than the band it is centred in
    assert_eq!(containing(434 * MHZ, 2 * MHZ).take(MOST).count(), 0);
    assert_eq!(meeting(100 * MHZ, 200 * KHZ).count(), 0);
    assert_eq!(covering(100 * MHZ, 200 * KHZ).count(), 0);
}

#[test]
fn a_span_meets_every_band_it_reaches_into() {
    // over the edge between two slices: both, and the plan
    assert_eq!(
        names(meeting(868_600 * KHZ, 50 * KHZ)),
        ["short-range devices, 863 to 870", "short-range devices, 868 to 868.6", "alarms, 868.6 to 868.7"]
    );
    // bands that only touch the span's edge are not met
    assert_eq!(names(meeting(868_650 * KHZ, 100 * KHZ)), ["short-range devices, 863 to 870", "alarms, 868.6 to 868.7"]);
    // one frequency on an edge lies in both bands that end there
    assert_eq!(names(meeting(868_600 * KHZ, 0)), ["short-range devices, 863 to 870", "short-range devices, 868 to 868.6", "alarms, 868.6 to 868.7"]);
    // a receiver 20 MHz wide on 868 MHz reaches past the plan on both sides
    // (the plan, its eleven slices and the light-aircraft band)
    let met = names(meeting(868 * MHZ, 20 * MHZ));
    assert_eq!(met.len(), 13);
    assert!(containing(868 * MHZ, 20 * MHZ).next().is_none());
    // everything a span is in, it meets
    for (centre, width) in [(868_650 * KHZ, 25 * KHZ), (5_865 * MHZ, 6 * MHZ), (795 * MHZ, 5 * MHZ)] {
        let met = names(meeting(centre, width));
        assert!(names(containing(centre, width)).iter().all(|b| met.contains(b)));
    }
}

#[test]
fn a_span_cut_at_zero_reaches_no_higher() {
    // 200 MHz, 1 GHz wide: it ends at 700 MHz, below the mobile downlinks
    assert_eq!(names(meeting(200_000_000, 1_000_000_000)), names(BANDS.iter().filter(|b| b.low_hz < 700_000_000)));
    assert!(covering(200_000_000, 1_000_000_000).all(|c| c.hz <= 700_000_000));
    // 100 MHz, 220 MHz wide, ends at 210 MHz and holds the three ship frequencies and one more
    assert_eq!(covering(100_000_000, 220_000_000).count(), 4);
}

#[test]
fn a_span_covers_the_stated_frequencies_inside_it() {
    let covered = |centre: u64, width: u64| covering(centre, width).map(|c| c.hz).collect::<Vec<_>>();
    // a receiver 2 MHz wide on the first navigation frequency; 20 MHz wide takes in the next one down
    assert_eq!(covered(1_575_420_000, 2 * MHZ), [1_575_420_000]);
    assert_eq!(covered(1_570 * MHZ, 20 * MHZ), [1_561_098_000, 1_575_420_000]);
    // 100 kHz between the two ship channels covers both; 25 kHz on one covers that one
    assert_eq!(covered(162 * MHZ, 100 * KHZ), [161_975_000, 162_025_000]);
    assert_eq!(covered(161_975_000, 25 * KHZ), [161_975_000]);
    // the edges count, and one hertz short does not
    assert_eq!(covered(1_090 * MHZ + MHZ, 2 * MHZ), [1_090_000_000]);
    assert_eq!(covered(1_090 * MHZ + MHZ + 1, 2 * MHZ), [0u64; 0]);
    assert_eq!(covered(1_090 * MHZ, 0), [1_090_000_000]);
    // the three default channels of the long-range network lie in one slice of the plan
    let channels = covered(868_300 * KHZ, 600 * KHZ);
    assert_eq!(channels, [868_100_000, 868_300_000, 868_500_000]);
    for hz in channels {
        assert_eq!(containing(hz, 125 * KHZ).take(MOST).last().map(|b| (b.low_hz, b.high_hz)), Some((863 * MHZ, 870 * MHZ)));
    }
    let purposes: Vec<Purpose> = covering(1_200 * MHZ, 60 * MHZ).map(|c| c.purpose).collect();
    assert_eq!(purposes, [Purpose::Navigation; 3]);
}

#[test]
fn every_source_names_its_document_and_says_when_it_is_a_stand_in() {
    use Source::*;
    let all = [Erc7003Annex1, Erc7003Annex3, Erc7003Annex5, Erc7003Annex7, EuDecisionsMirror, EtsiEn3001752, Ts38104, Cfr47Part80, Cfr14Part91, Navipedia, LightAircraftFaqs, LoraRp002, EuDecision20201426, Cfr47Part15];
    for (at, s) in all.iter().enumerate() {
        assert!(all[at + 1..].iter().all(|other| other.citation() != s.citation()));
    }
    // each source is used, so none is cited for nothing
    for s in all {
        assert!(BANDS.iter().any(|b| b.source == s) || CENTRES.iter().any(|c| c.source == s), "{}", s.citation());
    }
    assert!(Cfr47Part80.citation().contains("not opened") && Navipedia.citation().contains("not opened"));
    assert!(EuDecisionsMirror.citation().contains("no second source"));
}

#[test]
fn a_frequency_prints_in_megahertz_with_the_decimals_it_needs() {
    for (hz, text) in [(868_600_000, "868.6"), (1_575_420_000, "1575.42"), (1_561_098_000, "1561.098"), (2_483_500_000, "2483.5"), (5_725_000_000, "5725"), (0, "0"), (1, "0.000001"), (161_975_000, "161.975"), (869_250_000, "869.25")] {
        assert_eq!(Mhz(hz).to_string(), text);
    }
    let alarm = BANDS.iter().find(|b| b.service == Service::SocialAlarm).unwrap();
    assert_eq!(alarm.to_string(), "| 869.2 to 869.25 MHz | social alarms | 1 | 0.1 % | CEPT ERC Recommendation 70-03, Annex 7 |");
    let wide = BANDS.iter().find(|b| b.low_hz == 2_400_000_000).unwrap();
    assert_eq!(wide.to_string(), "| 2400 to 2483.5 MHz | wideband data | 1 | — | CEPT ERC Recommendation 70-03, Annex 3 |");
    let limits: Vec<String> = BANDS.iter().filter(|b| b.duty_limit_pm.is_some()).map(|b| b.to_string().split(" | ").nth(3).unwrap().to_string()).collect();
    assert_eq!(limits, ["1 %", "0.1 %", "0.1 %", "1 %", "10 %"]);
    assert_eq!(CENTRES[2].to_string(), "| 161.975 MHz | ship position broadcasts, channel 1 | 1 | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |");
}

/// The reference page is written from this table. Every row of the table is on the
/// page, word for word, and the page has no row of these two tables that the table
/// does not have.
#[test]
fn the_reference_page_holds_exactly_the_rows_of_the_table() {
    let page = include_str!("../../../../docs/hardware/RF_FREQUENCY_COVERAGE.md");
    let section = |from: &str, to: &str| {
        let start = page.find(from).unwrap_or_else(|| panic!("no section {from}"));
        let end = page[start..].find(to).unwrap_or_else(|| panic!("no section {to}")) + start;
        &page[start..end]
    };
    let rows = |text: &str| text.lines().filter(|l| l.starts_with("| ") && l.contains(" MHz | ")).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(rows(section("## 2. Bands", "## 3. Stated frequencies")), BANDS.iter().map(|b| b.to_string()).collect::<Vec<_>>());
    assert_eq!(rows(section("## 3. Stated frequencies", "## 4. ")), CENTRES.iter().map(|c| c.to_string()).collect::<Vec<_>>());
}
