// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The layout and the reader, one record at a time. The table is exercised against a
//! simulated unit in `tests/simulated_unit.rs`.

use super::*;

const KEY: u32 = 0x5E_0001;

fn header(seq: u64) -> Header {
    Header {
        minor: 0,
        key_ref: KEY,
        boot: 7,
        seq,
        time: UnitTime { mono_us: seq.wrapping_mul(1_000), wall_us: Some(1_700_000_000_000_000), uncertainty_us: Some(2_000), source: TimeSource::Sntp },
    }
}

fn aggregate() -> Observation<'static> {
    Observation {
        gain: 2,
        uncertainty_cdb: 150,
        centre_khz: 2_441_750,
        width_khz: 83_500,
        window_us: 1_000_000,
        value_cdb: -9_150,
        unit: Unit::CentiDbm,
        detail: Detail::Aggregate { peak_cdb: -6_200, occupancy_pm: 37 },
    }
}

fn bodies() -> [Body<'static>; 7] {
    [
        Body::Boot(BootReport { firmware_version: 0x0001_0203, version_counter: 9, measurement: [0xA5; 32], reason: Reason::Watchdog }),
        Body::Heartbeat(Heartbeat { dropped: 12, buffered: 3 }),
        Body::Health(Health {
            conditions: OpSet::of(Op::Temperature).with(Op::ConfigurationDiffers),
            temperature_dc: -125,
            band_plan: 4,
            gain_mode: 1,
        }),
        Body::Observation(aggregate()),
        Body::Observation(Observation { detail: Detail::Burst { offset_us: 400, duration_us: 2_500 }, ..aggregate() }),
        Body::Observation(Observation { detail: Detail::Message { protocol: 1, bytes: &[0x02; 25] }, ..aggregate() }),
        Body::Update(UpdateStatus { state: UpdateState::Trial, slot: 1, version_counter: 10 }),
    ]
}

fn bytes_of(record: &Record<'_>) -> Vec<u8> {
    let mut buf = [0u8; MAX_RECORD];
    let n = encode(record, &mut buf).expect("the record fits the layout");
    buf[..n].to_vec()
}

#[test]
fn every_kind_of_record_reads_back_as_it_was_written() {
    for (i, body) in bodies().into_iter().enumerate() {
        let record = Record { header: header(i as u64), body };
        let bytes = bytes_of(&record);
        assert_eq!(decode(&bytes), Ok(record), "kind {i}");
    }
}

/// Every value a listed field can take is written as its own byte and read back as itself.
#[test]
fn every_listed_value_reads_back_as_itself_under_its_own_number() {
    let there_and_back = |header: Header, body: Body<'static>, at: usize, number: u8| {
        let record = Record { header, body };
        let bytes = bytes_of(&record);
        assert_eq!((bytes[at], decode(&bytes)), (number, Ok(record)));
    };
    for (n, reason) in [Reason::PowerOn, Reason::Watchdog, Reason::Commanded, Reason::Update, Reason::Fault].into_iter().enumerate() {
        let body = Body::Boot(BootReport { firmware_version: 1, version_counter: 2, measurement: [3; MEASUREMENT_LEN], reason });
        there_and_back(header(1), body, HEADER_LEN + 40, n as u8);
    }
    use UpdateState::*;
    for (n, state) in [Offered, Verifying, Trial, Kept, RefusedSignature, RefusedVersion, ReturnedToPrevious].into_iter().enumerate() {
        for slot in 0..2 {
            there_and_back(header(1), Body::Update(UpdateStatus { state, slot, version_counter: 5 }), HEADER_LEN, n as u8 + 1);
        }
    }
    let beat = Body::Heartbeat(Heartbeat { dropped: 1, buffered: 2 });
    for (n, source) in [TimeSource::Rtc, TimeSource::Sntp, TimeSource::Ptp, TimeSource::Gnss, TimeSource::Owner, TimeSource::Node].into_iter().enumerate() {
        let time = UnitTime { source, ..header(1).time };
        there_and_back(Header { time, ..header(1) }, beat, 40, n as u8 + 1);
    }
    for (n, unit) in [Unit::CentiDbm, Unit::CentiDbfs].into_iter().enumerate() {
        there_and_back(header(1), Body::Observation(Observation { unit, ..aggregate() }), HEADER_LEN + 18, n as u8 + 1);
    }
    for (bit, op) in HEALTH_CONDITIONS.into_iter().enumerate() {
        let body = Body::Health(Health { conditions: OpSet::of(op), temperature_dc: 1, band_plan: 2, gain_mode: 3 });
        there_and_back(header(1), body, HEADER_LEN, 1 << bit);
    }
}

#[test]
fn a_header_with_no_body_is_whole_and_of_the_wrong_length() {
    let mut bytes = bytes_of(&Record { header: header(1), body: Body::Heartbeat(Heartbeat { dropped: 0, buffered: 0 }) });
    bytes.truncate(HEADER_LEN);
    assert_eq!(decode(&bytes), Err(Refusal::Malformed(Field::Length)), "it states eight bytes and has none");
    bytes[42..44].copy_from_slice(&[0, 0]);
    assert_eq!(decode(&bytes), Err(Refusal::Malformed(Field::Length)), "a heartbeat of no bytes");
    assert_eq!(decode(&bytes[..HEADER_LEN - 1]), Err(Refusal::Truncated));
}

#[test]
fn the_layout_is_the_documented_one() {
    let record = Record { header: header(0x0102_0304_0506_0708), body: Body::Heartbeat(Heartbeat { dropped: 0xAABB_CCDD, buffered: 0x1122 }) };
    let b = bytes_of(&record);
    assert_eq!(b.len(), 52);
    assert_eq!(&b[0..4], &[0, 0, 2, 0], "major, minor, type, reserved");
    assert_eq!(&b[4..8], &KEY.to_le_bytes());
    assert_eq!(&b[8..12], &7u32.to_le_bytes());
    assert_eq!(&b[12..20], &[8, 7, 6, 5, 4, 3, 2, 1], "little-endian sequence number");
    assert_eq!(&b[28..36], &1_700_000_000_000_000u64.to_le_bytes());
    assert_eq!(&b[36..40], &2_000u32.to_le_bytes());
    assert_eq!(&b[40..44], &[2, 0, 8, 0], "source, reserved, body length");
    assert_eq!(&b[44..52], &[0xDD, 0xCC, 0xBB, 0xAA, 0x22, 0x11, 0, 0]);
}

#[test]
fn a_record_cut_short_or_grown_at_any_byte_is_refused() {
    for body in bodies() {
        let bytes = bytes_of(&Record { header: header(1), body });
        for cut in 0..bytes.len() {
            let got = decode(&bytes[..cut]).expect_err("a cut record");
            assert_eq!(got.class(), Class::Malformed, "cut at {cut}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode(&longer), Err(Refusal::Malformed(Field::Length)));
    }
}

/// The test above leaves the stated length wrong, so the header refuses it first. Here
/// the length is stated truly and the body itself is too short.
#[test]
fn a_body_of_the_wrong_length_that_says_so_truly_is_refused_by_its_kind() {
    for body in bodies() {
        let whole = bytes_of(&Record { header: header(1), body });
        let message = matches!(body, Body::Observation(Observation { detail: Detail::Message { .. }, .. }));
        for len in 0..whole.len() - HEADER_LEN {
            let mut bytes = whole[..HEADER_LEN + len].to_vec();
            bytes[42..44].copy_from_slice(&(len as u16).to_le_bytes());
            if message && len >= OBS_LEN + 2 {
                assert!(decode(&bytes).is_ok(), "a message may be of any length from one byte: {len}");
            } else {
                assert_eq!(decode(&bytes), Err(Refusal::Malformed(Field::Length)), "{body:?} of {len}");
            }
        }
    }
}

#[test]
fn the_last_value_inside_each_limit_is_read() {
    for detail in [
        Detail::Aggregate { peak_cdb: 0, occupancy_pm: 1_000 },
        Detail::Burst { offset_us: 999_999, duration_us: 1 },
        Detail::Message { protocol: 2, bytes: &[7] },
        Detail::Floor { covered_pm: 1_000 },
        Detail::Floor { covered_pm: 1 },
    ] {
        let record = Record { header: header(1), body: Body::Observation(Observation { detail, ..aggregate() }) };
        assert_eq!(decode(&bytes_of(&record)), Ok(record));
    }
    // twenty bytes are enough to be told what kind of observation this is not
    let mut bytes = bytes_of(&Record { header: header(1), body: Body::Observation(aggregate()) });
    bytes.truncate(HEADER_LEN + OBS_LEN);
    bytes[42] = OBS_LEN as u8;
    bytes[HEADER_LEN] = 9;
    assert_eq!(decode(&bytes), Err(Refusal::Malformed(Field::Observation)));
}

#[test]
fn a_major_version_not_known_is_refused_and_a_later_minor_is_read() {
    let record = Record { header: header(1), body: Body::Heartbeat(Heartbeat { dropped: 1, buffered: 2 }) };
    let mut bytes = bytes_of(&record);
    bytes[0] = 1;
    assert_eq!(decode(&bytes), Err(Refusal::UnknownVersion { major: 1 }));

    // A later minor: reserved bytes may be in use, and a fixed body may be longer.
    let mut later = bytes_of(&record);
    later[1] = 3;
    later[3] = 0x80;
    later.extend_from_slice(&[9, 9, 9, 9]);
    later[42..44].copy_from_slice(&12u16.to_le_bytes());
    let got = decode(&later).expect("a later minor is read");
    assert_eq!(got.header.minor, 3);
    assert_eq!(got.body, record.body);

    // The same bytes under the minor this code knows in full are refused.
    later[1] = 0;
    assert_eq!(decode(&later), Err(Refusal::Malformed(Field::Reserved)));
}

#[test]
fn each_bad_field_is_named() {
    let at = |body: Body<'static>, offset: usize, value: u8| {
        let mut bytes = bytes_of(&Record { header: header(1), body });
        bytes[offset] = value;
        decode(&bytes).map(|_| ())
    };
    let [boot, beat, health, agg, burst, msg, update] = bodies();
    assert_eq!(at(beat, 2, 0), Err(Refusal::UnknownType { kind: 0 }));
    assert_eq!(at(beat, 2, 6), Err(Refusal::UnknownType { kind: 6 }));
    assert_eq!(at(beat, 3, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(at(beat, 40, 7), Err(Refusal::Malformed(Field::Time)), "a source not in the list");
    assert_eq!(at(beat, 40, 0), Err(Refusal::Malformed(Field::Time)), "no source, yet a time and a bound");
    assert_eq!(at(beat, 41, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(at(beat, 42, 9), Err(Refusal::Malformed(Field::Length)));
    assert_eq!(at(beat, 44 + 7, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(at(boot, 44 + 40, 5), Err(Refusal::Malformed(Field::Boot)), "a restart reason not in the list");
    assert_eq!(at(boot, 44 + 43, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(at(health, 44, 0x80), Err(Refusal::Malformed(Field::Health)), "a condition bit outside the list");
    assert_eq!(at(agg, 44, 7), Err(Refusal::Malformed(Field::Observation)), "an observation kind not in the list");
    assert_eq!(at(agg, 44, 0), Err(Refusal::Malformed(Field::Observation)));
    assert_eq!(at(agg, 44 + 18, 3), Err(Refusal::Malformed(Field::Observation)), "a unit not in the list");
    assert_eq!(at(agg, 44 + 19, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(at(agg, 44 + 23, 4), Err(Refusal::Malformed(Field::Observation)), "occupancy above 1,000 per mille");
    assert_eq!(at(burst, 44 + 27, 1), Err(Refusal::Malformed(Field::Observation)), "a burst that ends outside its window");
    assert_eq!(at(msg, 44 + 20, 3), Err(Refusal::Malformed(Field::Observation)), "a protocol not in the list");
    assert_eq!(at(msg, 44 + 20, 0), Err(Refusal::Malformed(Field::Observation)));
    assert!(at(msg, 44 + 20, PROTOCOL_DJI_DRONEID).is_ok(), "the second protocol in the list");
    assert_eq!(at(update, 44, 8), Err(Refusal::Malformed(Field::Update)));
    assert_eq!(at(update, 44 + 1, 2), Err(Refusal::Malformed(Field::Update)));
}

#[test]
fn zero_frequency_width_or_window_is_refused() {
    for offset in [4usize, 8, 12] {
        let mut bytes = bytes_of(&Record { header: header(1), body: Body::Observation(aggregate()) });
        bytes[44 + offset..44 + offset + 4].copy_from_slice(&[0; 4]);
        assert_eq!(decode(&bytes), Err(Refusal::Malformed(Field::Observation)), "offset {offset}");
    }
}

#[test]
fn a_clock_never_set_states_no_time_and_no_bound() {
    let mut h = header(1);
    h.time = UnitTime { mono_us: 5, wall_us: None, uncertainty_us: None, source: TimeSource::None };
    let record = Record { header: h, body: Body::Heartbeat(Heartbeat { dropped: 0, buffered: 0 }) };
    let bytes = bytes_of(&record);
    assert_eq!(&bytes[28..36], &[0; 8]);
    assert_eq!(&bytes[36..40], &[0xFF; 4]);
    assert_eq!(decode(&bytes), Ok(record));

    // Either one without a source is refused, not only the two together.
    for at in [28, 36] {
        let mut stated = bytes.clone();
        stated[at] = 1;
        assert_eq!(decode(&stated), Err(Refusal::Malformed(Field::Time)), "byte {at}");
    }

    // A source with a time and no bound is a clock set from something not trusted.
    h.time = UnitTime { mono_us: 5, wall_us: Some(9), uncertainty_us: None, source: TimeSource::Rtc };
    let record = Record { header: h, body: record.body };
    assert_eq!(decode(&bytes_of(&record)), Ok(record));
}

#[test]
fn what_the_layout_cannot_hold_is_not_written() {
    let mut buf = [0u8; MAX_RECORD];
    let mut refuse = |body: Body<'_>| assert_eq!(encode(&Record { header: header(1), body }, &mut buf), None);
    refuse(Body::Observation(Observation { detail: Detail::Message { protocol: 1, bytes: &[] }, ..aggregate() }));
    refuse(Body::Observation(Observation { detail: Detail::Message { protocol: 1, bytes: &[0; MAX_MESSAGE + 1] }, ..aggregate() }));
    refuse(Body::Observation(Observation { detail: Detail::Message { protocol: 9, bytes: &[1] }, ..aggregate() }));
    refuse(Body::Observation(Observation { detail: Detail::Aggregate { peak_cdb: 0, occupancy_pm: 1001 }, ..aggregate() }));
    refuse(Body::Observation(Observation { detail: Detail::Burst { offset_us: 999_999, duration_us: 2 }, ..aggregate() }));
    refuse(Body::Observation(Observation { width_khz: 0, ..aggregate() }));
    refuse(Body::Health(Health { conditions: OpSet::of(Op::Silent), temperature_dc: 0, band_plan: 0, gain_mode: 0 }));
    refuse(Body::Update(UpdateStatus { state: UpdateState::Kept, slot: 2, version_counter: 0 }));

    // A time with no source is not a time the layout can state.
    let mut h = header(1);
    h.time.source = TimeSource::None;
    assert_eq!(encode(&Record { header: h, body: Body::Heartbeat(Heartbeat { dropped: 0, buffered: 0 }) }, &mut buf), None);

    // And a buffer that is too short is not written past.
    let record = Record { header: header(1), body: Body::Heartbeat(Heartbeat { dropped: 0, buffered: 0 }) };
    for short in 0..52 {
        assert_eq!(encode(&record, &mut buf[..short]), None, "{short} bytes");
    }
    assert_eq!(encode(&record, &mut buf[..52]), Some(52));
}

#[test]
fn the_longest_record_fits_the_ceiling_and_one_byte_more_is_not_read() {
    let longest = Record {
        header: header(1),
        body: Body::Observation(Observation { detail: Detail::Message { protocol: 1, bytes: &[7; MAX_MESSAGE] }, ..aggregate() }),
    };
    let bytes = bytes_of(&longest);
    assert_eq!(bytes.len(), HEADER_LEN + 20 + 1 + MAX_MESSAGE);
    assert!(bytes.len() <= MAX_RECORD);
    assert_eq!(decode(&[0u8; MAX_RECORD + 1]), Err(Refusal::TooLarge { len: MAX_RECORD + 1 }));
}

#[test]
fn only_a_broadcast_message_is_identifying_and_the_unit_does_not_say_so() {
    let [_, _, _, agg, burst, msg, _] = bodies();
    for (body, identifying) in [(agg, false), (burst, false), (msg, true)] {
        let Body::Observation(o) = body else { unreachable!() };
        assert_eq!(o.identifying(), identifying);
    }
}

#[test]
fn every_condition_has_its_number_and_the_schemas_wording() {
    for (i, op) in Op::ALL.iter().enumerate() {
        assert_eq!(op.id() as usize, i + 1);
        assert!(!op.name().is_empty());
        assert_eq!(OpSet::of(*op).len(), 1);
    }
    // The wording of the one condition about the radio environment is fixed, and this
    // crate has no words for a cause or an actor.
    assert_eq!(Op::ReceptionDegraded.name(), "reception degraded");
    for op in Op::ALL {
        for word in ["jam", "interfer", "attack", "hostile", "threat"] {
            assert!(!op.name().contains(word), "{}", op.name());
        }
    }
    assert_eq!(Op::ALL.iter().filter(|op| op.is_event()).count(), 3);
}

#[test]
fn a_set_of_conditions_knows_when_it_is_empty_and_joins_what_two_sets_share() {
    assert!(OpSet::EMPTY.is_empty() && !OpSet::of(Op::Silent).is_empty());
    let (a, b) = (OpSet::of(Op::Silent).with(Op::Tamper), OpSet::of(Op::Tamper).with(Op::Restarted));
    assert_eq!(a.union(b), a.with(Op::Restarted));
    assert_eq!(a.union(a), a);
}

#[test]
fn a_happening_that_happens_twice_before_it_is_read_is_still_shown() {
    let limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 };
    let mut table = Ingest::<1>::new(limits).unwrap();
    assert!(table.enroll(0, KEY, None, 0));
    for (seq, dropped) in [(1, 4), (2, 9)] {
        let bytes = bytes_of(&Record { header: header(seq), body: Body::Heartbeat(Heartbeat { dropped, buffered: 0 }) });
        assert!(table.on_record(0, &bytes, seq * 1_000).is_accepted());
    }
    assert_eq!(table.stats(0).unit_dropped, 9);
    assert_eq!(table.take_events(0), OpSet::of(Op::RecordsDropped));
    assert!(table.take_events(0).is_empty());
}

#[test]
fn a_refusal_shows_the_condition_the_schema_gives_it_or_none() {
    assert_eq!(Refusal::TooLarge { len: 600 }.condition(), Some(Op::RecordsDropped));
    assert_eq!(Refusal::OverRate.condition(), Some(Op::RecordsDropped));
    assert_eq!(Refusal::WrongSensor { named: 1 }.condition(), Some(Op::TelemetryRefused));
    assert_eq!(Refusal::OldBoot { boot: 1 }.condition(), Some(Op::TelemetryRefused));
    assert_eq!(Refusal::Duplicate.condition(), Some(Op::TelemetryRefused));
    assert_eq!(Refusal::TooOld.condition(), Some(Op::TelemetryRefused));
    // The closed list has no condition for a record that cannot be read.
    assert_eq!(Refusal::Truncated.condition(), None);
    assert_eq!(Refusal::UnknownVersion { major: 2 }.condition(), None);
    assert_eq!(Refusal::Malformed(Field::Time).condition(), None);
    assert_eq!(Refusal::NotEnrolled.condition(), None);
}

#[test]
fn limits_that_cannot_work_are_refused() {
    let good = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 };
    assert!(Ingest::<2>::new(good).is_ok());
    assert_eq!(Ingest::<2>::new(Limits { max_record: 51, ..good }).err(), Some(LimitError::RecordSize));
    assert_eq!(Ingest::<2>::new(Limits { max_record: 513, ..good }).err(), Some(LimitError::RecordSize));
    assert_eq!(Ingest::<2>::new(Limits { rate_per_s: 0, ..good }).err(), Some(LimitError::Rate));
    assert_eq!(Ingest::<2>::new(Limits { burst: 0, ..good }).err(), Some(LimitError::Burst));
    assert_eq!(Ingest::<2>::new(Limits { heartbeat_limit_us: 0, ..good }).err(), Some(LimitError::Heartbeat));
}

// ---- a list of bursts in one record

fn listed(n: u32) -> ListedBurst {
    ListedBurst { offset_us: n * 4_000, duration_us: 1_000, centre_khz: 868_250 + (n % 12) * 500, width_khz: 200, value_cdb: -6_000 - n as i16 }
}

/// The common fields of a list: the band watched, the stretch the list is over, and the
/// strongest burst's power.
fn list_of<'a>(list: BurstList<'a>, window_us: u32) -> Body<'a> {
    Body::Observation(Observation { centre_khz: 871_000, width_khz: 6_400, window_us, detail: Detail::Bursts(list), ..aggregate() })
}

#[test]
fn a_list_of_bursts_reads_back_burst_for_burst() {
    let bursts: Vec<ListedBurst> = (0..15).map(listed).collect();
    let mut packed = [0u8; MAX_LISTED_BURSTS * LISTED_BURST_LEN];
    let list = BurstList::pack(&bursts, &mut packed).unwrap();
    assert_eq!((list.len(), list.is_empty()), (15, false));
    let record = Record { header: header(3), body: list_of(list, 57_000) };
    let bytes = bytes_of(&record);
    assert_eq!(bytes.len(), HEADER_LEN + 20 + 15 * LISTED_BURST_LEN, "304 bytes for fifteen bursts");
    let back = decode(&bytes).unwrap();
    assert_eq!(back, record);
    let Body::Observation(Observation { detail: Detail::Bursts(read), .. }) = back.body else { panic!("not a list") };
    assert_eq!(read.iter().collect::<Vec<_>>(), bursts);
    // the layout of one burst, after the 20 common bytes
    let third = &bytes[HEADER_LEN + 20 + 2 * LISTED_BURST_LEN..][..LISTED_BURST_LEN];
    assert_eq!(third[0..4], 8_000u32.to_le_bytes());
    assert_eq!(third[4..8], 1_000u32.to_le_bytes());
    assert_eq!(third[8..12], 869_250u32.to_le_bytes());
    assert_eq!(third[12..14], 200u16.to_le_bytes());
    assert_eq!(third[14..16], (-6_002i16).to_le_bytes());
    // it says nothing about who sent a burst
    assert!(matches!(back.body, Body::Observation(o) if !o.identifying()));

    // the longest record holds 28 bursts, and a list of one is a list
    assert_eq!(MAX_LISTED_BURSTS, 28);
    let most: Vec<ListedBurst> = (0..28).map(listed).collect();
    let mut room = [0u8; MAX_LISTED_BURSTS * LISTED_BURST_LEN];
    let full = Record { header: header(4), body: list_of(BurstList::pack(&most, &mut room).unwrap(), 200_000) };
    assert_eq!(bytes_of(&full).len(), MAX_RECORD);
    assert_eq!(decode(&bytes_of(&full)), Ok(full));
    let mut one = [0u8; LISTED_BURST_LEN];
    let single = Record { header: header(5), body: list_of(BurstList::pack(&most[..1], &mut one).unwrap(), 1_000) };
    assert_eq!(decode(&bytes_of(&single)), Ok(single));
}

#[test]
fn a_record_of_the_size_limit_is_taken_and_a_slot_says_whether_a_sensor_has_it() {
    let bytes = bytes_of(&Record { header: header(1), body: Body::Heartbeat(Heartbeat { dropped: 0, buffered: 0 }) });
    let limits = Limits { max_record: bytes.len() as u16, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 };
    let mut table = Ingest::<2>::new(limits).unwrap();
    assert!(!table.enrolled(0));
    assert!(table.enroll(0, KEY, None, 0));
    assert!(table.enrolled(0) && !table.enrolled(1) && !table.enrolled(2));
    assert!(table.on_record(0, &bytes, 1).is_accepted());
    assert!(!table.on_record(0, &bytes, 2).is_accepted(), "the same record again");
    table.withdraw(0);
    assert!(!table.enrolled(0));
}

#[test]
fn a_list_of_one_burst_is_not_empty() {
    let mut buf = [0u8; LISTED_BURST_LEN];
    assert_eq!(BurstList::pack(&[], &mut buf), None, "none is not written as a list");
    assert!(BurstList(&[]).is_empty());
    assert!(!BurstList(&buf).is_empty());
}

#[test]
fn a_list_that_is_not_one_is_refused_and_not_written() {
    let mut room = [0u8; (MAX_LISTED_BURSTS + 1) * LISTED_BURST_LEN];
    // no burst, one too many, and a buffer with no room
    assert!(BurstList::pack(&[], &mut room).is_none());
    let many: Vec<ListedBurst> = (0..29).map(listed).collect();
    assert!(BurstList::pack(&many, &mut room).is_none());
    assert!(BurstList::pack(&many[..3], &mut room[..47]).is_none());

    // what the reader would refuse is not written
    let mut buf = [0u8; MAX_RECORD];
    let mut refuse = |bursts: &[ListedBurst], window_us: u32| {
        let mut packed = [0u8; MAX_LISTED_BURSTS * LISTED_BURST_LEN];
        let list = BurstList::pack(bursts, &mut packed).unwrap();
        assert_eq!(encode(&Record { header: header(1), body: list_of(list, window_us) }, &mut buf), None, "{bursts:?}");
    };
    refuse(&[listed(0), ListedBurst { duration_us: 0, ..listed(1) }], 60_000);
    refuse(&[listed(0), ListedBurst { centre_khz: 0, ..listed(1) }], 60_000);
    refuse(&[listed(0), ListedBurst { width_khz: 0, ..listed(1) }], 60_000);
    refuse(&[listed(0), listed(1)], 4_999);
    refuse(&[listed(1), listed(0)], 60_000);
    refuse(&[ListedBurst { offset_us: u32::MAX, duration_us: 2, ..listed(0) }], u32::MAX);

    // and the reader names what is wrong with bytes that state such a list
    let bursts = [listed(0), listed(1), listed(2)];
    let mut packed = [0u8; 3 * LISTED_BURST_LEN];
    let good = bytes_of(&Record { header: header(1), body: list_of(BurstList::pack(&bursts, &mut packed).unwrap(), 60_000) });
    let entries = HEADER_LEN + 20;
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.clone();
        change(&mut bytes);
        let body = (bytes.len() - HEADER_LEN) as u16;
        bytes[42..44].copy_from_slice(&body.to_le_bytes());
        decode(&bytes).map(|_| ())
    };
    assert_eq!(with(&|_| {}), Ok(()));
    assert_eq!(with(&|b| b.truncate(entries)), Err(Refusal::Malformed(Field::Length)), "no burst");
    assert_eq!(with(&|b| b.truncate(entries + 40)), Err(Refusal::Malformed(Field::Length)), "two bursts and a half");
    assert_eq!(with(&|b| b.push(0)), Err(Refusal::Malformed(Field::Length)));
    assert_eq!(with(&|b| b[entries + 16 + 4..entries + 16 + 8].fill(0)), Err(Refusal::Malformed(Field::Observation)), "a burst of no length");
    assert_eq!(with(&|b| b[entries + 32 + 8..entries + 32 + 12].fill(0)), Err(Refusal::Malformed(Field::Observation)), "no frequency");
    assert_eq!(with(&|b| b[entries + 12..entries + 14].fill(0)), Err(Refusal::Malformed(Field::Observation)), "no width");
    assert_eq!(with(&|b| b[entries + 32..entries + 36].copy_from_slice(&59_001u32.to_le_bytes())), Err(Refusal::Malformed(Field::Observation)), "ends outside the window");
    assert_eq!(with(&|b| b[entries + 16..entries + 20].copy_from_slice(&9_000u32.to_le_bytes())), Err(Refusal::Malformed(Field::Observation)), "began after the next");
    // two bursts that began together are in order
    assert_eq!(with(&|b| b[entries + 16..entries + 20].fill(0)), Ok(()));
}

// ---- a band's noise floor

fn floor(covered_pm: u16) -> Body<'static> {
    Body::Observation(Observation { value_cdb: -10_400, detail: Detail::Floor { covered_pm }, ..aggregate() })
}

#[test]
fn a_noise_floor_reads_back_and_says_how_much_of_the_window_it_is_from() {
    let record = Record { header: header(9), body: floor(250) };
    let bytes = bytes_of(&record);
    assert_eq!(bytes.len(), HEADER_LEN + 20 + 4);
    assert_eq!(bytes[HEADER_LEN], 5, "the kind");
    assert_eq!(bytes[HEADER_LEN + 16..HEADER_LEN + 18], (-10_400i16).to_le_bytes(), "the floor is the observation's value");
    assert_eq!(bytes[HEADER_LEN + 20..], [250, 0, 0, 0]);
    assert_eq!(decode(&bytes), Ok(record));
    // it says nothing about who is on air
    assert!(matches!(record.body, Body::Observation(o) if !o.identifying()));

    // the whole window, and a thousandth of it
    for covered_pm in [1, 1_000] {
        let record = Record { header: header(9), body: floor(covered_pm) };
        assert_eq!(decode(&bytes_of(&record)), Ok(record));
    }
    // a floor from none of the window is no floor, and no window has more than all of it
    let mut buf = [0u8; MAX_RECORD];
    for covered_pm in [0, 1_001, u16::MAX] {
        assert_eq!(encode(&Record { header: header(9), body: floor(covered_pm) }, &mut buf), None, "{covered_pm}");
    }
    let with = |at: usize, value: u8, len: usize| {
        let mut b = bytes.clone();
        b[at] = value;
        b.resize(len, 0);
        b[42..44].copy_from_slice(&((len - HEADER_LEN) as u16).to_le_bytes());
        decode(&b).map(|_| ())
    };
    let detail = HEADER_LEN + 20;
    assert_eq!(with(detail, 250, detail + 4), Ok(()));
    assert_eq!(with(detail, 0, detail + 4), Err(Refusal::Malformed(Field::Observation)));
    assert_eq!(with(detail + 1, 4, detail + 4), Err(Refusal::Malformed(Field::Observation)), "1,274 per mille");
    assert_eq!(with(detail + 2, 1, detail + 4), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(detail + 3, 1, detail + 4), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(detail, 250, detail + 3), Err(Refusal::Malformed(Field::Length)));
    assert_eq!(with(detail, 250, detail + 5), Err(Refusal::Malformed(Field::Length)));
}

// ---- a span that stays on air

fn span(on_air_pm: Option<u16>, clipped: bool, starts: u16, period_us: Option<u32>) -> Body<'static> {
    Body::Observation(Observation {
        centre_khz: 5_801_000,
        width_khz: 6_000,
        window_us: 400_000,
        value_cdb: -6_150,
        detail: Detail::Span { above_floor_cdb: 1_530, on_air_pm, clipped, starts, period_us },
        ..aggregate()
    })
}

#[test]
fn a_span_reads_back_with_its_time_on_air_and_its_rhythm() {
    let record = Record { header: header(9), body: span(Some(520), false, 500, Some(800)) };
    let bytes = bytes_of(&record);
    assert_eq!(bytes.len(), HEADER_LEN + 20 + 12);
    assert_eq!(bytes[HEADER_LEN], 6, "the kind");
    assert_eq!(bytes[HEADER_LEN + 16..HEADER_LEN + 18], (-6_150i16).to_le_bytes(), "the span's mean level is the observation's value");
    // 15.30 dB over the floor, 520 per mille, no flag, reserved, 500 starts, 800 µs
    assert_eq!(bytes[HEADER_LEN + 20..], [0xFA, 0x05, 0x08, 0x02, 0, 0, 0xF4, 0x01, 0x20, 0x03, 0, 0]);
    assert_eq!(decode(&bytes), Ok(record));
    // it says where something is on air, not who
    assert!(matches!(record.body, Body::Observation(o) if !o.identifying()));

    // every state the layout holds reads back as it was written
    for body in [
        span(None, false, 0, None),
        span(None, true, 0, None),
        span(Some(0), false, 0, None),
        span(Some(1_000), true, 1, None),
        span(Some(1_000), false, 0, None),
        span(Some(400), false, 2, Some(399_999)),
        span(Some(400), false, u16::MAX, Some(1)),
        span(Some(400), true, 9, None),
    ] {
        let record = Record { header: header(9), body };
        assert_eq!(decode(&bytes_of(&record)), Ok(record), "{body:?}");
    }
    let unmeasured = bytes_of(&Record { header: header(9), body: span(None, true, 0, None) });
    assert_eq!(unmeasured[HEADER_LEN + 20..], [0xFA, 0x05, 0xFF, 0xFF, 1, 0, 0, 0, 0, 0, 0, 0]);

    // what the layout cannot hold is not written
    let mut buf = [0u8; MAX_RECORD];
    for (why, body) in [
        ("more than all of the window", span(Some(1_001), false, 0, None)),
        ("the mark for not measured, as a share", span(Some(u16::MAX), false, 0, None)),
        ("starts with no time on air", span(None, false, 3, None)),
        ("a period with no time on air", span(None, false, 0, Some(800))),
        ("a period of nothing", span(Some(400), false, 9, Some(0))),
        ("a period as long as the window", span(Some(400), false, 9, Some(400_000))),
        ("a period between fewer than two starts", span(Some(400), false, 1, Some(800))),
    ] {
        assert_eq!(encode(&Record { header: header(9), body }, &mut buf), None, "{why}");
    }
}

#[test]
fn a_span_the_layout_cannot_hold_is_refused_by_the_reader() {
    let bytes = bytes_of(&Record { header: header(9), body: span(Some(520), false, 500, Some(800)) });
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut b = bytes.clone();
        change(&mut b);
        let body = (b.len() - HEADER_LEN) as u16;
        b[42..44].copy_from_slice(&body.to_le_bytes());
        decode(&b).map(|_| ())
    };
    let detail = HEADER_LEN + 20;
    let put16 = |at: usize, v: u16| move |b: &mut Vec<u8>| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |at: usize, v: u32| move |b: &mut Vec<u8>| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    const BAD: Result<(), Refusal> = Err(Refusal::Malformed(Field::Observation));
    assert_eq!(with(&|_| {}), Ok(()));
    assert_eq!(with(&put16(detail + 2, 1_000)), Ok(()));
    assert_eq!(with(&put16(detail + 2, 1_001)), BAD);
    assert_eq!(with(&put16(detail + 2, 65_534)), BAD);
    assert_eq!(with(&put16(detail + 2, 65_535)), BAD, "not measured, with starts and a period");
    assert_eq!(with(&|b| b[detail + 4] = 1), Ok(()), "cut by the edge");
    assert_eq!(with(&|b| b[detail + 4] = 2), Err(Refusal::Malformed(Field::Reserved)), "a flag with no meaning");
    assert_eq!(with(&|b| b[detail + 4] = 3), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(&|b| b[detail + 5] = 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(&put32(detail + 8, 399_999)), Ok(()));
    assert_eq!(with(&put32(detail + 8, 400_000)), BAD, "a period as long as the window");
    assert_eq!(with(&put16(detail + 6, 2)), Ok(()));
    assert_eq!(with(&put16(detail + 6, 1)), BAD, "one start has no period");
    assert_eq!(with(&|b| b[detail + 6..detail + 12].fill(0)), Ok(()), "no starts and no period");
    assert_eq!(with(&|b| b.truncate(detail + 11)), Err(Refusal::Malformed(Field::Length)));
    assert_eq!(with(&|b| b.push(0)), Err(Refusal::Malformed(Field::Length)));
    // the common fields are checked as for every observation
    assert_eq!(with(&|b| b[HEADER_LEN + 8..HEADER_LEN + 12].fill(0)), BAD, "no width");

    // Under a later minor version the reserved byte and the unused flags may be in use,
    // and the body may be longer: the flag this code knows is still read.
    let mut later = bytes.clone();
    later[1] = 3;
    later[detail + 4] = 0b101;
    later[detail + 5] = 7;
    later.push(9);
    let body = (later.len() - HEADER_LEN) as u16;
    later[42..44].copy_from_slice(&body.to_le_bytes());
    match decode(&later).map(|r| r.body) {
        Ok(Body::Observation(o)) => {
            assert_eq!(o.detail, Detail::Span { above_floor_cdb: 1_530, on_air_pm: Some(520), clipped: true, starts: 500, period_us: Some(800) })
        }
        other => panic!("{other:?}"),
    }
}

