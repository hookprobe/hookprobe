// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;

const KEY: u32 = 0x005E_0001;
/// A moment late in 2026, microseconds since the Unix epoch.
const NOON: u64 = 1_798_200_000_000_000;

fn every_order() -> [Order; 6] {
    [
        Order::BandPlan { index: 3 },
        Order::GainMode { mode: 2 },
        Order::SelfTest,
        Order::OfferUpdate { version_counter: 9, length: 1_048_576, measurement: [0xA5; MEASUREMENT_LEN] },
        Order::Restart,
        Order::Time { echo_seq: 77, wall_us: NOON, uncertainty_us: 20_000, source: TimeSource::Sntp },
    ]
}

fn written(order: Order, seq: u64) -> ([u8; MAX_COMMAND], usize) {
    let mut out = [0u8; MAX_COMMAND];
    let len = encode(&Command { header: Header { minor: MINOR, key_ref: KEY, boot: 4, seq }, order }, &mut out).expect("writes");
    (out, len)
}

#[test]
fn every_command_reads_back_as_it_was_written() {
    let lengths = [28, 28, 24, 64, 24, 48];
    for (i, order) in every_order().into_iter().enumerate() {
        let (bytes, len) = written(order, i as u64);
        assert_eq!(len, lengths[i], "{order:?}");
        assert!(len <= MAX_COMMAND);
        let read = decode(&bytes[..len]).expect("reads");
        assert_eq!(read, Command { header: Header { minor: 0, key_ref: KEY, boot: 4, seq: i as u64 }, order });
    }
}

#[test]
fn the_bytes_are_where_the_layout_says() {
    let (b, len) = written(Order::Time { echo_seq: 0x0102, wall_us: NOON, uncertainty_us: 7, source: TimeSource::Gnss }, 0x0A0B);
    assert_eq!(len, 48);
    assert_eq!(&b[0..4], &[0, 0, 6, 0]);
    assert_eq!(&b[4..8], &KEY.to_le_bytes());
    assert_eq!(&b[8..12], &4u32.to_le_bytes());
    assert_eq!(&b[12..20], &0x0A0Bu64.to_le_bytes());
    assert_eq!(&b[20..24], &[24, 0, 0, 0]);
    assert_eq!(&b[24..32], &0x0102u64.to_le_bytes());
    assert_eq!(&b[32..40], &NOON.to_le_bytes());
    assert_eq!(&b[40..44], &7u32.to_le_bytes());
    assert_eq!(&b[44..48], &[4, 0, 0, 0]);
}

#[test]
fn every_shorter_or_longer_datagram_is_refused() {
    for order in every_order() {
        let (bytes, len) = written(order, 1);
        for cut in 0..len {
            let want = if cut < HEADER_LEN { Refusal::Truncated } else { Refusal::Malformed(Field::Length) };
            assert_eq!(decode(&bytes[..cut]), Err(want), "{order:?} cut to {cut}");
        }
        let mut longer = [0u8; MAX_COMMAND + 1];
        longer[..len].copy_from_slice(&bytes[..len]);
        assert_eq!(decode(&longer[..len + 1]), Err(Refusal::Malformed(Field::Length)), "{order:?} with a byte after it");
    }
    assert_eq!(decode(&[0u8; MAX_DATAGRAM + 1]), Err(Refusal::TooLarge { len: MAX_DATAGRAM + 1 }));
}

#[test]
fn what_the_layout_does_not_allow_is_refused() {
    let (band, len) = written(Order::BandPlan { index: 1 }, 0);
    let with = |at: usize, value: u8| {
        let mut b = band;
        b[at] = value;
        decode(&b[..len])
    };
    assert_eq!(with(0, 1), Err(Refusal::UnknownVersion { major: 1 }));
    assert_eq!(with(2, 0), Err(Refusal::UnknownType { kind: 0 }));
    assert_eq!(with(2, 7), Err(Refusal::UnknownType { kind: 7 }));
    assert_eq!(with(3, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(22, 1), Err(Refusal::Malformed(Field::Reserved)));
    assert_eq!(with(27, 1), Err(Refusal::Malformed(Field::Reserved)));
    // A type with another type's body length.
    assert_eq!(with(2, 3), Err(Refusal::Malformed(Field::Length)));

    let out = &mut [0u8; MAX_COMMAND];
    let header = Header { minor: 0, key_ref: KEY, boot: 0, seq: 0 };
    for order in [
        Order::OfferUpdate { version_counter: 1, length: 0, measurement: [0; MEASUREMENT_LEN] },
        Order::Time { echo_seq: 0, wall_us: 0, uncertainty_us: 1, source: TimeSource::Sntp },
        Order::Time { echo_seq: 0, wall_us: NOON, uncertainty_us: u32::MAX, source: TimeSource::Sntp },
        Order::Time { echo_seq: 0, wall_us: NOON, uncertainty_us: 1, source: TimeSource::None },
    ] {
        assert_eq!(encode(&Command { header, order }, out), None, "{order:?}");
    }
    assert_eq!(encode(&Command { header, order: Order::Restart }, &mut [0u8; HEADER_LEN - 1]), None);

    let (mut time, len) = written(Order::Time { echo_seq: 0, wall_us: NOON, uncertainty_us: 1, source: TimeSource::Rtc }, 0);
    time[44] = 7;
    assert_eq!(decode(&time[..len]), Err(Refusal::Malformed(Field::Time)));
    for (wire, source) in [(5, TimeSource::Owner), (6, TimeSource::Node)] {
        let order = Order::Time { echo_seq: 3, wall_us: 40_000_000, uncertainty_us: 0, source };
        let (bytes, len) = written(order, 1);
        assert_eq!((bytes[44], decode(&bytes[..len]).map(|c| c.order)), (wire, Ok(order)));
    }
}

#[test]
fn a_later_minor_version_may_use_the_reserved_bytes_and_a_longer_body() {
    let (band, len) = written(Order::BandPlan { index: 5 }, 2);
    let mut later = [0u8; 40];
    later[..len].copy_from_slice(&band[..len]);
    later[1] = 1; // minor
    later[3] = 0xEE;
    later[25] = 0xEE;
    later[20] = 8; // a body of eight
    let read = decode(&later[..HEADER_LEN + 8]).expect("reads");
    assert_eq!(read.order, Order::BandPlan { index: 5 });
    assert_eq!(read.header.minor, 1);
    // A shorter body than the type's is still refused.
    later[20] = 2;
    assert_eq!(decode(&later[..HEADER_LEN + 2]), Err(Refusal::Malformed(Field::Length)));
}

#[test]
fn a_nodes_commands_are_numbered_from_zero_within_each_boot() {
    let mut node = Issuer::new(KEY);
    let seqs: Vec<(u32, u64)> = [4, 4, 4, 5, 5, 4]
        .into_iter()
        .map(|boot| {
            let c = node.command(boot, Order::SelfTest).unwrap();
            assert_eq!(c.header.key_ref, KEY);
            (c.header.boot, c.header.seq)
        })
        .collect();
    assert_eq!(seqs, [(4, 0), (4, 1), (4, 2), (5, 0), (5, 1), (4, 0)]);
}

#[test]
fn what_was_asked_is_kept_to_compare_with_what_the_health_states() {
    let mut node = Issuer::new(KEY);
    assert!(!node.wanted().differs(0, 0), "nothing asked, nothing differs");
    node.command(1, Order::BandPlan { index: 2 }).unwrap();
    assert!(node.wanted().differs(0, 0));
    assert!(!node.wanted().differs(2, 9), "the gain mode was not asked for");
    node.command(1, Order::GainMode { mode: 1 }).unwrap();
    assert!(node.wanted().differs(2, 9));
    assert!(!node.wanted().differs(2, 1));
    // A new boot of the unit does not forget what was asked.
    node.command(2, Order::SelfTest).unwrap();
    assert_eq!(node.wanted(), Wanted { band_plan: Some(2), gain_mode: Some(1) });
}

#[test]
fn every_time_source_reads_back_as_itself_under_its_own_number() {
    for (n, source) in [TimeSource::Rtc, TimeSource::Sntp, TimeSource::Ptp, TimeSource::Gnss].into_iter().enumerate() {
        let order = Order::Time { echo_seq: u64::MAX, wall_us: NOON, uncertainty_us: 1, source };
        let (bytes, len) = written(order, 1);
        assert_eq!((bytes[HEADER_LEN + 20], decode(&bytes[..len]).map(|c| c.order)), (n as u8 + 1, Ok(order)));
    }
}

/// The two-byte fields lie next to the high bytes of others.
#[test]
fn a_two_byte_field_is_read_from_both_its_bytes_and_no_other() {
    let (bytes, len) = written(Order::Restart, 0xF0E0_D0C0_B0A0_9080);
    assert_eq!(decode(&bytes[..len]).map(|c| c.header.seq), Ok(0xF0E0_D0C0_B0A0_9080), "the byte before the length is not zero");
    for (at, field) in [(20, Field::Length), (21, Field::Length), (22, Field::Reserved), (23, Field::Reserved)] {
        let mut wrong = bytes;
        wrong[at] = 1;
        assert_eq!(decode(&wrong[..len]), Err(Refusal::Malformed(field)), "byte {at}");
    }
}

#[test]
fn a_datagram_of_the_greatest_length_is_read_and_one_byte_more_is_not() {
    assert_eq!((MAX_COMMAND, MAX_DATAGRAM), (64, 128));
    let (bytes, _) = written(Order::GainMode { mode: 2 }, 1);
    let mut later = [0u8; MAX_DATAGRAM + 1];
    later[..bytes.len()].copy_from_slice(&bytes);
    later[1] = MINOR + 1;
    later[20] = (MAX_DATAGRAM - HEADER_LEN) as u8;
    assert_eq!(decode(&later[..MAX_DATAGRAM]).map(|c| c.order), Ok(Order::GainMode { mode: 2 }));
    assert_eq!(decode(&later), Err(Refusal::TooLarge { len: MAX_DATAGRAM + 1 }));
}
