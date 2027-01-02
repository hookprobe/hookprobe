// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
extern crate std;
use super::*;
use sensor_ingest as si;
use std::vec::Vec;

const S: u64 = 1_000_000;
const WAITS: Waits = Waits { first_us: S, most_us: 300 * S };
const LIMITS: Limits = Limits { rate_per_s: 1_000, burst: 1_000, max_uncertainty_us: 100_000 };
const NODE: u32 = 0x0A0B_0C0D;

fn floor(value_cdb: i16) -> Summary {
    Summary { receiver: 2, start_us: 1_000 * S, uncertainty_us: 5_000, source: TimeSource::Sntp, steady_us: 77 * S, steady_within_us: 40, window_us: 60_000_000, centre_khz: 866_500, width_khz: 7_000, value_cdb, uncertainty_cdb: 150, unit: Unit::CentiDbm, detail: Detail::Floor { covered_pm: 900 } }
}

fn occupancy() -> Summary {
    Summary { detail: Detail::Occupancy { peak_cdb: -4_000, occupancy_pm: 1_000 }, unit: Unit::CentiDbfs, source: TimeSource::Gnss, ..floor(-9_000) }
}

fn span(on_air_pm: Option<u16>, clipped: bool) -> Summary {
    Summary { detail: Detail::Span { above_floor_cdb: 2_000, on_air_pm, clipped }, source: TimeSource::Rtc, ..floor(-7_000) }
}

fn outbox<const N: usize>() -> Outbox<N> {
    Outbox::new(NODE, 7, WAITS).unwrap()
}

fn peers() -> Peers<2> {
    let mut p = Peers::new(LIMITS).unwrap();
    assert!(p.enroll(0, NODE, None, 0));
    p
}

fn frame(epoch: u32, number: u64, oldest: u64, s: &Summary) -> [u8; RECORD_LEN] {
    encode(&Head { origin: NODE, epoch, number, oldest }, s)
}

fn taken(a: Answer) -> Declared {
    match a.verdict {
        Verdict::Taken(d) => d,
        Verdict::Refused(why) => panic!("refused: {why:?}"),
    }
}

fn why(a: Answer) -> Refusal {
    match a.verdict {
        Verdict::Refused(why) => why,
        Verdict::Taken(d) => panic!("taken: {d:?}"),
    }
}

/// Everything due goes over and every answer comes back.
fn talk<const N: usize>(from: &mut Outbox<N>, to: &mut Peers<2>, now_us: u64) -> Vec<Declared> {
    let mut out = Vec::new();
    while let Some(bytes) = from.poll(now_us) {
        let a = to.on_record(0, &bytes, now_us, None);
        let got = taken(a);
        out.push(got);
        assert_eq!(from.on_ack(&a.ack.unwrap(), now_us), Heard::Advanced(1 + got.missing_before));
    }
    out
}

#[test]
fn a_record_reads_back_as_it_was_written() {
    for s in [floor(-9_600), occupancy(), span(None, true), span(Some(0), false), Summary { source: TimeSource::Ptp, ..floor(i16::MIN) }] {
        let bytes = frame(3, 9, 4, &s);
        assert_eq!(head(&bytes), Some(Head { origin: NODE, epoch: 3, number: 9, oldest: 4 }));
        assert_eq!(body(&bytes), Ok(s));
    }
    // the layout, byte by byte
    let bytes = frame(0x0102_0304, 0x11, 0x10, &floor(-2));
    let mut by_hand = [0u8; RECORD_LEN];
    by_hand[1..4].copy_from_slice(&[2, 2, 0]);
    by_hand[4..12].copy_from_slice(&[0x0D, 0x0C, 0x0B, 0x0A, 4, 3, 2, 1]);
    by_hand[12..16].copy_from_slice(&60_000_000u32.to_le_bytes());
    by_hand[16] = 0x11;
    by_hand[24] = 0x10;
    by_hand[32..40].copy_from_slice(&1_000_000_000u64.to_le_bytes());
    by_hand[40..44].copy_from_slice(&5_000u32.to_le_bytes());
    by_hand[44..48].copy_from_slice(&866_500u32.to_le_bytes());
    by_hand[48..52].copy_from_slice(&7_000u32.to_le_bytes());
    by_hand[52..56].copy_from_slice(&[0xFE, 0xFF, 150, 0]);
    by_hand[56..60].copy_from_slice(&[1, 2, 0x84, 0x03]);
    by_hand[64..72].copy_from_slice(&77_000_000u64.to_le_bytes());
    by_hand[72] = 40;
    assert_eq!(bytes, by_hand);
}

#[test]
fn a_record_that_cannot_be_is_not_read() {
    let good = frame(1, 5, 5, &floor(-9_600));
    let with = |at: usize, v: u8| {
        let mut b = good;
        b[at] = v;
        b
    };
    assert_eq!(head(&good[..RECORD_LEN - 1]), None);
    assert_eq!(head(&with(0, 1)), None);
    assert_eq!(head(&with(16, 4)), None, "a number below the lowest held");
    assert_eq!(head(&frame(1, u64::MAX, 0, &floor(0))), None);
    for (at, v, field) in [(1, 0, Field::Kind), (1, 4, Field::Kind), (56, 0, Field::Unit), (56, 3, Field::Unit), (57, 0, Field::Time), (57, 5, Field::Time), (57, 6, Field::Time), (60, 1, Field::Reserved), (62, 1, Field::Reserved), (63, 1, Field::Reserved), (59, 0xFF, Field::Share)] {
        assert_eq!(body(&with(at, v)), Err(field), "byte {at} as {v}");
    }
    for (bad, field) in [
        (Summary { window_us: 0, ..floor(0) }, Field::Window),
        (Summary { centre_khz: 0, ..floor(0) }, Field::Band),
        (Summary { width_khz: 0, ..floor(0) }, Field::Band),
        (Summary { start_us: u64::MAX, ..floor(0) }, Field::Time),
        (Summary { steady_us: u64::MAX, ..floor(0) }, Field::Time),
        (Summary { source: TimeSource::None, ..floor(0) }, Field::Time),
        (Summary { source: TimeSource::Node, ..floor(0) }, Field::Time),
        (Summary { source: TimeSource::Owner, ..floor(0) }, Field::Time),
        (Summary { detail: Detail::Floor { covered_pm: 0 }, ..floor(0) }, Field::Share),
        (Summary { detail: Detail::Occupancy { peak_cdb: 0, occupancy_pm: 1_001 }, ..floor(0) }, Field::Share),
        (span(Some(1_001), false), Field::Share),
    ] {
        assert_eq!(outbox::<4>().push(bad), Err(field));
        assert_eq!(body(&frame(1, 5, 5, &bad)), Err(field));
    }
    let mut flags = frame(1, 5, 5, &span(None, true));
    flags[62] = 2;
    assert_eq!(body(&flags), Err(Field::Reserved));
}

#[test]
fn only_an_aggregate_is_exchanged() {
    let seen = |detail| si::Observation { gain: 1, uncertainty_cdb: 150, centre_khz: 866_500, width_khz: 7_000, window_us: 60_000_000, value_cdb: -9_600, unit: Unit::CentiDbm, detail };
    let when = When { start_us: 1_000 * S, uncertainty_us: 5_000, source: TimeSource::Sntp, steady_us: 77 * S, steady_within_us: 40 };
    let of = |detail| Summary::of(2, &seen(detail), when);
    assert_eq!(of(si::Detail::Floor { covered_pm: 900 }), Ok(floor(-9_600)));
    assert_eq!(of(si::Detail::Aggregate { peak_cdb: -4_000, occupancy_pm: 12 }).unwrap().detail, Detail::Occupancy { peak_cdb: -4_000, occupancy_pm: 12 });
    let on_off = si::Detail::Span { above_floor_cdb: 2_000, on_air_pm: Some(100), clipped: true, starts: 9, period_us: Some(1_000) };
    assert_eq!(of(on_off).unwrap().detail, Detail::Span { above_floor_cdb: 2_000, on_air_pm: Some(100), clipped: true });
    assert_eq!(of(si::Detail::Burst { offset_us: 0, duration_us: 1 }), Err(NotExchanged::NotAnAggregate));
    let mut room = [0; 16];
    let list = si::BurstList::pack(&[si::ListedBurst { offset_us: 0, duration_us: 1, centre_khz: 1, width_khz: 1, value_cdb: 0 }], &mut room).unwrap();
    assert_eq!(of(si::Detail::Bursts(list)), Err(NotExchanged::NotAnAggregate));
    assert_eq!(of(si::Detail::Message { protocol: 1, bytes: &[0; 25] }), Err(NotExchanged::Identifying));
    // a node with no common time has nothing another node could place
    assert_eq!(Summary::of(2, &seen(si::Detail::Floor { covered_pm: 900 }), When { source: TimeSource::None, ..when }), Err(NotExchanged::Field(Field::Time)));
}

#[test]
fn a_record_arrives_once_in_order_as_the_peers_word() {
    let (mut a, mut b) = (outbox::<16>(), peers());
    for n in 0..12 {
        assert_eq!(a.push(floor(n)), Ok(n as u64));
    }
    let got = talk(&mut a, &mut b, S);
    assert_eq!(got.iter().map(|d| (d.number, d.summary.value_cdb, d.receipt)).collect::<Vec<_>>(), (0..12).map(|n| (n as u64, n, n as u64)).collect::<Vec<_>>());
    assert!(got.iter().all(|d| d.first == (d.number == 0)));
    assert!(got.iter().all(|d| (d.peer, d.epoch, d.received_us, d.missing_before, d.restarted, d.time_checked) == (NODE, 7, S, 0, false, false)));
    assert_eq!((a.waiting(), a.due_us(), a.stats()), (0, None, Sent { frames: 12, waits_out: 0, overwritten: 0 }));
    // the same frame again is refused and answered, so that a lost answer is made good
    let again = b.on_record(0, &frame(7, 3, 3, &floor(3)), S, None);
    assert_eq!((why(again), again.ack), (Refusal::Repeated, Some(Ack { origin: NODE, epoch: 7, next: 12 })));
    assert_eq!(b.stats(0).unwrap(), Received { taken: 12, repeated: 1, ..Received::default() });
}

#[test]
fn a_frame_lost_on_the_way_is_sent_again_and_nothing_passes_it() {
    let (mut a, mut b) = (outbox::<16>(), peers());
    for n in 0..12 {
        a.push(floor(n)).unwrap();
    }
    let sent: Vec<_> = core::iter::from_fn(|| a.poll(0)).collect();
    assert_eq!(sent.len() as u64, IN_FLIGHT);
    taken(b.on_record(0, &sent[0], 0, None));
    let third = b.on_record(0, &sent[2], 0, None);
    assert_eq!((why(third), third.ack.unwrap().next), (Refusal::Early { expected: 1 }, 1));
    assert_eq!(a.on_ack(&third.ack.unwrap(), S / 2), Heard::Advanced(1));
    // seven are still on their way, so one more may go; then nothing until the wait is over
    assert!(a.poll(S / 2).is_some() && a.poll(S / 2).is_none() && a.poll(3 * S / 2 - 1).is_none());
    let now = 3 * S / 2;
    let one = a.poll(now).unwrap();
    assert_eq!((head(&one).unwrap().number, a.poll(now)), (1, None), "one frame, and no more until it is answered");
    let answer = b.on_record(0, &one, now, None);
    taken(answer);
    a.on_ack(&answer.ack.unwrap(), now);
    assert_eq!(talk(&mut a, &mut b, now).iter().map(|d| d.number).collect::<Vec<_>>(), (2..12).collect::<Vec<_>>());
}

#[test]
fn a_break_in_the_link_costs_what_the_buffer_could_not_hold_and_says_so() {
    let (mut a, mut b) = (outbox::<16>(), peers());
    a.push(floor(0)).unwrap();
    talk(&mut a, &mut b, 0);
    // an hour with no link and a record a minute: every frame is lost
    let (mut frames, mut t) = (Vec::new(), 0);
    for second in 1..=3_600u64 {
        t = second * S;
        if second % 60 == 0 {
            a.push(floor((second / 60) as i16)).unwrap();
        }
        while a.poll(t).is_some() {
            frames.push(t / S);
        }
    }
    // the wait doubles from a second to five minutes, and one frame goes each time, although
    // the record it carried is overwritten in between
    assert_eq!(frames[0], 60);
    let gaps: Vec<_> = frames.windows(2).map(|w| w[1] - w[0]).filter(|g| *g > 0).collect();
    assert_eq!(&gaps[..9], [1, 2, 4, 8, 16, 32, 64, 128, 256]);
    assert!(gaps[9..].iter().all(|g| *g == 300), "{gaps:?}");
    assert_eq!((a.waiting(), a.stats().overwritten), (16, 44));
    // the link is back
    t += 300 * S;
    let got = talk(&mut a, &mut b, t);
    assert_eq!(got.iter().map(|d| d.number).collect::<Vec<_>>(), (45..=60).collect::<Vec<_>>());
    assert_eq!(got.iter().map(|d| d.missing_before).collect::<Vec<_>>(), [&[44][..], &[0; 15]].concat());
    assert_eq!(b.stats(0).unwrap(), Received { taken: 17, missing: 44, ..Received::default() });
}

#[test]
fn an_answer_that_comes_late_still_counts_and_one_that_cannot_be_does_not() {
    let mut a = outbox::<4>();
    let ack = |origin, epoch, next| Ack { origin, epoch, next };
    for n in 0..4 {
        a.push(floor(n)).unwrap();
    }
    assert_eq!(core::iter::from_fn(|| a.poll(0)).count(), 4);
    // the wait ran out and the first went again
    assert_eq!(head(&a.poll(S).unwrap()).unwrap().number, 0);
    // two are overwritten, and then the answer to the first four comes
    a.push(floor(4)).unwrap();
    a.push(floor(5)).unwrap();
    assert_eq!(a.on_ack(&ack(NODE + 1, 7, 4), S), Heard::NotOurs);
    assert_eq!(a.on_ack(&ack(NODE, 6, 4), S), Heard::NotOurs);
    assert_eq!(a.on_ack(&ack(NODE, 7, 5), S), Heard::NeverSent);
    assert_eq!(a.on_ack(&ack(NODE, 7, 0), S), Heard::Nothing);
    assert_eq!((a.waiting(), a.poll(S)), (4, None), "none of them moved anything");
    assert_eq!(a.on_ack(&ack(NODE, 7, 4), S), Heard::Advanced(4));
    assert_eq!(a.on_ack(&ack(NODE, 7, 4), S), Heard::Nothing);
    assert_eq!((a.waiting(), a.due_us()), (2, None));
    let next = head(&a.poll(S).unwrap()).unwrap();
    assert_eq!((next.number, next.oldest), (4, 4));
    // an answer for one that was overwritten says the peer is there again
    let mut a = outbox::<1>();
    a.push(floor(0)).unwrap();
    a.poll(0).unwrap();
    a.poll(S).unwrap();
    a.push(floor(1)).unwrap();
    assert_eq!(a.poll(S), None);
    assert_eq!(a.on_ack(&ack(NODE, 7, 1), S), Heard::Advanced(1));
    assert_eq!(head(&a.poll(S).unwrap()).unwrap().number, 1);
}

#[test]
fn a_peer_that_starts_again_numbers_from_zero_and_its_old_records_are_refused() {
    let mut b = peers();
    taken(b.on_record(0, &frame(7, 0, 0, &floor(0)), 0, None));
    taken(b.on_record(0, &frame(7, 1, 0, &floor(1)), 0, None));
    // it starts again, and has overwritten two before the first arrives
    let first = taken(b.on_record(0, &frame(8, 2, 2, &floor(2)), 0, None));
    assert_eq!((first.epoch, first.restarted, first.missing_before), (8, true, 2));
    let second = taken(b.on_record(0, &frame(8, 3, 2, &floor(3)), 0, None));
    assert_eq!((second.restarted, second.missing_before), (false, 0));
    let old = b.on_record(0, &frame(7, 2, 0, &floor(2)), 0, None);
    assert_eq!((why(old), old.ack), (Refusal::OldEpoch { epoch: 7 }, None));
    assert_eq!(b.position(0), Some(Position { epoch: 8, next: 4, owed: Owed::default() }));
    assert_eq!(b.stats(0).unwrap(), Received { taken: 4, missing: 2, restarts: 1, old_epoch: 1, ..Received::default() });
}

#[test]
fn a_node_that_starts_again_goes_on_where_it_stood() {
    let mut b = peers();
    taken(b.on_record(0, &frame(7, 0, 0, &floor(0)), 0, None));
    let kept = b.position(0);
    let mut b = Peers::<2>::new(LIMITS).unwrap();
    b.enroll(0, NODE, kept, 0);
    assert_eq!(why(b.on_record(0, &frame(7, 0, 0, &floor(0)), 0, None)), Refusal::Repeated);
    let next = taken(b.on_record(0, &frame(7, 3, 3, &floor(3)), 0, None));
    assert_eq!((next.missing_before, next.first, next.restarted), (2, false, false));
    // without what was kept it begins at the lowest number the peer still holds, and
    // calls nothing missing that it may have had
    let mut b = peers();
    let early = b.on_record(0, &frame(7, 6, 4, &floor(6)), 0, None);
    assert_eq!((why(early), early.ack.unwrap().next), (Refusal::Early { expected: 4 }, 4));
    assert_eq!(b.position(0), None);
    // meanwhile the peer heard an answer from before, and let 4 and 5 go: this node had them
    let first = taken(b.on_record(0, &frame(7, 6, 6, &floor(6)), 0, None));
    assert_eq!((first.missing_before, first.first, b.stats(0).unwrap().missing), (0, true, 0));
    assert_eq!(taken(b.on_record(0, &frame(7, 8, 8, &floor(8)), 0, None)).missing_before, 1);
}

#[test]
fn a_record_that_cannot_be_read_does_not_hold_up_the_next() {
    let mut b = peers();
    let mut unknown = frame(7, 0, 0, &floor(0));
    unknown[1] = 9;
    let a = b.on_record(0, &unknown, 0, None);
    assert_eq!((why(a), a.ack.unwrap().next), (Refusal::SetAside(Aside::Field(Field::Kind)), 1));
    let vague = Summary { uncertainty_us: 100_001, ..floor(0) };
    assert_eq!(why(b.on_record(0, &frame(7, 1, 0, &vague), 0, None)), Refusal::SetAside(Aside::Uncertain));
    // the window ends at 1,060 s, 5 ms either way; this node's clock may be 1 ms off
    let own = |now_us| Some(Common { now_us, uncertainty_us: 1_000 });
    let ends = 1_060 * S - 5_000;
    assert_eq!(why(b.on_record(0, &frame(7, 2, 0, &floor(0)), 0, own(ends - 1_001))), Refusal::SetAside(Aside::Future));
    let good = taken(b.on_record(0, &frame(7, 3, 0, &Summary { uncertainty_us: 5_000, ..floor(0) }), 0, own(ends - 1_000)));
    assert!(good.time_checked && good.missing_before == 0);
    assert_eq!(b.stats(0).unwrap(), Received { taken: 1, set_aside: 3, ..Received::default() });
}

#[test]
fn a_peer_speaks_for_itself_and_within_its_rate() {
    let mut b = Peers::<2>::new(Limits { rate_per_s: 2, burst: 3, ..LIMITS }).unwrap();
    assert!(b.enroll(0, NODE, None, 0) && b.enroll(1, 5, None, 0) && !b.enroll(2, 6, None, 0));
    let other = b.on_record(1, &frame(7, 0, 0, &floor(0)), 0, None);
    assert_eq!((why(other), other.ack), (Refusal::WrongOrigin { named: NODE }, None));
    assert_eq!((b.position(1), b.stats(1).unwrap().wrong_origin), (None, 1));
    assert_eq!(why(b.on_record(1, &[0; 10], 0, None)), Refusal::Unreadable);
    assert_eq!(why(b.on_record(2, &frame(7, 0, 0, &floor(0)), 0, None)), Refusal::NotEnrolled);
    for n in 0..3 {
        taken(b.on_record(0, &frame(7, n, 0, &floor(0)), 0, None));
    }
    // over its rate it is not answered, and the record comes again
    let over = b.on_record(0, &frame(7, 3, 0, &floor(0)), 499_999, None);
    assert_eq!((why(over), over.ack), (Refusal::OverRate, None));
    taken(b.on_record(0, &frame(7, 3, 0, &floor(0)), 500_000, None));
    b.withdraw(0);
    assert_eq!(why(b.on_record(0, &frame(7, 4, 0, &floor(0)), 9 * S, None)), Refusal::NotEnrolled);
    assert_eq!((b.position(0), b.stats(0)), (None, None));
    assert!(Peers::<1>::new(Limits { rate_per_s: 0, ..LIMITS }).is_none() && Peers::<1>::new(Limits { burst: 0, ..LIMITS }).is_none());
}

#[test]
fn an_acknowledgement_has_one_form() {
    let ack = Ack { origin: NODE, epoch: 7, next: 0x0102 };
    let bytes = ack.encode();
    assert_eq!(bytes, [0, 0xA1, 0, 0, 0x0D, 0x0C, 0x0B, 0x0A, 7, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Ack::decode(&bytes), Some(ack));
    for at in [0, 1, 2, 3, 12, 15] {
        let mut b = bytes;
        b[at] ^= 1;
        assert_eq!(Ack::decode(&b), None, "byte {at}");
    }
    assert_eq!((Ack::decode(&bytes[..23]), Ack::decode(&[&bytes[..], &[0]].concat())), (None, None));
    assert!(Outbox::<0>::new(1, 1, WAITS).is_none());
    assert!(Outbox::<1>::new(1, 1, Waits { first_us: 0, most_us: 1 }).is_none() && Outbox::<1>::new(1, 1, Waits { first_us: 2, most_us: 1 }).is_none());
}

#[test]
fn the_sender_says_when_to_ask_again_and_counts_the_waits_that_ran_out() {
    let ack = |next| Ack { origin: NODE, epoch: 7, next };
    let mut o = outbox::<8>();
    assert_eq!(o.due_us(), None);
    for _ in 0..3 {
        o.push(floor(-9_000)).unwrap();
    }
    assert_eq!(o.due_us(), None);
    while o.poll(10 * S).is_some() {}
    assert_eq!((o.due_us(), o.stats()), (Some(11 * S), Sent { frames: 3, waits_out: 0, overwritten: 0 }));
    // one answered, two still out: the wait begins again
    assert_eq!((o.on_ack(&ack(1), 10 * S + 5), o.due_us()), (Heard::Advanced(1), Some(11 * S + 5)));
    // it runs out twice, one frame each time, and is twice as long after each
    assert!(o.poll(11 * S + 4).is_none());
    assert!(o.poll(11 * S + 5).is_some() && o.poll(11 * S + 5).is_none());
    assert_eq!((o.due_us(), o.stats().waits_out), (Some(13 * S + 5), 1));
    assert!(o.poll(13 * S + 5).is_some() && o.poll(13 * S + 5).is_none());
    assert_eq!((o.due_us(), o.stats()), (Some(17 * S + 5), Sent { frames: 5, waits_out: 2, overwritten: 0 }));
    // everything answered: nothing to wait for
    assert_eq!((o.on_ack(&ack(3), 14 * S), o.due_us(), o.waiting()), (Heard::Advanced(2), None, 0));
}

#[test]
fn everything_a_peer_sends_is_counted_as_what_it_was_each_time() {
    let mut b = Peers::<1>::new(Limits { rate_per_s: 1, burst: 12, ..LIMITS }).unwrap();
    assert!(b.enroll(0, NODE, None, 0));
    let uncertain = Summary { uncertainty_us: LIMITS.max_uncertainty_us + 1, ..floor(0) };
    for _ in 0..2 {
        assert_eq!(why(b.on_record(0, &[0; 10], 0, None)), Refusal::Unreadable);
    }
    // before anything is known of the peer, then a first record, then two ahead of their turn
    for _ in 0..2 {
        assert_eq!(why(b.on_record(0, &frame(7, 1, 0, &floor(0)), 0, None)), Refusal::Early { expected: 0 });
    }
    taken(b.on_record(0, &frame(7, 0, 0, &floor(0)), 0, None));
    for _ in 0..2 {
        assert_eq!(why(b.on_record(0, &frame(7, 2, 0, &floor(0)), 0, None)), Refusal::Early { expected: 1 });
        assert_eq!(why(b.on_record(0, &frame(7, 0, 0, &floor(0)), 0, None)), Refusal::Repeated);
    }
    for number in 1..3 {
        assert_eq!(why(b.on_record(0, &frame(7, number, 0, &uncertain), 0, None)), Refusal::SetAside(Aside::Uncertain));
    }
    taken(b.on_record(0, &frame(7, 3, 3, &floor(0)), 0, None));
    for _ in 0..2 {
        assert_eq!(why(b.on_record(0, &frame(7, 4, 0, &floor(0)), 0, None)), Refusal::OverRate);
    }
    let want = Received { taken: 2, set_aside: 2, missing: 0, repeated: 2, early: 4, over_rate: 2, unreadable: 2, wrong_origin: 0, old_epoch: 0, restarts: 0 };
    assert_eq!(b.stats(0), Some(want));
}

#[test]
fn a_record_that_claims_no_common_time_is_not_held_against_this_nodes() {
    // it ends at 1059.995 s at the earliest
    let ends = 1_060 * S - 5_000;
    for (source, now_us, verdict) in [
        (TimeSource::Sntp, ends - 10, None),
        (TimeSource::Sntp, ends - 11, Some(Refusal::SetAside(Aside::Future))),
        (TimeSource::None, 0, None),
    ] {
        let mut record = Summary { source, ..floor(0) };
        if source == TimeSource::None {
            // without a source it states no time, and its minute would end in one to come
            (record.start_us, record.uncertainty_us) = (0, 0);
        }
        let a = peers().on_record(0, &frame(7, 0, 0, &record), 0, Some(Common { now_us, uncertainty_us: 10 }));
        match verdict {
            None => assert_eq!(taken(a).time_checked, source != TimeSource::None),
            Some(refusal) => assert_eq!(why(a), refusal),
        }
    }
}
