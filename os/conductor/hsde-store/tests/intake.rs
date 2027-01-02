// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use hsde_store::intake::*;

const ALL: [Kind; 6] = Kind::ALL;
fn w(source: u8) -> Writer {
    Writer::new(source, 7, true, &ALL)
}
/// Each from a device of its own.
fn ev(kind: Kind, start: u32, seq: u64) -> Event {
    Event { kind, schema: 1, clock: Clock::Own, start, seq, occurred: 1_798_000_000_000, device: seq as u32, body: [seq as u32; BODY] }
}
fn seqs<const N: usize>(i: &Intake<N>) -> Vec<u64> {
    i.events().map(|k| k.event.seq).collect()
}

#[test]
fn a_record_written_by_hand() {
    let mut r = [0u8; RECORD];
    (r[0], r[1], r[2]) = (4, 1, 2);
    r[4..8].copy_from_slice(&9u32.to_le_bytes());
    r[8..16].copy_from_slice(&5u64.to_le_bytes());
    r[16..24].copy_from_slice(&77u64.to_le_bytes());
    r[24..28].copy_from_slice(&12u32.to_le_bytes());
    for i in 0..8 {
        r[32 + 4 * i] = i as u8 + 1;
    }
    let e = Event { kind: Kind::Flow, schema: 1, clock: Clock::Network, start: 9, seq: 5, occurred: 77, device: 12, body: [1, 2, 3, 4, 5, 6, 7, 8] };
    assert_eq!(Event::read(&r), Some(e));
    assert_eq!(e.write(), r);
    for (at, v) in [(0, 0), (0, 7), (1, 0), (1, 2), (2, 3), (3, 1), (28, 1), (31, 1), (8, 0)] {
        let mut b = r;
        b[at] = v;
        assert_eq!(Event::read(&b), None, "byte {at} = {v}");
    }
    let mut b = r;
    b[2] = 0;
    assert_eq!(Event::read(&b), None, "a time without a clock would be a guess");
    b[16] = 0;
    assert!(Event::read(&b).is_some());
    b[2] = 1;
    assert_eq!(Event::read(&b), None, "a clock without a time");
}

/// Whoever asks for room first never causes a loss, and is told the same as an event would be.
#[test]
fn room_is_what_an_event_would_find() {
    let mut i = Box::new(Intake::<16>::new());
    let (mut yes, mut nay) = (0, 0);
    let mut seq = 0;
    for n in 0..200u32 {
        let (device, kind) = (n * n % 7, if n % 3 == 0 { Kind::Flow } else { Kind::Name });
        let w = Writer::new(1, 1, true, &[Kind::Flow, Kind::Name]);
        let e = Event { kind, schema: 1, clock: Clock::Network, start: 1, seq: seq + 1, occurred: 5, device, body: [0; BODY] };
        if i.room(&w, kind, device) {
            (seq, yes) = (seq + 1, yes + 1);
            assert_eq!(i.take(&w, &e.write(), 1), Taken::Kept);
        } else {
            nay += 1;
            // the last one shows that it was right
            if n > 180 {
                assert!(matches!(i.take(&w, &e.write(), 1), Taken::Lost(_)));
                break;
            }
        }
    }
    assert!(yes > 10 && nay > 10);
    assert!(!i.room(&Writer::new(1, 1, true, &[Kind::Flow]), Kind::Action, 9) && !i.room(&Writer::new(SOURCES as u8, 1, true, &Kind::ALL), Kind::Action, 9));
    assert!(i.room(&Writer::new(1, 1, true, &Kind::ALL), Kind::Action, 9));
}

#[test]
fn a_flood_of_one_kind_takes_no_room_from_an_alert() {
    let mut i = Intake::<8>::new();
    for n in 1..=1000 {
        i.take(&w(0), &ev(Kind::Name, 1, n).write(), n);
    }
    for (n, k) in [Kind::Detection, Kind::Action, Kind::SignIn, Kind::Flow].into_iter().enumerate() {
        assert_eq!(i.take(&w(1), &ev(k, 1, n as u64 + 1).write(), 1000), Taken::Kept);
    }
    i.cut(1000);
    assert_eq!(seqs(&i), [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4], "the oldest stay, in the order they came");
    let l: Vec<_> = i.losses().copied().collect();
    assert_eq!(l, [Loss { source: 0, why: Why::NoRoom, count: 992, first: (1, 9), last: (1, 1000), from: 9, to: 1000 }]);
}

#[test]
fn numbers_left_out_repeated_or_from_an_older_start() {
    let mut i = Intake::<8>::new();
    let mut t = |s, n| i.take(&w(2), &ev(Kind::Flow, s, n).write(), 10);
    assert_eq!(t(4, 3), Taken::Kept);
    assert_eq!(t(4, 3), Taken::Again);
    assert_eq!(t(4, 1), Taken::Again);
    assert_eq!(t(4, 4), Taken::Kept);
    assert_eq!(t(5, 2), Taken::Kept);
    assert_eq!(t(4, 9), Taken::Again, "the start before");
    i.cut(10);
    let l: Vec<_> = i.losses().copied().collect();
    assert_eq!(l, [Loss { source: 2, why: Why::Missing, count: 3, first: (4, 1), last: (5, 1), from: 10, to: 10 }]);
}

#[test]
fn the_writer_decides_who_and_what_not_the_event() {
    let mut i = Intake::<8>::new();
    let names = Writer::new(0, 1, true, &[Kind::Name]);
    assert_eq!(i.take(&names, &ev(Kind::Flow, 1, 1).write(), 0), Taken::Lost(Why::Refused));
    assert_eq!(i.take(&names, &ev(Kind::Name, 1, 2).write(), 0), Taken::Kept);
    let infers = Writer::new(1, 2, false, &ALL);
    assert_eq!(i.take(&infers, &ev(Kind::Detection, 1, 1).write(), 0), Taken::Lost(Why::Refused));
    assert_eq!(i.take(&infers, &ev(Kind::Name, 1, 2).write(), 0), Taken::Kept);
    i.cut(0);
    assert_eq!(i.events().map(|k| (k.writer.tenant, k.writer.observed)).collect::<Vec<_>>(), [(1, true), (2, false)]);
    assert_eq!(i.losses().map(|l| (l.source, l.why, l.count)).collect::<Vec<_>>(), [(0, Why::Refused, 1), (1, Why::Refused, 1)]);
    assert_eq!(i.take(&w(8), &ev(Kind::Flow, 1, 1).write(), 0), Taken::Stray);
    assert_eq!(i.take(&w(0), &[0; RECORD], 0), Taken::Stray);
    assert_eq!(i.strays(), 2);
}

#[test]
fn nothing_leaves_before_it_is_saved() {
    let mut i = Intake::<4>::new();
    i.take(&w(0), &ev(Kind::Flow, 1, 2).write(), 0);
    let c = i.cut(1);
    assert_eq!(c.events, 1);
    i.take(&w(0), &ev(Kind::Flow, 1, 4).write(), 2);
    assert_eq!(i.cut(3), c, "the save failed: the same batch again");
    assert_eq!((seqs(&i), i.losses().map(|l| l.count).sum::<u64>()), (vec![2], 1));
    assert!(!i.due(1_002) && i.due(1_003), "a failed save is tried again, not without a pause");
    assert!(i.saved(c, 4));
    assert!(!i.saved(c, 4), "only once");
    assert_eq!(i.waiting(), 1);
    let d = i.cut(5);
    assert!(!i.saved(c, 5));
    assert_eq!((seqs(&i), i.losses().map(|l| l.first).collect::<Vec<_>>()), (vec![4], vec![(1, 3)]));
    assert!(i.saved(d, 6));
    assert_eq!((i.waiting(), i.losses().count(), i.events().count()), (0, 0, 0));
}

#[test]
fn when_it_is_time_to_save() {
    let mut i = Intake::<8>::new();
    assert!(!i.due(u64::MAX));
    i.take(&w(0), &ev(Kind::Flow, 1, 1).write(), 100);
    assert!(!i.due(60_099) && i.due(60_100));
    i.take(&w(1), &ev(Kind::Detection, 1, 1).write(), 200);
    assert!(i.due(200), "the first alert at once");
    let c = i.cut(200);
    i.saved(c, 210);
    i.take(&w(1), &ev(Kind::Detection, 1, 2).write(), 220);
    assert!(!i.due(1_209) && i.due(1_210), "then once a second");
    let c = i.cut(1_210);
    i.saved(c, 1_210);
    for n in 2..=4 {
        i.take(&w(0), &ev(Kind::Flow, 1, n).write(), 1_300);
    }
    assert!(!i.due(1_300));
    i.take(&w(0), &ev(Kind::Flow, 1, 5).write(), 1_300);
    assert!(i.due(1_300), "a lane is half full");
    let c = i.cut(1_300);
    i.saved(c, 1_300);
    let mut j = Intake::<8>::new();
    j.take(&w(0), &ev(Kind::Flow, 1, 1).write(), 0);
    let c = j.cut(0);
    j.saved(c, 0);
    j.take(&w(1), &ev(Kind::Detection, 1, 1).write(), 1);
    assert!(j.due(1), "a save of ordinary events does not make an alert wait");
    // an alert that has to wait its second hides no lane that fills up
    i.take(&w(1), &ev(Kind::Detection, 1, 3).write(), 1_300);
    i.take(&w(0), &ev(Kind::Flow, 1, 6).write(), 1_300);
    let c = i.cut(1_300);
    i.saved(c, 1_300);
    i.take(&w(1), &ev(Kind::Detection, 1, 4).write(), 1_400);
    assert!(!i.due(1_400));
    for n in 7..=10 {
        i.take(&w(0), &ev(Kind::Flow, 1, n).write(), 1_400);
    }
    assert!(i.due(1_400));
    let c = i.cut(3_000);
    i.saved(c, 3_000);
    i.take(&Writer::new(0, 1, true, &[]), &ev(Kind::Flow, 1, 11).write(), 3_000);
    assert!(i.waiting() == 0 && !i.due(62_999) && i.due(63_000), "a loss is saved too");
}

#[test]
fn many_events_are_due_before_a_lane_is_half_full() {
    static BIG: std::sync::Mutex<Intake<{ 4 * WAIT_EVENTS }>> = std::sync::Mutex::new(Intake::new());
    let mut i = BIG.lock().unwrap();
    for n in 1..WAIT_EVENTS as u64 {
        i.take(&w(0), &ev(Kind::Flow, 1, n).write(), 0);
    }
    assert!(!i.due(0));
    i.take(&w(0), &ev(Kind::Name, 1, WAIT_EVENTS as u64).write(), 0);
    assert!(i.due(0));
}

#[test]
fn a_clock_that_goes_back_does_not() {
    let mut i = Intake::<8>::new();
    i.take(&w(0), &ev(Kind::Flow, 1, 1).write(), 500);
    i.take(&w(0), &ev(Kind::Flow, 1, 2).write(), 20);
    i.cut(0);
    assert_eq!(i.events().map(|k| k.received).collect::<Vec<_>>(), [500, 500]);
}

fn by(device: u32, e: Event) -> [u8; RECORD] {
    Event { device, ..e }.write()
}

#[test]
fn a_flood_of_one_device_takes_no_room_from_the_others() {
    let mut i = Intake::<16>::new();
    assert_eq!(Intake::<16>::SHARE, 4);
    let mut n = 0;
    let mut t = |i: &mut Intake<16>, who: &Writer, device, kind, now| {
        n += 1;
        i.take(who, &by(device, ev(kind, 1, n)), now)
    };
    for k in 1..=1000 {
        assert_eq!(t(&mut i, &w(0), 9, Kind::Flow, k), if k <= 4 { Taken::Kept } else { Taken::Lost(Why::TooMany) });
    }
    assert!(!i.due(1000), "it does not make the disk write more often either");
    let other = Writer::new(0, 8, true, &ALL);
    assert_eq!(t(&mut i, &other, 9, Kind::Flow, 1001), Taken::Kept, "the same number of another tenant");
    assert_eq!(t(&mut i, &w(0), 9, Kind::Name, 1001), Taken::Kept, "another kind");
    for d in 1..=8 {
        assert_eq!(t(&mut i, &w(0), d, Kind::Flow, 1001), Taken::Kept);
    }
    let c = i.cut(1002);
    let flow = Many { tenant: 7, device: 9, kind: Kind::Flow, count: 996, from: 5, to: 1000 };
    assert_eq!(i.many().copied().collect::<Vec<_>>(), [flow]);
    assert_eq!(i.losses().copied().collect::<Vec<_>>(), [Loss { source: 0, why: Why::TooMany, count: 996, first: (1, 5), last: (1, 1000), from: 5, to: 1000 }]);
    // what an open batch holds counts as well, and what is above goes into the next one
    assert_eq!(t(&mut i, &w(0), 9, Kind::Flow, 1003), Taken::Lost(Why::TooMany));
    assert_eq!((i.cut(1004), i.many().copied().collect::<Vec<_>>()), (c, vec![flow]), "the same batch again");
    assert!(i.saved(c, 1005));
    assert_eq!(i.many().count(), 0);
    for k in 0..5 {
        assert_eq!(t(&mut i, &w(0), 9, Kind::Flow, 1006), if k < 4 { Taken::Kept } else { Taken::Lost(Why::TooMany) }, "a save frees its share");
    }
    let c = i.cut(1007);
    assert_eq!(i.many().map(|m| (m.count, m.from, m.to)).collect::<Vec<_>>(), [(2, 1003, 1006)]);
    assert!(i.saved(c, 1008));
    i.cut(1009);
    assert_eq!((i.many().count(), i.losses().count()), (0, 0));
    // one number, two tenants, both above
    let mut i = Intake::<4>::new();
    for (n, who) in (1..).zip([w(0), other, w(0), other, other]) {
        i.take(&who, &by(9, ev(Kind::Flow, 1, n)), 1);
    }
    i.cut(1);
    assert_eq!(i.many().map(|m| (m.tenant, m.count)).collect::<Vec<_>>(), [(7, 1), (8, 2)]);
}

/// The most that there can be: four devices fill each lane before a batch is saved, and four others after it.
#[test]
fn every_device_above_its_share_is_named() {
    let (mut i, mut n) = (Intake::<16>::new(), 0);
    let mut flood = |i: &mut Intake<16>, from: u32, times: u64| {
        for (kind, device) in ALL.into_iter().flat_map(|k| (from..from + 4).map(move |d| (k, d))) {
            for _ in 0..times {
                n += 1;
                i.take(&w(0), &by(device, ev(kind, 1, n)), 1);
            }
        }
    };
    flood(&mut i, 0, 4);
    let c = i.cut(1);
    assert_eq!((c.events, i.many().count()), (96, 0));
    flood(&mut i, 0, 2);
    i.saved(c, 1);
    flood(&mut i, 4, 7);
    let c = i.cut(1);
    let mut want = vec![];
    for (devices, count) in [(0..4, 2), (4..8, 3)] {
        for (kind, device) in ALL.into_iter().flat_map(|k| devices.clone().map(move |d| (k, d))) {
            want.push(Many { tenant: 7, device, kind, count, from: 1, to: 1 });
        }
    }
    assert_eq!(i.many().copied().collect::<Vec<_>>(), want);
    assert_eq!((c.events, want.len()), (96, 48));
}

/// Random events, floods, faults and failed saves against plain lists: every number is in exactly one place.
#[test]
fn every_number_is_accounted_for() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut r = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for _ in 0..300 {
        let mut i = Intake::<16>::new();
        let (mut now, mut kept, mut disk, mut above) = (0, vec![], vec![], [0u64; 2]);
        let mut at = [(1u32, 0u64); 3];
        let (mut sent, mut lost, mut on_disk_lost) = ([0u64; 3], [0u64; 3], [0u64; 3]);
        for _ in 0..r(600) {
            now += r(400);
            let s = r(3) as usize;
            if r(60) == 0 {
                at[s] = (at[s].0 + 1, 0);
            }
            let skip = if r(10) == 0 { r(5) } else { 0 };
            at[s].1 += 1 + skip;
            sent[s] += 1 + skip;
            let k = if r(3) == 0 { ALL[r(5) as usize] } else { Kind::Name };
            // half of all from one device
            let mut rec = by(if r(2) == 0 { 1 } else { r(6) as u32 }, ev(k, at[s].0, at[s].1));
            if r(20) == 0 {
                rec[1] = 9;
            }
            let got = i.take(&w(s as u8), &rec, now);
            lost[s] += skip;
            match got {
                Taken::Kept => kept.push((s as u8, at[s].0, at[s].1)),
                Taken::Lost(y) => {
                    lost[s] += 1;
                    above[0] += u64::from(y == Why::TooMany);
                }
                other => panic!("{other:?}"),
            }
            if r(4) == 0 {
                assert_eq!(i.take(&w(s as u8), &rec, now), Taken::Again);
            }
            if i.due(now) {
                let c = i.cut(now);
                if r(3) != 0 {
                    disk.extend(i.events().map(|k| (k.writer.source, k.event.start, k.event.seq)));
                    i.losses().for_each(|l| on_disk_lost[usize::from(l.source)] += l.count);
                    i.many().for_each(|m| above[1] += m.count);
                    assert!(i.saved(c, now));
                }
            }
        }
        while i.waiting() > 0 || i.due(now + WAIT_MS) {
            let c = i.cut(now);
            disk.extend(i.events().map(|k| (k.writer.source, k.event.start, k.event.seq)));
            i.losses().for_each(|l| on_disk_lost[usize::from(l.source)] += l.count);
            i.many().for_each(|m| above[1] += m.count);
            assert!(i.saved(c, now));
        }
        assert_eq!(disk, kept, "all that was kept, once, in order");
        assert_eq!(on_disk_lost, lost);
        assert_eq!(above[0], above[1], "each is named once");
        for s in 0..3u8 {
            assert_eq!(sent[usize::from(s)], disk.iter().filter(|d| d.0 == s).count() as u64 + lost[usize::from(s)]);
        }
    }
}

#[test]
fn the_size_that_the_documentation_names() {
    let each = (size_of::<Intake<1025>>() - size_of::<Intake<1>>()) / 1024;
    assert_eq!(each, 616);
}
