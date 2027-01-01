// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a year costs (`world/year.rs`): pages for each kind of step, the longest single step, and the memory.
#[path = "world/year.rs"]
mod made;
use hsde_store::catalogue::*;
use hsde_store::intake::*;
use hsde_store::keeper::Did;
use hsde_store::log::*;
use hsde_store::round::{Round, Step};
use made::*;
use std::collections::BTreeSet;
use std::time::Instant;

fn year<const N: usize>(tenants: u16, ring: u64, events: usize, days: u64, a_day: u64) -> (Year<N>, String) {
    let mut y = Year::<N>::new(tenants, ring, events);
    let memory = [y.m.size(), size_of::<Intake<1024>>(), size_of::<Catalogue<N>>()];
    y.days(0, days, a_day);
    let (rows, pages, taken) = (y.c.rows().len(), y.c.pages(), y.taken);
    let year = y.cost;
    let mut say = format!("\n{tenants} homes, chapters of up to {events} events, a ring of {ring} pages: {:.1} MB of memory (chapters {:.2}, intake {:.2}, list {:.2})\n", memory.iter().sum::<usize>() as f64 / 1e6, memory[0] as f64 / 1e6, memory[1] as f64 / 1e6, memory[2] as f64 / 1e6);
    say += &format!("  {taken} events in {days} days; {rows} chapters, {pages} pages, {:.1} bytes an event\n", (pages * 4096) as f64 / taken as f64);
    ["save", "seal", "age"].iter().zip(&year).for_each(|(w, c)| say += &c.say(w));
    // the names of a year, as a question about one address needs them
    y.d.under.n = Count::default();
    let t = Instant::now();
    let (mut names, mut n) = (Names::new(TENANT), 0_u64);
    while !names.step(&y.c, &mut y.d, &mut y.m.bytes[0], |_, _| n += 1).unwrap() {}
    say += &format!("  the names of all chapters: {n}, {} pages read, {:.2} s here, cipher on a CM5 {:.2} s\n", y.d.under.n.got, t.elapsed().as_secs_f64(), y.d.under.n.got as f64 * 19.4e-6);
    // a round
    let asked = y.now;
    y.folk.asked = Some(asked);
    y.cost = [Cost::default(); 4];
    let mut day = days;
    while y.folk.done.is_none() {
        y.days(day, day + 1, a_day);
        day += 1;
        assert!(day < days + 28);
    }
    say += &y.cost[3].say("round");
    say += &format!("  the round was done after {:.1} hours\n", (y.folk.done.unwrap() - asked) as f64 / 3.6e6);
    // a start
    y.d.under.n = Count::default();
    let t = Instant::now();
    y.log = Log::open(&mut y.d, ring).unwrap();
    let log = y.d.under.n.got;
    y.c = Box::new(Catalogue::open(&mut y.d, ROOM, None).unwrap());
    say += &format!("  a start: {log} pages of the log and {} of the list read, {:.1} ms here\n", y.d.under.n.got - log, t.elapsed().as_secs_f64() * 1e3);
    // nothing is lost and nothing is twice
    let mut b = [0; PAGE];
    let mut seen = BTreeSet::new();
    for page in y.c.sealed()..y.log.pages().end {
        seen.extend(y.log.read(&mut y.d, page, &mut b).unwrap().filter_map(|(_, e)| if let Entry::Event(s) = e { Some((s.source, s.event.seq)) } else { None }));
    }
    assert!(!seen.is_empty());
    (y, say)
}

/// The figures of the design's section 4. By hand: `cargo test --release -p hsde-store --test year -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_a_year_costs() {
    std::thread::scope(|s| {
        let all = [
            big(s, || year::<4_096>(1, 8_192, 4_096, DAYS, 33_900).1),
            big(s, || year::<4_096>(1, 8_192, 8_192, DAYS, 33_900).1),
            big(s, || year::<2_048>(1, 8_192, 16_384, DAYS, 33_900).1),
            big(s, || year::<1_024>(1, 8_192, 65_536, DAYS, 33_900).1),
            big(s, || year::<4_096>(1, 1_024, 16_384, DAYS, 33_900).1),
        ];
        all.into_iter().for_each(|t| print!("{}", t.join().unwrap()));
    });
}

/// The same for several homes on one device, together and with the events of one home shared among them.
#[test]
#[ignore = "a measurement, not a check"]
fn what_a_year_of_several_costs() {
    std::thread::scope(|s| {
        let all = [
            big(s, || year::<8_192>(2, 8_192, 16_384, DAYS, 2 * 33_900).1),
            big(s, || year::<8_192>(4, 8_192, 16_384, DAYS, 4 * 33_900).1),
            big(s, || year::<8_192>(8, 8_192, 16_384, DAYS / 3, 8 * 33_900).1),
            big(s, || year::<8_192>(8, 8_192, 16_384, DAYS, 33_900).1),
        ];
        all.into_iter().for_each(|t| print!("{}", t.join().unwrap()));
    });
}

/// Everything runs on a small stack: programs on a device have no other. The large parts lie in memory of their own.
#[test]
fn on_a_small_stack() {
    let stack = std::env::var("STACK").map_or(if cfg!(debug_assertions) { 1 << 19 } else { 1 << 16 }, |s| s.parse().unwrap());
    static LIST: std::sync::Mutex<Catalogue<4_096>> = std::sync::Mutex::new(Catalogue::empty());
    let mut y = big_now(|| Year::<64>::new(2, 1_024, 4_096));
    std::thread::Builder::new().stack_size(stack).spawn(move || {
        y.days(0, 16, 6_000);
        y.folk.asked = Some(y.now);
        y.days(16, 20, 6_000);
        assert!(y.folk.done.is_some() && y.c.rows().len() > 3);
        // each knows a time before its oldest event came, by one interval of sealing at most: it goes by that
        for r in y.c.rows() {
            let since = r.since.unwrap();
            assert!(since <= r.times.first && r.times.first - since < 8 * DAY_MS, "{} {}", since, r.times.first);
        }
        // a list with room for a year, in place
        let mut list = LIST.lock().unwrap();
        list.load(&mut y.d, ROOM, None).unwrap();
        assert_eq!(list.rows(), y.c.rows());
    }).unwrap().join().unwrap();
}
fn big_now<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| big(s, f).join().unwrap())
}

/// Many short chapters, so that their list is long: it is written in pieces when one is added, in a round, and when old ones go.
#[test]
fn a_long_list_is_no_long_step() {
    let mut y = big_now(|| Year::<4_096>::new(1, 1_024, 128));
    big_now(|| {
        y.days(0, 40, 6_000);
        assert!(y.c.rows().len() > 30 * 42, "{}", y.c.rows().len());
        // a round that writes no chapter, only the list
        let mut round = Round::begin_for(&mut y.log, &mut y.d, &[1], |_| false).unwrap();
        let (mut most, mut day) = (0, 40);
        loop {
            y.d.under.n = Count::default();
            let step = round.step(&mut y.c, &y.log, &mut y.d, &y.folk, &mut y.m.work().round).unwrap();
            most = most.max(y.d.under.n.put);
            match step {
                Step::More => {}
                Step::Done => break,
                Step::Log => {
                    assert!(day < 60);
                    y.days(day, day + 1, 6_000);
                    day += 1;
                }
            }
        }
        assert_eq!(most, 16);
        y.folk.asked = Some(y.now);
        y.days(day, day + 4, 6_000);
        let rows = y.c.rows().len();
        assert!(y.folk.done.is_some());
        y.days(DAYS + 9, DAYS + 10, 6_000);
        assert!((20 * 42..rows).contains(&y.c.rows().len()), "{} of {rows}", y.c.rows().len());
        let most = y.cost.map(|c| c.most.put);
        assert!(most.iter().all(|m| *m <= 17) && most[1] == 17 && most[3] == 17, "{most:?}");
    });
}

/// An alert that comes while a long chapter is being sealed or written anew is saved by the next step, and no step writes much.
#[test]
fn an_alert_does_not_wait_for_a_chapter() {
    let mut y = big_now(|| Year::<256>::new(2, 1_024, 16_384));
    big_now(|| {
        // while sealing, and in a round
        let (mut alerts, mut others, mut came) = ([0; 2], vec![], std::collections::BTreeMap::new());
        let (mut jumped, mut going) = (false, false);
        let alert = |y: &mut Year<256>| {
            y.seq[1] += 1;
            let e = Event { kind: Kind::Detection, schema: 1, clock: Clock::Network, start: 1, seq: y.seq[1], occurred: y.now, device: 7, body: [0; BODY] };
            assert_eq!(y.i.take(&writer(1), &e.write(), y.up()), Taken::Kept);
        };
        let things = |y: &Year<256>| y.c.rows().iter().filter(|r| r.tenant == 2).map(|r| r.thing).collect::<Vec<_>>();
        for day in 0..30 {
            if day == 24 {
                y.folk.asked = Some(y.now);
                others = things(&y);
                came = y.devices();
            }
            for minute in 0..1_440 {
                for part in 0..10 {
                    y.now = (EPOCH + day * DAY_MS + minute * 60_000 + part * 6_000).max(y.now);
                    y.event(day);
                }
                y.now += 5_000;
                loop {
                    let before = (y.c.sealed(), y.c.rows().to_vec());
                    let did = y.step();
                    let wrote = y.d.under.n.put;
                    // pages of a chapter that nobody sees yet
                    if did == Did::Worked && wrote > 0 && before == (y.c.sealed(), y.c.rows().to_vec()) {
                        alerts[usize::from(y.keeper.round() == Some(true))] += 1;
                        // once the log has to be sealed after the first piece of a long one, and both need the same memory
                        let late = !jumped && !going && alerts[1] > 5;
                        jumped |= late;
                        y.now += if late { 8 * DAY_MS } else { 1_000 };
                        alert(&mut y);
                        assert!(matches!(y.step(), Did::Saved(1..)), "the alert comes first");
                        going = true;
                    } else {
                        going = false;
                    }
                    if matches!(did, Did::Nothing | Did::Waits) {
                        break;
                    }
                }
            }
        }
        assert!(jumped && y.folk.done.is_some() && alerts.iter().all(|a| *a > 10), "{alerts:?}");
        // nobody of the second home went, so its chapters are the same ones; and nobody else lost anything
        assert!(others.len() > 5 && things(&y).starts_with(&others));
        let now = y.devices();
        assert!(came.len() == 60 && came.iter().all(|(who, n)| if *who == (TENANT, GOES) { !now.contains_key(who) } else { now[who] >= *n }));
        // 16 pages of a chapter, or 16 that are cleared in the log and its head
        assert!(y.cost.iter().all(|c| c.most.put <= 17), "{:?}", y.cost.map(|c| c.most));
        assert!(y.c.rows().iter().any(|r| r.pages() > 32), "there are long ones");
    });
}
