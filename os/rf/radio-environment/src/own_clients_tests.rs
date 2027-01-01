// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up clients and times throughout: no access point was recorded.

use super::*;

const SECOND: u64 = 1_000;
const WINDOW: u64 = 300 * SECOND;
/// Numbers for these tests, not operating points.
const CFG: Config = Config {
    back_within_ms: 30 * SECOND,
    window_ms: WINDOW,
    windows: 12,
    learn: 3,
    times: 4,
    least: 8,
    usual_at_most: 10,
    own_doing_ms: 60 * SECOND,
};

fn key() -> Key {
    Key::new(0x0123_4567_89AB_CDEF, 0x0F1E_2D3C_4B5A_6978)
}

fn client(n: u8) -> [u8; 6] {
    [0x02, 0x00, 0x5E, 0x00, 0x00, n]
}

/// A watch with the changes it said.
struct Home {
    watch: Watch,
    said: Vec<(u64, Change)>,
}

impl Home {
    fn new(cfg: Config) -> Self {
        Home { watch: Watch::new(cfg, key(), 0).unwrap(), said: Vec::new() }
    }
    fn join(&mut self, n: u8, at: u64) {
        let said = &mut self.said;
        self.watch.joined(&client(n), at, |c| said.push((at, c)));
    }
    fn leave(&mut self, n: u8, at: u64) {
        let said = &mut self.said;
        self.watch.left(&client(n), at, |c| said.push((at, c)));
    }
    fn tick(&mut self, at: u64) {
        let said = &mut self.said;
        self.watch.tick(at, |c| said.push((at, c)));
    }
    fn own_doing(&mut self, at: u64) {
        let said = &mut self.said;
        self.watch.own_doing(at, |c| said.push((at, c)));
    }
    /// `count` returns in the window that starts at `from`, over `clients` clients, each
    /// gone for two seconds.
    fn returns(&mut self, from: u64, count: u64, clients: u8) {
        for k in 0..count {
            let (n, at) = ((k % clients as u64) as u8, from + SECOND + k * 5 * SECOND);
            self.leave(n, at);
            self.join(n, at + 2 * SECOND);
        }
    }
    /// Five clients that joined at the start, and the windows to learn from, each with
    /// `usual` returns. The next window starts at the time given back.
    fn settled_in(usual: u64) -> (Self, u64) {
        let mut home = Home::new(CFG);
        (0..5).for_each(|n| home.join(n, 0));
        for k in 0..3 {
            home.returns(k * WINDOW, usual, 5);
        }
        home.tick(3 * WINDOW);
        assert_eq!((home.watch.usual(), &home.said[..]), (Some(usual as u16), &[][..]));
        (home, 3 * WINDOW)
    }
}

#[test]
fn clients_that_keep_coming_back_are_said_once_and_the_end_of_it_once() {
    let (mut home, from) = Home::settled_in(1);
    home.returns(from, 20, 4);
    // four times one is less than the least, so the eighth return is the one
    let at = from + SECOND + 7 * 5 * SECOND + 2 * SECOND;
    assert_eq!(home.said, [(at, Change::Dropping(Dropping { returns: 8, clients: 4, usual: 1 }))]);
    assert!(home.watch.stands());
    home.returns(from + WINDOW, 9, 4);
    home.returns(from + 2 * WINDOW, 2, 4);
    assert_eq!(home.said.len(), 1);
    home.tick(from + 3 * WINDOW);
    assert_eq!(home.said[1..], [(from + 3 * WINDOW, Change::Settled(Settled { windows: 2 }))]);
    assert!(!home.watch.stands());
    // the windows over the limit did not become the usual
    assert_eq!(home.watch.usual(), Some(2));
    // and it can be said again
    home.returns(from + 3 * WINDOW, 8, 1);
    assert_eq!(home.said.len(), 3);
    assert!(matches!(home.said[2].1, Change::Dropping(Dropping { returns: 8, clients: 1, usual: 2 })));
}

#[test]
fn the_limit_is_the_usual_times_over_and_never_under_the_least() {
    for (usual, limit) in [(0, 8), (2, 8), (3, 12), (7, 28)] {
        let (mut home, from) = Home::settled_in(usual);
        home.returns(from, limit - 1, 5);
        assert_eq!(home.said, [], "{usual}");
        let (mut home, from) = Home::settled_in(usual);
        home.returns(from, limit, 5);
        assert!(matches!(home.said[..], [(_, Change::Dropping(Dropping { returns, .. }))] if returns as u64 == limit), "{usual}: {:?}", home.said);
    }
}

#[test]
fn nothing_is_said_while_it_learns_and_a_bad_start_does_not_make_it_deaf() {
    let mut home = Home::new(CFG);
    (0..5).for_each(|n| home.join(n, 0));
    for k in 0..3 {
        assert_eq!(home.watch.usual(), None);
        home.returns(k * WINDOW, 40, 5);
    }
    assert_eq!(home.said, []);
    home.tick(3 * WINDOW);
    // forty was seen and ten is the most that is taken for usual
    assert_eq!(home.watch.usual(), Some(10));
    home.returns(3 * WINDOW, 40, 5);
    assert!(matches!(home.said[..], [(_, Change::Dropping(Dropping { returns: 40, usual: 10, .. }))]));
}

#[test]
fn people_who_come_and_go_are_no_returns() {
    let (mut home, from) = Home::settled_in(0);
    // gone for longer than the set time, by one millisecond
    for k in 0..8u64 {
        home.leave(k as u8 % 5, from + k * 35 * SECOND);
        home.join(k as u8 % 5, from + k * 35 * SECOND + 30 * SECOND + 1);
    }
    // twenty who were never here before, and twenty who leave for good
    (20..40).for_each(|n| home.join(n, from + 290 * SECOND));
    (20..40).for_each(|n| home.leave(n, from + 295 * SECOND));
    assert_eq!((home.said.len(), home.watch.stats().returns), (0, 0));
    // exactly the set time is a return
    home.join(39, from + 295 * SECOND + 30 * SECOND);
    assert_eq!(home.watch.stats().returns, 1);
}

#[test]
fn leaves_of_clients_that_are_not_connected_count_for_nothing() {
    let (mut home, from) = Home::settled_in(0);
    // as after a reset of the radio: hundreds of leaves of one client, then it joins
    home.leave(200, from);
    (0..460).for_each(|k| home.leave(200, from + k));
    home.join(200, from + 500);
    let stats = home.watch.stats();
    assert_eq!((stats.joins, stats.leaves, stats.leaves_unknown, stats.returns), (6, 0, 461, 0));
    // one that is connected leaves once, however often it is said
    (0..50).for_each(|k| home.leave(1, from + 1_000 + k));
    home.join(1, from + 2_000);
    assert_eq!((home.watch.stats().leaves, home.watch.stats().returns), (1, 1));
}

#[test]
fn what_the_node_did_itself_is_not_counted() {
    let (mut home, from) = Home::settled_in(0);
    home.returns(from, 7, 5);
    home.own_doing(from + 100 * SECOND);
    // everybody back, then off and on again within the set time
    (0..5).for_each(|n| home.join(n, from + 101 * SECOND));
    home.returns(from + 105 * SECOND, 10, 5);
    assert_eq!((home.watch.stats().returns, home.said.len()), (7, 0));
    // after it, returns are returns again; this window is not compared
    home.returns(from + 165 * SECOND, 20, 5);
    assert_eq!((home.watch.stats().returns, home.said.len()), (27, 0));
    home.tick(from + WINDOW);
    assert_eq!((home.watch.stats().set_aside, home.watch.usual()), (1, Some(0)));
    // and the next one is
    home.returns(from + WINDOW, 8, 5);
    assert_eq!(home.said.len(), 1);
}

#[test]
fn the_time_set_aside_reaches_into_the_next_window_and_no_further() {
    let (mut home, from) = Home::settled_in(0);
    home.own_doing(from + 280 * SECOND);
    (0..5).for_each(|n| home.join(n, from + 281 * SECOND));
    home.returns(from + WINDOW + 50 * SECOND, 20, 5);
    assert_eq!(home.said, []);
    home.returns(from + 2 * WINDOW, 8, 5);
    assert_eq!((home.said.len(), home.watch.stats().set_aside), (1, 2));
    // who leaves as it ends is counted, and who left just before is not
    let (mut home, from) = Home::settled_in(0);
    home.own_doing(from);
    (1..3).for_each(|n| home.join(n, from + SECOND));
    home.leave(1, from + 60 * SECOND - 1);
    home.leave(2, from + 60 * SECOND);
    (1..3).for_each(|n| home.join(n, from + 62 * SECOND));
    assert_eq!(home.watch.stats().returns, 1);
    // ending with the window, it does not reach the next
    let (mut home, from) = Home::settled_in(0);
    home.own_doing(from + 240 * SECOND);
    (0..5).for_each(|n| home.join(n, from + 241 * SECOND));
    home.returns(from + WINDOW, 8, 5);
    assert_eq!((home.said.len(), home.watch.stats().set_aside), (1, 1));
}

#[test]
fn a_reset_while_it_stands_does_not_end_it_by_itself() {
    let (mut home, from) = Home::settled_in(0);
    home.returns(from, 8, 5);
    home.own_doing(from + 200 * SECOND);
    home.tick(from + WINDOW);
    assert!(home.watch.stands() && home.said.len() == 1);
    home.tick(from + 2 * WINDOW);
    assert_eq!(home.said[1..], [(from + 2 * WINDOW, Change::Settled(Settled { windows: 1 }))]);
    // and the window it cut short counts when it goes on after it
    let (mut home, from) = Home::settled_in(0);
    home.returns(from, 8, 5);
    home.own_doing(from + 200 * SECOND);
    (0..5).for_each(|n| home.join(n, from + 201 * SECOND));
    home.returns(from + WINDOW, 8, 5);
    home.tick(from + 3 * WINDOW);
    assert_eq!(home.said[1..], [(from + 3 * WINDOW, Change::Settled(Settled { windows: 2 }))]);
}

#[test]
fn the_usual_is_the_busiest_of_the_last_windows_and_forgets() {
    let (mut home, from) = Home::settled_in(0);
    home.returns(from, 5, 5);
    for k in 1..=12 {
        home.tick(from + k * WINDOW);
        assert_eq!(home.watch.usual(), Some(5), "{k}");
    }
    home.tick(from + 13 * WINDOW);
    assert_eq!(home.watch.usual(), Some(0));
}

#[test]
fn a_long_quiet_time_and_a_clock_that_goes_back() {
    let (mut home, from) = Home::settled_in(1);
    home.returns(from, 8, 5);
    let later = from + 1_000_000_000 * WINDOW + 7;
    home.tick(later);
    assert_eq!(home.said.len(), 2);
    assert_eq!((home.watch.stats().windows, home.watch.usual()), (1_000_000_003, Some(0)));
    // the next window is where it should be
    home.tick(from + 1_000_000_001 * WINDOW - 1);
    assert_eq!(home.watch.stats().windows, 1_000_000_003);
    home.tick(from + 1_000_000_001 * WINDOW);
    assert_eq!(home.watch.stats().windows, 1_000_000_004);
    // a time before the last one is taken as the last one
    home.leave(1, 5);
    home.join(1, 4);
    assert_eq!((home.watch.stats().clock_back, home.watch.stats().returns), (2, 12));
    home.tick(u64::MAX);
}

#[test]
fn a_configuration_that_cannot_work_is_refused() {
    let bad = [
        Config { back_within_ms: 0, ..CFG },
        Config { window_ms: 0, ..CFG },
        Config { windows: 0, learn: 0, ..CFG },
        Config { windows: 33, ..CFG },
        Config { learn: 0, ..CFG },
        Config { learn: 13, ..CFG },
        Config { times: 1, ..CFG },
        Config { least: 0, ..CFG },
    ];
    assert!(bad.into_iter().all(|cfg| Watch::new(cfg, key(), 0).is_none()));
    for cfg in [CFG, Config { windows: 32, learn: 32, ..CFG }, Config { windows: 1, learn: 1, times: 2, least: 1, ..CFG }] {
        assert!(Watch::new(cfg, key(), 9).is_some());
    }
}

#[test]
fn it_says_what_it_is_and_prints_no_client() {
    for change in [Change::Dropping(Dropping { returns: 8, clients: 1, usual: 0 }), Change::Settled(Settled { windows: 1 })] {
        assert_eq!((change.stage(), change.privacy_class()), (Stage::Observation, PrivacyClass::PublicBroadcast));
        assert!(!change.raises_threat_alert_alone() && !change.establishes_identity());
    }
    let (home, _) = Home::settled_in(1);
    assert_eq!(format!("{:?}", home.watch), format!("Watch {{ stands: false, stats: {:?}, .. }}", home.watch.stats()));
}
