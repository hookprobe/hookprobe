#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Joins, leaves and the node's own resets through the watch over our own Wi-Fi clients (os/rf/radio-environment,
// `own_clients`). The checks are here and not in os/rf/rf-fuzz. Four bytes say the limits, then three an event: what,
// who, how long after the last. What must hold:
//   - the returns are those a second account finds by going back through everything that happened;
//   - "dropping" and "settled" take turns, and a number that is said reaches its limit;
//   - what it has learned stays in its order, and only a window that closes adds to it;
//   - the usual number is the largest of the windows it says it learned, held to its most, once it has enough of them;
//   - a watch started again from what was learned has learned the same.
use libfuzzer_sys::fuzz_target;
use radio_environment::{own_clients::{Change, Config, Learned, Watch}, Key};

#[derive(Clone, Copy, PartialEq)]
enum Was {
    Here(u8),
    Joined(u8),
    Left(u8),
    OwnDoing,
}

/// Whether client `who`, who joins at `now`, is back soon after a leave that counts.
fn is_return(log: &[(u64, Was)], who: u8, now: u64, cfg: &Config) -> bool {
    // only what came after the node last made everybody leave
    let own = log.iter().rposition(|(_, was)| *was == Was::OwnDoing);
    let quiet_until = own.map_or(0, |at| log[at].0 + cfg.own_doing_ms);
    let since = &log[own.map_or(0, |at| at + 1)..];
    // the first leave after the last join is the one that ended a connection; being already here is no join, and counts
    // for one only where nothing else is known of the client
    let joined = since.iter().rposition(|(_, was)| *was == Was::Joined(who)).or_else(|| {
        let first = since.iter().position(|(_, was)| *was == Was::Here(who))?;
        Some(first)
    });
    let Some(joined) = joined else { return false };
    let left = since[joined + 1..].iter().find(|(_, was)| *was == Was::Left(who));
    left.is_some_and(|(at, _)| now - at <= cfg.back_within_ms && *at >= quiet_until)
}

fuzz_target!(|data: &[u8]| {
    let Some((&[a, b, c, d], events)) = data.split_first_chunk() else { return };
    let windows = 1 + a % 32;
    let cfg = Config {
        back_within_ms: 1 + b as u64,
        window_ms: 64 + 8 * c as u64,
        windows,
        learn: 1 + (a / 32) % windows,
        times: 2 + (d & 3) as u16,
        least: 1 + (d >> 2 & 7) as u16,
        usual_at_most: (d >> 5) as u16,
        own_doing_ms: 3 * b as u64,
    };
    let key = Key::new(1, 2);
    let mut watch = Watch::new(cfg, key, 0).expect("these limits can work");
    // eight clients, none of which shares a place with another under this key: `returns` below would show it
    let address = |who: u8| [2, 0, 0, 0, 0, who];
    let (mut log, mut now, mut returns, mut said) = (Vec::new(), 0u64, 0u64, Vec::new());
    for [what, who, wait] in events.as_chunks::<3>().0 {
        let who = who % 8;
        now += *wait as u64;
        let (stood, before, closed) = (said.len(), watch.learned(), watch.stats().windows);
        match what % 8 {
            0..=2 => {
                returns += is_return(&log, who, now, &cfg) as u64;
                log.push((now, Was::Joined(who)));
                watch.joined(&address(who), now, |c| said.push(c));
            }
            3..=5 => {
                log.push((now, Was::Left(who)));
                watch.left(&address(who), now, |c| said.push(c));
            }
            6 if what & 0x80 != 0 => {
                log.push((now, Was::OwnDoing));
                watch.own_doing(now, |c| said.push(c));
            }
            6 => {
                log.push((now, Was::Here(who)));
                watch.already_here(&address(who));
            }
            _ => watch.tick(now, |c| said.push(c)),
        }
        assert_eq!(watch.stats().returns, returns);
        for change in &said[stood..] {
            match change {
                Change::Dropping(d) => assert!(d.returns as u32 >= (d.usual as u32 * cfg.times as u32).max(cfg.least as u32) && d.usual <= cfg.usual_at_most && (1..=8).contains(&d.clients)),
                Change::Settled(s) => assert!(s.windows >= 1),
            }
        }
        let learned = watch.learned();
        let known = learned.windows();
        assert!(known.len() <= windows as usize);
        // what it had learned is still there in its order, moved along by no more windows than have closed
        let closed = (watch.stats().windows - closed) as usize;
        let old = before.windows();
        assert!((0..=closed.min(known.len())).any(|new| old.ends_with(&known[..known.len() - new]) && (known.len() == old.len() + new || known.len() == windows as usize)));
        let usual = (known.len() >= cfg.learn as usize).then(|| known.iter().copied().max().unwrap_or(0).min(cfg.usual_at_most));
        assert_eq!(watch.usual(), usual);
        assert_eq!(Learned::new(cfg.window_ms, known), Some(learned));
        let next = Watch::resumed(cfg, key, now, &learned).expect("its own windows fit it");
        assert_eq!((next.learned(), next.usual(), next.stands()), (learned, usual, false));
    }
    assert!(said.iter().enumerate().all(|(k, c)| matches!(c, Change::Dropping(_)) == (k % 2 == 0)));
    assert_eq!(watch.stands(), said.len() % 2 == 1);
    let stats = watch.stats();
    assert!(stats.returns <= stats.leaves && stats.returns <= stats.joins && stats.clock_back == 0);
});
