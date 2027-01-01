// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! When the Wi-Fi group keys are made new. Every station shares them, so one that left or was put out can still read
//! broadcast traffic with them until they change. The change disconnects everybody for some seconds (the stations join
//! again with new keys), so it happens for two reasons only: once in the night, and when the owner removes a device.
//! Where the local time is not known, "the night" is a time when the Wi-Fi is hardly used ([`Quiet`]): 04:00 UTC is the
//! evening in the western United States.
//! Pure: the caller makes the keys, tells the time and reports the result.
//!
//! The state is never "done" while the old key is in use: a change that fails stays pending, and is tried again.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Night,
    Removed,
}

impl Cause {
    pub fn name(self) -> &'static str {
        match self {
            Cause::Night => "night",
            Cause::Removed => "device-removed",
        }
    }
}

/// The hour of the night, minutes after local midnight: 04:00 to 05:00 (the radio's own calibration has 03:00).
pub const NIGHT: core::ops::Range<u16> = 240..300;
/// A key younger than this is not changed in the night.
pub const MIN_AGE_MS: u64 = 12 * 3_600_000;
/// Without a clock, or when no night came: the longest a key is used.
pub const MAX_AGE_MS: u64 = 36 * 3_600_000;
/// Removals that come together are one change.
pub const COLLECT_MS: u64 = 3_000;
/// [`Quiet`]: a stretch this long with fewer frames than this from all stations together. Not measured in a home yet; a
/// call or a film is far above it, and with a home that is never this quiet `MAX_AGE_MS` decides.
pub const QUIET_MS: u64 = 600_000;
pub const QUIET_FRAMES: u64 = 2_000;
const QUICK_TRIES: u32 = 25;
const QUICK_MS: u64 = 200;
const SLOW_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Open {
    cause: Cause,
    since: u64,
    next: u64,
    tries: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupKey {
    open: Option<Open>,
    last: Option<(Cause, u64)>,
    removed_at: u64,
}

impl GroupKey {
    pub const fn new() -> Self {
        GroupKey { open: None, last: None, removed_at: 0 }
    }

    /// The owner removed a device. More removals before the change belong to it.
    pub fn removed(&mut self, now: u64) {
        self.removed_at = now;
        match &mut self.open {
            Some(o) if o.cause == Cause::Removed => {}
            // a change for the night that is still being tried now has the stronger reason; its tries go on
            Some(o) => o.cause = Cause::Removed,
            None => self.open = Some(Open { cause: Cause::Removed, since: now, next: now + COLLECT_MS, tries: 0 }),
        }
    }

    /// When a device was removed last: it may know every key made up to then.
    pub fn removed_at(&self) -> u64 {
        self.removed_at
    }

    /// Once per loop pass. `made`: when the keys in use were made (any reason: a restart of the access point makes new
    /// ones too), None while there are none. `local_min`: minutes after local midnight, None when the local time is not
    /// known; then `quiet` decides instead.
    /// Some(cause): change them now, then call `result`.
    pub fn tick(&mut self, now: u64, made: Option<u64>, local_min: Option<u16>, quiet: bool) -> Option<Cause> {
        let made = made?;
        if self.open.is_some_and(|o| made > o.since) {
            self.open = None; // made new for another reason since: nobody who left knows them
        }
        if self.open.is_none() {
            let age = now.saturating_sub(made);
            if age >= MAX_AGE_MS || (age >= MIN_AGE_MS && local_min.map_or(quiet, |m| NIGHT.contains(&m))) {
                self.open = Some(Open { cause: Cause::Night, since: now, next: now, tries: 0 });
            }
        }
        let o = self.open.as_mut()?;
        if now < o.next {
            return None;
        }
        o.tries = o.tries.saturating_add(1);
        o.next = now + if o.tries < QUICK_TRIES { QUICK_MS } else { SLOW_MS };
        Some(o.cause)
    }

    /// The change `tick` asked for: `ok` only when the new keys are in the radio and everybody was disconnected.
    pub fn result(&mut self, now: u64, ok: bool) {
        if let (true, Some(o)) = (ok, self.open) {
            self.last = Some((o.cause, now));
            self.open = None;
        }
    }

    /// (what is waiting and since when, what was done last and when)
    pub fn status(&self) -> (Option<At>, Option<At>) {
        (self.open.map(|o| (o.cause, o.since)), self.last)
    }

    /// The quick tries are used up: worth a warning.
    pub fn stuck(&self) -> bool {
        self.open.is_some_and(|o| o.tries >= QUICK_TRIES)
    }
}

/// A cause and when (ms since the start).
pub type At = (Cause, u64);

/// Which group keys are in the radio, and which were made but did not get there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    /// When those in use were made.
    used: Option<u64>,
    /// When those were made that stations may have been given since, and that are not (all) in the radio.
    owed: Option<u64>,
    /// The group key of those is in the radio, and only the management key is missing.
    group_in: bool,
}

impl Keys {
    pub const fn new() -> Self {
        Keys { used: None, owed: None, group_in: false }
    }
    /// A group key that the radio has is not installed again: that would start its packet numbers from the beginning, and two
    /// broadcast frames would go out under one number.
    pub fn group_in(&self) -> bool {
        self.owed.is_some() && self.group_in
    }
    pub fn in_use(&self) -> Option<u64> {
        self.used
    }
    /// Keys went to the radio. `again`: those of an earlier try. `group`: the group key is there. `all`: every key that has to be
    /// there is there. Who joins between a failed try and the one that works was given the new keys and hears no broadcast until then.
    pub fn made(&mut self, now: u64, again: bool, group: bool, all: bool) {
        if all {
            *self = Keys { used: Some(if again { self.owed.unwrap_or(now) } else { now }), ..Keys::new() };
            return;
        }
        if !again {
            self.owed = Some(now);
        }
        self.group_in = group;
    }
    /// Install the same keys again, and disconnect nobody: whoever joined in between was given them. Not when a device was
    /// removed after they were made (`newer_than`): it may know them.
    pub fn again(&self, newer_than: u64) -> bool {
        self.owed.is_some_and(|t| t > newer_than)
    }
    /// Nobody has the keys of the failed try any more.
    pub fn lost(&mut self) {
        (self.owed, self.group_in) = (None, false);
    }
}

/// Is the Wi-Fi hardly used? Whole stretches of `QUIET_MS` are looked at, so the answer is at most that old; a busy
/// stretch that has begun counts at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quiet {
    from: Option<(u64, u64)>,
    last: bool,
}

impl Quiet {
    pub const fn new() -> Self {
        Quiet { from: None, last: false }
    }

    /// `frames`: all frames from stations since the start.
    pub fn look(&mut self, now: u64, frames: u64) -> bool {
        let (t0, f0) = *self.from.get_or_insert((now, frames));
        let few = frames.saturating_sub(f0) < QUIET_FRAMES;
        if now.saturating_sub(t0) >= QUIET_MS {
            self.last = few;
            self.from = Some((now, frames));
        }
        self.last && few
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const H: u64 = 3_600_000;

    #[test]
    fn once_a_night_and_not_for_a_young_key() {
        let mut g = GroupKey::new();
        assert_eq!(g.tick(20 * H, None, Some(250), false), None, "no access point, no keys");
        assert_eq!(g.tick(20 * H, Some(19 * H), Some(250), false), None);
        assert_eq!(g.tick(32 * H, Some(19 * H), Some(239), false), None);
        assert_eq!(g.tick(32 * H, Some(19 * H), Some(240), false), Some(Cause::Night));
        g.result(32 * H, true);
        for m in 241..300 {
            assert_eq!(g.tick(32 * H + u64::from(m) * 1000, Some(32 * H), Some(m), false), None);
        }
        assert_eq!(g.status(), (None, Some((Cause::Night, 32 * H))));
    }

    #[test]
    fn without_a_clock_the_age_decides() {
        let mut g = GroupKey::new();
        assert_eq!(g.tick(MAX_AGE_MS - 1, Some(0), None, false), None);
        assert_eq!(g.tick(MAX_AGE_MS, Some(0), None, false), Some(Cause::Night));
        // the longest a key lives when every night comes: started just too late for one
        let mut g = GroupKey::new();
        let start = 16 * H + 1; // 16:00: at 04:00 it is one millisecond too young, at 04:01 it is not
        assert_eq!(g.tick(28 * H, Some(start), Some(240), false), None);
        assert_eq!(g.tick(28 * H + 60_000, Some(start), Some(241), false), Some(Cause::Night));
    }

    #[test]
    fn removals_together_are_one_change() {
        let mut g = GroupKey::new();
        g.removed(1000);
        g.removed(2000);
        assert_eq!(g.tick(3999, Some(0), None, false), None);
        assert_eq!(g.tick(4000, Some(0), None, false), Some(Cause::Removed));
        g.result(4001, true);
        assert_eq!(g.tick(4002, Some(4001), None, false), None);
        g.removed(5000); // the next one starts its own
        assert_eq!(g.tick(8000, Some(4001), None, false), Some(Cause::Removed));
    }

    #[test]
    fn a_failure_is_never_done() {
        let mut g = GroupKey::new();
        g.removed(0);
        let (mut asked, mut t) = (0, 0);
        while t < 600_000 {
            if g.tick(t, Some(0), None, false).is_some() {
                asked += 1;
                g.result(t, false);
            }
            t += 100;
        }
        assert!(g.stuck() && (30..=40).contains(&asked), "{asked}");
        assert_eq!(g.status(), (Some((Cause::Removed, 0)), None));
        // a removal while the night change is being tried is the reason from then on
        let mut g = GroupKey::new();
        assert_eq!(g.tick(MAX_AGE_MS, Some(0), None, false), Some(Cause::Night));
        g.removed(MAX_AGE_MS + 1);
        assert_eq!(g.status().0.unwrap().0, Cause::Removed);
    }

    #[test]
    fn keys_made_for_another_reason_count() {
        let mut g = GroupKey::new();
        g.removed(1000);
        assert_eq!(g.tick(9000, Some(1500), None, false), None, "the access point started again after the removal");
        assert_eq!(g.status(), (None, None));
    }

    #[test]
    fn without_the_local_time_a_quiet_wifi_decides() {
        let mut g = GroupKey::new();
        assert_eq!(g.tick(11 * H, Some(0), None, true), None, "too young");
        assert_eq!(g.tick(20 * H, Some(0), None, false), None, "somebody uses it");
        assert_eq!(g.tick(20 * H, Some(0), Some(600), true), None, "the local time is known: quiet at 10:00 is no night");
        assert_eq!(g.tick(20 * H, Some(0), None, true), Some(Cause::Night));
    }

    #[test]
    fn quiet_is_a_whole_stretch_and_ends_at_once() {
        let mut q = Quiet::new();
        assert!(!q.look(0, 50), "nothing is known at the start");
        assert!(!q.look(QUIET_MS - 1, 60));
        assert!(q.look(QUIET_MS, 60));
        assert!(q.look(QUIET_MS + 1000, 60 + QUIET_FRAMES - 1));
        assert!(!q.look(QUIET_MS + 2000, 60 + QUIET_FRAMES), "a call began");
        assert!(!q.look(2 * QUIET_MS, 60 + QUIET_FRAMES), "that stretch was busy");
        assert!(q.look(3 * QUIET_MS, 60 + QUIET_FRAMES + 1));
    }

    #[test]
    fn a_failed_installation() {
        let mut k = Keys::new();
        k.made(100, false, true, true);
        assert_eq!((k.in_use(), k.again(0)), (Some(100), false));
        // the radio refuses the next ones: the old stay in use, and the same are tried again, as often as it takes
        k.made(500, false, false, false);
        assert_eq!((k.in_use(), k.again(0), k.again(499)), (Some(100), true, true));
        k.made(510, true, false, false);
        assert!(k.again(499));
        // they are as old as when they were made, not as when they got there
        k.made(900, true, true, true);
        assert_eq!((k.in_use(), k.again(0)), (Some(500), false));
        // a device removed after they were made may know them: new ones
        k.made(1_000, false, false, false);
        assert!(!k.again(1_000) && !k.again(1_001) && k.again(999));
        k.made(1_200, false, true, true);
        assert_eq!((k.in_use(), k.again(0)), (Some(1_200), false));
        // only the management key is missing: the group key stays as it is, as often as it takes
        k.made(1_500, false, true, false);
        assert!(k.group_in() && k.again(0));
        k.made(1_510, true, true, false);
        assert!(k.group_in());
        k.made(1_520, true, true, true);
        assert_eq!((k.in_use(), k.group_in()), (Some(1_500), false));
        // new keys after that: the group key has to go in again
        k.made(1_600, false, true, false);
        k.made(1_700, false, false, false);
        assert!(!k.group_in());
        k.made(1_710, true, true, true);
        // the server was started again and has them no more
        k.made(2_000, false, false, false);
        k.lost();
        assert_eq!((k.in_use(), k.again(0), k.group_in()), (Some(1_700), false, false));
    }
}
