// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # unit-link
//!
//! Two decisions of a sensor unit's firmware that have no hardware and no cryptography in
//! them: what to do about the channel to the node now ([`Link`]), and whether the hardware
//! watchdog may be fed ([`Watch`]).
//!
//! ```text
//!            answer_within passes: wait longer than last time
//!          ┌───────────────────────────────────────────────┐
//!          ▼                                               │
//!       waiting ── the wait is over: Step::Ask ──────► asking ── answered ──► open
//!          ▲                                                                   │
//!          └──── silence, or the channel is old: Step::Closed ─────────────────┘
//! ```
//!
//! The rules are those of section 7 of `docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`:
//! a link or node that is lost is asked again with back-off while observations go on into
//! the buffer, and a firmware that hangs is restarted by its watchdog.
//!
//! - **The unit calls; it is never called.** Nothing that arrives while the link is waiting
//!   opens a channel.
//! - **A datagram that does not open is counted and changes nothing.** Anybody on the wire can
//!   send one, so it must not close a channel that is in use.
//! - **Waits double up to a limit, and half of each is drawn by lot**, so that the units of a
//!   node that restarts do not all call in the same moment.
//! - **Nothing here feeds or stops a watchdog.** [`Watch::may_feed`] is the answer to
//!   whether every stage of the main loop has done its work in time. Once one was late the
//!   answer stays no, and the hardware restarts the unit.
//!
//! No time here has been measured on a unit, so nothing has a default. `no_std`, no heap.

/// The times a [`Link`] works to, microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How long a call waits for the node's answer.
    pub answer_within_us: u64,
    /// The longest wait after the first call without an answer. It doubles with each more.
    pub first_wait_us: u64,
    /// No wait is longer than this.
    pub longest_wait_us: u64,
    /// An open channel on which nothing authentic came for this long is taken for lost. The
    /// node answers heartbeats, so this is several heartbeat periods. 0: never.
    pub silence_us: u64,
    /// An open channel older than this is given up for a new one with new keys. 0: never.
    pub renew_after_us: u64,
}

/// Why an open channel was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// Nothing authentic came for [`Config::silence_us`].
    Silence,
    /// It was older than [`Config::renew_after_us`].
    Age,
}

/// What to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// Call the node: draw new secrets and send the first message of a handshake. If that
    /// cannot be done, say so with [`Link::failed`].
    Ask,
    /// Wipe the channel's keys and stop sending. The next step asks for a new one.
    Closed(Closed),
}

/// Counts since the start. They stop at the top and never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub asked: u32,
    /// Calls that were given up: no answer in time, or [`Link::failed`].
    pub unanswered: u32,
    pub opened: u32,
    pub closed: u32,
    /// Datagrams that did not open, or came when nothing was expected.
    pub refused: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting { until: u64 },
    Asking { until: u64 },
    Open { since: u64, heard: u64 },
}

/// The channel's state as the main loop sees it.
#[derive(Debug, Clone)]
pub struct Link {
    cfg: Config,
    state: State,
    /// The longest the next wait may be.
    wait_us: u64,
    stats: Stats,
}

impl Link {
    /// The first step asks at once. `None`: an answer or a wait of no time at all, or a
    /// longest wait below the first.
    pub fn new(cfg: Config) -> Option<Self> {
        if cfg.answer_within_us == 0 || cfg.first_wait_us == 0 || cfg.longest_wait_us < cfg.first_wait_us {
            return None;
        }
        Some(Link { cfg, state: State::Waiting { until: 0 }, wait_us: cfg.first_wait_us, stats: Stats::default() })
    }

    /// What to do at `now_us`. `lot` is any random number, drawn for this call.
    pub fn step(&mut self, now_us: u64, lot: u32) -> Step {
        match self.state {
            State::Waiting { until } if now_us >= until => {
                self.state = State::Asking { until: now_us.saturating_add(self.cfg.answer_within_us) };
                self.stats.asked = self.stats.asked.saturating_add(1);
                Step::Ask
            }
            State::Asking { until } if now_us >= until => {
                self.failed(now_us, lot);
                Step::Nothing
            }
            State::Open { since, heard } => {
                let over = |limit: u64, from: u64| limit > 0 && now_us.saturating_sub(from) >= limit;
                let why = if over(self.cfg.silence_us, heard) {
                    Closed::Silence
                } else if over(self.cfg.renew_after_us, since) {
                    Closed::Age
                } else {
                    return Step::Nothing;
                };
                self.state = State::Waiting { until: now_us };
                self.stats.closed = self.stats.closed.saturating_add(1);
                Step::Closed(why)
            }
            _ => Step::Nothing,
        }
    }

    /// The call under way came to nothing: no secrets could be drawn, or its time is over.
    /// Waits between a half and the whole of the time that is due. No call under way:
    /// nothing changes.
    pub fn failed(&mut self, now_us: u64, lot: u32) {
        if !self.asking() {
            return;
        }
        self.stats.unanswered = self.stats.unanswered.saturating_add(1);
        let half = self.wait_us / 2;
        // half of 2^64 times 2^32 fits 128 bits, and the product shifted is below `half`
        let drawn = ((self.wait_us - half) as u128 * (lot as u128 + 1)) >> 32;
        self.state = State::Waiting { until: now_us.saturating_add(half).saturating_add(drawn as u64) };
        self.wait_us = self.wait_us.saturating_mul(2).min(self.cfg.longest_wait_us);
    }

    /// The handshake is complete: the node has proved who it is. `false`, and nothing
    /// changes, if no call is under way.
    pub fn answered(&mut self, now_us: u64) -> bool {
        if !self.asking() {
            self.refused();
            return false;
        }
        self.state = State::Open { since: now_us, heard: now_us };
        self.wait_us = self.cfg.first_wait_us;
        self.stats.opened = self.stats.opened.saturating_add(1);
        true
    }

    /// An authentic datagram came over the open channel.
    pub fn heard(&mut self, now_us: u64) {
        if let State::Open { heard, .. } = &mut self.state {
            *heard = now_us.max(*heard);
        }
    }

    /// A datagram came that did not open. Counted; nothing else changes.
    pub fn refused(&mut self) {
        self.stats.refused = self.stats.refused.saturating_add(1);
    }

    /// A call is under way and its answer is expected.
    pub fn asking(&self) -> bool {
        matches!(self.state, State::Asking { .. })
    }

    pub fn open(&self) -> bool {
        matches!(self.state, State::Open { .. })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }
}

/// Whether the watchdog may be fed: each of `N` stages of the main loop has to report that it
/// did its work, within its own time.
#[derive(Debug, Clone)]
pub struct Watch<const N: usize> {
    within_us: [u64; N],
    last_us: [u64; N],
    late: Option<usize>,
}

impl<const N: usize> Watch<N> {
    /// Each stage has its time from `now_us` on.
    pub fn new(within_us: [u64; N], now_us: u64) -> Self {
        Watch { within_us, last_us: [now_us; N], late: None }
    }

    /// `stage` did its work. A stage that does not exist is nobody's work and is ignored.
    pub fn done(&mut self, stage: usize, now_us: u64) {
        // what was late is found before its lateness is overwritten
        self.look(now_us);
        if let Some(last) = self.last_us.get_mut(stage) {
            *last = now_us.max(*last);
        }
    }

    /// Feed the watchdog now? No from the first time a stage was late.
    pub fn may_feed(&mut self, now_us: u64) -> bool {
        self.look(now_us);
        self.late.is_none()
    }

    /// The first stage that was late, for the report after the restart.
    pub fn late(&self) -> Option<usize> {
        self.late
    }

    fn look(&mut self, now_us: u64) {
        if self.late.is_none() {
            self.late = (0..N).find(|&i| now_us.saturating_sub(self.last_us[i]) > self.within_us[i]);
        }
    }
}

#[cfg(test)]
mod tests;
