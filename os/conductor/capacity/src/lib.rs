// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From the figures of a machine to one of three answers: hold, look, or more room is needed (ADR 0100 D5, proposed).
//!
//! It is arithmetic. The same readings and the same limits give the same answer, and every answer names the rule
//! that gave it and the figures it read. No model is asked, nothing is measured here, and nothing is done to a
//! machine: the caller brings the readings and the limits, and a person reads the answer.
//!
//! - A figure that is missing, too old, or read with a clock that is not set gives "hold: not known". It is never
//!   read as 0.
//! - A limit is a measurement that the caller brings. Without one the answer is "hold: not known" too.
//! - "More room is needed" comes only from what was measured, and only when it lasted. One high reading, and a line
//!   that will reach the limit later, both give "look".
//!
//! There is no answer that says "less room". An idle machine is no reason to stop it (ADR 0100 D8).
#![no_std]
#![forbid(unsafe_code)]

/// One reading of a figure: its value and the time it was read, in seconds of one clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub at_s: u64,
    pub value: u64,
}

/// The moment of the judgement, on the same clock as the readings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub at_s: u64,
    /// A clock that is not set gives times that mean nothing, so nothing is judged with it.
    pub clock_set: bool,
}

/// The three answers, the mildest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Advice {
    Hold,
    Look,
    MoreRoom,
}

/// The rule that gave an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Hold: everything that was read is inside its limits.
    Within,
    /// Hold, not known: there is no reading.
    Missing,
    /// Hold, not known: the newest reading is older than the limits allow.
    TooOld,
    /// Hold, not known: the clock of the judgement is not set.
    ClockNotSet,
    /// Hold, not known: the newest reading is later than the judgement.
    TimeAhead,
    /// Hold, not known: a reading is earlier than the one before it.
    OutOfOrder,
    /// Hold, not known: nobody has measured the limit.
    NoLimit,
    /// Hold, not known: too few readings, or too short a time, to say how fast a counter rises.
    TooFew,
    /// Look: the newest reading is near the limit or over it, and it has not lasted.
    HighOnce,
    /// Look: every reading of the last while is near the limit.
    Near,
    /// Look: the line through the last readings reaches the limit before the horizon.
    Trend,
    /// Look: a counter rises faster than the lower mark.
    Rising,
    /// More room: every reading of the last while is over the upper mark.
    Over,
    /// More room: a counter rises faster than the upper mark.
    Fast,
}

impl Rule {
    /// The name that a page or a report shows.
    pub const fn name(self) -> &'static str {
        match self {
            Rule::Within => "within limits",
            Rule::Missing => "not known: no reading",
            Rule::TooOld => "not known: the reading is too old",
            Rule::ClockNotSet => "not known: the clock is not set",
            Rule::TimeAhead => "not known: the reading is later than now",
            Rule::OutOfOrder => "not known: the readings are out of order",
            Rule::NoLimit => "not known: no limit was measured",
            Rule::TooFew => "not known: too few readings",
            Rule::HighOnce => "high, not yet for long",
            Rule::Near => "near the limit",
            Rule::Trend => "rising towards the limit",
            Rule::Rising => "the count rises",
            Rule::Over => "over the limit",
            Rule::Fast => "the count rises fast",
        }
    }

    /// True for the rules that say "hold" because a figure is not known.
    pub const fn not_known(self) -> bool {
        matches!(
            self,
            Rule::Missing | Rule::TooOld | Rule::ClockNotSet | Rule::TimeAhead | Rule::OutOfOrder | Rule::NoLimit | Rule::TooFew
        )
    }

    const fn advice(self) -> Advice {
        match self {
            Rule::Over | Rule::Fast => Advice::MoreRoom,
            Rule::HighOnce | Rule::Near | Rule::Trend | Rule::Rising => Advice::Look,
            _ => Advice::Hold,
        }
    }
}

/// The figures that a rule read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Read {
    /// The newest reading, if there is one.
    pub latest: Option<Reading>,
    /// How many readings lay in the time that was judged.
    pub count: u32,
    /// From the first of them to the last, in seconds.
    pub span_s: u64,
    /// A level: the lowest of them.
    pub low: u64,
    /// A counter: how much it rose across them.
    pub rise: u64,
    /// A counter: a start of the machine lay between, so it rose by at least `rise`.
    pub at_least: bool,
    /// A level: in how many seconds the line through the last readings reaches the limit. `None`: the line does not
    /// rise, or there were too few readings for a line.
    pub full_in_s: Option<u64>,
}

/// One answer for one figure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub advice: Advice,
    pub rule: Rule,
    pub read: Read,
}

impl Finding {
    fn of(rule: Rule, read: Read) -> Finding {
        Finding { advice: rule.advice(), rule, read }
    }
}

/// A reading may be this much later than the judgement: two machines seldom agree on the second.
pub const AHEAD_OK_S: u64 = 120;

/// The limits of a level: a figure that has a ceiling, like memory in use or sessions now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelLimits {
    full: Option<u64>,
    look_permille: u16,
    more_permille: u16,
    sustain_s: u32,
    max_age_s: u32,
    min_readings: u16,
    trend_s: u32,
    horizon_s: u32,
}

impl LevelLimits {
    /// `full`: the ceiling, as measured on this kind of machine; `None` when nobody has measured it.
    /// `look_permille`, `more_permille`: the two marks, in parts of a thousand of the ceiling.
    /// `sustain_s`: how long a level has to last before it counts. `max_age_s`: how old the newest reading may be.
    /// `min_readings`: how many readings that time has to hold, 2 at least.
    ///
    /// `None` when the marks are not 1..=1000 in rising order, or a time is 0.
    pub const fn new(full: Option<u64>, look_permille: u16, more_permille: u16, sustain_s: u32, max_age_s: u32, min_readings: u16) -> Option<Self> {
        if look_permille == 0 || look_permille > more_permille || more_permille > 1000 || sustain_s == 0 || max_age_s == 0 || min_readings < 2 {
            return None;
        }
        Some(LevelLimits { full, look_permille, more_permille, sustain_s, max_age_s, min_readings, trend_s: 0, horizon_s: 0 })
    }

    /// Also draw a line through the readings of the last `trend_s` seconds, and say "look" when it reaches the ceiling
    /// within `horizon_s`. `None` when one of the two is 0.
    pub const fn with_trend(mut self, trend_s: u32, horizon_s: u32) -> Option<Self> {
        if trend_s == 0 || horizon_s == 0 {
            return None;
        }
        self.trend_s = trend_s;
        self.horizon_s = horizon_s;
        Some(self)
    }
}

/// The limits of a counter: a figure that only rises until the machine starts anew, like visitors turned away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterLimits {
    look_per_hour: u64,
    more_per_hour: u64,
    window_s: u32,
    min_span_s: u32,
    max_age_s: u32,
}

impl CounterLimits {
    /// `look_per_hour`, `more_per_hour`: the two marks. `window_s`: the time that is judged. `min_span_s`: the
    /// readings have to reach at least this far apart. `max_age_s`: how old the newest reading may be.
    ///
    /// `None` when a mark or a time is 0, the marks are not in rising order, or `min_span_s` is longer than `window_s`.
    pub const fn new(look_per_hour: u64, more_per_hour: u64, window_s: u32, min_span_s: u32, max_age_s: u32) -> Option<Self> {
        if look_per_hour == 0 || look_per_hour > more_per_hour || window_s == 0 || min_span_s == 0 || min_span_s > window_s || max_age_s == 0 {
            return None;
        }
        Some(CounterLimits { look_per_hour, more_per_hour, window_s, min_span_s, max_age_s })
    }
}

/// What every figure needs before a rule looks at it: a clock, a reading, an order, and a reading that is new enough.
fn newest(now: Now, series: &[Reading], max_age_s: u32) -> Result<Reading, Rule> {
    if !now.clock_set {
        return Err(Rule::ClockNotSet);
    }
    let latest = *series.last().ok_or(Rule::Missing)?;
    if series.windows(2).any(|w| w[1].at_s < w[0].at_s) {
        return Err(Rule::OutOfOrder);
    }
    if latest.at_s > now.at_s.saturating_add(AHEAD_OK_S) {
        return Err(Rule::TimeAhead);
    }
    if now.at_s.saturating_sub(latest.at_s) > max_age_s as u64 {
        return Err(Rule::TooOld);
    }
    Ok(latest)
}

/// The readings of the last `back_s` seconds. The series is in order, so they are its end.
fn last(now: Now, series: &[Reading], back_s: u32) -> &[Reading] {
    let from = now.at_s.saturating_sub(back_s as u64);
    let first = series.iter().position(|r| r.at_s >= from).unwrap_or(series.len());
    &series[first..]
}

fn span(part: &[Reading]) -> u64 {
    match (part.first(), part.last()) {
        (Some(a), Some(b)) => b.at_s - a.at_s,
        _ => 0,
    }
}

/// Judge a level against its ceiling.
pub fn judge_level(now: Now, series: &[Reading], lim: &LevelLimits) -> Finding {
    let mut read = Read { latest: series.last().copied(), ..Read::default() };
    let latest = match newest(now, series, lim.max_age_s) {
        Ok(r) => r,
        Err(rule) => return Finding::of(rule, read),
    };
    let full = match lim.full {
        Some(f) if f > 0 => f,
        _ => return Finding::of(Rule::NoLimit, read),
    };
    let at_mark = |v: u64, permille: u16| v as u128 * 1000 >= full as u128 * permille as u128;

    let part = last(now, series, lim.sustain_s);
    read.count = part.len() as u32;
    read.span_s = span(part);
    read.low = part.iter().map(|r| r.value).min().unwrap_or(latest.value);
    // "It lasted": enough readings, and they reach over at least half of the time.
    let lasted = part.len() >= lim.min_readings as usize && read.span_s * 2 >= lim.sustain_s as u64;

    if lim.trend_s > 0 {
        let line = last(now, series, lim.trend_s);
        if line.len() >= lim.min_readings as usize && span(line) * 2 >= lim.trend_s as u64 {
            read.full_in_s = reaches(line, full).map(|at| at.saturating_sub(now.at_s));
        }
    }

    let rule = if lasted && at_mark(read.low, lim.more_permille) {
        Rule::Over
    } else if lasted && at_mark(read.low, lim.look_permille) {
        Rule::Near
    } else if at_mark(latest.value, lim.look_permille) {
        Rule::HighOnce
    } else if matches!(read.full_in_s, Some(s) if s <= lim.horizon_s as u64) {
        Rule::Trend
    } else {
        Rule::Within
    };
    Finding::of(rule, read)
}

/// Judge a counter by how fast it rose.
pub fn judge_counter(now: Now, series: &[Reading], lim: &CounterLimits) -> Finding {
    let mut read = Read { latest: series.last().copied(), ..Read::default() };
    if let Err(rule) = newest(now, series, lim.max_age_s) {
        return Finding::of(rule, read);
    }
    let part = last(now, series, lim.window_s);
    read.count = part.len() as u32;
    read.span_s = span(part);
    if part.len() < 2 || read.span_s < lim.min_span_s as u64 {
        return Finding::of(Rule::TooFew, read);
    }
    for w in part.windows(2) {
        if w[1].value >= w[0].value {
            read.rise = read.rise.saturating_add(w[1].value - w[0].value);
        } else {
            // The counter is lower than before: the machine started anew and counted from 0. What it counted between
            // the reading before and the start is lost, so the rise is a lower bound.
            read.rise = read.rise.saturating_add(w[1].value);
            read.at_least = true;
        }
    }
    let at_mark = |per_hour: u64| read.rise as u128 * 3600 >= per_hour as u128 * read.span_s as u128;
    let rule = if at_mark(lim.more_per_hour) {
        Rule::Fast
    } else if at_mark(lim.look_per_hour) {
        Rule::Rising
    } else {
        Rule::Within
    };
    Finding::of(rule, read)
}

/// The moment at which the straight line through `line` (least squares) reaches `full`, on the clock of the readings.
/// `None` when the line does not rise.
///
/// Whole numbers only. Times are counted from the first reading in steps that keep them below 2^16, values are
/// shifted until the largest is below 2^32, and at most 2^20 readings are used: then no product passes 2^125.
fn reaches(line: &[Reading], full: u64) -> Option<u64> {
    const MOST: usize = 1 << 20;
    let line = &line[line.len().saturating_sub(MOST)..];
    let t0 = line.first()?.at_s;
    let step = (span(line) / 65_535 + 1) as i128;
    let top = line.iter().map(|r| r.value).max()?.max(full);
    let shift = (64 - top.leading_zeros()).saturating_sub(32);

    let n = line.len() as i128;
    let (mut sx, mut sy, mut sxx, mut sxy) = (0i128, 0i128, 0i128, 0i128);
    for r in line {
        let x = (r.at_s - t0) as i128 / step;
        let y = (r.value >> shift) as i128;
        sx += x;
        sy += y;
        sxx += x * x;
        sxy += x * y;
    }
    let rises = n * sxy - sx * sy;
    let spread = n * sxx - sx * sx;
    if rises <= 0 || spread <= 0 {
        return None;
    }
    // y = full at the x for which n*x = sx + spread * (full*n - sy) / rises.
    let nx = sx + (spread * ((full >> shift) as i128 * n - sy)).div_euclid(rises);
    let x = nx.div_euclid(n).max(0);
    let after = u64::try_from(x.checked_mul(step)?).ok()?;
    Some(t0.saturating_add(after))
}

/// The answer for a machine, from the answers for its figures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub advice: Advice,
    /// The finding that decided: the first of the gravest. `None` when there was no finding.
    pub by: Option<usize>,
    /// How many figures were not known.
    pub not_known: u32,
    /// How many figures were judged.
    pub of: u32,
}

impl Summary {
    /// True when the answer is "hold" and not every figure was known, or none was judged.
    pub const fn hold_not_known(&self) -> bool {
        matches!(self.advice, Advice::Hold) && (self.not_known > 0 || self.of == 0)
    }

    /// The answer in words.
    pub const fn words(&self) -> &'static str {
        match self.advice {
            Advice::MoreRoom => "more room is needed",
            Advice::Look => "look",
            Advice::Hold if self.hold_not_known() => "hold: not known",
            Advice::Hold => "hold",
        }
    }
}

/// The gravest answer decides. Among "hold", one that is not known goes before one that is within its limits.
pub fn overall(findings: &[Finding]) -> Summary {
    let weight = |f: &Finding| match f.advice {
        Advice::MoreRoom => 3,
        Advice::Look => 2,
        Advice::Hold if f.rule.not_known() => 1,
        Advice::Hold => 0,
    };
    let mut by: Option<usize> = None;
    for (i, f) in findings.iter().enumerate() {
        if by.is_none_or(|b| weight(f) > weight(&findings[b])) {
            by = Some(i);
        }
    }
    Summary {
        advice: by.map_or(Advice::Hold, |b| findings[b].advice),
        by,
        not_known: findings.iter().filter(|f| f.rule.not_known()).count() as u32,
        of: findings.len() as u32,
    }
}
