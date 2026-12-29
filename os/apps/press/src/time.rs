// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! A moment, without a clock.

use alloc::format;
use alloc::string::String;

/// Milliseconds since 1970-01-01, UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub i64);

const DAY: i64 = 86_400_000;
const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

impl Time {
    /// `2026-12-29T08:00:00.123456+00:00` or with a `Z`. Years 1970 to 9999.
    pub fn read(s: &str) -> Option<Time> {
        let number = |from: usize, to: usize| -> Option<i64> {
            let part = s.get(from..to)?;
            part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok())?
        };
        let sign = |at: usize, c: u8| (s.as_bytes().get(at) == Some(&c)).then_some(());
        let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
        let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
        sign(4, b'-').and(sign(7, b'-')).and(sign(10, b'T')).and(sign(13, b':')).and(sign(16, b':'))?;
        if year < 1970 || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let mut rest = s.get(19..)?;
        let mut milli = 0;
        if let Some(part) = rest.strip_prefix('.') {
            let len = part.bytes().take_while(u8::is_ascii_digit).count();
            if len == 0 || len > 9 {
                return None;
            }
            milli = format!("{:0<3}", part.get(..len.min(3))?).parse().ok()?;
            rest = part.get(len..)?;
        }
        let ahead = match rest.as_bytes() {
            [b'Z'] => 0,
            [way @ (b'+' | b'-'), a, b, b':', c, d] if [a, b, c, d].iter().all(|x| x.is_ascii_digit()) => {
                let n = |x: &u8, y: &u8| i64::from(x - b'0') * 10 + i64::from(y - b'0');
                let minutes = n(a, b) * 60 + n(c, d);
                if *way == b'+' { minutes } else { -minutes }
            }
            _ => return None,
        };
        let days = days(year, month, day);
        let at = Time(days * DAY + ((hour * 60 + minute - ahead) * 60 + second) * 1000 + milli);
        // a day that does not exist, such as 31 April, comes back as another one
        (Time(days * DAY).date() == (year, month, day)).then_some(at)
    }

    /// Year, month from 1, day.
    pub(crate) fn date(self) -> (i64, i64, i64) {
        // Howard Hinnant, "chrono-compatible low-level date algorithms"
        let z = self.0.div_euclid(DAY) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + i64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1)
    }

    fn clock(self) -> (i64, i64, i64, i64) {
        let ms = self.0.rem_euclid(DAY);
        (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000)
    }

    /// `2026-12-29T08:00:00.123Z`
    pub fn iso(self) -> String {
        let (h, m, s, ms) = self.clock();
        format!("{}T{h:02}:{m:02}:{s:02}.{ms:03}Z", self.day())
    }

    /// `2026-12-29`
    pub fn day(self) -> String {
        let (y, m, d) = self.date();
        format!("{y:04}-{m:02}-{d:02}")
    }

    /// `December 29, 2026`
    pub fn long(self) -> String {
        let (y, m, d) = self.date();
        format!("{} {d}, {y}", month(m))
    }

    /// `29 December 2026`
    pub fn long_day_first(self) -> String {
        let (y, m, d) = self.date();
        format!("{d} {} {y}", month(m))
    }

    /// `Tue, 29 Dec 2026 08:00:00 GMT`, for the feed.
    pub fn rfc822(self) -> String {
        let ((y, m, d), (h, min, s, _)) = (self.date(), self.clock());
        let week = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        let name = week.get(self.0.div_euclid(DAY).rem_euclid(7) as usize).unwrap_or(&"");
        format!("{name}, {d:02} {} {y} {h:02}:{min:02}:{s:02} GMT", month(m).get(..3).unwrap_or(""))
    }
}

pub(crate) fn month(m: i64) -> &'static str {
    usize::try_from(m - 1).ok().and_then(|m| MONTHS.get(m)).unwrap_or(&"")
}

fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}
