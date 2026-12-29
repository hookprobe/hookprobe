// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The date a file was last changed, as its sealed description keeps it (`docs/storage/file-dates.md`).
use std::fs::{File, Metadata};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

thread_local! {
    static UNKNOWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// For tests: this thread's files tell no date, as if stored by a client from before dates were kept.
#[doc(hidden)]
pub fn unknown(on: bool) {
    UNKNOWN.set(on);
}

const NANOS: u32 = 1_000_000_000;

/// Seconds since 1970, below zero before it, and the nanoseconds after them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Date(i64, u32);

impl Date {
    /// Its length in a description.
    pub const LEN: usize = 12;

    /// The date of a file, if its system keeps one that fits.
    pub fn of(meta: &Metadata) -> Option<Self> {
        Self::from(meta.modified().ok().filter(|_| !UNKNOWN.get())?)
    }

    fn from(t: SystemTime) -> Option<Self> {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Some(Date(i64::try_from(d.as_secs()).ok()?, d.subsec_nanos())),
            Err(e) => {
                let d = e.duration();
                let part = d.subsec_nanos();
                Some(Date((-i64::try_from(d.as_secs()).ok()?).checked_sub(i64::from(part > 0))?, if part > 0 { NANOS - part } else { 0 }))
            }
        }
    }

    fn time(self) -> Option<SystemTime> {
        let whole = Duration::from_secs(self.0.unsigned_abs());
        if self.0 < 0 { UNIX_EPOCH.checked_sub(whole) } else { UNIX_EPOCH.checked_add(whole) }?.checked_add(Duration::from_nanos(self.1.into()))
    }

    pub fn bytes(self) -> [u8; Self::LEN] {
        let mut b = [0; Self::LEN];
        b[..8].copy_from_slice(&self.0.to_be_bytes());
        b[8..].copy_from_slice(&self.1.to_be_bytes());
        b
    }

    /// None for bytes [`Self::bytes`] does not make.
    pub fn read(b: &[u8; Self::LEN]) -> Option<Self> {
        let (secs, nanos) = b.split_first_chunk()?;
        let nanos = u32::from_be_bytes(nanos.try_into().ok()?);
        (nanos < NANOS).then_some(Date(i64::from_be_bytes(*secs), nanos))
    }
}

/// Give a file written here the date it was stored with. False: the disk did not take it, and the file is whole all
/// the same, dated now. A disk can take a date it has no room for and keep another one: so it is read back. The
/// coarsest disks keep steps of two seconds.
pub(crate) fn give(file: &File, date: Option<Date>) -> bool {
    let Some(d) = date else { return true };
    let near = |has: SystemTime, t: SystemTime| has.duration_since(t).unwrap_or_else(|e| e.duration()) <= Duration::from_secs(2);
    let given = d.time().is_some_and(|t| file.set_modified(t).is_ok() && file.metadata().and_then(|m| m.modified()).is_ok_and(|has| near(has, t)));
    if !given {
        let _ = file.set_modified(SystemTime::now());
    }
    given
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_date_comes_back_and_none_stops_a_file() {
        let half = Duration::from_millis(500);
        for t in [UNIX_EPOCH, UNIX_EPOCH + half, UNIX_EPOCH - half, UNIX_EPOCH - Duration::from_secs(86_400 * 3650), UNIX_EPOCH - Duration::from_secs(7) - half, SystemTime::now()] {
            let d = Date::from(t).unwrap();
            assert_eq!((d.time(), Date::read(&d.bytes())), (Some(t), Some(d)));
        }
        assert_eq!(Date::from(UNIX_EPOCH - half), Some(Date(-1, 500_000_000)));
        let mut b = Date(1, NANOS - 1).bytes();
        assert!(Date::read(&b).is_some());
        b[8..].copy_from_slice(&NANOS.to_be_bytes());
        assert!(Date::read(&b).is_none());
        // A member can store any date.
        let path = std::env::temp_dir().join(format!("hsp-date-{}", std::process::id()));
        let f = File::create(&path).unwrap();
        assert!(give(&f, None) && give(&f, Some(Date(1, 0))));
        for far in [Date(i64::MIN, 0), Date(i64::MAX, NANOS - 1), Date(i64::MAX / 2, 0)] {
            let given = give(&f, Some(far));
            let has = f.metadata().unwrap().modified().unwrap();
            assert!(!given && SystemTime::now().duration_since(has).unwrap_or_else(|e| e.duration()) < Duration::from_secs(60), "{far:?}: {has:?}");
        }
        std::fs::remove_file(path).unwrap();
    }
}
