// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Joining the pages of a multi-page Authentication message.
//!
//! One Authentication message carries at most 17 bytes (page 0) or 23 bytes (a later
//! page), so a signature is sent as up to 16 pages. [`AuthAssembler`] collects one
//! transmitter's pages, in any order, and hands back the joined bytes once every page
//! is there.
//!
//! **It verifies nothing.** No signature is checked and no key is held; a complete set
//! is still an unauthenticated claim. Whoever holds the trust anchors does the checking.
//! The joined bytes can be tied to an aircraft or an operator, so treat them as personal
//! data.
//!
//! The page sizes, the page limit and the meaning of `Length` and of the additional
//! (for example forward-error-correction) bytes are as described in the OpenDroneID
//! reference library's `libopendroneid/opendroneid.h` (Apache-2.0, read 2026-12-24).
//! No code from it is here. Not checked against the ASTM F3411 text or a real capture.

use crate::Auth;

/// The most pages one Authentication message set can have (page numbers 0 to 15).
pub const AUTH_MAX_PAGES: usize = 16;
/// Data bytes carried by page 0.
pub const AUTH_PAGE_ZERO_DATA: usize = 17;
/// Data bytes carried by each later page.
pub const AUTH_PAGE_DATA: usize = 23;
/// The most data bytes a full set of pages can carry.
pub const AUTH_MAX_DATA: usize = AUTH_PAGE_ZERO_DATA + AUTH_PAGE_DATA * (AUTH_MAX_PAGES - 1);

/// Why a page was refused. A refused page changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The page is not one [`crate::decode`] could have produced: its page number is
    /// 16 or more, its data length does not match its page number, or page 0 lacks its
    /// header fields.
    MalformedPage,
    /// Page 0 names a last page of 16 or more.
    BadLastPage(u8),
    /// Page 0 declares more data than its pages can carry.
    LengthExceedsPages { length: u8, last_page_index: u8 },
    /// A page numbered beyond the last page that page 0 declared.
    PageBeyondLast { page: u8, last_page_index: u8 },
}

/// What a page did to the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPush {
    /// The page was added.
    Stored,
    /// The same page with the same bytes was already held.
    Duplicate,
    /// The page did not fit the set held (another type, another page 0, or other bytes
    /// for a page already held), so that set was dropped and this page starts a new one.
    Restarted,
}

/// Where a set of pages stands. A summary with no authentication bytes in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthStatus {
    /// The authentication type the pages declare (see [`auth_type_name`]).
    pub auth_type: u8,
    /// Different pages held.
    pub pages_received: u8,
    /// From page 0, once it has been received.
    pub last_page_index: Option<u8>,
    /// Declared data length in bytes, from page 0.
    pub length: Option<u8>,
    /// Seconds since 2019-01-01 UTC as the transmitter claims, from page 0.
    pub timestamp: Option<u32>,
    /// Page 0 and every page up to its last page are held.
    pub complete: bool,
}

impl AuthStatus {
    /// Authentication data is never verified by this crate. Always `false`.
    pub const fn verified(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    last_page_index: u8,
    length: u8,
    timestamp: u32,
}

/// Collects the Authentication pages of **one** transmitter. Grouping pages by
/// transmitter is the caller's job. No allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthAssembler {
    auth_type: u8,
    header: Option<Header>,
    /// Bit `n` set: page `n` is held.
    have: u32,
    data: [u8; AUTH_MAX_DATA],
}

impl Default for AuthAssembler {
    fn default() -> Self {
        Self::new()
    }
}

/// Where page `page` sits in the joined data: (offset, length).
const fn span(page: usize) -> (usize, usize) {
    if page == 0 {
        (0, AUTH_PAGE_ZERO_DATA)
    } else {
        (AUTH_PAGE_ZERO_DATA + (page - 1) * AUTH_PAGE_DATA, AUTH_PAGE_DATA)
    }
}

/// Data bytes that pages 0 to `last_page_index` can carry.
const fn capacity(last_page_index: u8) -> usize {
    AUTH_PAGE_ZERO_DATA + last_page_index as usize * AUTH_PAGE_DATA
}

impl AuthAssembler {
    pub const fn new() -> Self {
        AuthAssembler { auth_type: 0, header: None, have: 0, data: [0; AUTH_MAX_DATA] }
    }

    /// Forget every page.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// No page is held.
    pub const fn is_empty(&self) -> bool {
        self.have == 0
    }

    /// Add one decoded Authentication page.
    ///
    /// Pages may arrive in any order and may repeat. A page that contradicts the set
    /// held starts a new set with that page alone: a transmitter that signs each message
    /// set anew sends a different page 0 every time.
    pub fn push(&mut self, page: &Auth) -> Result<AuthPush, AuthError> {
        let p = page.data_page as usize;
        if p >= AUTH_MAX_PAGES {
            return Err(AuthError::MalformedPage);
        }
        let (off, n) = span(p);
        if page.auth_data_len as usize != n {
            return Err(AuthError::MalformedPage);
        }
        let bytes = &page.auth_data[..n];
        let other_type = self.have != 0 && self.auth_type != page.auth_type;
        let held = self.have & (1 << p) != 0;
        let same_bytes = held && self.data[off..off + n] == *bytes;

        let mut restarted = false;
        if p == 0 {
            let (Some(last_page_index), Some(length), Some(timestamp)) = (page.last_page_index, page.length, page.timestamp) else {
                return Err(AuthError::MalformedPage);
            };
            if last_page_index as usize >= AUTH_MAX_PAGES {
                return Err(AuthError::BadLastPage(last_page_index));
            }
            if length as usize > capacity(last_page_index) {
                return Err(AuthError::LengthExceedsPages { length, last_page_index });
            }
            let header = Header { last_page_index, length, timestamp };
            let beyond = self.have >> (last_page_index as u32 + 1) != 0;
            let conflict =
                other_type || beyond || (held && !same_bytes) || self.header.is_some_and(|h| h != header);
            if conflict {
                self.clear();
                restarted = true;
            } else if held {
                return Ok(AuthPush::Duplicate);
            }
            self.header = Some(header);
        } else {
            if !other_type {
                if let Some(h) = self.header {
                    if p > h.last_page_index as usize {
                        return Err(AuthError::PageBeyondLast { page: p as u8, last_page_index: h.last_page_index });
                    }
                }
            }
            if other_type || (held && !same_bytes) {
                self.clear();
                restarted = true;
            } else if held {
                return Ok(AuthPush::Duplicate);
            }
        }

        self.auth_type = page.auth_type;
        self.data[off..off + n].copy_from_slice(bytes);
        self.have |= 1 << p;
        Ok(if restarted { AuthPush::Restarted } else { AuthPush::Stored })
    }

    /// Page 0 and every page up to the last one it declares are held.
    pub fn is_complete(&self) -> bool {
        match self.header {
            Some(h) => {
                let want = (1u32 << (h.last_page_index as u32 + 1)) - 1;
                self.have & want == want
            }
            None => false,
        }
    }

    /// Where the set stands, or `None` when no page is held.
    pub fn status(&self) -> Option<AuthStatus> {
        if self.have == 0 {
            return None;
        }
        Some(AuthStatus {
            auth_type: self.auth_type,
            pages_received: self.have.count_ones() as u8,
            last_page_index: self.header.map(|h| h.last_page_index),
            length: self.header.map(|h| h.length),
            timestamp: self.header.map(|h| h.timestamp),
            complete: self.is_complete(),
        })
    }

    /// The joined authentication data: the first `Length` bytes. `None` until the set
    /// is complete. Unverified.
    pub fn data(&self) -> Option<&[u8]> {
        let h = self.header?;
        if !self.is_complete() {
            return None;
        }
        Some(&self.data[..h.length as usize])
    }

    /// Additional bytes sent after the authentication data (for example forward error
    /// correction), if the set declares any. The byte right after the data gives their
    /// count; zero, or no room for that byte, means there are none. `None` also when the
    /// set is incomplete or the count does not fit in the pages.
    pub fn additional_data(&self) -> Option<&[u8]> {
        let h = self.header?;
        if !self.is_complete() {
            return None;
        }
        let length = h.length as usize;
        let room = capacity(h.last_page_index);
        if length >= room {
            return None;
        }
        let count = self.data[length] as usize;
        let start = length + 1;
        if count == 0 || start + count > room {
            return None;
        }
        Some(&self.data[start..start + count])
    }
}

/// A name for an authentication type value, for display.
pub const fn auth_type_name(auth_type: u8) -> &'static str {
    match auth_type {
        0 => "none",
        1 => "UAS ID signature",
        2 => "operator ID signature",
        3 => "message set signature",
        4 => "network Remote ID",
        5 => "specific authentication",
        6..=9 => "reserved",
        0xA..=0xF => "private use",
        _ => "not a 4-bit type",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode, Message};

    /// A recognisable byte for position `i` of a test signature; never zero.
    fn fill(i: usize) -> u8 {
        (i % 251) as u8 + 1
    }

    /// Encode the pages of one set: `total` is the content of the joined data area.
    fn frames(auth_type: u8, last: u8, length: u8, timestamp: u32, total: &[u8]) -> Vec<[u8; 25]> {
        let mut area = vec![0u8; capacity(last)];
        area[..total.len()].copy_from_slice(total);
        (0..=last as usize)
            .map(|p| {
                let (off, n) = span(p);
                let mut f = [0u8; 25];
                f[0] = (2 << 4) | 2; // Authentication, protocol version 2
                f[1] = (auth_type << 4) | p as u8;
                if p == 0 {
                    f[2] = last;
                    f[3] = length;
                    f[4..8].copy_from_slice(&timestamp.to_le_bytes());
                    f[8..25].copy_from_slice(&area[off..off + n]);
                } else {
                    f[2..25].copy_from_slice(&area[off..off + n]);
                }
                f
            })
            .collect()
    }

    fn page(frame: &[u8; 25]) -> Auth {
        match decode(frame).unwrap() {
            Message::Auth(a) => a,
            other => panic!("not an authentication page: {other:?}"),
        }
    }

    fn signature(len: usize) -> Vec<u8> {
        (0..len).map(fill).collect()
    }

    #[test]
    fn the_sizes_are_the_reference_ones() {
        assert_eq!((AUTH_MAX_PAGES, AUTH_PAGE_ZERO_DATA, AUTH_PAGE_DATA, AUTH_MAX_DATA), (16, 17, 23, 362));
        assert_eq!((span(0), span(1), span(15)), ((0, 17), (17, 23), (339, 23)));
    }

    #[test]
    fn a_set_without_its_last_page_is_not_complete_whatever_its_length() {
        for last in 1..AUTH_MAX_PAGES as u8 {
            let f = frames(1, last, 20, 9, &signature(20));
            let mut a = AuthAssembler::new();
            for frame in &f[..last as usize] {
                assert_eq!(a.push(&page(frame)), Ok(AuthPush::Stored));
            }
            assert!(!a.is_empty() && !a.is_complete() && a.data().is_none() && a.additional_data().is_none(), "last page {last}");
            assert_eq!(a.push(&page(&f[last as usize])), Ok(AuthPush::Stored));
            assert_eq!(a.data(), Some(&signature(20)[..]), "last page {last}");
        }
    }

    #[test]
    fn a_page_zero_that_differs_in_its_header_alone_or_in_its_bytes_alone_starts_a_new_set() {
        let sig = signature(40);
        let held = frames(1, 1, 40, 100, &sig);
        let mut other_bytes = sig.clone();
        other_bytes[0] ^= 0x80;
        let later = frames(1, 1, 40, 101, &sig);
        let shorter = frames(1, 1, 39, 100, &sig);
        let changed = frames(1, 1, 40, 100, &other_bytes);
        for (what, next) in [("time", later), ("length", shorter), ("bytes", changed)] {
            let mut a = AuthAssembler::new();
            for frame in &held {
                a.push(&page(frame)).unwrap();
            }
            assert_eq!(a.push(&page(&held[0])), Ok(AuthPush::Duplicate));
            assert_eq!(a.push(&page(&next[0])), Ok(AuthPush::Restarted), "{what}");
            assert_eq!(a.status().map(|s| (s.pages_received, s.complete)), Some((1, false)), "{what}");
        }
    }

    #[test]
    fn pages_in_order_join_into_the_declared_length() {
        let sig = signature(63);
        let f = frames(1, 2, 63, 0x0102_0304, &sig);
        let mut a = AuthAssembler::new();
        assert!(a.is_empty() && a.status().is_none());
        assert_eq!(a.push(&page(&f[0])), Ok(AuthPush::Stored));
        assert!(!a.is_complete() && a.data().is_none());
        assert_eq!(a.push(&page(&f[1])), Ok(AuthPush::Stored));
        assert_eq!(a.push(&page(&f[2])), Ok(AuthPush::Stored));
        assert!(a.is_complete());
        assert_eq!(a.data().unwrap(), &sig[..]);
        assert!(a.additional_data().is_none(), "63 bytes fill three pages exactly");
        let s = a.status().unwrap();
        assert_eq!(
            s,
            AuthStatus { auth_type: 1, pages_received: 3, last_page_index: Some(2), length: Some(63), timestamp: Some(0x0102_0304), complete: true }
        );
        assert!(!s.verified());
    }

    #[test]
    fn pages_in_any_order_and_with_repeats_join_the_same() {
        let sig = signature(100);
        let f = frames(3, 4, 100, 77, &sig);
        let mut a = AuthAssembler::new();
        for &i in &[3usize, 1, 1, 4, 0, 3, 2] {
            let r = a.push(&page(&f[i])).unwrap();
            assert_ne!(r, AuthPush::Restarted, "page {i}");
        }
        assert_eq!(a.push(&page(&f[0])), Ok(AuthPush::Duplicate));
        assert_eq!(a.data().unwrap(), &sig[..]);
        assert_eq!(a.status().unwrap().pages_received, 5);
    }

    #[test]
    fn a_missing_page_leaves_the_set_incomplete() {
        let f = frames(1, 3, 80, 5, &signature(80));
        let mut a = AuthAssembler::new();
        for i in [0usize, 1, 3] {
            a.push(&page(&f[i])).unwrap();
        }
        assert!(!a.is_complete());
        assert!(a.data().is_none() && a.additional_data().is_none());
        let s = a.status().unwrap();
        assert_eq!((s.pages_received, s.last_page_index, s.complete), (3, Some(3), false));
    }

    #[test]
    fn a_single_page_set_is_complete_at_once() {
        let sig = signature(9);
        let f = frames(2, 0, 9, 1, &sig);
        let mut a = AuthAssembler::new();
        a.push(&page(&f[0])).unwrap();
        assert!(a.is_complete());
        assert_eq!(a.data().unwrap(), &sig[..]);
    }

    #[test]
    fn the_largest_set_joins() {
        let sig = signature(255);
        let f = frames(5, 15, 255, 9, &sig);
        assert_eq!(f.len(), 16);
        let mut a = AuthAssembler::new();
        for fr in f.iter().rev() {
            a.push(&page(fr)).unwrap();
        }
        assert!(a.is_complete());
        assert_eq!(a.data().unwrap(), &sig[..]);
    }

    #[test]
    fn a_new_page_zero_starts_a_new_set() {
        let old = frames(3, 2, 60, 1000, &signature(60));
        let mut newer_sig = signature(60);
        newer_sig.reverse();
        let new = frames(3, 2, 60, 1001, &newer_sig);
        let mut a = AuthAssembler::new();
        for fr in &old {
            a.push(&page(fr)).unwrap();
        }
        assert!(a.is_complete());
        assert_eq!(a.push(&page(&new[0])), Ok(AuthPush::Restarted));
        assert!(!a.is_complete(), "the old pages 1 and 2 are gone");
        assert_eq!(a.status().unwrap().pages_received, 1);
        a.push(&page(&new[1])).unwrap();
        a.push(&page(&new[2])).unwrap();
        assert_eq!(a.data().unwrap(), &newer_sig[..]);
    }

    #[test]
    fn a_changed_later_page_or_another_type_starts_a_new_set() {
        let one = frames(1, 2, 63, 5, &signature(63));
        let mut other_sig = signature(63);
        other_sig[30] ^= 0xFF; // inside page 1
        let two = frames(1, 2, 63, 5, &other_sig);
        let mut a = AuthAssembler::new();
        a.push(&page(&one[0])).unwrap();
        a.push(&page(&one[1])).unwrap();
        assert_eq!(a.push(&page(&two[1])), Ok(AuthPush::Restarted));
        let s = a.status().unwrap();
        assert_eq!((s.pages_received, s.last_page_index), (1, None), "page 0 went with the old set");

        let typed = frames(2, 2, 63, 5, &signature(63));
        assert_eq!(a.push(&page(&typed[2])), Ok(AuthPush::Restarted));
        assert_eq!(a.status().unwrap().auth_type, 2);
    }

    #[test]
    fn a_page_zero_that_cuts_off_held_pages_starts_a_new_set() {
        let long = frames(1, 4, 100, 5, &signature(100));
        let short = frames(1, 1, 30, 5, &signature(30));
        let mut a = AuthAssembler::new();
        a.push(&page(&long[3])).unwrap();
        assert_eq!(a.push(&page(&short[0])), Ok(AuthPush::Restarted));
        assert_eq!(a.status().unwrap().pages_received, 1);
    }

    #[test]
    fn bad_headers_and_pages_are_refused_and_change_nothing() {
        let mut a = AuthAssembler::new();
        // 17 + 1*23 = 40 bytes of room, 41 declared
        let mut f = frames(1, 1, 40, 5, &signature(40));
        f[0][3] = 41;
        assert_eq!(a.push(&page(&f[0])), Err(AuthError::LengthExceedsPages { length: 41, last_page_index: 1 }));
        f[0][3] = 40;
        f[0][2] = 16;
        assert_eq!(a.push(&page(&f[0])), Err(AuthError::BadLastPage(16)));
        assert!(a.is_empty());

        let good = frames(1, 1, 40, 5, &signature(40));
        a.push(&page(&good[0])).unwrap();
        let stray = frames(1, 5, 100, 5, &signature(100));
        assert_eq!(a.push(&page(&stray[5])), Err(AuthError::PageBeyondLast { page: 5, last_page_index: 1 }));
        assert_eq!(a.status().unwrap().pages_received, 1);

        let mut hand_built = page(&good[1]);
        hand_built.data_page = 16;
        assert_eq!(a.push(&hand_built), Err(AuthError::MalformedPage));
        let mut wrong_len = page(&good[1]);
        wrong_len.auth_data_len = 17;
        assert_eq!(a.push(&wrong_len), Err(AuthError::MalformedPage));
        let mut headless = page(&good[0]);
        headless.length = None;
        assert_eq!(a.push(&headless), Err(AuthError::MalformedPage));
    }

    /// The rows of the reference header's table: authentication bytes, additional
    /// bytes, last page index.
    const REFERENCE_ROWS: [(usize, usize, u8); 17] = [
        (63, 0, 2),
        (63, 22, 3),
        (64, 0, 3),
        (64, 21, 3),
        (64, 22, 4),
        (128, 0, 5),
        (128, 3, 5),
        (128, 16, 6),
        (128, 26, 6),
        (247, 0, 10),
        (247, 22, 11),
        (248, 0, 11),
        (248, 44, 12),
        (255, 0, 11),
        (255, 14, 11),
        (255, 37, 12),
        (255, 60, 13),
    ];

    #[test]
    fn additional_data_follows_the_reference_table() {
        for &(auth_len, extra_len, last) in &REFERENCE_ROWS {
            let sig = signature(auth_len);
            let extra: Vec<u8> = (0..extra_len).map(|i| 0xA0 ^ fill(i)).collect();
            let mut total = sig.clone();
            if extra_len > 0 {
                total.push(extra_len as u8);
                total.extend_from_slice(&extra);
            }
            assert!(total.len() <= capacity(last), "row {auth_len}/{extra_len}/{last} fits its pages");
            let f = frames(1, last, auth_len as u8, 5, &total);
            let mut a = AuthAssembler::new();
            for fr in &f {
                a.push(&page(fr)).unwrap();
            }
            assert_eq!(a.data().unwrap(), &sig[..], "row {auth_len}/{extra_len}/{last}");
            match a.additional_data() {
                Some(got) => assert_eq!(got, &extra[..], "row {auth_len}/{extra_len}/{last}"),
                None => assert_eq!(extra_len, 0, "row {auth_len}/{extra_len}/{last}"),
            }
        }
    }

    #[test]
    fn an_additional_count_that_does_not_fit_is_not_believed() {
        // 64 bytes over pages 0..3 leaves 86 - 64 - 1 = 21 bytes of room; 22 are claimed
        let mut total = signature(64);
        total.push(22);
        let f = frames(1, 3, 64, 5, &total);
        let mut a = AuthAssembler::new();
        for fr in &f {
            a.push(&page(fr)).unwrap();
        }
        assert!(a.is_complete());
        assert!(a.additional_data().is_none());
    }

    #[test]
    fn type_names_cover_the_four_bits() {
        assert_eq!((auth_type_name(1), auth_type_name(3), auth_type_name(7), auth_type_name(0xC)), (
            "UAS ID signature",
            "message set signature",
            "reserved",
            "private use"
        ));
    }
}
