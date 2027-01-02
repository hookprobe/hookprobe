// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Datagrams over a serial line, for the bench only: a unit's datagrams travel in UDP over Ethernet. A frame ends with a zero
//! byte, and a zero or a one inside it is sent as a one and the value plus one. So a receiver that starts in the middle of a
//! frame is right again at the next one.

const END: u8 = 0;
const ESCAPE: u8 = 1;

pub fn send(datagram: &[u8], mut byte: impl FnMut(u8)) {
    for &b in datagram {
        if b <= ESCAPE {
            byte(ESCAPE);
            byte(b + 1);
        } else {
            byte(b);
        }
    }
    byte(END);
}

/// Puts frames together. A frame that is too long or not written by [`send`] is dropped whole.
pub struct Receiver<const N: usize> {
    buf: [u8; N],
    len: usize,
    escaped: bool,
    bad: bool,
}

impl<const N: usize> Receiver<N> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Receiver { buf: [0; N], len: 0, escaped: false, bad: false }
    }

    /// One byte from the line; a datagram if it was a frame's last. An empty frame is none.
    pub fn byte(&mut self, b: u8) -> Option<&[u8]> {
        if b == END {
            let whole = !self.bad && !self.escaped && self.len > 0;
            let len = core::mem::take(&mut self.len);
            (self.bad, self.escaped) = (false, false);
            return whole.then(|| &self.buf[..len]);
        }
        let value = match (core::mem::take(&mut self.escaped), b) {
            (false, ESCAPE) => {
                self.escaped = true;
                return None;
            }
            (false, b) => b,
            (true, 1 | 2) => b - 1,
            (true, _) => {
                self.bad = true;
                return None;
            }
        };
        match self.buf.get_mut(self.len) {
            Some(to) => {
                *to = value;
                self.len += 1;
            }
            None => self.bad = true,
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn sent(d: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        send(d, |b| v.push(b));
        v
    }
    fn received<const N: usize>(line: &[u8]) -> Vec<Vec<u8>> {
        let mut r = Receiver::<N>::new();
        line.iter().filter_map(|b| r.byte(*b).map(<[u8]>::to_vec)).collect()
    }

    #[test]
    fn every_byte_goes_through() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(received::<256>(&sent(&all)), [all]);
        assert_eq!(sent(&[0, 1, 2]), [1, 1, 1, 2, 2, 0]);
    }

    #[test]
    fn what_is_cut_too_long_or_wrong_is_dropped_and_the_next_one_is_read() {
        let good = sent(&[7, 0, 9]);
        for before in [&good[2..], &sent(&[5; 5])[..], &[1, 3, 0], &[1, 0], &[0, 0], &[9, 1, 0]] {
            let got = received::<4>(&[before, &good].concat());
            assert_eq!(got.last().unwrap(), &[7, 0, 9]);
            assert!(got.len() == 1 || before == &good[2..], "{before:?}");
        }
    }
}
