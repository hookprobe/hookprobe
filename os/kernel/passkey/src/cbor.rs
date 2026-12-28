// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The little CBOR a passkey needs: definite lengths in their shortest form, no tags, no floats.

/// How deep extension data may nest.
const MAX_DEPTH: u8 = 4;

/// What is left to read. After a `None` nothing may be concluded from the rest.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    /// Exactly these bytes come next. Nothing is read when they do not.
    pub fn expect(&mut self, want: &[u8]) -> Option<()> {
        self.0 = self.0.strip_prefix(want)?;
        Some(())
    }

    /// Major type and argument.
    fn head(&mut self) -> Option<(u8, u64)> {
        let b = self.byte()?;
        let (arg, least) = match b & 0x1f {
            n @ 0..=23 => (u64::from(n), 0),
            24 => (u64::from(self.byte()?), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            _ => return None,
        };
        (arg >= least).then_some((b >> 5, arg))
    }

    fn string(&mut self, major: u8) -> Option<&'a [u8]> {
        let (m, n) = self.head()?;
        if m != major {
            return None;
        }
        self.take(usize::try_from(n).ok()?)
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        self.string(2)
    }

    pub fn text(&mut self) -> Option<&'a [u8]> {
        self.string(3)
    }

    /// One well-formed map, read and dropped.
    pub fn skip_map(&mut self) -> Option<()> {
        if self.0.first()? >> 5 != 5 {
            return None;
        }
        self.skip(MAX_DEPTH)
    }

    fn skip(&mut self, depth: u8) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let (major, n) = self.head()?;
        // A count larger than the data ends at the first item that is not there.
        match major {
            0 | 1 => {}
            2 | 3 => {
                self.take(usize::try_from(n).ok()?)?;
            }
            4 => {
                for _ in 0..n {
                    self.skip(depth)?;
                }
            }
            5 => {
                for _ in 0..n {
                    self.skip(depth)?;
                    self.skip(depth)?;
                }
            }
            7 if (20..=22).contains(&n) => {}
            _ => return None,
        }
        Some(())
    }
}
