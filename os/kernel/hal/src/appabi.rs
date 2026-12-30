// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How the kernel and an installed program (ADR 0095) meet: where the program lies in memory, and what the two write to
//! each other. Format 1.
//!
//! **Memory.** Each program has an address space of its own, so all of them use the same addresses. From
//! [`BASE_CM5`] or [`BASE_QEMU`]:
//!
//! | From | Up to | What | Needs |
//! |---|---|---|---|
//! | 0 | 1 MiB | the program (its signed file, code never writable) | |
//! | 0x11_0000 | 64 KiB | stack | |
//! | 0x13_0000 | 64 KiB | the exchange memory, as many pages as its right says | `Io` |
//! | 0x20_0000 | 1 MiB | the front of its data package, read-only | `Front` |
//! | 0x30_0000 | 2 MiB | more data memory, zero at each start, as much as its right says | `Memory` |
//!
//! Nothing else is there. Between the parts are gaps, so a program that runs over an end stops and does not reach the next part.
//!
//! **The exchange memory** is `pages * 4096` bytes. The first [`HEAD`] bytes are eight little-endian u32:
//!
//! | At | Who writes | What |
//! |---|---|---|
//! | 0 | kernel | [`MAGIC`] |
//! | 4 | kernel | the command |
//! | 8 | kernel | bytes of input, at [`HEAD`] |
//! | 12 | program | the status |
//! | 16 | program | bytes of output, at [`Io::out_at`] |
//! | 20 | kernel | bytes of the front, 0 without one |
//! | 24 | kernel | how many bytes the exchange memory has |
//! | 28 | kernel | bytes of the memory at 0x30_0000, 0 without the right |
//!
//! The input has the first half and the output the second. The kernel copies the input in before each call and the output
//! out after it; it never follows a number of the program without checking it here.
//!
//! **A call** is one command with a time budget. The program starts at its first instruction each time, keeps its memory
//! from the call before, and ends the call itself (system call 6, `x8 = 6`). It has no other system call. Over the budget,
//! a fault, another system call or a status nobody knows: it starts again from its signed file and has forgotten everything. An answer larger than the second half
//! goes in pieces: status [`ST_MORE`], and the kernel comes again with [`CMD_MORE`] when it has passed on this piece. Any other
//! command instead ends that answer.

/// The `abi` a manifest names.
pub const VERSION: u32 = 1;

pub const BASE_QEMU: usize = 0xB200_0000;
/// The first 5 MiB of the user window. Other isolated servers have these addresses too, each in its own address space.
pub const BASE_CM5: usize = 0x1_4000_0000;
pub const IMAGE_MAX: usize = 0x10_0000;
pub const STACK_AT: usize = 0x11_0000;
pub const STACK: usize = 0x1_0000;
pub const IO_AT: usize = 0x13_0000;
pub const IO_PAGES_MAX: usize = 16;
pub const FRONT_AT: usize = 0x20_0000;
pub const FRONT_MAX: usize = 0x10_0000;
pub const MEMORY_AT: usize = 0x30_0000;
pub const MEMORY_MAX: usize = 0x20_0000;
/// The window a manifest names: `BASE..BASE + WINDOW`.
pub const WINDOW: usize = MEMORY_AT + MEMORY_MAX;

const PAGE: usize = 4096;
const _: () = assert!(IMAGE_MAX < STACK_AT && STACK_AT + STACK < IO_AT && IO_AT + IO_PAGES_MAX * PAGE < FRONT_AT && FRONT_AT + FRONT_MAX <= MEMORY_AT && WINDOW <= 0x60_0000);

pub const MAGIC: u32 = u32::from_le_bytes(*b"HQAP");
pub const HEAD: usize = 32;
pub const H_CMD: usize = 4;
pub const H_IN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT: usize = 16;
pub const H_FRONT: usize = 20;
pub const H_SIZE: usize = 24;
pub const H_MEMORY: usize = 28;

/// Once after each start, without input: get ready. No other command comes before it was answered with [`ST_OK`].
pub const CMD_START: u32 = 1;
/// The next piece of the answer before.
pub const CMD_MORE: u32 = 2;
/// A visitor's request for a page of the data package. Only the kernel's public web host sends it.
pub const CMD_PAGE: u32 = 3;
/// A signed-in visitor's request for the program's own web page ([`crate::appweb`]). Only with the right `Web`.
pub const CMD_WEB: u32 = 4;

pub const ST_OK: u32 = 0;
/// The input makes no sense. No output.
pub const ST_BAD_INPUT: u32 = 1;
/// This piece is good and there is another.
pub const ST_MORE: u32 = 2;
/// What stands there before a call. A program that ends without a word has failed.
pub const ST_NONE: u32 = 0xdead;

/// What an answer of a program is, after the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// So many bytes of output, and whether there are more.
    Out { bytes: usize, more: bool },
    BadInput,
    /// It broke the rules above. The program starts again.
    Wrong,
}

/// The exchange memory of one program, by its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Io {
    len: usize,
}

impl Io {
    /// `None` for a size no right allows.
    pub const fn new(pages: usize) -> Option<Io> {
        if pages == 0 || pages > IO_PAGES_MAX { None } else { Some(Io { len: pages * PAGE }) }
    }
    pub const fn size(self) -> usize {
        self.len
    }
    pub const fn pages(self) -> usize {
        self.len / PAGE
    }
    pub const fn out_at(self) -> usize {
        self.len / 2
    }
    pub const fn in_max(self) -> usize {
        self.out_at() - HEAD
    }
    pub const fn out_max(self) -> usize {
        self.len - self.out_at()
    }

    /// Read a program's word about its answer to `cmd`. Both numbers come from the program.
    pub fn said(self, cmd: u32, status: u32, out: u32) -> Said {
        let bytes = out as usize;
        match status {
            ST_OK if bytes <= self.out_max() && (cmd != CMD_START || bytes == 0) => Said::Out { bytes, more: false },
            // a piece of nothing would let a program keep the kernel coming back for ever
            ST_MORE if bytes > 0 && bytes <= self.out_max() && cmd != CMD_START => Said::Out { bytes, more: true },
            ST_BAD_INPUT if bytes == 0 && cmd != CMD_START => Said::BadInput,
            _ => Said::Wrong,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_halves_fill_the_memory_and_do_not_meet() {
        assert!(Io::new(0).is_none() && Io::new(IO_PAGES_MAX + 1).is_none());
        for pages in 1..=IO_PAGES_MAX {
            let io = Io::new(pages).unwrap();
            assert_eq!(HEAD + io.in_max(), io.out_at());
            assert_eq!(io.out_at() + io.out_max(), pages * 4096);
            assert!(io.out_at().is_multiple_of(2048));
        }
        // the page server: a request's head of 8 KiB and an answer's head of 4 KiB
        let io = Io::new(5).unwrap();
        assert!(io.in_max() >= 8192 && io.out_max() >= 4096);
    }

    #[test]
    fn a_program_is_never_believed() {
        let io = Io::new(2).unwrap();
        let max = io.out_max() as u32;
        assert_eq!(io.said(CMD_PAGE, ST_OK, max), Said::Out { bytes: max as usize, more: false });
        assert_eq!(io.said(CMD_PAGE, ST_OK, 0), Said::Out { bytes: 0, more: false });
        assert_eq!(io.said(CMD_MORE, ST_MORE, 1), Said::Out { bytes: 1, more: true });
        assert_eq!(io.said(CMD_PAGE, ST_BAD_INPUT, 0), Said::BadInput);
        assert_eq!(io.said(CMD_START, ST_OK, 0), Said::Out { bytes: 0, more: false });
        for (cmd, status, out) in [
            (CMD_PAGE, ST_OK, max + 1), (CMD_PAGE, ST_OK, u32::MAX), (CMD_PAGE, ST_MORE, 0), (CMD_PAGE, ST_MORE, max + 1), (CMD_PAGE, ST_BAD_INPUT, 1),
            (CMD_PAGE, ST_NONE, 0), (CMD_PAGE, 3, 0), (CMD_START, ST_OK, 1), (CMD_START, ST_MORE, 1), (CMD_START, ST_BAD_INPUT, 0),
        ] {
            assert_eq!(io.said(cmd, status, out), Said::Wrong, "{cmd} {status:#x} {out}");
        }
    }

    #[test]
    fn the_layout_holds_what_the_rights_allow() {
        use app_rights::Kind;
        assert_eq!(Kind::Io.limits().1 as usize, IO_PAGES_MAX);
        assert_eq!(Kind::Front.limits().1 as usize * 1024, FRONT_MAX);
        assert_eq!(Kind::Memory.limits().1 as usize * 1024, MEMORY_MAX);
        assert_eq!(crate::workload::MAX_PACKAGE, IMAGE_MAX);
    }
}
