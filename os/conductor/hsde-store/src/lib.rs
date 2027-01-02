// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The storage half of HSDE, the HookProbe Security Data Engine (`docs/design/hsde-architecture-2026-12-29.md`).
//!
//! **What is here today:** [`pack`], the packing of one block of numbers, [`probe`], a speed test of it that a CM5 can run
//! (phase 1b of its road), and of phase 2 [`intake`], the way in for events, and [`log`], the newest events on the disk in a
//! lasting layout. Of phase 3 [`segment`], the packed form of older events, [`partly`], which pages of it a question has read, [`ahead`], several pages with one request, and [`chapter`],
//! what is missing in the stretch of the log they came from; [`catalogue`] keeps chapters and lets go of them; [`named`] keeps what the numbers in events stand for; [`round`]
//! takes people out for good; [`keeper`] says when each of these is due; [`place`] says where each page lies on a volume.
//!
//! **The layouts are lasting ones since 2026-12-30** (`HSDELOG1`, `HSDESEG1`, `HSDECHA1`, `HSDECAT2`), after an A76 had measured the
//! packing. Every later HSDE reads them: `tests/lasting.rs` keeps bytes of that day. What another version wrote is told apart from
//! damage and left alone. Nothing is kept on a disk without [`seal`] around it.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod ahead;
pub mod catalogue;
pub mod chapter;
pub mod intake;
pub mod keeper;
pub mod log;
pub mod named;
pub mod pack;
pub mod partly;
pub mod place;
pub mod round;
pub mod probe;
pub mod seal;
pub mod segment;
