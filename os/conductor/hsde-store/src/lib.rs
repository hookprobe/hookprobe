// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The storage half of HSDE, the HookProbe Security Data Engine (`docs/design/hsde-architecture-2026-12-29.md`).
//!
//! **What is here today:** [`pack`], the packing of one block of numbers, [`probe`], a speed test of it that a CM5 can run
//! (phase 1b of its road), and of phase 2 [`intake`], the way in for events, and [`log`], the newest events on the disk in a
//! temporary layout. Of phase 3 [`segment`], the packed form of older events, and [`chapter`],
//! what is missing in the stretch of the log they came from; [`catalogue`] keeps chapters and lets go of them, in a temporary layout.
//!
//! **The format is not fixed.** The interleaved layout was chosen from figures of a Mac. The A76 has to confirm it
//! first, so nothing may store these bytes for keeping.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod catalogue;
pub mod chapter;
pub mod intake;
pub mod log;
pub mod pack;
pub mod probe;
pub mod segment;
