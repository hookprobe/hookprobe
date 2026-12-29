// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! # dji-droneid-signal
//!
//! From the signal of a DJI "DroneID" broadcast to the bytes `dji-droneid-decoder` parses.
//! The broadcast says where the aircraft, its operator and its home point are, about
//! every 0.6 s, for receivers the maker sells. This crate receives only.
//!
//! [`code`] takes the 7200 bits a burst carries, each as a level, undoes the scrambling and
//! the error-correcting code and hands on 176 bytes whose 24-bit check holds.
//!
//! ## Where the figures were read
//!
//! There is no specification from the maker. That the bits are scrambled with a Gold
//! sequence and turbo-coded with the tables of LTE is stated in N. Schiller and others,
//! "Drone Security and the Mysterious Case of DJI's DroneID" (NDSS 2023). The number of
//! bits, the block of 1408, the start value of the sequence and which check is used were
//! read in the `proto17/dji_droneid` project (MIT licence), which reports reading a DJI
//! Mini 2. The sequence, the code, its interleavers and the check are ETSI TS 136 211
//! section 7.2 and TS 136 212 sections 5.1.1, 5.1.3.2 and 5.1.4.1. The code here was
//! written from those sections; none was taken from a project.
//!
//! No recording of a real aircraft has been through it.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

pub mod burst;
pub mod code;
