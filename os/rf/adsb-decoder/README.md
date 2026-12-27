<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# adsb-decoder

The position and velocity reports aircraft broadcast on 1090 MHz, read from the 14 bytes
of a frame as a receiver hands them over. See the workspace [README](../README.md) for
scope, verification status and boundaries.

```
cargo test -p adsb-decoder                # 20 tests
```

Receive-only, `no_std`, no heap, no floating point. It is backlog item U-4 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) and row A-1
of [`PERIMETER_USE_CASE_MATRIX.md`](../../../docs/roadmap/PERIMETER_USE_CASE_MATRIX.md).
Nothing calls it yet, and no heqk driver reads a receiver into it.

## What it reads

An aircraft's transponder broadcasts where it is and how it moves, for anyone to hear,
in frames of 112 bits.

- **`read`** takes one frame, checks its parity, and reads the message. It reads frames
  of downlink format 17 (a transponder) and of format 18 from a device that reports its
  own address. A frame whose parity does not hold is refused; nothing is corrected.
- **The airborne position report** (type codes 9 to 18 and 20 to 22): the altitude and
  the 17 + 17 low bits of the position.
- **The airborne velocity report** (type code 19): velocity over the ground as east and
  north in knots, or heading and airspeed; the rate of climb; the difference between
  the two altitudes.
- **`cpr::global`** joins an even and an odd position report into a place.
  **`cpr::local`** reads one report beside a place known to be near.
- **`track::verdict`** is [`track-check`](../track-check/) on two places: over the
  caller's limit, an **implausible track**, never more.

Every "no information" value and every full field of the layout is its own case and is
never handed on as a measurement.

Not read: the identification message with its call sign, position on the surface, and
every other message. Each is named by its type code.

## Where the layout was read

Read on 2026-12-27. No code was ported: the sources are prose, tables and equations.

| What | Read at | Note |
|---|---|---|
| The frame, the parity, the altitude code | Annex 10, Volume IV, fourth edition 2007 | A copy held by a university library, a scan read through character recognition and then by eye. Not from the publisher |
| The message tables and the position coding | Annex 10, Volume III, pages of Amendment 77 | The same library. These are the formats called version 0 and 1. Its printed longitude equations carry a misprint, which its own sentences and the two other sources correct |
| All of the above again, with worked examples | "The 1090 Megahertz Riddle", second edition, by Junzi Sun | An open-access book under CC BY-NC-SA 4.0. Read for facts; none of its text or examples is in this repository |
| The special cases of the zone count; the encoding used by the tests | Two papers from NASA Langley on the position coding | They also show that the published rule of ten seconds between the two reports is not enough in rare cases |

The documents that define the current formats, ICAO Doc 9871 and RTCA DO-260B, were
**not read**: they are sold, and no copy was found. Where the current format uses a bit
otherwise than the formats read (bit 8 of the position report, bit 10 of the velocity
report), the bit is handed on unread.

Two figures rest on the book alone: that a height in type codes 20 to 22 is the whole
field in metres, and that a longitude of 180° or more has 360° taken off. Where the
sources differ on a full field of the altitude difference, the Annex is followed.

## How it was checked

- The tests build frames from the layout with an encoder of their own, which does the
  position coding in floating point as the sources write it. The library does it in
  whole numbers. Over 40 000 random places each way, what the library decodes is the
  middle of the step the encoder chose, to the 10⁻⁷ degree handed on.
- The table of the 58 latitudes where the number of longitude zones changes was worked
  out here from the sources' formula for those latitudes, and is held against the
  sources' formula for the count at 50 000 random latitudes.
- The parity is held against long division on the bits, and the generator against the
  list of its powers.
- The book's worked examples (two parity checks, an even and an odd position report with
  the place they give, the same report read beside a reference, an altitude, two
  velocity reports) and one frame from a receiver's documentation were read on a
  development machine and every published value matched. They are not copied here: the
  book's licence is non-commercial, and each frame carries a real aircraft's address.

## Limits

- **No receiver.** Nothing was connected. No frame in the tests is a recording.
- **No demodulation, no error correction.** From samples at 1090 MHz to 14 bytes is a
  receiver's work, and no such receiver is chosen.
- **The place is a claim.** A pair of reports too far apart in time, or a reference
  that is not near, gives a place on the globe that is wrong, and nothing here can tell.
  Which reports are one aircraft's, when they arrived and what is "near" are the
  caller's.
- **Altitude in the older code of 100 ft steps** is handed on as bits and not decoded.
- **The grade of accuracy** in the type code and in the velocity report is handed on
  unread.
- **978 MHz**, the second broadcast used in the United States, is another format and is
  not read.
- **Only the properties tested are checked.** A real transponder may send something the
  sources do not describe.

## Boundaries

- A broadcast of position meant for anyone, in the same lane as Remote ID. It replies to
  nothing and interrogates nothing.
- No reader exists for the identification message, and none is to be added without a
  decision.
- The address is an aircraft's, and a private aircraft's can lead to its owner. This
  crate keeps nothing; what is kept downstream, and in what form, follows the rules for
  Remote ID identifiers.
- A report is an observation of what a sender claimed. It is not verified, and it opens
  no alert. This crate builds no record.
