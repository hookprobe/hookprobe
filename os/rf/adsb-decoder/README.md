<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# adsb-decoder

The position and velocity reports aircraft broadcast on 1090 MHz, read from the 14 bytes
of a frame as a receiver hands them over. See the workspace [README](../README.md) for
scope, verification status and boundaries.

```
cargo test -p adsb-decoder                # 33 tests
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
- **`places::Keeper`** holds the last even and the last odd position report of each
  sender, and with every position report gives the place it makes with the same
  sender's last report of the other format, or says there is none yet.
- **`track::verdict`** is [`track-check`](../track-check/) on two places: over the
  caller's limit, an **implausible track**, never more. `places::sighting` is what that
  crate's tracker of several senders is handed for a place.

Every "no information" value and every full field of the layout is its own case and is
never handed on as a measurement.

Not read: the identification message with its call sign, position on the surface, and
every other message. Each is named by its type code.

## From samples to frames (`pulses`)

A frame is 120 µs of half-microsecond pulses on one carrier: four pulses at 0, 1, 3.5 and
4.5 µs, then 112 bits from 8 µs on, each a pulse in the first half of its microsecond for
a 1 and in the second half for a 0. `pulses::Reader` takes I and Q samples in pieces of
any length, at 2, 4, 6 … 20 million samples a second, and adds up the power in half
microseconds. It tries a frame wherever each of the four pulses holds more than each of
the twelve halves that should be empty, reads each bit as the stronger of its halves, and
hands the frame on only if its parity holds. No level is set, and the carrier's exact
frequency does not matter.

What the tests found, on samples made up by them (no receiver's):

| What | Result |
|---|---|
| Frames at 4, 6, 8, 10, 16 and 20 million samples a second, starting at twenty places within a sample | all 120 read |
| The same at 2 million a second | read, except when the samples begin in the middle of a pulse |
| Pulse amplitude 2, 3, 4, 5, 6 times the noise's spread in one branch, 8 million a second | 0, 144, 200, 200, 200 of 200 read |
| A million samples of noise alone | 594 tries (chance says 549), no frame |
| Each of the 112 bits changed in turn | none handed on |
| An offset in each branch of 0.1, 0.3, 1 and 3 times the pulse amplitude | read, read, lost, lost |

The last row is why a receiver's offset is taken out first: `capture-replay` measures one.
At 8 million samples a second the reader holds 957 sums, under 8 kB.

## Several aircraft at once (`places`)

A receiver hands over the frames of every aircraft in range mixed, and a place needs two
frames of the same one. The keeper does that pairing.

| It is handed | It gives |
|---|---|
| a position report, and the sender's last of the other format is no older than the set time | the place the two give, as `cpr::global` says: the one of the report just handed in |
| the same, and the two give no place (their latitudes lie on either side of a change in the number of zones) | `NoPair`: wait for another pair |
| a position report with no such other | `Waiting` |
| a frame that is no position report, or one received before a frame already handed in | nothing; the second is counted |

A sender is its 24-bit address, with one bit more for a sender that is not a
transponder, so the two kinds are never paired with each other. The sources give ten
seconds for a pair (`cpr::PAIR_MAX_SECONDS`); the time is the caller's to set.

In a test, the frames of three aircraft go in a second apart, two of them are then
reported a degree and a half east, and the tracker says of the second of those steps
that two senders have had an implausible one. The aircraft that did not move is told
nothing. The aircraft, the places and the figures of the set-up are the test's.

What the keeper holds: the address, the kind of sender and two reports of 35 bits each,
until the sender has sent no position report for a set time or the table is full and it
is the one heard longest ago. No address leaves it, and it prints counts only. A
newcomer that takes a place in a full table does not inherit the reports that were in it.

Only pairs are used. One report beside the sender's last place (`cpr::local`) would give
a place sooner after a lost frame, and is right only while the aircraft is near that
place; the keeper does not judge that. And a pair is a claim like every place here: in
one of the fuzz seeds an aircraft is a tenth of a degree north one second later, which
is more than a pair allows, and the place that comes out is six degrees off.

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
- **Samples in the tests are made up.** `pulses::Reader` has read one published recording by
  hand: 141 frames in 178 ms, counted in [`capture-replay`](../capture-replay). No receiver is
  chosen. How far away an aircraft is heard cannot be said from here.
- **No error correction, and no two frames at once.** A frame with one bit wrong is lost,
  and so are frames that overlap, unless one is far stronger.
- **The place is a claim.** A pair of reports too far apart in time, or a reference
  that is not near, gives a place on the globe that is wrong, and nothing here can tell.
  `places::Keeper` says which reports are one aircraft's by its address alone; when
  they arrived and what is "near" are the caller's.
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
