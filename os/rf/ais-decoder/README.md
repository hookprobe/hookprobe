<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ais-decoder

The position reports ships broadcast, read from the lines of text a receiver hands over,
and a check for two reports of one sender that cannot both be true. See the workspace
[README](../README.md) for scope, verification status and boundaries.

```
cargo test -p ais-decoder                 # 16 tests
```

Receive-only, `no_std`, no heap, no floating point. It is backlog item U-3 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) and rows
B-1 and B-2 of
[`PERIMETER_USE_CASE_MATRIX.md`](../../../docs/roadmap/PERIMETER_USE_CASE_MATRIX.md).
Nothing calls it yet, and no heqk driver reads a receiver's serial line into it.

## What it reads

A ship's transponder broadcasts where it is, for anyone to hear, on 161.975 and
162.025 MHz. A receiver built for that service hands each message over as one line:

```
!AIVDM,1,1,,A,<payload>,0*5C
```

- **`parse`** reads the line: its seven fields, the payload's characters (six bits each),
  and the checksum, which must hold.
- **`decode`** reads the two position reports: the one large vessels send (message types
  1, 2 and 3) and the one small craft send (type 18). Each gives the sender's number,
  position, speed and course over the ground, heading, the second of the fix, and the
  flags of its layout. Any other message is named by its type and not read.
- **`track::verdict`** takes two places and the longest the time between them can have
  been, and gives the least speed that joins them. Over the caller's limit, that is an
  **implausible track**.

Every "not available" value of the layout is its own case and is never handed on as a
measurement: a speed of 1023, a course of 3600, a heading of 511, a position of 181° east
and 91° north, a time stamp of 60 to 63, a rate of turn of −128.

## Several ships at once

`Report::sighting` gives what [`track-check`](../track-check/)'s tracker of several
senders is handed for a position report: the sender's number, its place and the time the
line was received. A message that is no position report, a ship that says it has no
position and a place off the globe give nothing. `track::Tracker` then pairs each ship's
reports, however many other ships' lines lie between them, and says with every
implausible step how many ships have had one within a set time.

In a test, lines of text of five ships go in, three of them are reported half a degree
east within twenty seconds, and the third of those steps is said as `together: 3`; a
minute after the last of them the count is nought again. The ships, the places and every
figure of the set-up are the test's.

The sender's number is the tracker's key. It is compared, wiped when the ship has not
been heard for the set time, and never handed on or printed. A report a repeater passed
on is received later than it was sent and is handed over like any other: nothing here
knows by how much, so a repeated report after a direct one can show a ship going back.

## Where the layout was read

| What | Read at | Note |
|---|---|---|
| Fields of both reports: order, widths, special values | United States Coast Guard Navigation Center, "Class A AIS Position Report (Messages 1, 2, and 3)" and "AIS Standard Class B Equipment Position Report (Message 18)", read 2026-12-27 | The pages give Recommendation ITU-R M.1371-5 as their source. They give widths in order, not bit numbers; the widths add up to the positions used here |
| The line, six bits a character, the numbering of bits, the checksum | The gpsd project's "AIVDM/AIVDO protocol decoding", version 1.58 | Its author states he has not seen the standard that defines the line. Two receiver makers' manuals give the same seven fields |
| Four lines with their values, used as tests | The gpsd project's test file `test/sample.aivdm` and its `.chk` file | "Copyright 2010 by the GPSD project", BSD terms; the repository's licence was read as BSD-2-Clause on 2026-12-27 |

The ITU and IEC texts themselves were not read. The second and third sources are one
project's reading, and the first is an agency's transcription, so "the sources agree" is
weaker than it sounds. No code was ported: the sources are prose, tables and sample data.

The four published lines are large vessels' reports. The same file's three small-craft
lines were decoded on a development machine and matched their published values field by
field, the seven flags included; they are not copied into this repository, because a
small craft's number can lead to a person.

## "Implausible track" and nothing more

The check itself is [`track-check`](../track-check/), which gives a distance two places
are **at least** apart, every rounding toward the smaller, and from it a speed. This
crate hands it places in the unit the reports carry.

The verdict is worded as it is on purpose. A jump can come from a receiver's error, two
transmitters set up with one number, a wrong position source on board, or reports paired
wrongly. Nothing here says a position was falsified, and no rule of this crate fires
on anything: it gives a verdict on one pair, and a count of the ships that had such a
step (next section) is a count.

## Limits

- **No receiver.** Nothing was connected. The lines are built here from the layout, or
  are the four published ones.
- **One line a message.** A message split over several lines is not joined. Both
  position reports fit one line.
- **A plain line only.** Fields after the checksum and a tag block before the `!`, which
  some loggers add, are refused.
- **Length.** A report of 168 to 173 bits is read: the source says receivers state their
  padding wrongly by a few bits.
- **Rate of turn** is given as coded and not turned back into degrees per minute.
- **The 19 bits of communication state** are handed on unread.
- **No demodulation.** From samples at 162 MHz to a line is a receiver's work, and no
  such receiver is chosen.
- **Which reports are one sender's, and how much time passed**, are the caller's to say.

## Boundaries

- A broadcast of position meant for anyone, in the same lane as Remote ID. It replies to
  nothing.
- No reader exists for the message that carries a vessel's name, call sign and
  destination, and none is to be added without a decision.
- The sender's number is a vessel's, and a small craft's can lead to a person. This
  crate keeps nothing; what is kept downstream, and in what form, follows the rules for
  Remote ID identifiers.
- A report is an observation of what a sender claimed. It is not verified, and it opens
  no alert. This crate builds no record.
