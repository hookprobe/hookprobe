<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# dji-droneid-signal

From I and Q samples to the bytes of a DJI "DroneID" broadcast, which
[`dji-droneid-decoder`](../dji-droneid-decoder) parses. The broadcast says where the
aircraft, its operator and its home point are. Receive-only, `no_std`, whole numbers, no
heap, no `unsafe`.

```
cargo test --release   # 15 tests
```

Every burst in its tests is made by its tests, from the same descriptions the reader was
written from. Three published recordings of real aircraft have been through it by hand, below.
No receiver of our own has.

| Module | From | To |
|---|---|---|
| `burst` | samples at 15.36 million a second of the band the burst is in, 10 MHz wide | 7200 levels, one a bit |
| `code` | the levels | 176 bytes whose 24-bit check holds |

## Where the figures were read

The maker publishes no specification.

| Figure | Source |
|---|---|
| Nine symbols or eight, 15 kHz between carriers, 600 of them, a repeat every 640 ms, the two known symbols and their roots 600 and 147, a Gold sequence and the turbo code of LTE | N. Schiller and others, "Drone Security and the Mysterious Case of DJI's DroneID", NDSS 2023 |
| The prefixes' lengths, which bits lie on which carrier, that the carrier in the middle is left out, the start value `0x12345678`, 7200 bits from a block of 1408, which check | The `proto17/dji_droneid` project (MIT licence), which reports reading a DJI Mini 2 |
| The sequence, the code, its permutation (43, 88), the interleavers, the check's polynomial | ETSI TS 136 211 V19.3.0 section 7.2; TS 136 212 V19.3.0 sections 5.1.1, 5.1.3.2 and 5.1.4.1 |

The code was written from those descriptions. None was taken from a project; the paper's own
receiver is under the AGPL and was not opened. That the first bit of the block is the
highest of the first byte, as the standard's check has it, was an assumption until the
recordings below.

## What it stands, on made-up bursts

The noise is given against the height of a carrier in use: 1.0 is noise as strong as the
signal.

| | |
|---|---|
| Noise | up to 1.3, 200 of 200 read; at 1.4 about three in four; at 1.5 one or two in a hundred. The code by itself, with everything else known, reads 48 of 50 at 1.4 |
| Tuning | up to 187 kHz off to either side, which at 5.8 GHz is 32 millionths |
| An echo nine tenths as strong | up to 40 samples (2.6 µs) late with noise of 1.4, 38 of 40 or more |
| Height | from 2 counts to well past clipping |
| Noise alone | a million samples, no place where a burst might lie |
| A tone | taken for no burst: no one carrier may add more than eight times its share |

Of 67 faults put into the two modules one at a time the tests stop 59. The other eight change
nothing that can be seen: when in its prefix a symbol is taken from, a rounding, the turn that
is left between two symbols, and three guards on sizes no input reached. Two changes made
after that, both for bursts whose start is judged wrong, each have a test that fails without
them.

## Three published recordings

The authors of the paper publish two recordings of 50 million samples a second beside their
receiver (`RUB-SysSec/DroneSecurity`, AGPL-3.0). They were brought to 15.36 million a second
around one channel at a time by a script that is not in the repository, and read on
2026-12-29. They hold real serial numbers and places, so neither they nor anything read from
them is kept here but these counts.

| Recording | Length | Bursts whole in the band | Frames |
|---|---|---|---|
| `mavic_air_2` | 4.5 ms | 4, on two channels | 4: three position frames, one of another type |
| `mini2_sm` | 14.5 ms | 10, on one channel | 10 position frames, without a position of the aircraft |

Every frame's check held after the first round, and so did the 16-bit CRC inside it, by the
frame's own length. That settles the order of the bits. Five more bursts of `mini2_sm` lie at
the upper edge of its band, less than half of each inside it, and **none of them was read**;
the authors report 14 frames for that recording with their own receiver. These are strong
signals from two aircraft: they give no rate of detection and no range.

The third is the DJI Mavic Pro of the set of drone recordings
[`capture-replay`](../capture-replay) names (CC BY 4.0): one second of 120 MHz around 2.44 GHz,
in a chamber. The whole band was searched in steps of 0.3 MHz, brought to this rate each time
by a script that is not here. **One position frame**, at 2444.5 MHz, 510 ms in, without a
position of the aircraft. With one every 640 ms no other fell into that second. It is the one
channel of which this workspace knows the frequency from a signal.

That aircraft's own link was on air as well, and the reader took between 24 and 1063 places in
the second for bursts, by how it was tuned; at 2444.5 MHz 25. The two known symbols agreed to
255 parts of 256 for the frame and to 83 at most for the rest, and the 24-bit check held for
the frame alone. `bursts` in the counts is therefore no sign of a DroneID, and `frames` is. The
DJI Mavic Mini of the same set, searched in half of those steps, gave no frame.

## Limits

- **One sample rate**, and the burst whole in the band. The broadcasts change channel; which
  channels there are, and when each is used, is not settled by the sources and not stated here.
- A strong narrow signal on top of a burst costs it more than it would have to.
- Memory is 360 kB, of which 34 kB is the code's. On the development machine the search takes a
  tenth of the time the samples last. It has been timed on no device.
- A frame's check of 24 bits is tried up to eight times a burst, so of two million bursts of
  nothing but noise one would pass. A frame of nothing but noughts passes any check and is
  refused.

## Boundaries

The one thing read is the aircraft's broadcast of its position, which it sends for receivers
that others hold. The control and video link of the same radio is not read, here or elsewhere
in this workspace. The operator's and the home position in a frame are personal data: the crate
keeps the last burst's samples and bits until the next, hands a frame to its caller and
prints none.
