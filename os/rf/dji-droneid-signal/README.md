<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# dji-droneid-signal

From I and Q samples to the bytes of a DJI "DroneID" broadcast, which
[`dji-droneid-decoder`](../dji-droneid-decoder) parses. The broadcast says where the
aircraft, its operator and its home point are. Receive-only, `no_std`, whole numbers, no
heap, no `unsafe`.

```
cargo test --release   # 13 tests
```

**No recording of a real aircraft has been through it.** Every burst in its tests is made by
its tests, from the same descriptions the reader was written from.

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
receiver is under the AGPL and was not opened. **Assumed**: that the first bit of the block is
the highest of the first byte, as the standard's check has it.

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
is left between two symbols, and three guards on sizes no input reached.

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
