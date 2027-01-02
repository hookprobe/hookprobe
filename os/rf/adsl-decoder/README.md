<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# adsl-decoder

The position reports that light aircraft, gliders, parachutists and some drones broadcast
near 868 MHz, in the format the European Union Aviation Safety Agency publishes (ADS-L 4
SRD860). See the workspace [README](../README.md) for scope, verification status and
boundaries.

```
cargo test -p adsl-decoder                # 23 tests
```

Receive-only, `no_std`, no heap, no floating point. It is row A-2 of
[`PERIMETER_USE_CASE_MATRIX.md`](../../../docs/roadmap/PERIMETER_USE_CASE_MATRIX.md).
Nothing calls it yet, and no heqk driver reads a receiver into it. **No packet of a real
device has been read**: every packet in the tests is made up.

## What it reads

- **`read`** takes one packet, checks its 24-bit check sequence, undoes the scrambling and
  reads the traffic report: place, height above the ellipsoid, speed and way over the
  ground, rate of climb, what the sender says it is, and its emergency status. Nothing is
  corrected.
- **What the sender says it is** tells a drone (`Kind::Uncrewed`) from an aircraft with
  somebody on board. Like everything in a packet, that is a claim.
- **`Packet::sighting`** is what [`track-check`](../track-check/)'s tracker of several
  senders is handed: over the caller's limit, an **implausible track**, never more. A
  packet somebody relayed is not handed on, because its age is not known.

Every "not available" value and every end of a scale is its own case and is never handed
on as a measurement.

Not read: every other payload (a device's capabilities, traffic and weather relayed from
the ground, the payload set aside for identifying drones). Each is named by its number. A
signature is announced and not checked. Packets with the error control that can correct
are refused.

**No encryption is undone.** Scrambling under a key of zeros, printed in the document, is
part of the format. The key numbers it sets aside for encryption are refused and not tried.

## Two issues of one document

Devices follow Issue 1 (2022) or Issue 2 (2025), and a packet says which. They mark "no
position" differently. Read by the other's rule, an Issue 1 device without a position would
be put a few metres from 0° north, 0° east. The table is at the top of
[`src/lib.rs`](src/lib.rs).

## From samples to packets (`signal`)

`signal::Reader` takes I and Q samples of one channel, 868.2 or 868.4 MHz, at 400 000 to
2 million a second. It measures no offset, recovers no clock and sets no level; the check
sequence decides. What the tests found, on samples made up by them (no receiver's):

| What | Result |
|---|---|
| Packets at 4, 6, 8, 10 and 20 samples a chip, starting at fifty places | all read |
| Carrier amplitude 1, 1.5, 2, 3, 4 times the noise's spread in one branch, 4 samples a chip | 0, 2, 37, 50, 50 of 50 read |
| The same at 10 samples a chip | 2, 50, 50, 50, 50 of 50 read |
| A carrier 20 and 30 kHz off either way | all read |
| A carrier 50 kHz off | none read |
| Each bit from the sync word on changed in turn | none handed on |
| Ten seconds of noise alone | no packet |

Only packets as long as a traffic report are read. The two other forms on air, at 869.525
MHz, are not received; `read_network` takes the inside of the slower one.

## Where the layout was read

Read on 2027-01-01 at the publisher: "Technical Specification for ADS-L transmissions using
SRD-860 frequency band (ADS-L 4 SRD-860)", [Issue
2](https://www.easa.europa.eu/en/downloads/142821/en), 1 December 2025, and [Issue
1](https://www.easa.europa.eu/en/downloads/137503/en), December 2022. The agency [allows
reproduction](https://www.easa.europa.eu/en/copyright-disclaimer) with the source named,
save where otherwise stated; neither document states otherwise. No code was taken from it.

**One point is a reading.** A table gives the scrambled block as 6 words, and the document's
own rule and layout make 5 for a traffic report. The rule is followed. A device
that sends six words sends a longer packet, which is refused (`TrafficLength`) and which
`signal` does not try. That is the first thing to look at with a recording.

## Limits

- Tested on the host and in QEMU only, with made-up packets. Two fuzz targets,
  `adsl_packet` and `adsl_samples` in `tools/fuzz/heqk-rf`, hold their checks themselves;
  [`rf-fuzz`](../rf-fuzz/) has none for this crate.
- Many aircraft still send older formats at the same frequencies. None of those is read.
- An address can lead to an owner. This crate keeps none; what is kept downstream follows
  the rules for Remote ID identifiers.
