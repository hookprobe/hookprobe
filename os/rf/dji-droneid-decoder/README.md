<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# dji-droneid-decoder

Receive-only parser for the **DJI "DroneID"** v2 broadcast payload — Layer 2 of the drone
detection model. `no_std`, zero dependencies, no heap, no `unsafe`, no transmit.

```
cargo test   # 15 tests, all passing
```

## What this is (and is not)

DJI DroneID is a location beacon DJI aircraft broadcast, carrying the aircraft's position and
the operator's phone and home-point positions. Decoding it is the same kind of receive-only
reading of a broadcast as Remote ID. See the workspace [README](../README.md) for scope,
verification status and boundaries.

A full receiver has two stages. This crate is **only the second**:

| Stage | What | Here? |
|---|---|---|
| 1. OFDM demodulation | I/Q samples → payload bytes | No: [`dji-droneid-signal`](../dji-droneid-signal), on made-up samples only so far |
| 2. Payload parsing | payload bytes → typed fields | **this crate** |

## Provenance and the honest caveats

DJI DroneID is **proprietary with no published spec**. This layout comes from the open-source
`anarkiwi/samples2djidroneid` decoder (field table from Kismet's `dot11_ie_221_dji_droneid.h`),
for the **version-2** frame. Carried caveats, all surfaced in the code:

- **Latitude/longitude are int32 in 1e-7 *radian* units** — `degrees = raw / 174532.925`. Not
  degrees, not plain radians. (The reference decoder rounds the divisor to `174533.0`.)
- **Unit scaling of height, altitude and velocities is unknown** — exposed as raw integers only.
- **The home point has its longitude first**, unlike the operator's position. The project the
  layout came from has it the other way round; the structure in the NDSS 2023 paper "Drone
  Security and the Mysterious Case of DJI's DroneID", whose authors read frames in flight, the
  `proto17/dji_droneid` project and Kismet's own reader have the longitude first. Until
  2026-12-29 this crate had the two swapped, and refused as implausible every frame whose home
  point lay more than 90 degrees east or west.
- **Height before altitude** is what this crate reads, as three of the four sources do for a
  version 2 frame. The paper's structure names the altitude first. Both stay raw integers.
- **The CRC** is the 16-bit one of `x¹⁶ + x¹² + x⁵ + 1`, lowest bit first, from `0x3692`, over
  the 89 bytes before it, as `proto17/dji_droneid` has it. `crc_holds` says whether it does, and
  `is_plausible()` asks for it, with a known version and positions on the globe. Where a
  payload is too short to have one, the serial number has to be printable in its place. It
  held for all 14 position frames read from published recordings. Ten of those have a serial
  number that is not printable and no position of the aircraft: until 2026-12-29 the gate
  refused such a frame. None of this says who sent a frame.
  The limits of the globe are 90 and 180 degrees in the frame's unit, rounded down; they
  were rounded up, which let one value past each through, found by the `rf-fuzz` checks.
- The frame's own `frame_len` byte (often 88) disagrees with the 91-byte reference struct.
- **Only the position frame is read.** One frame in the recordings is of another type (17, 141
  bytes long, its CRC after those). It is refused by its version, and `crc_holds` is false for
  it since the CRC is looked for where a position frame has it.
- **Tried on 15 frames from three published recordings** of three aircraft models
  ([`dji-droneid-signal`](../dji-droneid-signal) says which), and on no receiver of our own.
  The positions were not compared with where the aircraft were. Decoded output is an *observation*
  of what a frame claimed, never an identity or attribution.

## Privacy (GDPR)

The operator phone position (`operator_position_e7()`) and the home point
(`home_position_e7()`) are **personal data**.
Downstream must minimise and keyed-hash these; do not persist raw operator coordinates. This
crate only parses and stores nothing — the obligation is on the caller.

## Relationship to the other layers

[`remoteid-decoder`](../remoteid-decoder) handles cooperative Remote ID. This handles the DJI
proprietary beacon. [`elrs-detector`](../elrs-detector) classifies a link that carries no
identifier at all.
