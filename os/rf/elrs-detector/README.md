<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# elrs-detector

Receive-only ExpressLRS link detector — Layer 3. See the workspace [README](../README.md)
for scope, validation status and boundaries.

Input: a time-ordered list of bursts (arrival time, centre frequency). Output: a
`Detection` naming the channel plan, packet interval, hop interval and the air rates that
fit, with a confidence:

| Confidence | What was confirmed |
|---|---|
| Low | On an ExpressLRS channel plan, on one of its packet intervals, and hopping |
| Medium | Also changes channel on the hop cadence of an ExpressLRS air rate |

It does not look at the order in which channels are visited and does not reproduce any
link's hop sequence.

## Relation to the ExpressLRS firmware

The ExpressLRS firmware is open source under **GPL-3.0**. **This crate contains no code
from it.** What it takes from the firmware's source are facts about how a link appears on
air: channel-plan frequencies and channel counts (`src/lib/FHSS/FHSS.cpp`) and packet
intervals and hop intervals (`src/src/common.cpp`), read 2026-12-24.

An earlier version of this crate also held a port of the firmware's hop-sequence build
and seed derivation, and wrongly described the firmware as MIT-licensed. Both functions
were removed in rule version 2, and with them the `High` confidence step.

Several air rates share an on-air interval and hop cadence (for example 1000 Hz FLRC and
both DVDA rates); the detector reports all of them as candidates rather than pick one.
