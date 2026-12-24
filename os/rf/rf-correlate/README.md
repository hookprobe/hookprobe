<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-correlate

The third stage of the RF evidence schema: hypotheses. See the workspace
[README](../README.md) for scope, verification status and boundaries.

The crates below this one produce observations (what was measured) and detections (a rule
fired). `Correlator` connects several of those into a candidate explanation, and records
with it the alternatives it could not rule out and what it rests on.

| Hypothesis | What it proposes |
|---|---|
| `ContinuingEmitter` | The firings of one rule with matching settings, window after window, are one transmitter that stayed on air |
| `BroadcastWithControlLink` | A location broadcast and an ExpressLRS control link that overlap in time belong to one flight |
| `ControlLinkWithoutBroadcast` | An ExpressLRS control link has been on air for some time and no location broadcast was received |

**What a hypothesis is not.** It is never grounds for an alert: in the evidence graph it is
`Inferred`, and an `Inferred` record opens no incident and feeds no enforcement decision
(ADR 0089 D2 rule 3). It names no person, organisation or intent, and it is not a device:
two transmitters with the same settings look identical here, and every hypothesis lists
that among its alternatives. "No broadcast was received" is not "no broadcast was sent" —
the sensor may not receive the transport in use, or the transmitter may not broadcast at
all.

**Limits.** The confidence values and every threshold are placeholders chosen by hand, not
calibrated. Only an ExpressLRS detection counts as a control link; an unknown hopper does
not, because that rule also matches Bluetooth. The caller refers to a broadcasting
transmitter by its own handle; no identifier or position from a frame enters this crate.
Tested on synthetic detections only.
