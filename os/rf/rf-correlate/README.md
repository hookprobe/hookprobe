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
| `ControlLinkWithSteadyEmitter` | An ExpressLRS control link and a steady emitter that was seen to come on air have been on air together for some time, and are two links of one system |

**What a hypothesis is not.** It is never grounds for an alert: in the evidence graph it is
`Inferred`, and an `Inferred` record opens no incident and feeds no enforcement decision
(ADR 0089 D2 rule 3). It names no person, organisation or intent, and it is not a device:
two transmitters with the same settings look identical here, and every hypothesis lists
that among its alternatives. "No broadcast was received" is not "no broadcast was sent" —
the sensor may not receive the transport in use, or the transmitter may not broadcast at
all.

**A steady emitter beside a control link is not a video link.** The steady rule matches
every transmitter that never pauses, and two transmitters on air together are, most of the
time, unrelated. Two things keep the fourth hypothesis from pairing a link with the band's
permanent background: the steady emitter must have been seen to come on air (one that was
there when watching began never qualifies), and the two must overlap for two seconds. Its
ceiling is the lowest of the four (20), it is halved when the two did not come on air
within three seconds of each other, and halved again when there is more than one
candidate. Nothing is read from either signal: the pairing rests on times alone.

The correlator learns when watching began from the first thing it is told, so tick it from
the start, not only once something is on air. A steady emitter that stops and returns is a
new activity. A steady emitter alone forms no hypothesis here: its detector already
follows it.

**Limits.** The confidence values and every threshold are placeholders chosen by hand, not
calibrated. Only an ExpressLRS detection counts as a control link; an unknown hopper does
not, because that rule also matches Bluetooth. The caller refers to a broadcasting
transmitter by its own handle; no identifier or position from a frame enters this crate.
A steady emitter's first sighting is good to one window of its detector, and one first
seen within a second of the start of watching is treated as having been there before. A
control transmitter is often switched on well before the aircraft it controls, so links of
one system need not come on air together; the lower confidence for that case is a guess
like the others. A periodic emitter is not taken in: only a steady one is paired with a link. Tested on
synthetic detections and synthetic spectra only.
