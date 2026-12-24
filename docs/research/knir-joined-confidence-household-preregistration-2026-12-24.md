<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Pre-registration: the confidence of a joined name, measured on the device (2026-12-24)

**Status: written before any household run exists.** It fixes what a longer run on the CM5 must count and
how its result turns into a value, so that the run is a measurement and not a second anecdote. The run is
HomePods' and the operator's (bench CM5, bench feature `graphsrv`); this document is K-NIR's.

## Why

A joined `answered` edge (a name attached to an address through a DNS answer, class Inferred) is served
at 850 per mille. That value rests on the 2016 recording: 0.917 of joins correct per edge, 0.974 per
connection ([result](knir-answered-confidence-results-2026-12-22.md)). On 2026-12-24 one phone on the CM5
for 20 minutes gave 285 of 352 per connection, 0.81 (#2664). The operator kept 850 until there is more
than one session. This says what "more" is.

## What is counted

The feed's own counters, as they exist since #2772 (`GET /api/graph`):

- `said_same`: a connection said a name, a join was waiting for it, and the two names are the same
  registered domain.
- `said_other`: the same, and the names differ.

Wanted per device as well as in total. Nothing else is needed: no capture, no names leave the device.

## The run

- Household traffic through the CM5's access point, as people use it. Not a script.
- **At least 7 days in a row** on one image. A reboot inside the 7 days is allowed if the counters are
  read before it and added.
- **At least 3 client devices**, at least one of them a phone or a laptop.
- **At least 2,000** connections in `said_same + said_other` in total.
- If any of the three is not met, the run is reported and **no value is proposed**.

## The figure and the rule, fixed now

1. **Precision per connection** = `said_same / (said_same + said_other)`, pooled over all devices.
2. Reported beside it: the same per device, and the lowest device with at least 200 such connections.
3. **Proposed value for a joined name** = the pooled precision in per mille, rounded down to a multiple of
   50, and **never above 850**. Never below 500: under that the proposal is to stop writing joined edges
   for ports where a name could have been said, which is a design question and not a table value.
4. It is a proposal to the operator. No threshold here is moved after the run is read.

## What this cannot show, known now

- **It measures the join on connections that said a name.** The joined edges that are written are for
  connections that said none: other ports, other protocols, a hello that came late. The figure is assumed
  to carry over. Nothing on the device can check a join that no name contradicts.
- **Per connection, not per edge.** On the 2016 recording the per-edge figure was 6 points lower than the
  per-connection one, because busy edges are more often right. The value is served per edge, so this
  figure is likely the kinder of the two. The cap at 850 is there for that reason.
- **One household.** Its mix of services sets the figure. A second household would be a second figure.
- A device that resolves names elsewhere (DNS over HTTPS, a relay) has few waiting joins and adds little.

## Addendum A (2026-12-24): bench sessions added together, in place of 7 days in a row

**Written before any session that counts under it.** The operator has no device that can carry household
traffic for 7 days. This addendum lets the measurement be made on the bench CM5 from shorter sessions. It
replaces the section "The run" above. "What is counted" and "The figure and the rule" do not change.

### The sessions

- A session is a stretch on one boot of one image during which client devices on the bench CM5's access
  point are **used as their owners normally use them**: browsing, video, apps, mail. Not a script, and not
  a list of sites chosen for the test.
- It is read at its end from `GET /api/graph`: `since_s`, the totals, and `per_device`. A reboot ends a
  session; what was not read before it is lost and is not estimated.
- **Each session is posted when it is read** (#2664 or its successor): the time, the image's commit, the
  devices by kind (phone, laptop, tablet, other), and the counts. A session that was started is reported
  whatever it shows. None is left out afterwards.
- The image may change between sessions. A change to how `said_same` or `said_other` is counted ends the
  series: the sessions before it are reported as they are and a new series starts.

### What makes it enough

- Sessions on **at least 5 different days**.
- **At least 3 client devices** over the series, at least one of them a phone and one a laptop or tablet.
- **At least 2,000** connections in `said_same + said_other`, summed.
- **No one device holds more than 60 %** of that sum. If one does, its connections above 60 % are not
  dropped; the run goes on until the others catch up.
- The series stops at the first session after which all four hold. The value is proposed from the sum at
  that point and not from a later, larger sum.
- If the four do not hold by **2027-02-28**, the series is reported as it stands and no value is proposed.

### Not counted

- The session of 2026-12-24, 09:38Z to 09:58Z (one iPhone, 285 and 67). Its result was seen before this
  was written. It is why the question is asked; it is not part of the answer.
- The scripted runs of 2026-12-23 and 2026-12-24.

### What this gives up against a household week, known now

- **Fewer devices and fewer people**, and they know they are on a test network. The mix of services is
  what their owners happen to do in those sessions.
- **No idle traffic over days**: what devices do overnight, updates, background sync at their own times.
  That traffic is mostly to a device's own vendor and is where the join was right on the 2016 recording
  (96 of 96 for the IoT devices). Leaving it out likely makes this figure lower than a household's.
- **Short sessions meet a cold answer memory.** A device that resolved a name before the session has no
  waiting join for it; those connections are said with no join and are not in either count.
- The limits of the main text stand: it measures the join only where a name was said, and it is per
  connection.
