<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 140: Do the kernel's bench counters see our attacks? (2026-12-29)

**Status:** tried 2026-12-29 in QEMU, with the kernel of main `ef1543dea` and one throwaway line. Not on a board. Nothing in the kernel is changed by this document.

## 1. Why

Three counters stand in the kernel for the bench, report only (hookprobe/hookprobe#3208): upload to a new place (doc 122), many names that do not exist (doc 123), many places (doc 124). Doc 137 showed that their counting cores count what the studies counted. It left open **whether frames reach the counters at all**, and the studies had only ever shown that the counters are quiet on ordinary devices. Quietness without an attack is half a test. This is the other half, through the kernel's own packet path: the replay (`tools/detbench`) built with the feature `devcounts`.

## 2. What was found first: without a device class nothing is judged

The first replay of the lab's attack recordings printed **no counter line at all**. The counters judge only a device that the device identification calls single-purpose (a camera, a plug, a speaker). A replay has no identification, so every device was "other" and left out.

That is by design: the studies passed for smart-home devices only. It has two consequences worth saying plainly:

- **A computer or a phone that is taken over is not judged by any of the three counters.** Docs 122 to 124 say so for the studies; here it is seen in the kernel.
- **A smart-home device that the identification does not recognise is not judged either.** How many of a home's devices get the class on a real box is not measured anywhere. The counter line "frames of other devices (not judged)" would show it on the bench.

For the rest of this test the replay kernel got one throwaway line that gives the lab's addresses the class. It is not on any branch.

## 3. Names that do not exist: the lab attack is reported

The lab's recording of a client asking for 300 invented names (doc 119, section 4, missed by every rule then):

> `[DEVCOUNTS] report | device … asked for 20 different names that do not exist within 600 s, or a filter on your network blocks these names`

One report, for the device that ran the attack, none for any other lab device in the 23 other recordings of that set. End to end: the DNS answers reach the counter and the limit of doc 123 fires.

## 4. Upload to a new place: 8 of 8 made-up cases

The lab's thefts cannot test this counter: the recordings hold no days before the theft, and the counter learns for three days. Replayed, it counted their bytes (56 MB to a place without a name) and rightly said nothing: no device was on guard yet.

So eight made-up recordings, one smart-home device each, six days of ordinary life (a lookup and a contact every six hours) and one upload. The expected answer of each was committed before the replay (`tools/neuro-research/lab/newplace_cases.py`, commit `c98d51706`).

| Case | Wanted | Got |
|---|---|---|
| Day 5: 8 MB to a name the device never used | report | report |
| Day 5: 8 MB to an address it never looked up | report | report, "no name: its network" |
| Day 5: 8 MB over IPv6 to a name it never used | report | report |
| Day 5: 8 MB to the place it has used every day | quiet | quiet |
| Day 5: 8 MB to the known name, which now answers with another address | quiet | quiet |
| Day 1: 8 MB to a new name, still learning | quiet | quiet |
| Day 5: 0.5 MB to a new name | quiet | quiet |
| Day 5: one frame to a new name, the 8 MB 25 hours later | quiet | quiet |

**8 of 8.** The report comes at the first megabyte and names the place: `sent 1001132 bytes within 24 h to a place it never used: files.example-drop.net`.

The last row is the blind spot that doc 122 named: a patient thief touches the place once and waits a day. It is confirmed here in the kernel, not closed.

## 5. Many places: not tried

There is no recording of a device that relays strangers' traffic, ours or anyone's that we may use (docs 124, 126). A made-up one would only test our own idea of a relay. Left open.

## 6. What this does and does not show

- **Shown:** frames and DNS answers reach two of the three counters through the router's packet path, over IPv4 and IPv6; the limits fire on an attack and stay quiet on the look-alikes we thought of.
- **Not shown:** anything on a board; how many real devices get the class; whether real thefts look like the made-up ones; the third counter.
- **One figure, explained afterwards:** at the first report the counter line read "device-days on guard 15", where the made-up device had been on guard for two days. The figure is the total over all devices, and the replay runs the eight recordings side by side, each from its own start: eight devices on their first day on guard and seven on their second make 15. The hourly lines show it growing 8, 9, 12, 14, then 16 after the reports, and 24 at the end (eight devices, three days). So the cases' dates, set a week apart in the tool, play no part. It is a figure for the bench's reading, not part of any limit.
- The cases can be run again for any kernel: build the replay with `--features netsvc,securechannel,detbench,devcounts`, give the addresses 10.99.0.x the class, replay the image that `newplace_cases.py make` prints, and `newplace_cases.py check` the console.

## 7. For the kernel session, as information

Nothing is asked for. If the two counters are ever to become report-only alerts (the operator's yes in the kernel session), this test and its cases exist. A way for the replay to give a device its class without a throwaway line would let the cases run in `check_branch.py` with the others.
