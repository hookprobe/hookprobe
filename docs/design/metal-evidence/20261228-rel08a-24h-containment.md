# REL-08a: 24 hours of Wi-Fi traffic, does every stall end by itself? (2026-12-27 / 28)

**Result: every short stall ended by itself, with one control frame, in under 2 seconds. No restart. No hard freeze
happened, so the recovery from one is still untested on this software.** That case has occurred before (below), and it
is the one that matters most for a customer.

The firmware cause of the stall stays open (`../rel08a-tx-stall-status-2026-12-24.md`). This run asks only whether the
product contains it. It changes no gate line and no score; that is the operator's decision.

## Setup

- CM5 bench unit, the shipping features plus bench counters, Wi-Fi firmware 7.45.265. One boot for the whole run.
- One Raspberry Pi 4 as the measuring station, 2 to 4 stations joined.
- Each cycle, about 3.5 minutes: TCP up, TCP down, UDP down at 60 Mbit/s, then HTTP and DNS.
- Two parts on the same boot: 2026-12-27 10:10Z to 23:38Z (806 min, 232 cycles) and 23:39Z to 10:14Z (635 min, 184
  cycles). Together **1,441 minutes, 416 cycles**. The first part stopped on a false alarm: one damaged character on the
  serial line looked like a throttling flag. The unit was not touched; the traffic was started again after about 75 s.

## The marks, set before the run

| Mark | Measured | Verdict |
|---|---|---|
| Every stall recovers without a person | 9 stalls, all 9 ended by the first heal step (one control frame) | **met** |
| No restart, no panic | 0 and 0; 0 firmware traps, 0 BSS bounces, 0 firmware reloads | **met** |
| Longest outage at most 8 s | no stall reached 2 s; no hard freeze happened | **met for short stalls, untested for a hard freeze**. The plan said before the run that this mark would then be reported as untested, not as passed. The 5-second rule of #2970 has no result on a device yet |
| Events counted, with time and outage | counted; the time is known only from the status lines, the length only as "under 2 s" | **in part** |
| Throughput at the end within the band of the heat run (TCP about 106 to 114 Mbit/s) | last cycle 110.1 up and 105.3 down; medians over the run 109 up and 105 down, UDP 59.7 to 59.8 | **met upstream; downstream about 1 Mbit/s under the band** |

Temperature: peak 52.3 °C, never throttled.

## What was not smooth

- **A cluster:** the first 9.5 hours had no stall. Seven came within about 20 minutes (19:35Z to 19:52Z), two more
  before 23:38Z, and none in the last 10.5 hours.
- **Five cycles of 416 stand out.** Four had one second without data: 19:39Z, 19:46Z (UDP loss 12.1 %), 21:31Z and
  04:13Z. The last came with no stall counted, so not every such second is a Wi-Fi stall. One cycle, 20:35Z, ran at 49
  and 44 Mbit/s instead of 109 and 105. The cause of these is not known; the test server was busy with other work for
  part of the evening.
- **945 heal kicks against 9 stalls.** A kick is sent when a queued frame waits 100 ms, which a sleeping station also
  causes. This image does not record the reason of each kick, so the 936 others are not explained by measurement.

## What this does not show

- **Recovery from a hard freeze.** The heavier heal steps (BSS bounce, firmware reload, reboot) were not needed in this
  run. They have been needed before, on the same unit, and did not always work:

  | When | What happened | Since then |
  |---|---|---|
  | 2026-12-24, after about 3 h | hard freeze; the bounce failed and the ladder stopped there. The access point served nobody until the operator cut the power | #2877: a failed bounce is followed by a firmware reload |
  | 2026-12-25 | several hard freezes; the fourth used up the recovery steps and the device restarted itself | #2933: a credit probe never takes the last control credit, so the host can still ask the radio for help |
  | 2026-12-26, after 26.4 h | hard freeze; the bounce failed again, then the firmware reload restored service after 9.75 s. That is over the 8 s mark | #2970: reload at 5 s when the control path is dead |

  This run's image contains all three fixes. Whether they are why no freeze happened, or whether one day was too short to
  see one, cannot be told from a single run: the last freeze came after 26.4 hours, and this run lasted 24.
- With injected faults the whole ladder passed 51 of 51 (2026-11-13), on an image older than these fixes.
- One home-like load with one measuring station; not many clients, and not the 72-hour soak (REL-05).
- The image was a bench image, not the shipping payload.

**What closes the gap:** an injected freeze with a dead control path on a current image, with its outage measured. The
next bench image prints a line per heal step with its time and stall length, which closes the open mark. It does not
give the reason of a kick (sleeping station or real stall).
