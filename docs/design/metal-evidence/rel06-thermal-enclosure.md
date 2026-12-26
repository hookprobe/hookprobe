<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# REL-06: thermal in the enclosure, 24 h under Wi-Fi load (2026-12-25 to 2026-12-26)

THERMAL-24H: PASS peak=54.0C limit=80C throttled=0x0 sheds=0 tput-down=0.2% tput-up=-0.1% reboots=0 panics=0 room=none/none

The bench CM5 in its closed aluminium enclosure, no fan, carried Wi-Fi traffic for 24 h on one boot. The SoC
peaked at 54.0 C against a limit of 80 C, was never throttled, and forwarded at the end as fast as at the start.

**This is a heat result, not a clean Wi-Fi day.** The Wi-Fi transmit stall of REL-08a occurred during the run
(section "Wi-Fi events"). The operator decided on 2026-12-26 that the run counts for REL-06 and that the stall
is tracked under REL-08a.

## What was run
- **Unit:** the bench CM5 in its closed aluminium enclosure (the case is the heat sink), still air, no fan.
- **Image:** bench image `rel06c-5a19b63ab`: main at `5a19b63ab`, the bounded credit probe in an earlier form
  than #2933 merged, and the bench features `soctemp`, `mboxdiag` and `thermlog` on the shipping feature line.
  `thermlog` in this form also logged a radio line every 5 s (four read-only queries to the Wi-Fi firmware),
  traffic to the radio that the shipping image does not have. Payload 2,777,200 B, sha256
  `a1b30d6aab1d02d9654f98ac8f6f41c11aec41fc979495b1aa1aff727a3f5169` as measured by the boot manager. It is not
  a build of main and not the release build.
- **Load:** one Wi-Fi station through the unit's access point and NAT to a server on the WAN side, in a cycle of
  about 205 s: TCP up 60 s, TCP down 60 s, UDP down at 60 Mbit/s for 30 s, HTTP with 8 parallel fetches for
  45 s, 50 DNS lookups, a health read. Every flow was bound to the station's Wi-Fi interface.
- **Window:** 2026-12-25 13:16:05Z to 2026-12-26 13:16:05Z, one boot. The load went on to 15:26Z (26.1 h); the
  figures below are for the 24 h window unless a line says otherwise.
- **Readings:** the SoC sensor and the firmware's throttle word about every 5 s on the serial console.

## Result

| Mark (approved by the operator, 2026-12-24) | Measured |
|---|---|
| SoC below 80 C | peak 54.0 C; median 51.2 C; 18,825 readings over the whole 26.1 h |
| No slowdown because of heat | throttle word `0x00000` in all 18,819 reads, now and since boot: no under-voltage, frequency cap, throttle or soft limit |
| No load shed | `sheds=0` in every reading |
| Throughput at the end within 10 % of the start | TCP up 110.5 to 110.4 Mbit/s (-0.1 %); TCP down 106.1 to 106.3 Mbit/s (+0.2 %) |
| No restart, no panic | none: no boot banner and no panic line on the serial console; a counter the kernel only ever raises never went down in 18,825 reads |

Throughput is the median of the cycles in the first hour after a 10 minute warm-up (13:26Z to 14:26Z, 18 cycles)
against the last hour of the window (12:16Z to 13:16Z, 16 cycles). For the last hour before the load ended
(18 cycles) the figures are 110.4 and 106.2 Mbit/s. Over all 454 cycles TCP up was between 99.9 and
116.2 Mbit/s and TCP down between 82.9 and 111.1 Mbit/s.

## Wi-Fi events (REL-08a)

| When | What | Effect |
|---|---|---|
| 2026-12-25 22:58Z | a transmit stall of 3,253 ms; it ended by itself | none on the device |
| between 2026-12-25 23:00Z and 2026-12-26 13:07Z | two more stalls, of 2,164 ms and 4,697 ms; both ended without an access-point bounce or a firmware reload | none on the device |
| 2026-12-26 15:26Z, **after the 24 h window**, at 26.4 h of uptime | a hard freeze of 9,754 ms: 15 recovery kicks went unanswered and the access-point bounce failed; a firmware reload (827 ms) restored service | one station dropped; the load was ended here |

No stall restarted the device. Earlier attempts of this run, on other images, did end on this fault: on
2026-12-24 the access point stopped serving after about 3 h, and on 2026-12-25 the device restarted itself after
the recovery steps were used up. Neither was a heat event (peak 49.6 C, throttle word 0 in both).

## How the 24 h were recorded
The load script was stopped and started again twice inside the window, so the record is three logs of one boot:

| Log | Cycles | Why it ended |
|---|---|---|
| 13:16Z to 22:58Z | 169 | the script's rule at that time: stop at the first stall of 2 s or more |
| 22:59Z to 13:09Z | 246 | a false stop: the watcher parsed a half-written console line as a throttle word. No throttle bit was set |
| 13:10Z to 15:26Z | 39 | the hard freeze above |

At each of the two restarts the traffic stopped for under a minute (47 s and 34 s), and a cycle was cut short
and begun again, so two completed cycles are about 7 minutes apart (421 s and 408 s, against about 205 s). The
load has those two gaps; the measurement has none. The device was not restarted, the serial capture is one
continuous file, and the device's own peak value carries across both cuts.

## What this does not show
- **A heavier load.** The run carried about 110 Mbit/s of Wi-Fi traffic, and the SoC rose only a few degrees
  above idle (41.9 C idle in the case on 2026-12-24). No wired LAN-to-WAN stream ran.
- **A hot room.** The room temperature was not measured during this run. On 2026-12-24 a sensor in the room
  read 23 C, and the air at the unit was estimated 3 to 4 C cooler and not measured there. The SoC warms by
  about as much as the room does.
- **The radio.** The Wi-Fi chip is hotter than the SoC: its own sensor, as its firmware reports it, read a
  median of 61 C, a 90th percentile of 71 C and a maximum of 79 C over 17,599 reads. No limit is set for it
  here and the gate does not judge it.
- **The release build**, and a run of the unchanged shipping line: the bench features add one sensor read and
  two mailbox or radio queries every few seconds.
