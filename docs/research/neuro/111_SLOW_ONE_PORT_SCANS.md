# 111: Slow scans of one port, the traffic rule 133 lets through (held-out PASS, 2026-12-25)

**Status: held-out PASS (§8): 14 of 14 infected machines in 5 of 5 captures, 0 alerts on 1,053 home device-days.**
Dev result in §3 and §4, pre-registration in §6 (merged before the run), one run. Not in the kernel (§7).

**Asked by:** the operator, 2026-12-25, in the Neuro session: "continue with your next step, close all missing gaps,
finalize all training". The gap is doc 63 §1's "One-port sweeps" row ("Slow sweeps … pass") and part of "Botnet C&C".

## 1. Question

Rule 133 alerts when one device sends unanswered TCP SYNs to 64 or more addresses on one port within 60 s. Doc 62
§8.2 showed three botnets that stay under it. Doc 63 forbids lowering 64 on dev data. **Does a longer window separate
these bots from homes, with room to spare?**

## 2. The rule, and what was compared

**`slow`: rule 133's own counter, with a 600 s window and 32 addresses.** Same 256-bit map per source and port, same
clearing of an address that answers with SYN-ACK, one alert per window. Only the two constants change.

32 is five times the highest home reading (6, §4). The attack readings were already visible when it was chosen, so §3
is not evidence of performance. §6 is the test.

Also read, per source:
- unanswered addresses on one port over 60 s, 10 min and 1 h, counted exactly;
- `dial`: failed calls to **one** address and port in 1 h, as a sign of a bot calling a dead control server.

Tool: `tools/neuro-research/bench/slowscan/slowscan.rs`, self-test `test_slowscan.py` PASS (including 60,000 damaged
frames and backwards time jumps). Only public destinations count.

**Not modelled:** the kernel's table has 64 slots, and a slot in use makes a colliding source and port wait. With a
window ten times longer a slot is held ten times longer, so the kernel version needs its own, larger table.

## 3. Attack side (dev)

**Data.** CTU-13 dev scenarios 1, 5, 8 (malware-only captures; "inside" is the bot's own /24, as in a home) and the
IoT-23 dev captures. All were read many times before.

| Capture | Highest reading, 60 s | 10 min | 1 h | Rule 133 alerts | `slow` alerts (ports) | `dial`, 1 h |
|---|---|---|---|---|---|---|
| CTU-13 1 (Neris) | 29 (port 3128) | 185 (port 25) | 532 (port 25) | 0 | 38 (25, 6667) | 336 (port 25) |
| CTU-13 5 (Virut) | 29 (port 3128) | 64 (port 6667) | 101 (port 6667) | 0 | 2 (6667) | 275 (port 443) |
| CTU-13 8 (Murlo) | 50 (port 135) | 185 (port 135) | 330 (port 135) | 0 | 29 (135) | 3 (port 3389) |
| IoT-23 1-1 | 27 (port 23) | 179 (port 23) | 966 (port 23) | 0 | 1,996 (23, 2323, 8080, 9527) | < 3 |
| IoT-23 3-1 | 61 (port 22) | 601 (port 22) | 3,581 (port 22) | 13 | 108 (22) | 330 (port 59353) |
| IoT-23 7-1 | 8,800 (port 37215) | ≥ 20,000 (port 37215) | ≥ 20,000 (port 37215) | 1,400 | 143 (37215) | 519 (port 57722) |
| IoT-23 42-1 | < 3 | < 3 | < 3 | 0 | 0 | 259 (port 4975) |
| IoT-23 44-1 | < 3 | < 3 | < 3 | 0 | 0 | < 3 |
| IoT-23 48-1 | 2,887 (port 23) | ≥ 20,000 (port 23) | ≥ 20,000 (port 23) | 585 | 59 (23) | 285 (port 23) |
| IoT-23 49-1 | 11,707 (port 8081) | ≥ 20,000 (port 8081) | ≥ 20,000 (port 8081) | 487 | 49 (8081) | 17 (port 4554) |
| IoT-23 52-1 | 16,550 (port 23) | ≥ 20,000 (port 2323) | ≥ 20,000 (port 2323) | 2,860 | 288 (23, 2323) | 3 (port 2323) |
| IoT-23 60-1 | < 3 | < 3 | < 3 | 0 | 0 | 42 (port 17769) |

- **Rule 133 misses all three CTU-13 bots and IoT-23 1-1. `slow` alerts on all four.**
- A bot here is one infected machine. Four machines are not a detection rate.
- A first reading took the whole campus (147.32.0.0/16) as inside; Murlo then showed no alert, because most of its
  targets were on campus. A home has one subnet inside, so the /24 reading is the one that matches a home.

## 4. Home side (dev)

**Data.** UNSW-IoTraffic, 27 smart-home devices, first half only, 1,049 device-days with traffic.

| Measure | Highest home reading | `slow` / rule 133 alerts |
|---|---|---|
| Unanswered addresses on one port, 60 s | 6 | rule 133: **0** |
| the same, 10 min | **6** | `slow`: **0** (0 per device-day; bar 0.14) |
| the same, 1 h | 8 | |
| `dial`: failed calls to one address and port, 1 h | **115** | |

**`dial` is not proposed.** Homes reach 115 an hour (a speaker calling a server that never answers) and 61 (a light
bridge). Six of the captures read 259 to 519, and it is the only sign here that sees IoT-23 42-1. But the margin is about two,
set by one device, and a cloud outage would push ordinary devices into it.

## 5. What this does and does not show

- `slow` sees scanning and spamming, not control traffic. A bot that quietly keeps one working connection open is
  still unseen by this rule.
- The homes are smart devices only. Computers running file sharing, games or network tools were not measured, and
  file sharing calls many dead peers. **No go for a home alert should rest on this data alone;** the field study (M6)
  is where that is answered.
- The bots are from 2011 (CTU-13) and 2018 (IoT-23).

## 6. Held-out test (pre-registered; run once, result in §8)

**Attack.** The CTU-13 **test** scenarios that the publisher's own table marks as SPAM or PS (port scan): 2, 3, 6, 9
and 13, captures 43, 44, 47, 50 and 54. Malware-only packet captures, about 1.41 GB. They are taken from the operator's
own `CTU-13-Dataset.tar.bz2` if it holds them (only these five exact names are extracted, never an executable), else
from the publisher, which needs the operator's approval of the download:

| Capture | Publisher's marks | Malware | File | Bytes (publisher's site) | Infected machines (publisher's README) |
|---|---|---|---|---|---|
| 43 | SPAM | Neris | `botnet-capture-20110811-neris.pcap` | 36,261,479 | 1 (.165) |
| 44 | PS | Rbot | `botnet-capture-20110812-rbot.pcap` | 128,575,191 | 1 (.165) |
| 47 | PS | DonBot | `botnet-capture-20110816-donbot.pcap` | 5,284,095 | 1 (.165) |
| 50 | SPAM, PS | Neris | `botnet-capture-20110817-bot.pcap` | 1,126,596,020 | 10 (.165, .191–.193, .204–.209) |
| 54 | SPAM, PS | Virut | `botnet-capture-20110815-fast-flux-2.pcap` | 114,572,014 | 1 (.165) |

- Unit: one infected machine. 14 units. Inside: `147.32.84.`
- Looked at so far: names, sizes, the README files and the publisher's behaviour table. **Packets unseen, flows spent:**
  M3 used this split's flow windows and doc 61 its DNS log and flow records.
- **Decided now:** a spam-only capture (43) counts as a positive, because spam is one port to many addresses.
  An alert there is reported as many mail servers contacted, not as a port scan.
- **43 and 50 are the same malware as dev scenario 1, and 54 the same as dev scenario 5.** Those 12 machines test
  another run, not another attack. Only 44 and 47 are new malware; they are reported apart (P4).
- The table does not say whether a scan is on one port, or how fast.
- The test scenarios without SPAM or PS (4, 7, 11, 12) are not read: the rule makes no claim about them.
- No IoT-23 test capture is used. By the publisher's page only 9-1 and 34-1 among the unread smaller ones have scan
  flows, 34-1 only 122 of them. 43-1 is a fast scan (37.9 M flows in about an hour), which rule 133 is built for.

**Home.** The second half of the same 27 UNSW devices (`--from-day` the cut). Other rules used it (docs 61, 98 to 105,
110); this one has not.

**Rule under test:** `slow`, exactly as in §2.

| Gate | Pass when |
|---|---|
| **P1** | at least 70% of the 14 machines raise `slow`, **and** at least one does in 3 or more of the 5 captures |
| **P2** | at most 0.14 `slow` alerts per device-day, one source and port counted once a day |
| P3 (reported) | machines rule 133 already sees, and machines only `slow` sees |
| P4 (reported) | the two new malware families, 44 and 47 |

The second half of P1 is there because capture 50 holds 10 of the 14 machines, all with the same malware.

**Prediction:** P1 passes (about 70% sure; 47 is the likeliest miss, a small capture). P2 passes (about 95%). The
publisher's "port scan" may mean many ports on few hosts, which this rule is not built to see.

**Scripts, fixed now.** SHA-256: `slowscan.rs` `37563a0e382a35910e0609acd29117d6a6524116ca8838055460678bdde5683f`; `heldout.py` `22921502fa6daa1fc7f06a33b97a14bf6a671fe94b321a83222273708194bb03`. One run. A crash is
fixed only if no result was printed, and is disclosed. **PASS needs P1 and P2.**

## 7. If it passes

A request to HomePods for an observe-only second tier of rule 133: the same counter, 600 s and 32, in its own table.
Building it needs the operator's approval in the kernel session. If it fails, no threshold is changed on this data.

## 8. Held-out result (2026-12-25): PASS

One run, 18:25:47Z to 18:26:37Z, on the operator's "Yes, run it". #2919 and #2920 were merged first. The five captures
came from the operator's archive under their exact names, with the registered sizes; intel-data re-hashed them before
the run. No crash, no change to a script or a number.

| Gate | Result | |
|---|---|---|
| **P1** | **14 of 14** machines, **5 of 5** captures (needed 70% and 3) | **PASS** |
| **P2** | **0 alerts** on 1,053 device-days, 27 devices (allowed 0.14 per device-day) | **PASS** |
| P3 (reported) | rule 133 sees 1 of 14 (44); only `slow` sees the other 13 | |
| P4 (reported) | both new families: Rbot (44) and DonBot (47) | |

| Capture | Malware | Ports that alerted | Most unanswered addresses on one port in 10 min |
|---|---|---|---|
| 43 | Neris | 25, 6667 | 142 |
| 44 | Rbot | 22 | 430 |
| 47 | DonBot | 25 | 267 |
| 50 | Neris, 10 machines | 25 and 6667 on all ten, 3128 on one | 322 |
| 54 | Virut | 25, 6667 | 151 |
| 27 homes | none | none | **7** |

The limit is 32, so the weakest bot is more than four times above it and the busiest home device more than four times
below.

**Read it as follows:**
- **What is new here is slow mail and IRC-port fan-out, not slow port scanning in general.** Every alert is on port 25
  or 6667, except 44 (SSH, port 22) and one on 3128 in 50. 44 is the only clear port scan, and rule 133 already catches
  it. 47 is marked as a port scan by the publisher but alerted on mail only. An alert text should say "contacted many
  addresses on one port".
- After the fact, not a gate: without port 25, 13 of the 14 machines would still alert; 47 would not.
- 12 of the 14 machines carry malware also seen on dev (§6). The new evidence is 44 and 47, one machine each.
- 0 alerts on 1,053 device-days puts the true rate below about 0.003 per device-day (95%, taking days as independent),
  **for smart devices like these**. Computers are still not measured (§5), nor are the kernel's table collisions (§2).
- All five captures are from 2011.

**Recount by intel-data, after the result:** their own script on the same 32 files gives the same numbers, and no alert
came from a host outside the README lists. They repeated the run as a check, not as a look for tuning: the R and S lines
were identical in all 32 files. Their own detector, with exact address sets in place of the 256-bit map, flags the same
machines with the same alert counts, plus one alert on 44 port 80 that the map undercounts. The score does not change.

**Output stability, found by intel-data before the run:** the scanner's `dial` readings (M lines) can differ slightly
between runs, because failed calls are handled in hash-map order. The lines the score reads (R and S) were identical
in 30 of 30 runs on each of dev 1, 5 and 8. A hash of a whole output file may therefore not repeat.

The five captures and the UNSW second half are now **spent for this rule**. SHA-256 of the list of the 32 output
hashes: `ff69eba22944ede35ced003498a1a634efdf39b457334946a50440dc282370c4`.

## 9. The kernel table: 256 slots with a takeover rule (dev, 2026-12-25)

§2 left the kernel's table unmodelled. `slots.rs` (SHA-256 `417bb551cc2dceca154741c687d4d46a90c00bf0c79c3a25c8eaa4e683ec3949`) replays the three CTU-13 dev bots
through a copy of the kernel's table code, 200 trials per cell with the bot at a random address, together with
**synthetic** background: up to 1,000 busy (source, port) pairs, or 100 pairs plus another device scanning ports at 1
or 10 a second. Two policies for a slot in use by another key:

- **wait**, as in rule 133 today: the newcomer is not counted until the slot's window ends.
- **quiet takeover:** the newcomer may also take a slot with fewer than 4 unanswered addresses.

Share of trials in which the bot alerts within 15 minutes of the alert without collisions, worst of the three bots:

| Background | wait, 64 | wait, 512 | wait, 2,048 | takeover, 64 | takeover, 128 | takeover, 256 | takeover, 512 |
|---|---|---|---|---|---|---|---|
| none | 100% | 100% | 100% | 99.5% | 99.5% | 99.5% | 100% |
| 100 pairs | 52% | 92% | 97% | 100% | 100% | 100% | 100% |
| 300 pairs | 22.5% | 84.5% | 96.5% | 100% | 100% | 100% | 100% |
| 1,000 pairs | 59% | 47% | 82% | 99.5% | 100% | 100% | 100% |
| 100 pairs, port scan 10/s | 18.5% | 35% | 59.5% | 60% | 97.5% | 100% | 100% |

**Recommendation: takeover, 256 slots, about 22 KB.** With any background it does better than **wait** with
2,048 slots. Under **wait** Murlo is still seen in the end, in at least 99% of trials, but in the worst cells the
median alert comes about 40 minutes late.

- False alerts: a slot counts only unanswered addresses within one 10-minute window, wherever that window starts. The
  highest home reading over **any** 10 minutes was 7 (§8), far below 32. So a takeover, which only moves the
  window's start, should add no alert on those homes. This is an argument, not a new home run.
- The limit 4 was chosen here, on dev, and only this value was tried. The background is invented, with few unanswered
  addresses per pair; a device with 4 to 31 dead peers on a port holds its slot for the full window.
- The held-out captures were not used.
- Rule 133 uses the wait policy with 64 slots and a 60 s window. This was not measured for it.


## 10. Synthetic cases for the kernel's self-test, and the direction filter (2026-12-26)

HomePods asked for made-up sequences with known counts (hookprobe/hookprobe#1815, 02:16Z). `gate_cases.rs` (SHA-256
`b7d7eaab9e42487c9cf0caf6f8917b19e634001a79e25109bbb33d55dd69372f`) has 18: the limit, the
window's edge, answers, one alert per window, ports counted apart, direction, and the takeover at 3 and 4 unanswered
addresses. Each expected figure was written by hand and matches the reference model. 13 deliberate mistakes in the
model (limit, window, takeover, filter, answers, repeat alert) were each caught. This tests a model, not the kernel.

**The direction filter is not at rule 133's call site.** Read from source at `04531c96f`, not run: `packet.rs` calls
`sweep_observe` for every pure SYN, which skips only the device's own addresses as source (`is_local_ip`). It does not
test that the source is a LAN device or that the destination is public. All evidence in this document counts only a local
source to a public destination, so the slow tier needs its own guard. Without one, a device looking through a /24 for
printers or shares could reach 32, and internet sources could take slots. Cases 11 to 14 check this.
