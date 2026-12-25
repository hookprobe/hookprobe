# 111: Slow scans of one port, the traffic rule 133 lets through (dev result and pre-registration, 2026-12-25)

**Status: dev result (§3, §4); held-out test pre-registered in §6, NOT RUN.** The run needs this doc merged, the
intel-data registry entry, and the operator's go, given in the Neuro session.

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

## 6. Held-out test (pre-registered; not run)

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
