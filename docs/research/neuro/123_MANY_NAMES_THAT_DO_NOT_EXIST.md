<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 123: A device asks for many names that do not exist. Is counting them a usable sign? (2026-12-27)

- **Status:** done, **PASS for smart-home devices**, on data already used for other rules (§8). Computers and phones are open. No rule
  exists yet. §1 to §5 were written before any count of this kind; §7 narrowed the test before the set-aside part was read.
- **Order of the commits:** the commit ids here can be read on GitHub in `refs/pull/3072/head` (`2f5a73392` to `63338781f`). They show the plan
  before the count and the limits before the test, however main holds this work.
- **Why:** some malware invents names by the hundred and tries them until one answers (MITRE T1568.002). In our lab (doc 119 §4) a
  client asked for 300 such names, all answered "no such name", and **no rule saw it**. Rule 119 judges how one name looks: it wants
  digits or a high score, and the lab names had only letters.
- **Idea:** do not judge the names. Count how many **different** registered domains were answered "no such name" (NXDOMAIN).

## 1. What earlier documents tell us

- Doc 61 tried the **share** of failed lookups, the look of the names and mail lookups. It gave no false alert in its confirmation,
  but caught only bots that send spam, so nothing was proposed. It never counted different failed domains alone.
- Doc 106 found that wanting several odd-looking names loses a bot that repeats about ten names.
- Known before this plan: normal campus computers have about 7% failed lookups; the Neris bot of CTU-13 scenario 1 had 330 NXDOMAIN
  answers in 29,237 lookups.

## 2. Data, all from doc 61's saved lookup lists

| Part | Harmless | Bots (for information) |
|---|---|---|
| Development | UNSW, 27 smart-home devices, days before each device's cut; normal computers of CTU-13 scenarios 1, 5, 8 | the bots of 1, 5, 8 |
| Set aside | the same 27 devices from the cut on; normal computers of CTU-13 scenarios 2, 3, 4, 6, 7, 9, 11, 12, 13 | the bots of these |

- The set-aside part was used once before, for doc 61's other rules. A pass is a **confirmation on used data**, not an unseen test.
- CTU-13 is from 2011. Browsers and phones of today are not in it.

## 3. The count

- One reading per device: the different registered domains whose lookup was answered NXDOMAIN, in a window that starts with the first
  such answer and lasts T. T is 10 minutes, 1 hour or 24 hours, side by side.
- Left out: names of one label (browsers send random ones to test the network), reverse lookups (`.arpa`), and names under
  `local`, `lan`, `home`, `internal`, `localdomain`, `corp`, `intranet`, `workgroup`, `invalid`, `test`, `example`, `localhost`.
- "Refused", "server failure" and "no answer" do not count: a broken line or resolver would look like malware.
- **Alert:** when a window reaches the limit of its T; one per window.

## 4. Limits and bars, fixed now

- **Limit for each T:** twice the highest reading of any harmless device in the development part, and at least 10. A T whose
  limit is above 100 is dropped. If all are dropped, the idea fails and the set-aside part is not read.
- **Test, once, on the set-aside part, all kept T together:**
  - G1: smart-home devices, at most 0.01 alerts per device-day;
  - G2: normal computers, at most 0.14 alerts per computer-day (one alert per computer and hour counts once);
  - G3: the lab recording of 300 random names raises an alert.
- **Reported, no bar:** the bots caught, the highest harmless readings, how soon the lab attack is seen.

**Prediction:** the 24-hour window is dropped or useless because of the campus computers; 10 minutes gets a limit of 20 to 40; G1
and G3 pass (90%), G2 passes (65%); most CTU-13 bots are not caught.

## 5. What a pass would mean

A request to HomePods for a report-only rule, with the operator's yes in their session. It would say "This device asked for N
names that do not exist", nothing about malware. Shield's own blocked names are also answered NXDOMAIN; **they must not be counted.**

**What it cannot see:** a bot that finds its server early, or tries names more slowly than the limit; one that uses its own
encrypted DNS; names that a provider answers with an address of its own instead of NXDOMAIN.

## 6. Development count and the limits for the test

Read on 2026-12-27, 20:00 UTC, with the tool of `2f5a73392` (SHA-256
`3c3a20b1847bc8efcb7f3e2b88d149a072ffbc0a448e101584736bf6a6916c8c`). The input files have the SHA-256 that doc 61 §10.5 lists.

| | Devices | Device-days | Lookups | Highest reading, 10 min | 1 hour | 24 hours |
|---|---|---|---|---|---|---|
| Smart-home devices | 27 | 962 | 352,598 | 2 | 2 | 2 |
| Normal computers | 14 | 18 | 67,685 | 10 | 10 | 13 |
| Bots (information) | 3 | 4 | 29,374 | 91 (Neris) | 136 | 263 |

**Limits by the rule of §4: 20 in 10 minutes, 20 in 1 hour, 26 in 24 hours.** No window is dropped. Committed here before the
set-aside part is read. The other two bots, Virut and Murlo, have a reading of 0.

## 7. Changes before the test, after the intel-data session's review

That session recounted §6 with its own program and got the same readings. It found these faults in the plan. **The limits stay.**

1. **Days were counted too generously.** A started day counted as a whole one. The 18 computer-days are 96 hours with a lookup, so 4.0
   days; the 962 home days are 622. From now on a device-day is **24 hours with a lookup**, the stricter count.
2. **The normal computers are few and always the same.** By the flow labels they are five to seven addresses in all scenarios,
   among them a DNS, a web and a Matlab server; only three look like people's computers. The set-aside scenarios hold the same
   machines on other days. A pass there would say little about computers.
3. **So the test is now for smart-home devices only, and G2 is dropped.** The nine set-aside CTU-13 lists are sealed and **stay closed**. No
   statement about computers or phones will follow from this document, and a request to HomePods can only be for smart-home devices.
4. **G3 is a check of the tool, not a gate:** 300 failed names against a limit of 20 was certain beforehand. It was run after §6: alert
   after 10 seconds; the DNS tunnel of the same lab gave none.
5. **Nothing here measures how many real name-inventing bots are caught.** One of the three development bots passes the limit, and it is
   a spam bot.
6. Alerts are counted once per device and hour, for homes too.
7. The smart-home lists hold the wrong-clock frames of doc 122 §6. They can only add a window of their own; the highest reading is 2.

**The test, once:** the 27 smart-home devices from each cut on, limits 20 / 20 / 26, bar 0.01 alerts per device-day by the stricter count.

## 8. The test: PASS

One run on 2026-12-27, 20:02:39 UTC, with plan and tool at `57df15378` (tool SHA-256
`27fbbc2d050eaee9e37047529e637784ef10f5c4fd18ae79e100e1f286ad1302`), on `unsw2_spent.tsv` (SHA-256 `990e0bb3e6cfc511...`, as in doc 61 §10.5).

| Smart-home devices, set-aside part | Result | Bar |
|---|---|---|
| Devices | 27 | |
| Device-days (hours with a lookup / 24) | 583.9 (918 started days) | |
| Alerts | **0** | 0.01 per device-day |
| Highest reading, each window | **4** | limits 20 / 20 / 26 |

- With 0 alerts in 583.9 device-days the true rate is below about 0.005 per device-day (95%).
- The sealed CTU-13 lists were not opened.

**What this supports:** a report-only rule for smart-home devices: "This device asked for 20 different names that do not exist". The
limit is five times the highest harmless reading, and the lab attack passes it after 10 seconds. **What it does not support:** a rule for
computers or phones, a claim how many bots it catches, or a block.

## 9. What a rule would need

1. The count of different registered domains per device, kept as hashes: at most 26 per window. A window starts at the first failed name.
2. **Only NXDOMAIN from upstream.** Shield answers its blocked names with NXDOMAIN too. A device whose adverts are blocked would raise the
   alert at once if those counted. `dnslog.rs` already keeps the two apart: `note_nx` is fed by upstream answers only.
3. The names left out in §3, or a wrong search domain in the network would count.
4. The operator's yes in the HomePods session.

**Test sequences for the kernel (2026-12-28).** `tools/neuro-research/lab/rule_cases.py` prints 21 made-up sequences for this rule, each with an answer written by hand and
checked against the code that measured the limits. One shows a property of our domain rule: hosts of a domain with a short second label (three letters or fewer) count one by
one, because the rule takes that label for a suffix, as in `co.uk`.

**Filtering DNS services (2026-12-28).** A home may use a DNS service that blocks names itself. If it answered blocked adverts with NXDOMAIN, an ordinary TV or phone could pass the limits. We asked seven
such services for one advert name and two names of block tests, once each:

- Three block the advert name, and all three answer `0.0.0.0`: AdGuard, Control D (76.76.2.2) and 86.54.11.13. That is no NXDOMAIN, so this rule does not count it. Rule 151 does (doc 119 §5.3).
- Quad9 answers NXDOMAIN, but for its malware test name, not for the advert. A device that asks for 20 such names is worth a report.
- **Still open:** some filters can be set to answer NXDOMAIN, for example one that the owner runs at home. There the rule would report blocked adverts:
  estimated in [doc 130](130_AN_OWN_FILTER_THAT_SAYS_NO_SUCH_NAME.md), two of five smart TVs would raise it.

**To do before computers and phones:** harmless lookups of modern ones. The 14-day test (doc 118) could count the highest reading per
device and day, as totals only, without a name.
