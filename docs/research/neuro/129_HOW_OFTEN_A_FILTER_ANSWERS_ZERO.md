<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 129: How often does a home with an advert filter get the answer 0.0.0.0? (2026-12-28)

- **Corrected on 2026-12-28, after the result (§8): most of the list's exceptions had not been read. The figures move by 1 to 2%, no conclusion changes.**
- **Status:** counted (§7). With such a filter an office computer would raise about 50 events in a working day and a smart TV 20 to 120 a day; smart-home devices almost none. §1 to §6 are as written before the count.
- **Why:** rule 151 reports a public name that is answered with an inside address. Some DNS services answer blocked adverts with `0.0.0.0` (doc 119 §5.3, doc 123). HomePods asks how often that happens for
  computers and phones, and reports that the operator wants it investigated. The number decides whether the rule needs more than it has.
- **This is a measurement, not a test.** There is no pass or fail and no limit is chosen here.

## 1. The difficulty, and the way around it

None of our recordings is known to come from a home with such a filter. The recordings do hold the **names** that devices asked for. So we ask of each name: would a filter have blocked it?

- **Filter:** AdGuard's public DNS list, `https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt`, 5,070,369 bytes, GPL-3.0, version 1.0.91.59, downloaded on 2026-12-28, SHA-256
  `032ed6f36d6f0dad32bd1783ac7d2d4d8f057f5a3aadc58f0c6a9da609188cd0`. It stays on the
  Mac and goes neither into the repository nor into the product. Only lines for whole domains are used; the number of other lines is printed. An "important"
  line beats one that is not, as in the list's own rules.
- **Limits of this:** today's list on names of 2016 to 2026; other filters block more or less. A blocked advert often is not followed by the names it would have loaded, so a real filter sees fewer different
  names; and some programs ask again and again when blocked, so it may see more events. **The result is an estimate, not an observation, and we do
  not know in which direction it errs.** Two causes lower it: advert domains of 2017 that no longer exist may be missing from today's list, and today's pages load more trackers than those of 2017.

## 2. Data

| Group | What | State |
|---|---|---|
| Office | CIC-IDS2017, five working days of 2017, 12 computers and servers. DNS only (port 53), from the drive, about 52 GB to read | read in full before, used by docs 95, 96, 112, 115 and 127 |
| Smart-home devices | UNSW-IoTraffic, 27 devices; the name tables saved for doc 122, whole time | used before |
| Smart TVs | the five development files of doc 125; the saved name tables | used before. The six set-aside TV files stay closed |

- **Phones are missing.** The only phone recordings we have are spent for other questions and would need a yes of their own.
- Computers that the attacker had taken over are left out on that day (the list of doc 127). The office's DNS server is left out, because it repeats the questions of the others; its own questions are lost
  with them.
- **The office users are programs, not people:** about 25 scripted profiles. The TVs were used by a script too, which starts apps far more often than people do. The two Sony files and Hisense encrypt most of
  their lookups (doc 125 §8), so many of their names are missing. **No figure here is a home's.**
- DNS over TCP and over IPv6 is not read in the office.
- Only counts are printed. The names stay in files on the Mac.

## 3. What is counted

1. **Lookups** for an address of a public name, and how many the list blocks. In the saved tables only lookups that were answered with an address, by the minute. In the office a copy of a
   frame (same addresses, ports, IP number and DNS number, less than 1 s apart) counts once; the number of copies is printed.
2. **Events:** what rule 151 would raise, at most one per device in 300 seconds, a day. The kernel is getting a separate waiting time for `0.0.0.0` (HomePods, 08:58 UTC), also 300 seconds, so
   other reports of rule 151 do not change this count. An office day is a recorded working day of about 8 hours, not 24. All ten computers count, the
   silent ones with 0; the two servers .50 and .51 stand apart.
3. **Different blocked registered domains** per device, by our domain rule (doc 123).
4. **Office:** minutes until the 1st, 3rd, 5th, 10th and 20th different blocked domain. That says how fast a rule could notice that the DNS service is a filter.
5. **Office: inside addresses that public names were really answered with**, by kind (`0.0.0.0`, loopback, home). This is the only observation among the five: it shows what a network of computers without a known filter gets.

## 4. Prediction

Office computers: 5 to 15% of lookups blocked, 10 to 40 events per working day for the busiest, and the 5th domain within the first hour. Smart-home devices: almost none. TVs: many. Real inside answers in the
office: a few, among them the Windows connection test.

## 5. What follows

- **If the office computers would raise more than about one event a day,** that is a strong hint that the event says nothing in a home with such a filter. HomePods and the operator can then choose between counting without
  reporting once a filter is recognised, and one notice per home. We propose no number before the count.
- **If few would, nothing is shown.** Scripted users of 2017 are not a normal computer of today, so a low number does not say that the rule can stay as it is. The result works in one direction only.

## 6. Tool

`tools/neuro-research/lab/filter_answers.py`, SHA-256 `bf4c24612e28d2db57340f9708777d59e9917bc54179b3a7cbc7ff26db982e67`. Self-test: list lines, sub-domains, exceptions, copies, the 300 seconds, taken-over machines, a wrong file name, kinds of inside
addresses, and a small made-up recording. **Order:** this plan; intel-data reads it and makes the register entry (done, with corrections to tool and text before any read); the operator's go for the
read and the download ("Yes, run it", 2026-12-28); a second look at the changed tool; one run; a recount from the saved files.

## 7. Result (2026-12-28)

**Order:** the saved tables were scored first (12:45 UTC), after intel-data's agreement; the office later, when plan and register entry were on main (34725850c). The five recordings were read once, 12:56 to 13:16 UTC, no error; size
and date were the same before and after. Their checksums are those of doc 127's run of the same morning and were not repeated. Tool and list did not change in between.
Outputs: tables `0e49b5cab84693339855ab211e047094aef48df7817d2bb8fcdcd8bf560526f8`, office `bbbeb5ddbef45b072e6733cf21f2eb399692711c6c627eddf91ca769144d659c`.

**Estimate: events with such a filter**

| Office computers | Mon | Tue | Wed | Thu | Fri |
|---|---|---|---|---|---|
| Computers counted | 10 | 10 | 10 | 8 | 5 |
| Lookups on the list | 42% | 36% | 39% | 35% | 37% |
| Events a computer, median | 52 | 57 | 56 | 58 | 50 |
| Events a computer, highest | 71 | 73 | 64 | 63 | 56 |
| Minutes until the 5th different blocked domain of the office | 10 | 6 | 5 | 4 | 5 |

| Smart TV | Events a day | Different blocked domains |
|---|---|---|
| Fire TV | 120 | 76 |
| TCL | 90 | 62 |
| Hisense, lookups mostly encrypted | 78 | 1 |
| Sony, two recordings, lookups mostly encrypted | 70 and 20 | 3 and 1 |

- A TV's "day" is a UTC day on which it sent anything, not 24 hours of use.
- **Smart-home devices:** 25 of 27 none; a Belkin camera 0.8 a day, a Belkin switch one lookup in 105 days.
- **By this estimate the event would say nothing in a home with such a filter**, for computers and TVs. These are scripted users and scripted TVs, no home. Phones are missing.
- **Recognising the filter by the number of different blocked domains** would be quick in the office, but would fail for the TVs that encrypt their lookups.
- **The prediction was too low:** 5 to 15% of lookups and 10 to 40 events for the busiest computer were expected.

**Decided meanwhile:** HomePods reports the operator's decision of today: `0.0.0.0` and `::` are reported at most once per device and day, and every one is counted. By these figures that is at most one event instead of about 50 for an office computer.

**Observation: inside addresses that the office really got, without a known filter.** 4,209 answers in five days: 4,165 home addresses, 41 loopback, 3 times `0.0.0.0`.

**One look afterwards, counts only, no name printed:** 4,162 of the 4,165 belong to **one domain with three names**, asked by all twelve machines. That fits a company's own domain, whose names look public and point to inside servers; we did not look it up. For
rule 151 these answers, together with the loopback ones, would be 6 to 20 events a computer and working day, median 10.

- **When this matters:** only where the router sees these answers, that is when the company's DNS server stands behind it, on another network or over a VPN. In this office the DNS server stood beside the computers, and a router would not have seen most of them.
- For a home it hardly matters. For a business it does: the owner should be able to name the own domain. That is a proposal, not built.
- Whether the Windows connection test is among the rest was not looked at.

**Recount:** intel-data's own program gave the same for all 32 devices of the table part. The office part is equal too: all ten groups,
the minutes, the inside answers and the look afterwards. The step from the recordings to the saved files was not recounted, because the drive was read only once; the registered-domain function is shared.

## 8. Correction after the result (2026-12-28)

**The fault:** AdGuard's list writes most of its exceptions as `@@||name^|` or `@@|name^|`. The counter read only `@@||name^`: 11 of 204. The rest stood among the "lines not used". intel-data found it while checking doc 132; its first recount was equal
because its program had the same gap. The counter is repaired, and the same saved files were counted once more. Still not read: the 12 exceptions that are patterns, not names.

| | As published | Corrected |
|---|---|---|
| Lookups on the list, Monday to Friday, computers | 41.7 / 36.1 / 39.1 / 35.3 / 36.6% | 41.2 / 35.5 / 38.5 / 34.7 / 35.9% |
| Blocked lookups, Monday, computers | 58,981 | 58,254 |
| Events a computer and day, median and highest | 50 to 58, 73 | the same |
| Different blocked domains a computer, median, Monday | 291 | 289.5 |
| Fire TV: blocked lookups, domains, events a day | 5,257, 76, 120.3 | 5,194, 75, 120.3 |
| TCL: blocked lookups, domains, events a day | 1,864, 62, 89.8 | 1,769, 61, 89.8 |
| The other three TVs, all smart-home devices | | the same |

Outputs: tables `83308ef9f6fb8b7b1a250a962a55dbc57ed77ee44160ee7e4b0868f1ff06ba47`, office `d782910cf593054727e6ba4f22109018661d650d888e650478b3cfc3e9891acd`; counter `14834f34139f4d07d9de20dc3c7019c8ea0fa9fa32bcf4bd89923110e0f6a953`.
**Recount of the corrected figures:** equal, by intel-data with its own list reader: all 32 devices, all ten office groups, the minutes and the inside answers.

**Correction, 2026-12-29 (found by the intel-data session, doc 132 section 11):** for the TVs and the smart-home devices, a figure called "lookups" in this document counts rows of the saved tables, (minute, answer address, name); a name answered with several addresses in one minute counts several times. That holds for "blocked lookups" of the TVs in the table above. Counts of domains, hours and days are not rows. The events a day are not affected: the program raises an event only when 300 seconds have passed since the last one of that device (`COOL` in `filter_answers.py`), so several rows of one name in a minute never add an event. The TVs' 20 to 120 events a day stand; settled from the program, without a new count. The office figures are one line per question and stand.
