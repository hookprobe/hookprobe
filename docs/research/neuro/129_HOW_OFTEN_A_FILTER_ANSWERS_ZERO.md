<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 129: How often does a home with an advert filter get the answer 0.0.0.0? (plan, 2026-12-28)

- **Status:** plan. No name has been matched and no recording opened for this question.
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
