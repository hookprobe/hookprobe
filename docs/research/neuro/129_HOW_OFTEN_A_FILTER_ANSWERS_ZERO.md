<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 129: How often does a home with an advert filter get the answer 0.0.0.0? (plan, 2026-12-28)

- **Status:** plan. No name has been matched and no recording opened for this question.
- **Why:** rule 151 reports a public name that is answered with an inside address. Some DNS services answer blocked adverts with `0.0.0.0` (doc 119 §5.3, doc 123). HomePods asks how often that happens for
  computers and phones, and reports that the operator wants it investigated. The number decides whether the rule needs more than it has.
- **This is a measurement, not a test.** There is no pass or fail and no limit is chosen here.

## 1. The difficulty, and the way around it

None of our recordings is known to come from a home with such a filter. The recordings do hold the **names** that devices asked for. So we ask of each name: would a filter have blocked it?

- **Filter:** AdGuard's public DNS list, `https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt`, 5.1 MB, GPL-3.0, one version, its SHA-256 noted here before the count. It stays on the
  Mac and goes neither into the repository nor into the product. Only lines for whole domains are used; the number of other lines is printed.
- **Limits of this:** today's list on names of 2016 to 2026; other filters block more or less. A blocked advert often is not followed by the names it would have loaded, so a real filter sees fewer different
  names; and some programs ask again and again when blocked, so it may see more events. **The result is an estimate, not an observation.**

## 2. Data

| Group | What | State |
|---|---|---|
| Office | CIC-IDS2017, five working days of 2017, 12 computers and servers. DNS only (port 53), from the drive, about 52 GB to read | read in full before, used for other rules |
| Smart-home devices | UNSW-IoTraffic, 27 devices; the name tables saved for doc 122, whole time | used before |
| Smart TVs | the five development files of doc 125; the saved name tables | used before. The six set-aside TV files stay closed |

- **Phones are missing.** The only phone recordings we have are spent for other questions and would need a yes of their own.
- Computers that the attacker had taken over are left out on that day (the list of doc 127). The office's DNS server is left out, because it repeats the questions of the others.
- Only counts are printed. The names stay in files on the Mac.

## 3. What is counted

1. **Lookups** for an address of a public name, and how many the list blocks. In the saved tables only lookups that were answered with an address, by the minute.
2. **Events:** what rule 151 would raise, at most one per device in 300 seconds, a day. An office day is a recorded working day of about 8 hours, not 24.
3. **Different blocked registered domains** per device, by our domain rule (doc 123).
4. **Office:** minutes until the 1st, 3rd, 5th, 10th and 20th different blocked domain. That says how fast a rule could notice that the DNS service is a filter.
5. **Office: inside addresses that public names were really answered with**, by kind (`0.0.0.0`, loopback, home). This is the only observation among the five: it shows what a network of computers without a known filter gets.

## 4. Prediction

Office computers: 5 to 15% of lookups blocked, 10 to 40 events per working day for the busiest, and the 5th domain within the first hour. Smart-home devices: almost none. TVs: many. Real inside answers in the
office: a few, among them the Windows connection test.

## 5. What follows

- **If a normal computer would raise more than about one event a day** in a home with such a filter, the event says nothing there. HomePods and the operator can then choose between counting without
  reporting once a filter is recognised, and one notice per home. We propose no number before the count.
- **If few would,** the rule can stay as it is.

## 6. Tool

`tools/neuro-research/lab/filter_answers.py`, SHA-256 `9cc8110075eb49a40c051e3b808e14e0bc7c822fdc6b091863733d9799ebf098`. Self-test: list lines, sub-domains, exceptions, the 300 seconds, kinds of inside
addresses, and a small made-up recording. **Order:** this plan; intel-data reads it and makes the register entry; the operator's go for the read and the download; one run.
