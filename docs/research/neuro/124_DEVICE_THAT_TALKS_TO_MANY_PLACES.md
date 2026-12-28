<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 124: A smart device that talks to very many places. A sign that it rents out the line? (2026-12-27)

- **Status:** done. **Quiet enough on 27 smart-home devices (PASS, §8)**, on data already used for other rules. That it shows a real relay is
  computed from one published measurement, not tested. No rule exists yet. **Smart TVs must be left out at this limit (§10):** published
  measurements show that they pass it. §1 to §5 were written before any count of this kind.
- **Why:** cheap TV boxes and "earn money" apps turn a home into a relay for strangers' traffic (a residential proxy). The Kimwolf botnet,
  over two million devices, entered homes through such devices (doc 119 §2). To the world, the household is the sender.
- **The gap:** rules 133 and 150 count addresses that do **not** answer, and drop each one that does. A relay's contacts are
  answered. No rule sees them.
- **Idea:** a smart device talks to a handful of places. A relay talks to hundreds a day. Count them.

## 1. What is known about relays

[Barnes and Vezich Tamayo, Stanford](https://www.scs.stanford.edu/26wi-cs244c/proj/residential_proxy.pdf), ran one relay for two paid services on
their own line and published totals (§4.1 and table A2, read on 2026-12-27):

| Service | Hours | Different addresses | New connections | MB an hour | Names |
|---|---|---|---|---|---|
| Honeygain | 26.9 | 2,694 | 24,633 | 112 | asked over encrypted DNS |
| PacketStream | 42.2 | 725 | 18,180 | 17 | asked in plain DNS |

Computed from this, not stated by them: **at least 100 and 17 different addresses in a mean hour, at least 2,400 and 412 in a mean 24 hours.**
(An address can count in several hours, so the true means are higher.) It is one node; malware may behave otherwise.
A larger study ([Huang and others, 2024](https://arxiv.org/pdf/2404.10610)) confirms the kind of traffic; a figure per device can be computed from its §3.1 and table 2 ([doc 126](126_UPLOAD_OF_A_RELAY_PLAN.md) §1; an earlier version of this line said there was none).

## 2. Data

| Part | What |
|---|---|
| Development | UNSW-IoTraffic, 27 smart-home devices, days before each device's cut |
| Set aside | the same devices from the cut on, read once with the numbers committed before |

- Input: the counts that doc 122 saved (bytes sent per address and minute, DNS answers). No recording is opened again.
- The set-aside part is spent for other questions. Known from it: 437 full names and 4,415 addresses over all devices and the whole time.
  **A pass is a confirmation on used data.**
- No computers, no phones: they talk to very many places every day, and the rule cannot apply to them.

## 3. The count

- One reading per device: different outside places to which it sent **at least 500 bytes** (IP bytes) within a window. Unanswered connection
  attempts stay below that. A window starts with the first contact and lasts 10 minutes, 1 hour or 24 hours.
- A place is counted in four ways side by side: `ip`; `net` (/24, /48); `host` (full DNS name, else `net`); `name` (registered domain, else
  `net`), names as in doc 122 §3.
- **Alert:** when a window reaches its limit; one per device and hour at most. Device-days are hours with a sent frame, divided by 24.

## 4. Limits and bar, fixed now

- **Limit for each window:** twice the highest reading of any device in the development part, at least 10. A window with a limit above 100 is
  dropped: 100 in 24 hours is a quarter of the quieter service of §1.
- **Choice of the kind of place:** most windows kept, then the smallest sum of limits, then the order of §3.
- If all are dropped for all kinds, the idea fails and the set-aside part is not read.
- **Test, once, all kept windows together:** at most **0.01 alerts per device-day** on the set-aside part.
- **Against §1, no gate:** the limits beside the computed means. By address this compares directly; by name it does not, because the paper
  gives no count of names per window for the first service.

**Prediction:** `ip` and `net` lose the 24-hour window to the cameras; `name` wins with limits of 10 to 40; the test passes (80%).

## 5. What a pass would mean

A request to HomePods for a report-only rule for smart-home devices, with the operator's yes in their session: "This device talked to N different
places in a day. Devices of this kind talk to a few." It would not say "proxy" or "malware".

**What it cannot see:** a relay for few customers; one that sends everything through one tunnel to its operator (then only one place is seen);
a relay on a computer or phone. A smart TV with many apps and adverts may be louder than the devices measured here; there is none in the set.

## 6. Development count and the numbers for the test

Read on 2026-12-27, 20:17 UTC, with plan and tool at `b128726a5` (tool SHA-256
`00cbaac7678c87e5b911bac93b28f24d834e862dcacaefab8394f97b58d964f7`). 27 devices, 798.0 device-days.

| Place counted by | Highest reading: 10 min | 1 hour | 24 hours | Limits (twice, at least 10) |
|---|---|---|---|---|
| address | 31 | 56 | 122 | 62 / dropped / dropped |
| /24 network | 19 | 22 | 57 | 38 / 44 / dropped |
| full name | 15 | 20 | 29 | 30 / 40 / 58 |
| **registered domain** | **8** | **14** | **24** | **16 / 28 / 48** |

**By the rule of §4 the test is: registered domain, 16 in 10 minutes, 28 in 1 hour, 48 in 24 hours.** Committed here before the set-aside
part is read. The highest readings are the Amazon Echo's and, over 10 minutes, also the Belkin camera's. By address the August door bell and the Canary
camera talk to most places, because their cloud changes addresses.

## 7. Notes from the review, before the test

The intel-data session repeated §6 with its own program and got the same readings; with sliding windows the registered domain gives
10 / 15 / 25. It found no mistake in the tool. **No number changes.** Its points:

1. **The paper does give names.** Table A2, "DNS domains observed": Honeygain 139, PacketStream 510. For PacketStream that is, computed, at least
   12 names in a mean hour and at least 290 in a mean 24 hours. They look like full names, so there are fewer registered domains; how
   many, the paper does not say. This corrects §4's last point.
2. **Only the 24-hour window has real room.** The quieter service has 17 addresses and 12 names in a mean hour, below the limit of 28. A
   relay like that would be seen after some hours, not in ten minutes.
3. Nine unanswered attempts of 60 bytes to one address pass 500 bytes. So "unanswered attempts stay below that" holds for a few only. A
   kernel version should count answered connections instead.
4. **The limits come from one device.** Without the Amazon Echo the 24-hour limit would be 20, and the Echo, with 24, would raise the alert.
   So a pass speaks for these 27 devices, not for a new kind of device. A smart TV may well be louder.
5. The rule of §4 picks the quietest kind of place, not the one that shows a relay best: by registered domain all of `amazonaws.com` or
   `cloudfront.net` is one place.

## 8. The test: PASS

One run on 2026-12-27, 20:18:45 UTC, with the numbers of `dbbf53332` and the notes of `73b469055` committed before, tool unchanged.

| 27 smart-home devices, set-aside part | 10 min | 1 hour | 24 hours |
|---|---|---|---|
| Highest reading, registered domains | 8 | 13 | 22 |
| Limit | 16 | 28 | 48 |

**0 alerts in 769.5 device-days** (bar 0.01 per device-day; the true rate is below about 0.004 with 95% confidence).

- Against §1: the quieter relay service averages at least 290 full names in 24 hours. Even if six names shared one registered domain, it would
  pass 48. That is an estimate from one node, not a detection test.
- **Not supported:** a word about smart TVs, computers or phones; how many relays are found; "proxy" or "malware" in the message.

## 9. What a rule would need

1. **The 24-hour count is the useful one.** The new-place rule of doc 122 already needs the names each device has used. With the day of last use
   beside each name, "how many today" is a count over the same table. The 10-minute and 1-hour windows add little and could be left out.
2. That table must keep registered domains for this count, or count them apart: 48 is a limit for registered domains.
3. Count places that answered. A place without a name counts as its /24 (/48).
4. A relay may look up its names over encrypted DNS. Then every place counts as a /24, and the count rises faster, not slower.
5. **First a TV.** Before the limit is used outside the bench, at least one smart TV or streaming box should be counted in the 14-day test (doc 118):
   the highest daily count per device, as a total without names.
6. The operator's yes in the HomePods session.

**Test sequences for the kernel (2026-12-28).** `tools/neuro-research/lab/rule_cases.py` prints 13 made-up sequences for this rule and four points to check by hand, among them the
window: ours starts at the first contact, a count over the last 24 hours reports in more cases.

**A count over the last 24 hours would have stayed quiet too**, on the set-aside part of §8, and this needs no new reading. Our windows last 24 hours and do not overlap, so any span of 24 hours touches at most
two of them. The highest window held 22 places, so no span held more than 44, below 48. Small print: a place counts from 500 bytes, and one that reached them only across the border of two
windows is not in this sum. A count over two calendar days touches three windows, up to 66, and is **not** covered.

## 10. Smart TVs: the limit of 48 does not hold (added after the result, 2026-12-27)

The operator asked for the published answer instead of a home measurement. Read on 2026-12-27:

| Source | What it measured | What it says here |
|---|---|---|
| [Varmarken and others, 2020](https://ar5iv.labs.arxiv.org/html/1911.03447), table 1 | 57 smart TVs in 41 homes, about 3 weeks in 2018 | registered domains per TV over the whole time, average: Roku 543, Apple 536, Samsung 369, Chromecast 354, Vizio 278, LG 189, Sony 186 |
| [Moghaddam and others, 2019](https://par.nsf.gov/servlets/purl/10180381), §5.2.2 and table 4 | 1,000 Fire TV apps, each opened by a robot | trackers contacted by **one** app: 64, 61 and 58 for the three highest, all local news |

- Computed: 543 in 21 days is **at least 26 different domains in a mean day**, for the average Roku. The true figure is higher, since most
  domains come back on many days. No source gives a count per day.
- One news app alone can pass 48. (The paper calls them "hosts and domains", so some may share a registered domain.)
- **So the rule must not run on smart TVs and streaming boxes with these limits.** This matters, because a TV box is the device that Kimwolf uses.
  They need their own limit, or none: a relay of the size of Honeygain (at least 2,400 addresses a day, §1) may still stand out, one like PacketStream may not.
- This replaces point 5 of §9: a TV need not be counted first to know that 48 is too low for it.

**Data that could give the TV limit.** "Watching the Watchers", I. Mammadov, 2026, on [Zenodo](https://zenodo.org/records/22698120) (CC BY 4.0) with copies
on Hugging Face: eleven files by TV maker, 6.9 GB there. Each row is a packet with time, size, addresses and DNS answers with their
result code, enough for docs 122, 123 and 124. First to last packet: 7 to 20 days a file. **Not downloaded.** Seen so far: the description pages, the column
names, the row counts, and the first and last time in each file. Not known: whether people watched as they do at home, or a script did.
