<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 128: A new place that a device keeps coming back to (2026-12-28: it fails)

- **Status:** counted on the development part. **No limit meets both bars, so the idea fails** (§8). The set-aside part was not read. No rule exists. §1 to §7 are as written before the count.
- **Why:** malware that has settled in calls home for orders. Rule 116 finds such calls only when their spacing is even, within 15%. Tools for attackers offer an uneven spacing as a
  setting, so an uneven one is missed by design (doc 119 §3).
- **Idea:** a smart-home device talks to the same few places for years. A place it never used before, contacted again and again through its first day, stands out **at any rhythm**.
  Doc 122 already defines "a place it never used before", and the kernel's bench image is getting that memory.

## 1. What is counted

- **Place, new, learning time (3 days), device-days:** as in doc 122 §3, taken from its program, unchanged.
- **Reading:** in how many different hours of the first 24 the device sent anything to the new place. An hour is 60 minutes counted from the first contact, so 24 at most.
- **Alert:** when a new place reaches H hours; one per device and place.
- **Tried:** H = 4, 6, 8, 12, 18, 24, each for the three kinds of place `net` (/24), `host` (full name) and `name` (registered domain).
- An attempt without an answer counts as a contact: the saved tables do not tell them apart. Malware whose server is down keeps trying too.

## 2. Data

| Part | What | Use |
|---|---|---|
| Development | UNSW-IoTraffic, 27 smart-home devices, each one's days before its cut | choose the kind and H |
| Set aside | the same devices from the cut on | tried once, with the numbers committed before |

- The tables that doc 122 saved from these recordings are on the Mac. No recording is opened again.
- **Both parts are used data.** Doc 122 counted the bytes sent to new places, doc 124 the places a day. Known from there: 437 full names over all devices and the whole time, learning included, and
  that the highest device met 22 registered domains in a day. **Nobody looked at how long a device keeps using a new place.** So a pass confirms on used data; it is not an unseen test.
- **Known from doc 122 §8 for the development part:** 959 device-days after learning; new places met after it: 1,775 by /24, 105 by full name, 76 by registered domain. For the bar, at most 9 of them may reach
  H hours. By /24 that looks out of reach.
- **Known from docs 28 and 32:** a rule for evenly spaced contacts, like the kernel's, fired on 22.4% of the home device-hours on these 27 devices. So they often come back to the same place; that count did not ask
  whether the place was new.
- Smart-home devices only. Not smart TVs (doc 125 showed 12 new places with 1 MB or more in 23 days), not computers, not phones.

## 3. Choice and bars, fixed now

- **Bars:** at most 0.01 alerts a device and day over all devices, and no single device above 0.14, as in doc 122.
- **Choice on the development part:** for each kind the smallest H that meets both bars. Of these the smallest H wins; at a tie `net`, then `host`, then `name`.
- If no H meets the bars, the idea fails and the set-aside part is not read.
- **Test:** the chosen pair, once, on the set-aside part, same bars. History from the development days counts as known.
- **Reported beside it, no bar:**
  - places first met in the last 24 hours before the cut: neither part judges them in full. Their number comes with the choice, how many of them reach H with the test;
  - devices with 1 to 7 days in a part: for them one alert alone passes 0.14, so a fail by such a device is named as one by a short recording. The bar stays.

## 4. What each H would see

Computed from made-up calls, 2,000 each, not measured on malware. Each gap is drawn evenly around the mean:

| Mean gap, spread | 4 | 6 | 8 | 12 | 18 | 24 |
|---|---|---|---|---|---|---|
| 10 min, ±50% | 100% | 100% | 100% | 100% | 100% | 100% |
| 60 min, ±50% | 100% | 100% | 100% | 100% | 100% | 2% |
| 60 min, ±100% | 100% | 100% | 100% | 100% | 71% | 0% |
| 120 min, ±50% | 100% | 100% | 100% | 86% | 0% | 0% |
| 240 min, ±50% | 100% | 94% | 9% | 0% | 0% | 0% |
| 480 min, ±50% | 48% | 0% | 0% | 0% | 0% | 0% |
| 60 min, ±50%, device on for 8 hours | 100% | 99% | 33% | 0% | 0% | 0% |

- **This says only what the arithmetic allows.** It is no detection rate.
- With H at 18 or more the rule would add little: it would miss calls every two hours.

## 5. Prediction

**It fails, 60% sure.** A maker that moves its service to a new address or name gives every device a new place that it then uses all day. That is the same picture. If it passes, then for `name` with H of 8 or 12.

## 6. What a result would mean

- **Pass:** a report "this device keeps contacting a place it never used before" for smart-home devices, on the bench first, with the operator's yes in the kernel session. It needs 24 bits
  beside each new place in the table of doc 122.
- **Fail:** the count and its cause go into the table of doc 119, and irregular call-homes stay a gap that we name openly.
- **A limit of the count:** a place that gets its name late is split in two. Six hours by address and six more by name are 12 hours of contact, but neither half reaches 8. This makes the count look quieter than
  the device is, and a rule built this way would miss the same. The definition stays that of doc 122.
- **Not shown in any case:** that real malware is found; malware that uses a place the device already knows, such as a large cloud service; calls through the first three days.

## 7. The run

| File | SHA-256 |
|---|---|
| `lab/call_home.py` | `84ddc074e3b8aa7963ad80513e7b7df08fb6de6bc20d471985c85f4cf49a1735` |
| `lab/new_place.py` (doc 122, unchanged) | `4f2a3eeda8714d1a9ff51b5c53d7309ebac7d5ef1c8920a1ff2cc64d722107b4` |

- **Self-test:** hours at the border of 24, known places, places first met while learning, late names; and on 300 random tables the new places and their first minutes are the same as doc 122's program finds.
- **Order:** this plan is committed; intel-data reads it and notes the use of the data; the development part; the choice is committed; the set-aside part, once; the recount.
- **Review before the count:** intel-data compared the counter with its own version, written after reading ours, on 3,000 made-up tables: all equal. It asked for the two reported lines of §3, the limit in §6 and
  the figure of docs 28 and 32. It confirms the committed choice before the set-aside part is read.

## 8. Result (2026-12-28): it fails

One run on the development part, 07:04 UTC, tool as in §7, after intel-data's agreement. 27 devices, 959 device-days after learning. Output SHA-256 `e6524c7f6afcd230bfc53b02243b8dc4b43138e9bb6e1584030d0da85b8295aa`.

| Alerts by | New places | 4 h | 6 h | 8 h | 12 h | 18 h | 24 h |
|---|---|---|---|---|---|---|---|
| /24 network | 1,775 | 134 | 104 | 89 | 73 | 55 | 17 |
| full name | 105 | 20 | 18 | 18 | 18 | 17 | 10 |
| **registered domain** | 76 | 10 | 10 | 10 | 10 | 9 | 5 |
| registered domain, a device and day (bar 0.01) | | 0.0104 | 0.0104 | 0.0104 | 0.0104 | **0.0094** | **0.0052** |
| registered domain, worst device (bar 0.14) | | 1.200 | 1.200 | 1.200 | 1.200 | 1.200 | 0.600 |

- **The bar for one device is missed everywhere**, and by far: 0.600 at best against 0.14. The bar over all devices is met only by registered domain at 18 and 24 hours, and there the rule would see little (§4).
- **By the rule of §3 the set-aside part stays unread for this question.**

**One look after the count, for the cause only, development part only** (which devices, on which days, with or without a name; no place was looked up). By registered domain at 12 hours:

| Device | Days after learning | Alerts | of them places without a name |
|---|---|---|---|
| Belkin camera | 5 | 6 | 6 |
| Philips Hue | 34 | 2 | 2 |
| TP-Link camera | 19 | 1 | 1 |
| Amazon Echo | 42 | 1 | 0 |

- **The cause is mostly places for which no DNS answer was seen:** 9 of 10. The device contacts a bare address that is new to it in 12 or more hours of a day. The Belkin camera
  began with such a place on each of five days in a row. Whether it gave up the earlier one each time was not checked.
- **The Belkin camera has a short recording** (5 days), so one alert alone would have failed it. It gave six. That is no accident of a short recording, and the bar stays.
- 23 of 27 devices gave no alert by registered domain. That does not change the outcome: an owner of such a camera would get more than one false report a day.
- **The prediction held** (fail, 60% sure). The cause named there, makers that move their service to a new address, fits the nine, but we did not check who owns the addresses.

**What we do not do:** count only places with a name. It would leave one alert here, but we know that only from this look, and it would let through all malware that uses a bare address. It is a new question, for data
that nobody has counted for it.

**So irregular call-homes remain a gap** (doc 119 §5, row 12). What can still catch such malware is what it does besides: names that do not exist (doc 123), many places (doc 124), spreading inside (rule 117) and
uploads (rule 118, doc 122).

**Recount:** intel-data, own program, development part: equal in every figure, also in the look after the count (kind registered domain, 12 hours). It did not check the "five days in a row".
