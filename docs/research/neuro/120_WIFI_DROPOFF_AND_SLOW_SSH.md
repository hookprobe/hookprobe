<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 120: Devices that lose Wi-Fi together, and slow password guessing (2026-12-27)

- **Request (operator):** "continue with the wifi drop-off check", and use the newly shared server data.
- **Status:** two counts and two requests. No rule exists for the first, none was changed, and nothing was attacked.
- **Follows:** gap 5 and the SSH row of doc 119.

## 1. Answer

1. In 68.7 watched days of a home full of smart devices, we found **one** case where three or more devices went silent
   while others clearly kept working. It looks like a missing day in the recording; there was no other. A report for that
   case looks quiet enough to try, after the counter in point 3.
2. **All** devices going silent together did happen: five times, four of them for 6 to 15 minutes. This is what jamming
   would look like too, so heqk must first rule out its own restart and must state only the fact.
3. A recording cannot show a forced disconnection, because the devices are back within seconds. heqk sees every leave, but
   it does not count them over time. That counter comes first.
4. Counted by failed logins, rule 124 would have caught **8 of 24** persistent SSH password guessers on a real public server. Slow ones get past
   it. A plain lower limit is not the answer, because heqk sees connections, not failed logins.

## 2. Devices going silent together

**Data:** UNSW-IoTraffic, 27 smart-home devices, development days only (before each device's cut). The network was a
laboratory home. No device was being jammed or disconnected as far as the dataset says.

**Fixed before the read** (`tools/neuro-research/lab/dropoff_count.py`, SHA-256
`c8ccbc9dbb7d765043dba695c9aeb90df1e946518a51365d43e5f3072e44d2ab`): a drop is 5 or more minutes without a sent frame,
by a device that sent in at least 30 of the 60 minutes before. Drops that start within 2 minutes form a group.

| Devices in the group | Groups in 68.7 days | Of these, every watched device |
|---|---|---|
| 2 or more | 20 | 11 |
| 3 or more | 9 | 7 |
| 5 or more | 9 | 7 |
| 8 or more | 7 | 6 |

There were 948 drops in all, nearly all of a single device. Up to 14 devices could be watched at once.

**The nine groups of three or more, looked at one by one after the count:**

| Groups | Length of the silence | Reading |
|---|---|---|
| 4 | 6 to 15 minutes, every device | network or recorder restarted; the data does not say which |
| 1 | 9.5 hours, every device | network or recorder off |
| 4 | one day or whole days, almost to the minute, starting at the same time of day | days missing from the recording, not devices leaving |

Two of the nine did not include every watched device. Both are in the last row. In one (13 November 2016, 12:59 UTC), 5
of 10 devices were silent for a day while 4 of the other 5 kept sending; in the other, 9 of 10 were silent and the tenth
was not sending either. That these are missing days is our reading, not a fact in the data. **Both would have set off the
report proposed in §3**, and so would the other seven, unless the router knew that it had restarted its own radio.

**Limits:**
- Silence is only a stand-in for leaving. Some of these devices were on a cable.
- One laboratory home, no phones or laptops. People leaving home together take several phones with them: not counted.
- A group shorter than 5 minutes is invisible here, and that is where forced disconnections fall.

## 3. What heqk can know

- The radio reports every leave to the kernel (`cyw43.rs`, `ApEvent::Leave`), at once when a device or the router ends the
  connection. When a device simply disappears, it came after 30 to 60 seconds in our one test on the CM5 (2026-11-22).
- `main.rs` counts leaves in total and prints a line. There is no count per minute and no comparison between devices.
- The radio also gives a reason code. The leave handler does not pass it on.
- The kernel knows when it restarted its own radio, so it can leave those cases out.
- With WPA3, forged disconnections are ignored by the devices. Jamming works against every kind of Wi-Fi.
- heqk cannot tell jamming from a power cut that spares the router, or from a fault.

**Request 1 (for HomePods, needs the operator's yes in that session):**

1. First a counter, no alarm: per day, the largest number of different devices that left within 60 seconds, how many
   stayed, how many were back within 60 seconds, the reason codes, and whether the radio had been restarted. Totals only.
   It fits with the daily "connected minutes" line HomePods describe as small.
2. Run it in the CM5 test (doc 118) and on bench days. In that test, switch off a power strip with several devices, restart
   the router, and let several phones leave together.
3. Only then a report. Starting point: 3 or more devices left within 60 seconds, the router did not restart its radio,
   nobody asked for it. The limit is to be fixed from the counter, not from this document.

**Wording for the owner:** "5 of 8 devices lost Wi-Fi at 21:14. The router did not restart." Never "jamming" and never
"attack": `docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md` (§4) allows a statement of fact only. Report only, never
block.

This cannot protect a wireless camera during a burglary. It leaves a time in the record and, where the router has a
cable to the internet, can tell the owner. A camera on a cable is the real answer.

## 4. Slow password guessing over SSH

**Data:** failed SSH logins on a public server of ours, 1 to 27 December 2026: 1,883 failures from 96 addresses. Read by
script on the machine that holds them; only totals left it. These are real attackers. This data is now development data
for rule 124. The limits in the table were chosen by us before the script ran, but not registered as a test.

| Limit, per address | All 96 | The 24 with 5 or more failures | The 10 with 20 or more | Share of all failures by the addresses caught |
|---|---|---|---|---|
| Rule 124 today: 20 a minute or 30 in half an hour | 8 | 8 | 8 | 49% |
| or 20 in a day | 10 | 10 | 10 | 88% |
| or 10 in a day | 14 | 14 | 10 | 91% |
| or 5 in a day | 24 | 24 | 10 | 95% |

**What the table is not.** It counts failures; rule 124 counts connections. We first wrote that the rule's real catch could
only be lower. That was wrong: the server's connection records show more connections than failures for these addresses
(doc 121). By connections, rule 124 caught 3 of the 13 persistent addresses of 1 to 14 December.

**Why we do not ask for "10 in a day".** A backup job or a script signs in by SSH far more often than that. heqk cannot see
whether a login failed. We have no count of harmless SSH use, so the false alarms are unknown.

**Request 2:** none. We then measured whether a failed login can be told from a real one by its length and size: not well
enough (doc 121).

**Who this touches:** a home that opened SSH to the internet, or an infected device inside that guesses slowly. A home with
no open port is not reached by such attackers. The advice stays: SSH keys, no passwords, no open port.

## 5. Server data that we did not use

The web logs stay closed until their deletion date is decided (doc 117). The server's detection tables were listed but not
opened: their labels were written by the detectors themselves, so they cannot show whether a detector is right.
