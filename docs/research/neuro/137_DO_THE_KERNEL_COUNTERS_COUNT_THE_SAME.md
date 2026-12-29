<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 137. Do the kernel's bench counters count what the studies counted?

**Status:** checked 2026-12-29 on main `2e2a373b8`. Two counters are the same as the studies' rules; one counts something else on purpose, and its limit has not been measured that way. No recording was read. Nothing ran on a device or in QEMU: the kernel's own lines ran as small programs on the development computer.

**Why:** the limits of docs 122 to 124 were measured with programs of the lab. The kernel session wrote the counters for the bench from the descriptions (hookprobe/hookprobe#3208, report only). If the two differ in a detail, the false-alert figures of the studies do not carry over.

## 1. How

`tools/neuro-research/lab/counter_parity.py` cuts the pure parts out of the kernel's source by their first and last lines, builds them alone, and sends made-up traffic through them and through the studies' code. It ends in SAME or DIFFERENT. Changed on purpose (a window that ends one second later), it reported 6,709 different readings.

## 2. Result

| sign | kernel | compared with | made-up cases | result |
|---|---|---|---|---|
| Names that do not exist (doc 123) | `devcounts.rs`: `registered`, the three windows | `lab/failed_names.py`, `unsw_to_d1.py` | 60,018 names; 105,629 readings; 1,059 alerts | **the same**: every registered domain, every reading, every alert at the same second and window |
| Upload to a new place (doc 122) | `newplace.rs`: `Model` | the study's model `bench/newplace/newplace.rs` | 300 homes, 431,133 sends, 142 reports | **the same**: every answer |
| Many places in a day (doc 124) | `devcounts.rs`: `place`, `is_answer` | `lab/many_places.py` | read side by side, not run | **different on purpose**, section 3 |
| Wi-Fi leaves (doc 120) | `wlstat.rs` | no limit exists to compare | | not compared |

Read side by side and equal: names are compared in lower case in both; the same last labels are left out; a window starts at its first missing name and lasts its whole time in both. One difference that only lowers the kernel's count: it reports a device at most once an hour, the study counted every window.

## 3. Many places: the limit was measured with another count

- **The study** counted a place when the device had **sent at least 500 bytes** to it within the window. Highest harmless reading 22, limit 48.
- **The kernel** counts a place when it **answered** the device once: any TCP segment that is not a bare connection request or a reset, or any UDP datagram.
- That is what doc 124 itself asked for (its section on the kernel version: "count places that answered"), because nine unanswered attempts already pass 500 bytes. The kernel session built what was asked.

What follows: every place the device sent 500 bytes to and that answered is counted by both. The kernel also counts places that answered with less than 500 bytes sent: a time server without a name, a connection that was opened and closed, the many short exchanges of a camera that finds its peers. In the other direction the study counts places that got 500 bytes and never answered (nine unanswered attempts are enough), and the kernel leaves those out. So the kernel's reading can be higher or lower than the study's, and **the limit of 48 is not measured for the count the kernel makes.** By how much they differ is not known. (Corrected 2026-12-29 after the Conductor's reading: an earlier version said "as high or higher", which does not follow.) The saved tables of the study hold bytes sent, not answers, so they cannot settle it exactly.

Two ways to settle it, neither started:

1. **The bench itself.** The counter keeps the highest reading per device and day for every device. Some weeks of those readings on the bench network are the direct measurement.
2. **An upper bound from the saved tables:** count every place the device sent anything to (a limit of 1 byte instead of 500). Answered places are among them, so a reading below 48 there would settle it. That is a new count on used data and needs its own plan and the intel-data session's entry first.

Until one of them is done, the many-places counter should stay a counter.

## 4. What this does not show

Only the counting cores were compared. Not compared: which frames reach the counters, address translation, IPv6, how a device gets its class, and time on a device without a clock. Those are covered by the kernel's own self-tests and by the bench, not by this check.

## 5. What can follow

- **Upload to a new place** and **names that do not exist** count on the device what the studies counted. For smart-home devices their figures (2 alerts in 1,053 device-days; 0 in 584) can be expected of the counters, as far as section 4 allows. Turning either into a report-only alert is a request to the kernel session with the operator's yes there.
- **Many places** waits for section 3.

**Later, 2026-12-29:** the second way of section 3 was taken (doc 138). By name it could not decide, because the tables are kept by the minute: the strict count reads 61, and if the lookup comes before the traffic, which was not measured, 27. With no name known three ordinary devices read 147, 116 and 62 against the limit of 48. The finding is the place without a name.
