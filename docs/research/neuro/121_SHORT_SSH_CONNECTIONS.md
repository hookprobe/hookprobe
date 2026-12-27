<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 121: Can heqk tell a failed SSH login from a real one? Not well enough (2026-12-27)

- **Result:** the rule on trial **failed** its own bar on the development part: 11 of 13 guessing sources looked "short"
  (84.6%), 90% was required. No rule is proposed and rule 124 stays as it is. The set-aside part was not read. §1 to §6
  are the plan as it stood before each step; the result is in §7.
- **Why:** doc 120 §4. Rule 124 misses slow password guessing, and a lower limit on all SSH connections would report
  backup jobs. heqk sees a connection's length and size, never whether the login failed.
- **Permission (operator, 2026-12-27):** use for security rules only, never training; only totals leave the machine; all
  of it deleted by 2027-01-31 at the latest, the login records as soon as this work is done.
- **Login records in detail:** `lastb_full.txt` and `auth.log.snapshot` are used by nobody and can go now.
  `btmp_failures.tsv` (addresses and times, no names) is needed once more for the test in §3, so it stays until that
  test or 2027-01-31, whichever comes first.
- **Changed before any read** after a review by the intel-data session: the login records, figures per source, own
  addresses, the check for lost records, and the order in which "short" is fixed.

## 1. Questions

1. How long and how large are the connections of addresses that failed to log in?
2. How many **connections** a day do they make? Doc 120 could count only failures.
3. In our own lab, how do wrong passwords, real sign-ins, file copies and a backup job look by the same measures?

## 2. Which data answers what

| Data | Use |
|---|---|
| `napse_flows`, connections to port 22 only: time, source, duration, bytes and packets each way | questions 1 and 2 |
| Failed-login times and addresses (`btmp_failures.tsv`, already read in doc 120) | names the guessing sources; matched on the machine, never printed |
| Our own lab, OpenSSH server and client, and hydra | question 3 |
| The other 16 tables | **not opened.** They hold scores and verdicts written by the detectors themselves, or per-address summaries. None answers a question we have |
| `lastb_full.txt`, `auth.log.snapshot` | **not opened.** They can hold typed user names |

## 3. What stays closed for a later test

- **Development:** connections from 27 November to 14 December 2026 (UTC).
- **Set aside:** 15 to 27 December. The program reads the time column to find the border and uses nothing else of those
  rows. The number of failures in those days is already known from doc 120; the connections are not.
- The set-aside part is used once, for a rule whose limits were written down and committed before.
- It must be used before the deletion date. If it is not, it is deleted unused.

## 4. Fixed before the read

- A guessing source is an address with 5 or more failed logins from 1 to 14 December.
- Reported: number of sources and connections; for duration, bytes each way and packets, the 5th, 50th, 95th and 99th
  percentile, once **per connection** and once **per source** (over each source's median), because one busy source can
  decide the first; connections per source in the busiest day; how many sources reach rule 124's limits by connections.
- **Our own side:** a person who mistypes or a script with an old key can fail 5 times too. Such an address should be
  taken out if it also signed in. The ground truth file has no column for successful logins, and we do not open the
  login log for it. So this stays a limit: a guessing source may be one of ours.
- **Lost records:** the share of the failures from 1 to 14 December for which a port 22 connection of the same address
  is recorded within 300 seconds before or after.
- Connections to port 22 from all other addresses are counted, but they are **not** called harmless: nobody has labelled
  them.
- If fewer than 5 guessing sources or fewer than 100 connections are found, the answer is "too few" and no limit is set.
- The reader stops on anything it does not know and never skips. Its row count must equal the known 2,760,035 within the
  few records that arrived between the listing and the export; a difference is reported.

## 5. What would lead to a proposal

"Short" is chosen on the development part and the lab, committed as numbers, and only then tried once on the set-aside
part.

A limit on short connections per source and day is proposed only if the lab's real sign-ins, copies and backup job fall
outside "short" while at least 90% of the guessing connections **and** at least 90% of the guessing sources (by their
median) fall inside. Report only, never block. Otherwise we write that heqk cannot tell them apart, and rule 124 stays as
it is.

## 6. The numbers for "short", fixed before they were tried

Written after the first read of the development part (§4) and the lab, and before the rule was tried on either part of
the server's data.

- **Short:** a connection to port 22 in which the client sent **11 to 16 packets**.
- **The rule on trial:** 10 or more short connections from one address in 24 hours.
- **Pass on a part:** at least 90% of the guessing connections and at least 90% of the guessing sources (by median) are
  short. First the development part; the set-aside part is read once, only if the development part passes, and with the
  same numbers.
- Why packets and not bytes: the size of the key exchange depends on the programs' age. A failed login with a new key
  exchange (3.7 kB) is larger than a real sign-in with an old one (2.9 kB). The number of packets hardly changes.

## 7. Result

**Reads, all on 2026-12-27:** column list and time spans 19:03 UTC; file format 19:06; development part 19:07, 19:17 (the
rule) and 19:17 (each guessing source, without its address, after the failure). Programs: `ssh_short.py`, SHA-256
`72ef2a62...` for the first read and `28c60aaf...` for the rule.

**The file has 2,752,731 rows, 7,304 fewer than the listing.** The database drops records after 30 days, which would explain
it: the export starts four hours later than the listing did. We did not confirm that.

**Lost records:** all 465 failures from 1 to 14 December have a port 22 connection of the same address within 300 seconds.

**The 13 guessing sources (824 connections):**

| Measure | Per connection, 5 / 50 / 95 / 99% | Per source, 5 / 50 / 95 / 99% |
|---|---|---|
| Seconds | 0.36 / 1.9 / 6.1 / 10.2 | 0.18 / 1.7 / 8.7 / 8.7 |
| Bytes from the client | 1,672 / 1,736 / 2,024 / 3,276 | 1,672 / 1,912 / 3,260 / 3,260 |
| Packets from the client | 11 / 11 / 15 / 21 | 11 / 11 / 21 / 21 |

**Our lab** (OpenSSH 9.2, 10 connections per case, hydra 5; direct and with 80 ms of delay), packets from the client:

| Case | Direct | With delay |
|---|---|---|
| Port check, reads the greeting only | 5 | 5 |
| Key scan | 8 | 9 to 10 |
| Wrong password, wrong key, hydra | 12 to 15 | 12 to 16 |
| Real sign-in that does almost nothing | 18 to 23 | 18 to 26 |
| Terminal, copy, small backup | 24 and more | 26 and more |

**The rule on the development part:**

| Question | Result | Bar |
|---|---|---|
| Guessing connections that are short | 92.0% | 90%, met |
| Guessing sources that are short by their median | 11 of 13, 84.6% | 90%, **missed** |
| Guessing sources with 10 short connections in a day | 8 of 13 | none |
| Guessing sources caught by rule 124 today, by connections | 3 of 13 | none |
| Other addresses with 10 short connections in a day | 2 with 1 to 4 failures, 8 with none | none |

**Why it fails:** the two sources that do not fit have medians of 17 and 21 packets. That is what several passwords in one
connection would look like. A real sign-in starts at 18 packets, so a wider "short" would include real ones.

**What we do not do:** we do not move the limit until it passes, and we do not open the set-aside part. The rule would find
more than rule 124 does (8 against 3), but the 8 addresses without any recorded failure show that its false alarms are
not understood.

**What stays true for the owner:** keys instead of passwords, and no open SSH port. Then slow guessing cannot succeed.
