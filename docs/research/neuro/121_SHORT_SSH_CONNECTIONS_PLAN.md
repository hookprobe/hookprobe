<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 121: Can heqk tell a failed SSH login from a real one? Plan, before any read (2026-12-27)

- **Status:** plan. Nothing in §2 has been opened except the column list and the time spans.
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
