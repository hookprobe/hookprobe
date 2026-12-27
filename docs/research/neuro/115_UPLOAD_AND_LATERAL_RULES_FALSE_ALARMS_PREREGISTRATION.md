# 115: Do rules 117 and 118 stay quiet on ordinary traffic? (pre-registration, 2026-12-27)

**Status: run and scored once on 2026-12-27 (§7). No false alert from either rule. Rule 118 (bulk upload): PASS. Rule 117
(lateral movement): not settled; it passes on office computers, and homes and phones had nothing to test it on. A real household did set off rule 118: read §8 with this result.** §1 to §6 are
the plan as it stood before the run.

## 1. Question

heqk alerts on **lateral movement** (rule 117) and **bulk exfiltration** (rule 118). Doc 63 lists both as "not measured":
nobody knows how often they alert when nothing is wrong. **How often does that happen in homes, on office computers and on
phones?** The bar is the usual one, at most 0.14 false alerts per device and 24 hours (doc 63 §2).

## 2. The rules, as read in the kernel (`behavioral.rs` at `9e1495877`)

| Rule | Alerts when |
|---|---|
| 117 | one device tries to open TCP connections to **more than 5** inside addresses on ports 22, 445, 3389, 5900, 5985 or 5986 within 300 s |
| 118, minute | one device sends **more than 50 MB** to the internet within 60 s |
| 118, slow | one device sends **more than 100 MB to one address** within 900 s |

Both only alert, they never drop. Mission Control lists both as High; the event itself carries medium. An owner gets one
event per rule and device in 300 s, for as long as the rule keeps firing. The limits are the kernel's. Neuro did not set
them, and no data here was used to.

**Seen by reading the code, before any data:**
- 100 MB in 900 s is **0.89 Mbit/s**. A camera that streams to its cloud at that rate all day would alert all day.
- 50 MB in a minute is 6.7 Mbit/s. A phone saving its photos to the cloud can reach that.
- Rule 118 is only called with IPv4 fields. **An upload over IPv6 is not measured at all.** Rule 117 does get IPv6: attempts
  between two Wi-Fi devices count under their IPv4 names (`lateral_observe6`).
- The address test takes multicast, broadcast and 169.254/16 for the internet. The router refuses 169.254/16 before the
  rule and handles discovery multicast apart; whether other multicast reaches rule 118 was not settled by reading.

## 3. Data

| Set | What | Read before |
|---|---|---|
| Homes | UNSW-IoTraffic, 27 smart-home devices, all days | in full, for docs 61, 98 to 105, 110 to 113 |
| Office | CIC-IDS2017, five days, 13 machines | in full, for docs 95, 96, 112 |
| Phones | CTU-SME-11, an Android phone and an iPhone, 14 captures | in full, for doc 114 |

- **None is unseen, all are unused for this question.** Neuro has not looked at upload volumes or at inside connections on
  admin ports in any of them. Other results of those docs are known, among them which devices send much traffic: the
  frame counts per home device are known, and two cameras have the most.
- **What has been seen that touches the question**, on Neuro's side and intel-data's:
  - Homes: Neuro's behaviour models (docs 17 to 19, 37, 58) used windows with byte counts per flow. Nobody looked at them by
    60 s or 900 s, but this set is the least new of the three.
  - Office: the attack schedule on the publisher's page, which says that the Windows machine taken over on Thursday then
    scanned the others. No volume and no inside connection was looked at.
  - Phones: the size of each daily capture, which is an upper limit for that day's upload. The publisher's totals per device were
    read by intel-data. Doc 114 shows that another device scanned the iPhone on one day; on which ports was not looked at.
- **Conditions of intel-data's registry:** none is closed. Office: evaluation only. Each entry is changed before the run.
- After this run all three are spent for rules 117 and 118.
- The phones belonged to volunteers: counts only, no address, name or destination. The MacBook of that set stays sealed.

## 4. What is counted

- **Tool:** `bench/bulk/bulk.rs` follows the kernel's steps, including two oddities: the first frame of a minute, and
  every frame after the minute limit, do not reach the slow meter. One difference: each device has its own meter. The kernel
  shares 64 slots, so on a large network it can forget a count and alert less.
- **A frame the capture point saw twice** (within 8 frames, only the TTL differs) counts once; how many is reported.
- **One alert** is one device on one UTC day, for each rule. The number of windows that alerted, and of
  events an owner would get by the 300 s rule, are reported beside it.
- **IPv6:** attempts on the six ports count for 117 by the hardware addresses of both ends, as in the kernel; the IPv4
  name of a hardware address is learnt from the capture, where the kernel has the DHCP lease. Attempts without
  hardware addresses are counted, and make 117 "not fully tested" in that set. Bytes over IPv6 are split into sent and
  received the same way.
- **A neighbour whose IPv4 name is not known** at its first attempt can count twice. A 117 alert with such a neighbour in
  the count when it fires is named 117u, is not counted, and makes 117 "not fully tested" in that set. Limits: such an
  alert could be a real false alarm, so it is always shown; and the figure for owner events does not separate it.
- **Multicast, broadcast and 169.254/16** count, as in the kernel's test. An alert that they alone cause is named apart.
- **Time:** the 10-minute slots in which the device sent anything, as in docs 112 and 114.
- **Who counts.** All addresses of one device are one device.
  - Homes: the file's own device, known by the hardware address in its file name
    (compared in lower case; a file without its device stops the score). Other addresses in the file are other
    devices with files of their own, or the router: their alerts are named apart and not counted twice.
  - Office: the 13 listed machines, without the 7 machine-days an attacker controlled (doc 112 §3). The servers .50 and .51
    were attacked on some days, not controlled: they count, and an alert on them is named apart.
  - Phones: the address that uploads most in the file, with the others of its hardware address; the days left out by doc 114's
    gate rule do not count. **The figures with no day left out are printed beside it**, since in doc 114 that decided pass or fail.

| Gate | Pass when |
|---|---|
| **U1** | rule 118: at most 0.14 alerts per device and 24 h in **each** of the three sets |
| **U2** | rule 117: the same |
| U3 (reported) | device-days by their highest reading (under 10%, 10 to 25, 25 to 50, 50 to 100% of what alerts, and more); ports; home device types; uploads over IPv6; device-days with any inside connection to the six ports |
| U4 (reported) | alerts on the machines an attacker controlled: seen or not seen |

- Fewer than 3 full days in a set: not tested. For 117, a set without a single inside connection to an admin port is not
  tested either: there the rule had nothing to be wrong about. One FAIL fails the rule; a set not tested leaves it open.
- **U4 is no detection test.** The infiltration of Thursday is one attack. An alert there shows the rule can fire, and
  none shows little. No detection rate comes from it.
- **A 0 for rule 117 can be empty.** A home or phone capture may show only its own device's traffic, and those devices hardly
  use the six ports. The office is the useful set for it.

**Prediction.** U1 fails (about 75% sure): on the phones (60%), and in the homes through a camera (50%); the office passes
(75%). U2 stays open, since smart devices and phones hardly touch these ports; the office passes (85%).

## 5. What a result would mean

- **118 fails:** HomePods get the counts and the cause by device type and port. Its text should then not call an upload
  theft. A better rule would need other data. **No limit is changed on this data.**
- **118 passes:** it stays as it is, with a measured figure beside it.
- **Either way** the IPv6 gap goes to HomePods as a finding. A fix there needs the operator's approval in their session.
- **Not shown:** whether the rules catch real theft or real movement; computers after 2017; two or more people's photo
  backups at once; a true rate for phones: about 9 days from two of them cannot
  show one near 0.14.

## 6. The run

`bench/bulk/run.sh` reads each file once, one at a time, and gives the same bytes to the tool and the hash. `score.py` refuses
an unfinished run, a missing file, and a packet count that differs from the one earlier docs found. Every capture has a hash
in intel-data's records.

| File | SHA-256 |
|---|---|
| `bulk/bulk.rs` | `e5bc96f9b19bc73fe54f09edc22ccd664a31d89203f06aee913e5c1726b4500e` |
| `bulk/run.sh` | `d6ab41a03fbcd38a37f9d3523d71832ad31e6f2f3b1a8d3dec14d87e0e5b523c` |
| `bulk/score.py` | `3e39a710d355da7834645bc384520fc36c2756b500904c171a4cf660b339122c` |
| `bulk/test_bulk.py` | `792c5569a177f14fd61913f355f57087039c9f702b4e8a7b2ecfc2bd53230897` |
| `bulk/test_score.py` | `60007028fa239ffaff70c20cbf0995905488e328baf9638ba4e4551de7349dfe` |
| binary, `nightly-2026-07-20`, `-O` (the hash depends on the build path) | `d73252e306398d625981aaddc01d334f35028db516ae911b1944dfe6e99f87d1` |

- **Checked on made-up captures only:** each limit just below and just above, both capture formats, copies, and 150 random
  captures with 470 alerts where a second counter written apart gives the same alerts. 42 of 42 mistakes
  planted in the counter and the scorer are noticed.
- **intel-data's review of the first version:** its own counter, written from the kernel source, gave the same alerts and day
  tables on 1,000 random captures. Its corrections (five on
  the first version, three on the second, one on the third) are in this one.
- **Order:** intel-data's review and registry entries; the go; the run; the hash of the outputs to intel-data; the score, once;
  intel-data's recount, from the phone captures with its own counter and from the output files for homes and office.
- A crash or a drive drop before the score: repeated from the start and disclosed. After the score there is no second run.
- **The first run stopped** on 2026-12-27, started 12:33:12Z, at the 8th of 46 files. The recording of the Canary camera ends
  inside its last packet, in the publisher's own file (intel-data checked: 6,131,096 whole packets, as expected, and one
  cut). `bulk.rs` crashed on such an end in pcapng files; in the older format it was handled. Seven files had been read.
  **No figure had been seen**, only the log and the crash message. The seven outputs stay unread.
- **The fix is one line:** the reader stops at an unfinished packet and counts it as cut (not counted if fewer than 8 bytes
  of it are left). intel-data checked it on 520 made-up cut files. All 46 files are read again from the start.
- **Agreed before the first run:** if the score stops because a home file lacks its device, that file is left out, named as
  not tested, and the score is made once. Any other stop goes to intel-data before anything is touched.
- **Time:** the office files took 21 minutes to read in doc 112. The home files are on the same drive; their time is not known.
- **The phone captures** were unpacked for doc 114 and deleted on 2026-12-27. The go must cover unpacking them again, by
  intel-data: only the 14 captures, by exact name, and deleted again after the recount.

## 7. Result (2026-12-27)

The operator's go: "Yes, run it", and after the crash of §6 "Yes, restart it". The run went from 13:47:01 to 14:14:10 UTC; all 46
hashes and packet counts equal. The hash of the outputs went to intel-data before the score, which was made once.

| Rule | Homes, 27 devices | Office, 13 computers | Phones, 2 | Gate |
|---|---|---|---|---|
| 118, bulk upload | 0 alerts in 1,497.03 full days | 0 in 19.94 | 0 in 9.01 | **U1 PASS** |
| 117, lateral movement | 0, **not tested** | 0 in 19.94, pass | 0, **not tested** | **U2 not settled** |

- **With no day left out** the phones have 0 alerts too, in 14.01 full days. An owner would have got no event.
- **117 in homes and phones:** the counted devices opened no connection to another inside device on the six ports, so by §4 the 0
  says nothing. Other addresses did, and the counter saw them: 60 attempts towards the phones in six files, 37 in three home files, never
  more than one neighbour in a window. They cannot be judged, since a file shows only part of what those senders did.
  In the office there were 5,315 attempts, on 44 of 58 device-days, and never more than 2 neighbours in a window
  (the rule alerts above 5).
- **The prediction for 118 was wrong.** §4 expected it to fail, with about 75% certainty.

**U3: how close it came.** Device-days by their highest reading for rule 118, as a share of what alerts:

| Set | under 10% | 10 to 25% | 25 to 50% | 50 to 100% | Highest in 60 s (limit 50 MB) | In 900 s to one address (limit 100 MB) |
|---|---|---|---|---|---|---|
| Homes | 2,073 | 11 | 3 | 2 | 11.9 MB | 64.4 MB |
| Office | 51 | 3 | 4 | 0 | 5.6 MB | 34.2 MB |
| Phones | 9 | 3 | 2 | 2 | 34.4 MB | 30.6 MB |

- **The closest** are an iPhone day at 69% and two days of the Canary camera at 64%. The next home devices are the Nest Drop
  Cam at 24% and the August door bell at 22%.

**U4: machines an attacker controlled.** Rule 117 alerted on the computer taken over on Thursday, in 6 windows between 18:13 and
18:40 UTC. Rule 118 gave no alert on such a machine. As said in §4, this is one attack: the rule can fire, and no detection rate follows.

**Limits**
- **The 0 for the phones and the office cannot show a rate as low as the bar.** With 0 alerts, the usual 95% upper limit is 3 divided
  by the days: 0.33 a day for the phones, 0.15 for the office, 0.002 for the homes.
- **It depends on removing copies.** 8,938,941 of 29,925,187 phone packets (30%) were second sightings of the same packet by the
  capture point. The iPhone's 69% is after their removal; without it, that day could have come near the limit or over it. The
  kernel sees a packet once.
- **IPv6 uploads are untested, not shown harmless.** Rule 118 does not measure IPv6 at all, and no set holds an IPv6 upload or an
  IPv6 attempt on the six ports. **The phone files hold no IPv6 packet of any kind**, and every packet in them carries the phone's own IPv4
  address (intel-data, with tcpdump): the files were cut to that address, so IPv6 was left out, not shown absent. An upload over
  IPv6 could have happened unseen, which also limits the PASS on phones. In the homes and the office the zero comes from Neuro's counter alone.
- **The home devices are an older generation.** The Canary camera's peak is 0.57 Mbit/s; the rule alerts above 0.89. Nothing is shown for
  today's cameras with higher rates. That a phone made a photo backup is not shown either.
- **Shortened or unfinished packets:** 8, all in the homes, in five files. A file can add one by ending inside a packet; any other is a packet stored
  shorter than it was sent. Canary's one is the end of the file. Of the 3 of the Nest Drop Cam at least 2 are short packets, of the
  2 of the Netatmo weather station at least 1. For the August door bell and SmartThings (1 each) the counter does not tell. Eight packets
  cannot change a verdict: the closest home reading is 35.6 MB below the limit.

**Recount.** intel-data counted the 14 phone captures with its own counter, finished before it saw a score: alerts, events, day tables and
totals equal in all 14. tcpdump, which shares no code with either counter, confirms the IPv6 zero and the attempts on the six ports there. It then scored the output files of all three sets with a scorer written from §4: the same alerts and verdicts.
For homes and office the captures themselves were read by Neuro's counter only; there the two counters were compared on made-up
captures.
- **One difference, a fault in `score.py`:** it printed 9.04 full days for the phones. Most daily phone files run a few minutes past
  midnight into the next file's day; five ten-minute slots were counted twice. 9.01, with days joined, is given above. The phone row
  of the U3 table counts 16 file-days, which are 11 days. The 14.06 days it printed with no
  day left out have the same fault (14.01 joined). No verdict changes, and the script was not changed after the score.

**What follows.** Rule 118 stays as it is, now with a measured figure beside it. The IPv6 gap goes to HomePods as a finding. Rule 117
needs a home where devices do use these ports among themselves, such as computers with file sharing: the field study (M6). Homes,
office and phones are now spent for both rules.

SHA-256 of the list of output hashes: `5eadf78717d97b12d6f28d64ece68ad3cef434dc81f58061ccdd457bd61f6286`; of the printed score:
`fd0cf0bdfa7e28000c635a3aa23a03004fdbf11a9220860c1386461d26949c25`.

## 8. Correction: earlier evidence this document missed (2026-12-27)

§1 says that nobody knew how often the two rules alert when nothing is wrong. **That was wrong.** HomePods had already replayed 24 hours
of a real household through the kernel (DET-01, `docs/design/det01-home-24h-remeasured-2026-12-22.md`). Neuro found it only after the
score, while planning the field study.

- **Rule 118 alerted twice in that one day,** on the path the product uses. HomePods inspected one of the two: a device sent 59 MB to one
  server within 60 s, so the rule did what it says. The other was not inspected. Each hour was replayed with a fresh start, so 2 is the count of that
  replay. The document calls that household day benign.
- **Rule 117 did not alert** in those 24 hours.
- **What it does to the result:** U1 stays PASS for the three sets, as scored; no gate is changed afterwards. But the PASS does not
  carry over to a home of today. This is one day, and the document does not give the number of devices, so there is no rate to
  compare with the bar. It agrees with the limit in §7 that newer devices send more.
- **What to say about rule 118:** quiet on the three public sets, and set off by an ordinary upload in a real household. An alert is
  a notice of a large upload, not a sign of theft. The field study (doc 116) is where a rate would come from.
