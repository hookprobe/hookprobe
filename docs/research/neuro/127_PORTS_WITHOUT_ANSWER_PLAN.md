<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 127: One device tries many ports of a device that never answers (2026-12-28)

- **Status:** counted (§7). **On smart-home devices and office computers such a report would have been silent: no alert in 1,517 device-days, and no device came
  above 2 of the 40 ports.** Both gates pass, but on thin evidence: only 4 of the 27 smart-home devices ever met silence, and the office passes only together with the phones. **So no
  rule is proposed now**; §8 says what is missing. §1 to §6 were written before the count.
- **Why:** the lab replay of doc 119 §4.1 showed that a scan of 200 ports stays unseen, fast or slow, when the target answers none of them. Rule 113
  counts only ports that answered. A computer with a firewall that drops silently is such a target.
- **Question:** if a report-only rule counted the ports **without** an answer, how often would it alert on normal networks?

## 1. A decision that only the operator can make

ADR 0049, operator amendment D3 (2026-11-07): "a scan is counted **only** when the server's response was observed (SYN-ACK / RST from the target);
one-sided or spoofed traffic never counts."

- A rule of this kind goes against that sentence. **Before one is built, the operator must change D3 by name.** This count does not need that.
- D3 guards against blocking an innocent device whose address was forged. Two things would limit that risk: the rule would only report, never
  block, and it would name the sender by hardware address. **A hardware address can be forged too**, so an alert would not be proof of who did it.
- Rules 133 and 150 already count connections without an answer, as reports. They look at many addresses on one port, not at many ports of one address.

## 2. What is counted

- **A try** is a TCP SYN from one device to an inside address. It has no answer if neither a SYN-ACK nor a RST from that address and port comes back within
  3 s. If one comes later, or on a second try, the port is taken off again, but an alert already given stays.
- **Tries are waits, not ports:** a SYN repeated within 3 s is the same try, a later one is a new try of the same port. One silent port asked at 0, 1, 3 and 7 s
  gives 3 tries without an answer, and one port. The share of tries in the result must be read that way.
- **An alert:** 40 different ports of one target without an answer, within 1,800 s, sliding. At most one per sender and target in 1,800 s.
- **40 and 1,800 s are rule 113's own slow limit.** They were not chosen on any data here, and no other limit is tried. The fast limits of rule 113
  (50 and 100 ports in 10 s) need no count of their own: whoever reaches them has passed 40 in 30 minutes.
- An ICMP refusal is not taken as an answer. Many firewalls refuse that way, so their devices count as silent; this can only add alerts.
- IPv6 inside the home counts the same way.
- **The sender is a hardware address.** Behind a router or repeater all senders share one: their ports add up, and the alert names the one who tried last. A
  kernel rule keyed on hardware addresses would do the same, so such an alert counts. Each is printed with the number of inside addresses behind that
  hardware address and with how many of the ports came from the one named.
- The score counts one alert per device and UTC day. Time is counted in 10-minute slots with traffic, as in doc 115.

## 3. Data and gates

| Group | Set | Device-days in doc 115 | Bar | Needed |
|---|---|---|---|---|
| Homes | UNSW-IoTraffic, 27 smart-home devices | 1,497.03 | at most 0.01 alerts a device and day | 300 |
| Office and phones | CIC-IDS2017, 13 machines; CTU-SME-11, an Android phone and an iPhone | 19.94 + 9.01 | at most 0.14 | 21.4 |

- **None of the sets is unseen**: earlier docs read all three in full. None has been counted for this question. One look touches it: on one day another device scanned
  the iPhone. The office's published attack schedule says that a machine taken over on Thursday scanned the others.
- Who counts and which machine-days are left out are doc 115 §4, unchanged. Alerts by taken-over machines and by other senders are printed apart.
- **PASS** needs the rate within the bar and enough days; with fewer days even no alert cannot show the bar. The upper 95% end is printed beside each rate.
- **A set in which no inside try stayed without an answer is "not tested"** and adds neither days nor alerts to its group. The share of such tries is stated
  before the verdict, per set.
- **A set with such tries on fewer than 10 device-days is "hardly tested"**: named so beside the verdict, and no rule is proposed on it.
- **The office alone cannot settle its group:** it has 19.94 device-days and 21.4 are needed. If the phones turn out not tested, the group is "not settled". The 21.4 is not lowered for it.
- Both groups must pass before a rule is proposed. **No limit is changed after the look.**
- Not used: the TV files (no TCP flags), IoT-23, CTU-13, CC25, CICIoT2023, and everything sealed.

## 4. Harmless causes named beforehand

1. A computer is switched off and others keep trying it. This gives few ports, so it should stay far below 40.
2. A program that asks for a new port each time (file transfer, remote procedure calls, media streaming) towards a machine that drops them.
3. The owner's own scanner app or a security product that checks the network. It would alert, and rightly.
4. A capture that shows only one direction. Then every try looks unanswered. The share of tries without an answer shows this.

**Prediction.** Homes: 0 alerts, but perhaps few tries without an answer (pass 65%, not tested 30%). Office: 0 alerts on machines that count (75%). Phones: hardly any inside
try, so "not tested" or "hardly tested", and the second group most likely **not settled** (70%). Then no rule is proposed from this count alone.

## 5. What it cannot show

- **No detection rate.** The attack side is only the lab replay of our own made-up scans (`lab/slow_ports.py`).
- Homes with computers and games consoles: none is in these sets. The office is from 2017.
- A scan slower than 40 ports in 30 minutes, or spread over several targets, stays unseen.
- **Only TCP SYN.** UDP scans, and scans with FIN, NULL or Xmas packets, are not seen.
- The window starts empty with each file, so a scan that runs across the change from one file to the next can be missed.
- The kernel's limited memory: the tool gives each pair of devices its own counter.
- *Corrected after the run:* this list said that a ten-minute slot shared by two phone files counts twice (9.04 days). That was wrong: this scorer joins the slots of one device and day, so the days are 9.01.

## 6. The run

`bench/bulk/run.sh` (doc 115) reads each of the 46 files once, one at a time, and checks its hash. `score.py` refuses an unfinished run, a missing file and a wrong packet count.

| File | SHA-256 |
|---|---|
| `quietports/quietports.rs` | `5450da745051ab058f3fb25d310ed4c4ce24f439527abd7bb5071dcd1207c7dd` |
| `quietports/score.py` | `e082b5133b723cf1f46c5aaad56f3560a21355de1f83db5865c3c48b4c03df03` |
| `quietports/test_quietports.py` | `28792f9cb1292014563b3cb83a7f37539813b1f40389662279bd258c1e6b1027` |
| `quietports/test_score.py` | `a5f1c222ca9722ee909dcef5a4465a24c50f69fe19ddddc06eb02c8eea318de5` |

- **Checked on made-up captures only:** each limit just below and just above, late answers, answers on a second try, two senders behind one hardware address, IPv6, and 200 random captures where a
  second counter written apart gives the same alerts.
- **Order:** this plan is committed; intel-data reads plan and tool and changes its register; the operator connects the drive with the home and office files; the run; the hash of the
  outputs to intel-data; the score, once; intel-data's recount.
- A crash or a drive drop before the score: repeated from the start and disclosed. After the score there is no second run.
- The 14 phone captures were deleted after doc 115. With the operator's yes, intel-data unpacks them again from the archives on the Mac, by exact name, and deletes
  them after the recount. The MacBook archive stays closed.
- **intel-data's review of the first version** (552f850e1) found two errors before any data was read: the counter kept a port whose second try was answered, and
  untested phone days could have turned "not settled" into a pass. Both are corrected here, each with a test. For the recount intel-data writes its own
  counter from this text, finished before the score.

## 7. Result (2026-12-28)

The operator's go: "Yes, run it". One run, 06:18:01 to 06:49:02 UTC, no restart. All 46 hashes and packet counts equal. The hash of the outputs
(f49cfbb1…) went to intel-data before the score, which was made once.

| | Homes, 27 devices | Office, 13 machines | Phones, 2 |
|---|---|---|---|
| Device-days | 1,497.03 | 19.94 | 9.01 |
| Inside tries | 133,171 | 13,113 | 1,285 |
| of them without an answer | 1,096 (0.8%) | 27 (0.2%) | 225 (17.5%) |
| on how many device-days | 63 | 11 | 4 |
| **Highest number of silent ports in 30 minutes, alert at 40** | **1** | **2** | **1** |
| Alerts | 0 | 0 | 0 |

- **Homes: PASS**, 0 alerts, upper 95% end 0.0020 a device and day, bar 0.01. **The evidence is narrower than the days suggest:** 4 of 27 devices ever had a try without an answer, and one motion
  sensor made 50 of the 63 device-days. Three of the four are from one maker, Belkin; the fourth is an Amazon Echo. For the other 23 the 0 only says that they never meet silence in that home.
- **Office and phones: PASS, but the phones are hardly tested**: 0 alerts in 28.94 device-days, upper end 0.1035, bar 0.14. The phones had tries without an answer on 4 device-days, fewer than 10. By
  §3 no rule is proposed on phones. All counted tries of that kind came from the iPhone. The office alone has 19.94 device-days, which is too few to settle the bar by itself.
- **No day left out:** the phones have 0 alerts in 14.01 device-days too.
- **Why so quiet:** a device that meets silence asks the same port again and again, up to 443 waits a day for one smart-home device. It does not look for other ports. Only 0 to 2
  different ports came together.
- **The prediction** expected the phones untested and the second group most likely not settled. The phones had a few such tries, so the group was settled, just.

**Alerts on senders that do not count**, 13 in all, on the Thursday of the office set:

- 12 by the machine that the attacker had taken over and that the publisher says then scanned the others. It reached 1,007 silent ports of one target within 30 minutes.
- 1 by 172.16.0.1 (up to 42 ports), the address from which the attacks come in that set.

These show that the count can see a real scan. **They are no detection rate**: it is one incident, and the published schedule was known beforehand.

**Looks after the score**, for this text only: time and sender of the 13 alerts, and the largest number of waits a day. No limit was changed. intel-data looked at the same
13 alerts (time, sender, number of ports) and at the days with 2 or more silent ports. That normal devices stayed at 2 invites a lower limit
than 40. **These sets cannot test one any more**; it would need other data.

**Recount:** intel-data counted the 14 phone files with its own counter before our score. It had read our program first, so the two are separate but not blind to each other. Homes and office were
read once, by Neuro; for them the recount covers the score, not the reading. The recount agrees in every
figure: the 14 phone files and the score of all three sets. The 14 phone copies were deleted afterwards.

## 8. What a rule would need

**Not proposed now.** intel-data advised against it after its recount, and we agree: the passes rest on few devices that ever met silence. What is missing is a network in which many
devices do meet it: computers from after 2017, games consoles, and devices that are switched off while others look for them. The planned test with our own boards (doc 118) could count this silently.
If that count stays as low, a rule would need:

1. **The operator's decision on ADR 0049 D3, by name.** Proposed wording: "D3 stays as it is for everything that limits or blocks. One exception, report only: 40 different ports of one inside device tried
   without an answer by one inside sender within 30 minutes may be reported as a low event. It never limits, never blocks, and never adds to another rule's score."
2. **The operator's yes in the kernel session**, since HomePods would build it.
3. **Scope:** smart-home devices and computers. Phones only as a silent count until there is more data.
4. **Memory:** `quietports/meter.rs` keeps the count in 14 KB (64 pairs of devices). In made-up traffic it never alerted without 40 ports in the exact count, and it saw all of 400 scans of 50 or more ports next to
   20 other busy pairs. It is a little less sharp: two ports can share a bit, so 40 ports often are not enough and about 44 are needed.
5. **Not only inside:** the count here covers inside targets. For public targets nothing was measured.
