<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 127: One device tries many ports of a device that never answers (plan, 2026-12-27)

- **Status:** plan. Nothing has been counted. No rule exists, and none is asked for here.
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
  3 s. If one comes later, the port is taken off again, but an alert already given stays.
- **An alert:** 40 different ports of one target without an answer, within 1,800 s, sliding. At most one per sender and target in 1,800 s.
- **40 and 1,800 s are rule 113's own slow limit.** They were not chosen on any data here, and no other limit is tried. The fast limits of rule 113
  (50 and 100 ports in 10 s) need no count of their own: whoever reaches them has passed 40 in 30 minutes.
- An ICMP refusal is not taken as an answer. IPv6 inside the home counts the same way.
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
- **A group in which no inside try stayed without an answer is "not tested".** The share of such tries is stated before the verdict, per set. If
  a set has only a handful, its 0 says little, and the result must say so.
- Both groups must pass before a rule is proposed. **No limit is changed after the look.**
- Not used: the TV files (no TCP flags), IoT-23, CTU-13, CC25, CICIoT2023, and everything sealed.

## 4. Harmless causes named beforehand

1. A computer is switched off and others keep trying it. This gives few ports, so it should stay far below 40.
2. A program that asks for a new port each time (file transfer, remote procedure calls, media streaming) towards a machine that drops them.
3. The owner's own scanner app or a security product that checks the network. It would alert, and rightly.
4. A capture that shows only one direction. Then every try looks unanswered. The share of tries without an answer shows this.

**Prediction.** Homes: 0 alerts, but perhaps few tries without an answer (pass 65%, not tested 30%). Office: 0 alerts on machines that count (75%). Phones: hardly any inside try.

## 5. What it cannot show

- **No detection rate.** The attack side is only the lab replay of our own made-up scans (`lab/slow_ports.py`).
- Homes with computers and games consoles: none is in these sets. The office is from 2017.
- A scan slower than 40 ports in 30 minutes, or spread over several targets, stays unseen.
- The kernel's limited memory: the tool gives each pair of devices its own counter.

## 6. The run

`bench/bulk/run.sh` (doc 115) reads each of the 46 files once, one at a time, and checks its hash. `score.py` refuses an unfinished run, a missing file and a wrong packet count.

| File | SHA-256 |
|---|---|
| `quietports/quietports.rs` | `8317a9aee46992ef2204b4c80ccb5265437d2f8829bf0b7505e2f29afa8b2bd6` |
| `quietports/score.py` | `c02e7a0fbbcd1d00027317da36129e2b6948d6cbe793d47497fbd6b55c848f70` |
| `quietports/test_quietports.py` | `7a75990ae62d71400b1dfee2be193e216b3075d9d6c00553d4336ff35f181615` |
| `quietports/test_score.py` | `5a8cf749f38a36a293315a5c15a52bf87b0a1dd6a70825c295f42570f432f606` |

- **Checked on made-up captures only:** each limit just below and just above, late answers, two senders behind one hardware address, IPv6, and 200 random captures where a
  second counter written apart gives the same alerts.
- **Order:** this plan is committed; intel-data reads plan and tool and changes its register; the operator connects the drive with the home and office files; the run; the hash of the
  outputs to intel-data; the score, once; intel-data's recount.
- A crash or a drive drop before the score: repeated from the start and disclosed. After the score there is no second run.
- The 14 phone captures must be on the Mac. If they have to be unpacked again, intel-data does it, by exact name.
