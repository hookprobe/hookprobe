# 62: M1b, the real kernel detectors on the IoT-23 dev captures (plan, 2026-11-30)

**Status: PLAN; run 2026-11-30, result in §6.** Operator: "Yes, start M1b". This continues doc 60 (M1a, Kitsune) and doc 30's M1 row. It is a
measurement, not a gate. Nothing ships; no kernel file changes (`os/kernel/**` is HomePods'). The CTU-13 part
follows once the operator's `CTU-13-Dataset.tar.bz2` is here.

## 1. Question

What does today's heqk L0 pipeline do with real IoT malware traffic from a second lab (Stratosphere)?
- Which rules alert on which IoT-23 class?
- What gets dropped, and by which rule and verdict class (R-M2, now in detbench, #1762)?
- How much benign traffic of the same devices alerts or is dropped?

## 2. Inputs

**Captures.** The 9 IoT-23 **dev** captures: 1-1, 3-1, 7-1, 42-1, 44-1, 48-1, 49-1, 52-1, 60-1.
- Pcaps downloaded 2026-11-30 (operator-approved, doc 61 §7), hashed in `dna-v2/data/SHA256SUMS`.
- The runner re-checks those hashes.
- Labels: the full `conn.log.labeled` of each capture, from intel-data's store (CC BY 4.0).
- The test-split captures and the sealed MCFP captures are not used.
- `Somfy-01` (dev, benign only) has no pcap in the IoT-23 scenario folders, so it is left out.

**Kernel.** `origin/main` at the run, built as in M1a: debug build, features `netsvc,securechannel,detbench`. This
includes R-M2's drop attribution. R-M1 and R-M3 are proposals awaiting the operator, so detection is unchanged
since M1a.

## 3. Method

**Per-frame labels (`bench/iot23_hqdb.py`).** A frame takes the label of the Zeek connection it belongs to:
- The same protocol and endpoint pair, in either direction. ICMP is matched by address only.
- The time lies within [ts − 1 s, ts + duration + 1 s].
- Each IoT-23 detailed label gets its own detbench label: `scan`, `attack`, `cc`, `okiru`, `ddos`, `cc-hb`,
  `filedl`, `cc-filedl`, `cc-scan`, `cc-hb-attack`, `cc-hb-filedl`, `cc-mirai`, … (fixed table). An unknown label
  stops the tool.
- Non-IP frames, and IP frames with no labelled connection, are `unmatched`.
- Check on 42-1: all 22,732 IP frames matched; the 1,736 unmatched frames are exactly its ARP frames.
- Payloads stay as captured. IoT-23 pcaps are not truncated, unlike Kitsune, which M1a zero-padded.

**Cap.**
- M1a replayed about 2,500–4,500 frames per second. The 9 captures hold about 382 M frames, 271 M of them in 60-1.
- Each corpus is therefore the **first 10,000,000 frames** of its capture, in capture order. This cuts 7-1 (11.5 M),
  48-1 (13.6 M), 49-1 (18.1 M), 52-1 (64.5 M) and 60-1 (271 M). The cut is reported per capture.
- Only connections starting before the last kept frame are loaded.

**Replay.**
- `bench/m1b_run.sh`: one fresh kernel per capture, 3 in parallel, `timeout` 6 h each.
- `bench/m1b_report.py`: aggregates only (frames, alerts and drops per label; alerts per rule; drops per rule and
  verdict class). Raw consoles stay local.

**Code (sha256, before the run).**

| File | sha256 |
|---|---|
| `bench/iot23_hqdb.py` | `ad010e4b3bb2206e61db4f05351b4cd30f02e4a83792cc3f1c37cff12524cf7e` |
| `bench/m1b_run.sh` | `ead6a40d628063a8072c20307a86fc5adf61d4c37a2c3dd9231b4ef9dd056241` |
| `bench/m1b_report.py` | `2579fcfcc5e76038420749226bec719db5d2b737f17bd0c085074e5894c17d99` |
| `bench/test_iot23_hqdb.py` (2 synthetic tests, pass) | `cb436c47f177da7a898a1d3e83a7857eb9de2b8b1d25084824e01e1b66772d22` |

## 4. Label mix (from the conn logs, all rows, before any replay)

| Capture | Main classes (connections) |
|---|---|
| 1-1 | scan 539,465; benign 469,275; cc 8 |
| 3-1 | scan 145,597; attack 5,962; benign 4,536; cc 8 |
| 7-1 | okiru 11,333,397; benign 75,955; ddos 39,584; cc-hb 5,778 |
| 42-1 | benign 4,420; filedl 3; cc-filedl 3 |
| 44-1 | benign 211; cc 14; cc-filedl 11; ddos 1 |
| 48-1 | scan 3,386,119; benign 3,734; attack 2,752; cc-scan 888; cc-hb-attack 834; cc-hb-filedl 11 |
| 49-1 | scan 5,404,959; benign 3,665; cc 1,922; filedl 14; cc-filedl 1 |
| 52-1 | scan 19,779,564; benign 1,794; cc-filedl 12; cc 6; cc-mirai 2 |
| 60-1 | ddos 3,578,457; benign 2,476; cc-hb 95 |

"scan" is IoT-23's `PartOfAHorizontalPortScan`: one port across many addresses, mostly Telnet.

## 5. Predictions (before the run)

- **P1.** The scan-heavy captures (1-1, 3-1, 48-1, 49-1, 52-1, and 7-1's okiru) alert on malicious frames in at least
  5 of 6. The Telnet rules and the horizontal-scan detector fire, as on Kitsune's Mirai.
- **P2.** In at least 3 of those 6, at least 50% of malicious frames are dropped, mostly by a confirmed-scan or
  rate-limit class.
- **P3.** The quiet captures 42-1 and 44-1 (a few C&C and file-download connections) give **no** alert on malicious
  frames.
- **P4.** 60-1's DDoS within the first 10 M frames alerts, if it is a SYN flood from the infected device (per-source
  rules 301/114 can see that). I estimate about 60% for an alert.
- **P5.** Alerts on benign frames are at most 5 events per capture in at least 7 of 9.
- **P6.** No benign frame is dropped in at least 7 of 9 captures.

## 6. Result (2026-11-30, one run)

**Run.**
- `m1b_run.sh`, kernel `d4859cbd` (sha256 `173637a4…`); all 12 data files passed the hash check.
- All 9 corpora replayed to `DONE`, 11:18–11:39. Replay ran at about 20,000 frames/s, far faster than M1a's
  estimate, so the 10 M cap cost coverage rather than time.
- No fix was needed. Raw consoles are in `~/.cache/hookprobe-neuro/m1b/run1/raw` (local only).

| Capture | Benign frames | Malicious frames | Alerts on malicious | Alerts on benign | Malicious dropped | Benign dropped | Cut by the cap |
|---|---|---|---|---|---|---|---|
| 1-1 | 510,470 | 1,142,305 | 6,739 | 25 | 544,451 (47.7%) | 610 (0.12%) | 0 |
| 3-1 | 14,374 | 476,903 | 44 | 3 | 0 | 0 | 0 |
| 42-1 | 22,106 | 626 | 0 | 0 | 0 | 0 | 0 |
| 44-1 | 844 | 1,308,013 | 109 | 0 | 337 (0.03%) | 0 | 0 |
| 48-1 | 8,676 | 9,986,834 | 857 | 1 | 9,974,078 (99.9%) | 44 (0.51%) | 3.6 M |
| 49-1 | 9,472 | 9,988,480 | 270 | 0 | 3,738,672 (37.4%) | 712 (7.5%) | 8.1 M |
| 52-1 | 2,955 | 9,994,885 | 448 | 0 | 9,469,494 (94.7%) | 0 | 54.5 M |
| 60-1 | 386,255 | 9,612,833 | **0** | 0 | **0** | 0 | 261.2 M |
| 7-1 | 11,400 | 9,935,749 | 9 | 0 | 3,712 (0.04%) | 0 | 1.5 M |
| **All** | 966,552 | 52,446,628 | 8,476 | 29 | 23,730,744 (45.2%) | 1,366 (0.14%) | |

`unmatched` frames (ARP, or no labelled flow) are 103,880 in all. They raised 2 alerts and are left out above.

**Alerts per rule (benign / malicious frames that fired them).**

| Rule | 1-1 | 3-1 | 44-1 | 48-1 | 49-1 | 52-1 | 7-1 |
|---|---|---|---|---|---|---|---|
| 1 Known C2 port 4444 | 17 / 0 | | | | | | |
| 2 Telnet (23) access | 3 / 6,659 | | 0 / 109 | 1 / 431 | | 0 / 224 | |
| 3 Backdoor port 31337 | 4 / 0 | | | | | | |
| 116 Beaconing | 0 / 29 | 0 / 3 | | | | | |
| 124 Brute force on a login service | 0 / 51 | 3 / 41 | | | | | |
| 301 SYN flood | | | | 0 / 426 | 0 / 270 | 0 / 224 | 0 / 9 |
| 302 Blocklisted IP | 1 / 0 | | | | | | |

**What dropped the frames (R-M2).**
- Rule 2 (Telnet), class 5 "frame drop": 10,656,769 malicious and 629 benign frames.
- Rule 301, class 4 "rate-limit (over)": 13,073,975 malicious and 712 benign frames (all the benign ones in 49-1).
- Rule 1 (port 4444) and rule 3 (port 31337), frame drop: 21 and 4 benign frames in 1-1.
- No confirmed-scan (113) or quarantine class appears anywhere.

### 6.1 Why the misses happen (diagnostic after the run; dev pcaps, aggregates only)

| Capture, class | Traffic | Peak frames/s from one source | What the kernel has |
|---|---|---|---|
| 60-1 `ddos` (9.6 M frames) | UDP to port 80, 1 source to 2 destinations, 60-byte frames | **11,382** | no UDP rate meter: nothing fires |
| 44-1 `ddos` (1.3 M frames) | UDP to port 80, 1 source to 1 destination, 1,379-byte frames | **7,800** | no UDP rate meter: nothing fires |
| 7-1 `okiru` (9.9 M frames) | TCP SYN to port 37215 (a router exploit port) across 9.8 M addresses | 320 | 301 needs > 400/s from one source (it fired in 9 seconds); 113 counts distinct **ports**, so a one-port sweep never counts; the only fan-out detector is lateral (internal peers, admin ports) |
| 3-1 `scan` + `attack` (465 k frames) | TCP to port 22 from 230 sources to 62 k addresses | 52 | 124 brute force and 116 beaconing alert (observe-only by design); no drop |

- **Telnet sweeps are caught only because rule 2 keys on port 23.** The same sweep on another port (Okiru's 37215,
  3-1's 22) is not seen as a scan.

### 6.2 Predictions

| # | Prediction | Outcome |
|---|---|---|
| P1 | Scan-heavy captures alert in ≥ 5 of 6 | **Right** (6 of 6; 7-1 only 9 events) |
| P2 | ≥ 50% of malicious frames dropped in ≥ 3 of 6, mostly confirmed-scan / rate-limit | **Wrong**: 2 of 6 (48-1, 52-1), and the main dropper is rule 2's Telnet frame drop, not a scan verdict |
| P3 | 42-1 and 44-1 give no alert on malicious frames | **Half**: 42-1 none; 44-1 109 Telnet alerts |
| P4 | 60-1's DDoS alerts (about 60%) | **Wrong**: a UDP flood, unseen |
| P5 | ≤ 5 benign alerts per capture in ≥ 7 of 9 | **Right** (8 of 9; 1-1 has 25) |
| P6 | No benign frame dropped in ≥ 7 of 9 | **Wrong**: 6 of 9 (1-1, 48-1, 49-1 drop some) |

### 6.3 Requests for HomePods (through the Conductor, as before)

- **R-M1, second lab.** This confirms the UDP flood gap with two more single-source UDP floods (7,800 and 11,382
  frames/s to port 80) that pass with no alert. HomePods' proposal 2 (a per-destination UDP flood rule) would also
  need a **per-source** UDP rate for this shape.
- **R-M4, new.** A one-port horizontal sweep detector: one source, one destination port, many distinct destinations
  in a window. Today only port 23 is caught, by rule 2. Okiru's 37215 sweep (9.8 M addresses) and 3-1's port 22
  sweep pass as scans.
- **R-M5, question.** Rule 2's class-5 frame drop on Telnet dropped 629 **benign-labelled** frames (1-1, 48-1).
  Rule 301's rate-limit dropped 712 benign-labelled frames of an infected device in 49-1. Rules 1 and 3 dropped 25
  benign frames on ports 4444 / 31337 in 1-1.
  - Are port-keyed frame drops intended under ADR 0023's "drop only a genuine attack"?
  - Some of these may be IoT-23 label noise. The counts are small next to 23.7 M correct drops, so this is a
    question, not a finding of fault.

### 6.4 What this means for M1

- M1's goal was "a kernel-measured row on public data". It now has two labs: Kitsune (doc 60) and IoT-23 dev.
- The kernel catches Telnet worms and fast SYN sweeps well (45% of all malicious frames dropped, mostly
  Mirai-family).
- It is blind to UDP floods and to sweeps of any port but 23.
- Benign impact is small: 29 alert events and 1,366 dropped frames out of 966,552 benign frames.
- The CTU-13 dev part (M1b-2) follows when the operator's CTU-13 archive is here.
