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
- The CTU-13 dev part (M1b-2) follows when the operator's CTU-13 archive is here. It is pre-registered in §7.

## 7. M1b-2 pre-registration (2026-12-01, before any kernel run)

Two parts, one look each, in one session.

### 7.1 What changed since §6

- **#1801 (HomePods, merged 2026-11-30)** answers R-M1, R-M4 and R-M5:
  - rule 132: UDP flood from one LAN source (> 2,000 frames/s for 3 consecutive seconds, < 1 reply per 20 sent);
  - rule 133: one-port sweep (≥ 64 distinct unanswered destinations of one source and port in 60 s);
  - both are observe-only;
  - rules 1/2/3 (ports 4444, 23, 31337) now drop **WAN ingress only**. A LAN device's own use of those ports
    alerts but passes.
- **detbench now replays** a frame with an RFC 1918 / CGNAT IPv4 source as LAN ingress, and everything else as WAN.
- **Input shape** (conn logs and binetflow, aggregates only, checked before writing this):
  - every IoT-23 infected device is a private LAN address attacking public addresses (L>W);
  - this holds for the Telnet sweeps (1-1, 48-1, 52-1), both UDP floods (60-1, 44-1) and the Okiru 37215 sweep (7-1).

### 7.2 Part A: IoT-23 dev re-run on the new kernel (run2)

- `m1b_run.sh` unchanged (sha `ead6a40d…`), with `iot23_hqdb.py` unchanged (`ad010e4b…`).
- Same 9 captures, the same 10 M frame cap and the same hash-checked pcaps.
- Kernel: origin/main at run time, `a665f6b7` or later; its sha is recorded.
- `m1b_report.py` (`7983d420…`) gains only an optional title and the `background` label. Its output on run1 is
  byte-identical.

**Predictions (A)**

| # | Prediction |
|---|---|
| A1 | Rule 2's class-5 drops of malicious frames fall below 1% of run1's 10,656,769: the Telnet worms are LAN-origin and are now observed, not dropped. Rule 2 still alerts on them. |
| A2 | Malicious frames dropped, all captures: 15–35% (run1 45.2%), mostly rule 301's rate-limit |
| A3 | Rule 132 fires on `ddos` frames in both 60-1 and 44-1 (≥ 1 event each) |
| A4 | Rule 133 fires in 7-1 (Okiru 37215) and in ≥ 4 of the other 5 scan-heavy captures (1-1, 3-1, 48-1, 49-1, 52-1) |
| A5 | Rules 1/2/3 drop 0 benign frames (run1: 654). Benign frames dropped in all ≤ 722 (run1's 712 rule-301 drops in 49-1, + 10). |
| A6 | ≤ 5 benign alert events per capture in ≥ 7 of 9 (as P5), and rules 132 + 133 add ≤ 10 benign alert events in all |

### 7.3 Part B: CTU-13 dev scenarios 1, 5, 8 (botnet-only pcaps)

**Data.**
- The operator's `CTU-13-Dataset.tar.bz2` (sha `1f8daeca…`).
- Only these files were extracted: the binetflow, pcap and README of scenarios 1, 5 and 8 (captures 42, 46, 49).
  No executable and no other scenario was extracted.
- The three binetflow hashes equal intel-data acquisitions `d5fafadc…`, `ec679807…` and `c2ff96c8…`.
- Hashes are pinned in `~/.cache/hookprobe-neuro/m1b/ctu13-dev/SHA256SUMS`.

**Tools.**
- `ctu13_hqdb.py` (`c483ed7a…`, test `412d8d80…`, 2 tests pass) and `m1b2_ctu13_run.sh` (`ab5c5684…`).

**Labels.** Fixed rules, first match on the binetflow label:
- From-/To-Botnet with "CC" → `bot-cc`, with "SPAM"/"SMTP" → `bot-spam`, with "DNS" → `bot-dns`, with "Attempt" →
  `bot-attempt`, else `bot-other`;
- Normal → `benign`;
- Background → `background` (neither class; left out like `unmatched`).

**Clock.**
- Binetflow times are Prague wall time, and Argus's clock differs from the capture's by a few seconds.
- The offset is found by a fixed two-stage search (whole hours, then 0.5 s steps within ±10 s) that maximises
  matched frames. A label-only dry run (no kernel) gave:

| Scenario | Frames written | Offset | Known-flow frames matched | Unmatched | Background |
|---|---|---|---|---|---|
| 1 Neris | 320,524 | +2 h + 1.0 s | 100% | 1,641 (0.5%) | 6,441 |
| 5 Virut | 44,999 | +2 h + 3.5 s | 100% | 190 (0.4%) | 16 |
| 8 Murlo | 85,302 | +2 h + 4.0 s | 99.99% | 26,867 (31%: TCP tuples with no flow record, and non-IP) | 15,480 |

**Arms.**
- **A, as captured:** CTU's public campus addresses (147.32/16), so the infected host replays as WAN ingress.
- **B, home view:** 147.32/16 is rewritten to 10.32/16 after labelling, with the IPv4 and TCP/UDP checksums updated.
  The infected host replays as a LAN device, as it would in a home. **B is the primary arm.**

**This part measures recall only.** The pcaps hold the infected host's traffic, and no frame is labelled Normal.

**Predictions (B)**

| # | Prediction |
|---|---|
| B1 | Arm B: rule 133 fires on scenario 1 (Neris's SMTP spam SYNs to many port-25 hosts) |
| B2 | ≤ 5 alert events on botnet frames in scenarios 5 and 8, in each arm: low-rate C&C and spam are not what L0 detects |
| B3 | ≤ 1% of botnet frames dropped in every scenario and arm |
| B4 | Arms A and B differ by ≤ 1 percentage point in dropped share and ≤ 5 alert events per scenario |

### 7.4 Rules

- One look per part. Raw consoles stay local (`~/.cache/hookprobe-neuro/m1b/run2`, `…/m1b2-ctu13`).
- A re-run only on an infrastructure failure (no `DONE` marker), recorded here.
- No kernel request is written until §8 (the result) is.
- The CTU-13 test scenarios and the IoT-23 test split are not touched.

## 8. M1b-2 result (2026-12-01, one run each)

**Run.**
- Kernel built at `16fdf858`: origin/main `a665f6b7` plus §7's docs and tools, no kernel change. Sha `db32f78d…`.
- All 13 IoT-23 data files and all 10 CTU-13 files passed the hash check.
- All 9 + 6 corpora replayed to `DONE` (10:07–10:29), with no re-run and no fix.
- Raw consoles: `~/.cache/hookprobe-neuro/m1b/run2` and `…/m1b2-ctu13` (local only).

### 8.1 Part A: IoT-23 dev on #1801's kernel (run2 against run1)

| Capture | Alerts on malicious | Malicious dropped | Benign dropped | New rules on malicious (132 / 133) |
|---|---|---|---|---|
| 1-1 | 6,739 → 6,739 | 47.7% → **0%** | 610 → **0** | — / — |
| 3-1 | 44 → 55 | 0 → 0 | 0 → 0 | — / 11 |
| 42-1 | 0 → 0 | 0 → 0 | 0 → 0 | — / — |
| 44-1 | 109 → 110 | 0.03% → 0% | 0 → 0 | **1** / — |
| 48-1 | 857 → 936 | 99.9% → 45.5% | 44 → **0** | — / 79 |
| 49-1 | 270 → 324 | 37.4% → 37.4% | 712 → 712 | — / 54 |
| 52-1 | 448 → 493 | 94.7% → 47.9% | 0 → 0 | — / 45 |
| 60-1 | **0 → 1** | 0 → 0 | 0 → 0 | **1** / — |
| 7-1 | 9 → **233** | 0.04% → 0.04% | 0 → 0 | — / **224** |
| **All** | 8,476 → 8,891 | 45.2% → **24.9%** | 1,366 → **712** | 2 / 413 |

- **Benign alert events are unchanged at 29.** The new rules added none.
- **The only dropper left is rule 301's SYN rate-limit** (13,073,975 malicious frames, the same count as run1).
  Its 712 benign-labelled drops are the infected device's own frames in 49-1, as in §6.3.
- **Rules 1/2/3 drop nothing now.**
  - Every IoT-23 frame on those ports comes from a LAN device, so each is observed; rule 2 still alerts on the Telnet
    worms.
  - The 10.66 M Telnet-worm frames run1 dropped now pass.
  - This is the intended effect of R-M5 (ADR 0023: a LAN device's own traffic is observed). In a home, those
    frames are an infected device's outbound scans. They are still alerted, and rule 133 now flags the sweep.
- **Rule 133** caught every one-port sweep with ≥ 64 unanswered destinations a minute:
  - Okiru's port 37215 (7-1), Telnet (48-1, 52-1), port 22 (3-1) and port 8081 (49-1);
  - 1-1's Telnet sweep, alerted by rule 2, did not reach it.
- **Rule 132** fired once per flood, on the `ddos` frames of 44-1 and 60-1.
  - It trips when a flood completes its 3rd consecutive second, and the streak only grows after that.
  - So a flood lasting many minutes raises one alert event, not one per minute. That is enough to see it, but the
    alert count understates the flood.

| # | Prediction | Outcome |
|---|---|---|
| A1 | Rule 2 class-5 malicious drops < 1% of run1 | **Right** (0) |
| A2 | Malicious dropped 15–35% | **Right** (24.9%) |
| A3 | Rule 132 fires on `ddos` in 60-1 and 44-1 | **Right** (1 event each) |
| A4 | Rule 133 in 7-1 and ≥ 4 of the other 5 scan-heavy captures | **Right** (7-1; 3-1, 48-1, 49-1, 52-1; not 1-1) |
| A5 | Rules 1/2/3 drop 0 benign; benign dropped ≤ 722 | **Right** (0; 712) |
| A6 | ≤ 5 benign alert events in ≥ 7 of 9; ≤ 10 from 132 + 133 | **Right** (8 of 9; 0) |

### 8.2 Part B: CTU-13 dev scenarios 1, 5, 8 (botnet frames: recall only)

| Scenario | Botnet frames | Alerts on botnet, arm A / B | Dropped, A / B | Rules |
|---|---|---|---|---|
| 1 Neris | 312,442 | 3 / 3 | 0 / 0 | 119 DNS tunnelling/DGA on `bot-dns` |
| 5 Virut | 44,793 | 3 / 3 | 0 / 0 | 119 on `bot-dns` |
| 8 Murlo | 42,955 | 70 / 71 | 0 / 0 | 124 brute force, on `bot-cc` frames (70) and `bot-attempt` (1) |
| **All** | 400,190 | 76 / 77 | 0 / 0 | |

- No benign frame exists in these pcaps; `background` and `unmatched` are left out.
- **Arm A only:** rule 1 dropped 6 `unmatched` frames on port 4444 (WAN ingress). Arm B dropped none.
- **These botnets live below L0's thresholds** (diagnostic after the run, pcap aggregates only):
  - Neris's spam SYNs reach at most **34** distinct unanswered port-25 destinations a minute.
  - Murlo's port-135 scan peaks at **50**; rule 133 needs 64.
  - Virut's peak is 30 (port 3128).
  - Spam, IRC/HTTP C&C and click-fraud are not packet-rate behaviours. Only rule 119 and rule 124 see anything.

| # | Prediction | Outcome |
|---|---|---|
| B1 | Arm B: rule 133 fires on scenario 1 | **Wrong**: Neris's port-25 rate peaks at 34 unanswered/min, below 64 |
| B2 | ≤ 5 alert events on botnet frames in scenarios 5 and 8 | **Wrong**: 5 right (3), 8 has 70/71 (rule 124 on Murlo's C&C) |
| B3 | ≤ 1% of botnet frames dropped | **Right** (0) |
| B4 | Arms A and B within 1 pp and 5 events | **Right** |

Score: 8 right, 2 wrong.

### 8.3 What this means

- **R-M1, R-M4 and R-M5 work as asked**, on the same captures that showed the gaps.
  - The two UDP floods and the five one-port sweeps that §6 missed are now alerted.
  - No benign-labelled frame is dropped by a port rule.
  - Benign alerts did not grow.
- **Trade-off, for the operator's record:** the malicious drop share fell from 45.2% to 24.9%. This is a policy
  outcome, not a regression: outbound worm scans from a LAN device now alert instead of being dropped (ADR 0023).
  If the operator wants an infected device's outbound sweep cut, that is a quarantine decision on rule 133's alert,
  not a port rule.
- **L0 does not see low-rate botnets** (CTU-13: 77 events on 400 k frames, 0 dropped).
  - That is the job doc 30 gives to L1 (behaviour) and to DNS names (doc 61's D1).
  - It is not a kernel request: lowering rule 133 to ~30 a minute would be tuning on dev data, and no threshold is
    proposed from it.
- **Note for HomePods, no request:** rule 132 raises one event per continuous flood (§8.1). If a running count
  matters for the operator's view, a re-alert every N minutes while the streak continues would show duration.
