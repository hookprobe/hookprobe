# 62: M1b, the real kernel detectors on the IoT-23 dev captures (plan, 2026-11-30)

**Status: PLAN.** Operator: "Yes, start M1b". This continues doc 60 (M1a, Kitsune) and doc 30's M1 row. It is a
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

## 6. Result

To follow in this document, after one run.
