# 60: M1a, the real heqk detectors on Kitsune (plan with predictions, 2026-11-29)

**Status: PLANNED.** This doc, its predictions and the scripts were committed and pushed before any Kitsune frame
went through the kernel. The result is appended as §7 after the one replay.

## 1. What M1 asks, and what M1a can give

Doc 30 M1: replay public captures through heqk's own detectors and score the kernel's output, so that a
kernel-measured row replaces doc 28's "kernel-style" approximation. M1 names the IoT-23 and CTU-13 *dev*
captures. Those pcaps sit in intel-data's raw archives together with the sealed test captures, so they wait for an
intel-data export (M1b).

M1a uses what is on disk and safe to use: **Kitsune**, 9 captures with per-frame labels. They were spent by M4
(evaluation only), so nothing here trains anything or counts as a fresh test. It is a measurement, not a gate.

**It also answers a kernel question.** M8 found the scan meter never reached the confirmed class in QEMU (R-P8).
M1a shows the kernel's drops and its scan alerts on real attack traffic at scale.

## 2. Method (fixed now)

- **Engine:** `os/kernel` at `ee0e5280` (origin/main), feature `detbench`, built exactly as `tools/detbench/run.sh`
  builds it (debug; `netsvc,securechannel,detbench`). The kernel is not modified.
- **Replay:** `os/kernel/kernel/src/detbench.rs`, unchanged. It replays every frame through `packet::verdict`, the
  signed rule plane, the rate / scan / behavioural tiers, JA4, IOC, the exfil path and Shield's DNS path. The
  detectors' clock is pinned to each frame's recorded time. It counts the alert events per rule and per label of
  the frame that fired them, and the DROP verdicts per label.
- **Corpus:** one HQDB1 image per capture (`bench/kitsune_hqdb.py`), each replayed on a fresh kernel.
  - **Labels:** label 0 = benign frames, label 1 = the capture's attack frames, from Kitsune's per-frame label file.
    The row count must equal the frame count, or the converter refuses.
  - **Truncation:** Kitsune truncated every frame to 200 bytes, so each frame is zero-padded to its original length.
    Headers stay intact and payload beyond 200 bytes is zero, DET-01's metadata-only rule.
  - **Skipped:** frames whose original length is over 1518 bytes or under 14, counted per capture.
- **Run:** `bench/m1a_run.sh`, 4 captures in parallel, 7,200 s timeout each.
- **Report:** `bench/m1a_report.py` reads only the summary counts. The per-hit flow lines (lab addresses) stay in
  the local raw consoles and are not published.

**Reported per capture:**
- frames per label;
- alert events on attack frames and on benign frames;
- DROP verdicts on attack frames and on benign frames;
- alerts per rule and label.

A **benign frame dropped** is a separation-matrix concern (ADR 0023: legitimate traffic must pass). These are
reported on their own line.

## 3. Predictions (written before the replay; scored in §7)

| Capture | Prediction |
|---|---|
| OS Scan (nmap of the subnet) | Port scan (113) fires on attack frames; some attack frames dropped (rate-limit / scan tier) |
| SYN DoS (against a camera) | a flood / resource-shed or scan rule fires on attack frames; attack frames dropped |
| SSDP Flood | a flood or rate rule fires on attack frames |
| Mirai (infection and propagation) | Telnet (2) and/or Port scan (113) fire on attack frames |
| ARP MitM, Active Wiretap, Video Injection | an ARP rule (binding change / spoof) fires on at least one of the three |
| Fuzzing (web CGI), SSL Renegotiation | no alert on attack frames (payload attacks; payload is zeroed past 200 bytes) |
| All | alerts on benign frames are non-zero in at least one capture (DET-01 saw 768 false alerts in 24 h at home) |
| R-P8 | at least one capture drops attack frames (enforcement happens on real traffic), but whether it is the confirmed scan class cannot be seen: detbench prints the rule, not the verdict class |

Each prediction is scored right or wrong in §7. A wrong prediction is a finding, not a failure of the run.

## 4. Inputs (SHA-256)

| Capture | `*_pcap` file |
|---|---|
| Active Wiretap | `938cd33e4eaeaf28d907542fb57e996e7ede921d9ece1fe768bca7d5d744f8fb` |
| ARP MitM | `684457612c48caa50928b0560fe2d9282634fa314455e9313e7d35026ae698c7` |
| Fuzzing | `233b63c468ae7b00d8584ec740c1876099d3c00a227bcc7835aa9db9ebd1b7c7` |
| Mirai | `1b493c68b309a285df9a3b4b2e5b5a8b277e0042312ed659898498d730b78eb7` |
| OS Scan | `db09f13b0de1fd712d465c9e438f4521784787b6e37cabd8fe11ccbe691ccdba` |
| SSDP Flood | `12c5e28f51884e5a5815c8e5f0b2c8d97d39211344da799bb839d3d763f1e484` |
| SSL Renegotiation | `c990e0526da9131ed1cb27b47dd70b44803cc5e55477b97556b9f5837cf77e27` |
| SYN DoS | `d9de3e8a2656e07961d482768d0150c329463b9164dab022508fb084a0fea523` |
| Video Injection | `4d7c368ad4637f8ba6fc6e59256b070c63aaba79e748eb9753342611a2bd9d32` |

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/bench/kitsune_hqdb.py` | `9b29e65df63ec89962560c43622352efc2991d7fa9dc93b47f49202bcc36842e` |
| `tools/neuro-research/bench/m1a_run.sh` | `9acc80bb2c820a94c367d30c9f969a18dff7c142141994eda04064bdfc4349ed` |
| `tools/neuro-research/bench/m1a_report.py` | `cb895b5e28e1de81f0aa5012625f23891b53ac462615b4acd6ce5648c9375dff` |

**Checks before this doc (mechanics only, synthetic data):**
- **Speed:** the converter and runner replay `gen-attacks.py`'s corpus at about 4,500 frames/s in QEMU.
- **Alignment:** a label file one row short is refused.
- **Padding:** a 60-byte-captured 300-byte frame is padded with zeros; a 2,000-byte frame is skipped.
- **Report:** one synthetic capture goes through the whole runner and report.

### 4a. Fix before any frame reached the kernel (2026-11-29 16:30–16:45)

The first start (`825e4119`) stopped in conversion on all 9 captures, before QEMU was started for any of them. No
frame was replayed and no result was produced or seen. Two causes, both in Neuro's converter:

1. **pcapng inside `.pcap.gz` files.** Some Kitsune files named `*.pcap.gz` are pcapng inside, and macOS
   `tcpdump -w` writes pcapng back out. The converter now reads pcapng itself (section, interface and
   enhanced/simple packet blocks; Ethernet only), and the runner no longer calls `tcpdump`.
2. **Timestamps out of order.** Mirai has 173 frames stamped earlier than the frame before them. Frames must stay in
   capture order, because the labels are by frame index. So such a frame now takes the previous frame's time, and
   the detectors' clock never runs backwards. The count is reported per capture (`ts clamped`).

**Checks:**
- Real Mirai pcapng: 764,137 frames for 764,137 label rows; 7,137 s long; 1,550 frames truncated.
- The classic-pcap path is byte-identical to before on the synthetic corpus.

The hashes in §4 are the fixed scripts. Nothing in §2, §3 or §5 changed.

## 5. Limits, stated now

- **Spent set:** Kitsune is one lab, a camera / DVR network, plus a separate IoT network for Mirai. The rates
  describe these captures, not a home.
- **Payload zeroed past 200 bytes:** rules that need payload past that point (some signatures, possibly JA4 on long
  ClientHellos, DNS names in long packets) are under-measured.
- **One fresh kernel per capture:** state built across captures is not measured.
- **Debug kernel under QEMU,** as detbench always runs; timing-sensitive behaviour follows the replayed timestamps,
  not wall time.
- **Address-dependent paths:** the AP exfil path only counts traffic from `10.99.0.0/24`. Kitsune uses other
  private ranges, so exfil cannot fire.
- **No verdict class:** detbench reports rules and drops, not the verdict class, so R-P8 is only partly answered.

## 6. Stop rules

- **One replay** of the 9 captures. A capture that crashes or times out is reported as such. It may be re-run once
  after a disclosed fix to the Neuro scripts. Never a kernel change, which is HomePods'.
- **No tuning:** nothing in the kernel or rules changes because of this.

## 7. Result

(appended after the replay)
