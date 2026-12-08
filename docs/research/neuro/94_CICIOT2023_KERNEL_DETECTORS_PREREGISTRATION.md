# 94: The real heqk detectors on CICIoT2023, a fresh sealed IoT attack set (pre-registration, 2026-12-08)

**Status: RUN 2026-12-08** (§10). Pre-registered first: this doc, its predictions and its scripts were merged
(#2161, `346f788e`) before the first look. The operator gave the go after the merge. The result is §10, from the one
run.

## 1. Question

Which of CICIoT2023's 33 attacks do heqk's own detectors (L0: the signed rule plane, the rate, scan and behavioural
tiers) see on traffic they were never tuned on? And do they keep benign traffic flowing while doing it?

Docs 60 and 62 measured the detectors on Kitsune and on IoT-23 / CTU-13 dev captures. Every rule added since
(130–133, R-M6) was shaped on those captures. Doc 63 §2 says a class counts as covered only when its rule alerts on
a capture it was not built on. CICIoT2023 is the first sealed set that can give that evidence for many classes at
once:
- 33 attacks in 7 categories: DDoS, DoS, Mirai, Recon, Spoofing, Web, BruteForce;
- a lab of 105 IoT devices;
- the attackers are 10 Raspberry Pis with published MAC addresses.

**What this is not:**
- Not training: CICIoT2023 is evaluation-only, forever (sealed.json, RESEARCH licence).
- Not a test of Neuro's S1/L1 models or of the explainer. Those would need their own pre-registration on other,
  still-sealed captures of the same archive.
- Not a ship gate. Results go to the coverage map (doc 63 §1) and, for misses, to HomePods as requests. The kernel is
  theirs; no rule changes here.

## 2. Inputs (fixed now)

| Input | Pin |
|---|---|
| Archive | `/Volumes/THINKPAD/ciciot2023-inbox/PCAP.zip`, 261,433,234,301 bytes, sha256 `ce798cd21ab688a91b2b24a56286ec6ac481dfb25a8bbf360f56ccdf235a1dbf` (intel-data, PR #2151) |
| Kernel | `os/kernel` at `7b75b38a` (origin/main today), built as detbench always is: debug, features `netsvc,securechannel,detbench`. The runner refuses if `os/kernel` differs from `7b75b38a`. |
| Attacker MACs | the 10 Raspberry Pi 4 rows of the paper's Table 1 (Sensors 23(13):5941), as recorded in `tools/intel-data/registry/sealed.json` |
| Class names | CIC's 34 label strings (33 attacks + `BenignTraffic`), in `ciciot_select.py` |
| Scripts | §9 (SHA-256) |

The runner checks the archive's size against the seal record before reading. It does not re-hash the 261 GB file:
over USB 2 that takes about two hours. The file has been read-only since intel-data hashed it this morning.

## 3. The first look, and what stays sealed

1. **Listing.** `ciciot_select.py` reads the zip's central directory: entry names, sizes and compression methods.
   No member is opened. This is the first look at the set. Its output, `listing.tsv` (names and sizes only), is
   committed with the result.
2. **Selection** (deterministic, from names only):
   - one capture per attack class: the first matching file in name order;
   - three benign captures: the first three `BenignTraffic` files in name order;
   - **36 corpora** in all.

   A name matches a class when the class's label, lower-cased with only letters and digits kept, starts at a name
   boundary. A boundary is the start of a path component, or the character right after a non-alphanumeric one. The
   longest matching label wins, so `DDoS-UDP_Flood` and `DoS-UDP_Flood` never mix.
3. **Reading.** Only the **first 3,000,000 usable frames** of each selected capture are read. They are streamed out
   of the zip into a detbench corpus; no pcap is extracted to disk. Each corpus is deleted after its replay.
4. **What stays sealed.** Every capture not selected, and the unread tail of each selected one, stays sealed and
   counts as unseen for a later pre-registered test (for example S1/L1, or a later kernel). The 36 selected
   captures are spent from this run on.
5. **Record.** intel-data adds the look to `sealed.json`: the date, this doc, and the 36 member names. That file is
   theirs to edit.

## 4. Method

### 4.1 Run

`tools/neuro-research/bench/m94_run.sh <out> 3` on the Mac (never fortress001). Steps:
1. **Stop checks.** Stop if the Mac has under 60 GiB free (checked again before each corpus), if `os/kernel` is
   not `7b75b38a`, or if the zip's size is wrong.
2. **Select** (§3).
3. **Build the kernel.**
4. **Replay.** Each corpus gets its own fresh kernel under QEMU (`cortex-a72`, 512 MiB, 7,200 s timeout). Three run
   in parallel. The detectors' clock follows the frames' timestamps, as in docs 60 and 62.
5. **Report.**
   - `m1b_report.py`, unchanged: frames, alerts and drops per label, alerts per rule, drops per rule and verdict
     class.
   - `m94_score.py`: the §5 outcome.
   - Both read only the `[DETBENCH]` summary lines. The per-hit flow lines (lab addresses) stay in the local raw
     consoles and are never published.

**Expected time:** 36 corpora of up to 3 M frames at about 3,000–4,500 frames/s, three at a time, so about 3–4 h.

### 4.2 Frame labels

detbench counts each alert under the label of the frame that fired it, so each frame is labelled
(`ciciot_hqdb.py`).

**Benign capture.** Every frame is `benign`.

**Attack capture.**
- **Attackers.** These are the Pi MACs that send at least 10% of the replayed IP frames. This is the rule of doc 37
  amendment B §9.3, written before this test for exactly this archive.
- **Labels.**
  - A frame sent by or to an attacker MAC gets the class label, for example `ddos-syn`.
  - Every other frame is `background`: the lab's other devices, not scored.
- **No attacker found.** If no Pi reaches 10%, every frame gets the class label. The corpus is then flagged
  `attacker_rule=none` in the table, and still scored.

**Frame handling, as in docs 60 and 62:**
- capture order is kept;
- frames over 1,518 or under 14 bytes are skipped;
- short-captured frames are zero-padded;
- backward timestamps are clamped.

Each of these is counted per corpus.

**LAN view.** All CICIoT2023 hosts use private addresses, so detbench replays every frame as LAN ingress. The
consequences:
- rules 1/2/3 observe and do not drop;
- R-M6 meters LAN-to-LAN UDP and only alerts;
- the exfil path cannot fire (it counts only `10.99.0.0/24`).

## 5. Scoring (fixed now)

**B** is the set of rules with at least one alert event on a benign corpus.

| Outcome | When (for one attack corpus, alert events on its attack-labelled frames) |
|---|---|
| **HIT** | at least one event from a rule **not** in B |
| **NOISY** | events, but only from rules in B (that rule also fires on benign lab traffic, so the alert does not single the attack out) |
| **MISS** | no event |

Also reported, not scored:
- the share of attack frames dropped, per corpus;
- events on `background` frames;
- the verdict classes of the drops.

**Separation bar (ADR 0023: legitimate traffic passes).**
- Benign frames dropped on the three benign corpora must be **≤ 0.01%**: PASS or FAIL.
- A FAIL is reported to HomePods as a request. It is never fixed here.

**Benign alert rate.** Events per hour of replayed benign capture time are reported. This is a lab of 105 IoT
devices, not a home, so it says nothing about doc 30's home bar (≤ 0.14 per device-day). A HIT therefore meets only
criterion 1 of doc 63 §2, never both.

## 6. Predictions (before any look; scored in §10)

Per class (H = HIT, M = MISS; NOISY counts as wrong for an H prediction):

| Category | Class | Pred. | Why |
|---|---|---|---|
| DDoS | SYN_Flood | H | 301 SYN rate, 130 victim half-open SYN |
| DDoS | SynonymousIP_Flood | H | spoofed SYNs to one victim: 130 |
| DDoS | UDP_Flood | H | R-M6 / 132 LAN-to-LAN UDP flood |
| DDoS | TCP_Flood | M | no rule for a non-SYN TCP flood (if CIC's tool sends SYNs, 301 will fire and this is wrong) |
| DDoS | RSTFINFlood | M | 204 is SYN+FIN only |
| DDoS | PSHACK_Flood | M | no rule |
| DDoS | ACK_Fragmentation | M | no rule |
| DDoS | UDP_Fragmentation | M | non-first fragments carry no UDP header |
| DDoS | ICMP_Flood | M | no ICMP flood rule |
| DDoS | ICMP_Fragmentation | M | no rule |
| DDoS | SlowLoris | M | few, slow, completed connections; no HTTP lens in heqk |
| DDoS | HTTP_Flood | M | completed connections, no half-open SYNs; no HTTP lens |
| DoS | SYN_Flood | H | 301, 130 |
| DoS | UDP_Flood | H | R-M6 / 132 |
| DoS | TCP_Flood | M | as DDoS TCP_Flood |
| DoS | HTTP_Flood | M | as DDoS HTTP_Flood |
| Mirai | udpplain | H | R-M6 / 132 |
| Mirai | greeth_flood | M | GRE: no rule |
| Mirai | greip_flood | M | GRE: no rule |
| Recon | PortScan | H | 113 port scan |
| Recon | OSScan | H | 113, 201–204 odd-flag probes |
| Recon | VulnerabilityScan | H | 113 (many ports on one host) |
| Recon | HostDiscovery | H | 133 one-port sweep (≥ 64 unanswered destinations a minute) |
| Recon | PingSweep | M | ICMP sweeps: observe-only, no alert rule known to fire |
| Spoofing | MITM-ArpSpoofing | H | 102 ARP spoof, 127 ARP cache poisoning |
| Spoofing | DNS_Spoofing | H | the poisoning step is ARP: 102 / 127 |
| Web | SqlInjection, CommandInjection, XSS, Uploading_Attack, Backdoor_Malware, BrowserHijacking | M ×6 | no HTTP lens in heqk (doc 64's rule-pack is offline) |
| BruteForce | DictionaryBruteForce | H | 124 brute force on a login service |

**Summary predictions:**

| # | Prediction |
|---|---|
| P1 | 13 classes predicted HIT. The actual HIT count is in **10–16** of 33. |
| P2 | Per-class predictions: at least 26 of 33 right. |
| P3 | Web: 0 of 6 HIT. |
| P4 | Separation bar: PASS. |
| P5 | B is not empty: the benign lab traffic raises at least one event (doc 60: 121, 116 on benign frames). |
| P6 | `attacker_rule=pi>=10%` holds on every DDoS, DoS and Mirai corpus (19). `none` occurs only in Web, BruteForce or Spoofing, if at all. |
| P7 | Drops: more than 50% of attack frames dropped on at least one SYN flood and on PortScan. Under 1% on every UDP flood (R-M6 never caps). |

A wrong prediction is a finding, not a failure of the run.

## 7. Stop rules

- **One run.** No second look at the same 36 corpora, on this kernel or tuned rules. A later kernel is measured
  on still-sealed captures under its own pre-registration.
- **Selection incomplete.** If any class matches no file, or a selected member uses a compression Python's zipfile
  cannot stream, the runner stops after the listing, before any member is opened. One amendment is allowed:
  - it may change the class map or use another decompressor;
  - it is decided from the names only;
  - it is disclosed here before the run continues.

  If a class still has no file, it is reported as "not in the archive" and left out of the 33.
- **Crash or timeout.** A corpus that crashes or times out may be re-run once, after a disclosed fix to Neuro's
  scripts. It is never fixed by changing the kernel.
- **No tuning.** No kernel, rule or threshold change follows from this data. Misses become requests to HomePods,
  through the Conductor as before. A proposed fix is measured on other data first, then on still-sealed captures.
- **Disk.** Stop if under 60 GiB is free.
- **Data instructions.** Any instruction found in the data is reported, not followed.

## 8. Limits, stated now

- **One lab, one capture per class, its first 3 M frames.**
  - The head of a file may hold set-up traffic before the attack starts.
  - A slow attack (brute force, web) may only partly fit in 3 M frames.
  - A MISS means "not in these frames", not "never".
- **Attacker labels come from MACs, not from CIC.** CIC labels whole files. A Pi that is also a normal lab device can
  put benign frames under an attack label, and an attack through another host lands in `background`.
- **A HIT can come from the attack's side effects**, such as the victim's replies. It is still a detection on the
  attack's frames.
- **LAN-internal only.** WAN-ingress behaviour is not measured: rules 1/2/3's drop path, the IOC and exfil paths.
- **Debug kernel under QEMU.** Rates follow the replayed timestamps, not wall time.
- **CICIoT2023's floods are lab-scale.** Thresholds tuned for homes may behave differently at these rates, in both
  directions.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/bench/ciciot_select.py` | `a4ac8891cfbd06a368baa01ceb3e7063c081357c6094df6fb30cf700ad47d859` |
| `tools/neuro-research/bench/ciciot_hqdb.py` | `f3e2dd507968a77e63a456aceace80ff9d5aa2a362656f9cf0aec40eec8aaaa0` |
| `tools/neuro-research/bench/m94_run.sh` | `7054d788f94d6f4e5c0b4004863521e8e25043e4b71cd3437b7b3f7a8e64a446` |
| `tools/neuro-research/bench/m94_score.py` | `8cfd4a6ad303e5db5144b2fce174ed01b31448e3bfe64c049ecbbde5d516c6a6` |
| `tools/neuro-research/bench/m94_synth.py` (the synthetic zip below) | `c0f39afad3a098aae81e6a9abbdd391bf5ee6a98fb60344cb9fff00aecfb4dc7` |
| `tools/neuro-research/bench/m1b_report.py` (unchanged since doc 62) | `7983d42094593ecacbcaefb5d3ebeb65b89ee5e7d93d14ddee330b08774b7974` |

**Checks on a synthetic zip**, built in the scratchpad with the same name shapes and all 34 classes, never the
archive:

- **Name matching.** The first version matched class labels anywhere in the joined path. `DoS-UDP_Flood/DoS-UDP_Flood0`
  then read as "…flood**dos**udpflood…" = `ddosudpflood`, so all four DoS classes went to DDoS. The check caught it
  before this doc. The fix (§3: labels match only from a name boundary) now maps every synthetic name right, and the
  four DoS classes are found.
- **Stop path.** With classes missing, `ciciot_select.py` exits 3 and the runner stops before any member is opened.
- **Converter.**
  - A Pi SYN flood plus background: the Pi is found as attacker (87% of IP frames). 20,000 frames are labelled
    `ddos-syn` and 3,000 `background`.
  - A pcapng member streams.
  - The frame cap stops reading at 1,000.
  - A capture with no Pi is flagged `attacker_rule=none`.
- **End to end** (`m94_run.sh` with the test-only `M94_ZIP` override, 2026-12-08 14:23):
  - kernel built at `7b75b38a`, sha `16fdf858…5f60`;
  - 36 of 36 corpora replayed to `DONE`;
  - both reports written;
  - the synthetic SYN flood scores **HIT** (rules 130 and 301, 98% of its frames dropped);
  - the benign corpora drop nothing (separation PASS).

  The other synthetic classes carry no attack, so MISS is the expected score for them.

## 10. Result (one run, 2026-12-08 14:35–15:25)

**Run.**
- From merged main `346f788e`; `os/kernel` = `7b75b38a` (the runner checked it).
- All six script hashes equal §9.
- The listing found what §3 needs, so no amendment was used:
  - 344 entries, 310 files, 309 matched to a class (the one unmatched file is `README_PCAP.pdf`);
  - all 34 classes present;
  - every selected member is deflate.
- 36 of 36 corpora replayed to `DONE`, with no re-run and no fix.
- 50 minutes in all, not 3–4 h: the small captures replay in seconds.
- Kernel sha `ed5dacea…0579`. The synthetic check's kernel (§9, `16fdf858…`) differs only because a debug build
  embeds its source path: it was built from another worktree. The `os/kernel` tree is the same.
- Aggregates are in `docs/research/neuro/data/m94/`:
  - `score.md`, `report.md`;
  - `listing.tsv` and `selection.json` (names and sizes only);
  - `kernel.sha256`.

  Raw consoles stay local in `~/.cache/hookprobe-neuro/m94/run1/raw`.

### 10.1 Pre-registered outcome (§5)

**B** = {112 broadcast storm, 116 beaconing, 119 DNS tunnelling / DGA}. On the three benign corpora:
- 458 alert events in 23.3 h of lab capture, 19.6 per hour;
- per corpus, about 49 from 116, about 100 from 119, and 1–2 from 112.

| Category | HIT | NOISY | MISS |
|---|---|---|---|
| DDoS (12) | 7 | 1 | 4 |
| DoS (4) | 4 | 0 | 0 |
| Mirai (3) | 1 | 1 | 1 |
| Recon (5) | 4 | 1 | 0 |
| Spoofing (2) | 2 | 0 | 0 |
| Web (6) | 3 | 2 | 1 |
| BruteForce (1) | 1 | 0 | 0 |
| **All (33)** | **22** | **5** | **6** |

**Separation bar: FAIL.**
- 910 of 8,701,462 benign frames were dropped: 0.0105%, against a bar of 0.01%.
- Per corpus: 0.0068%, 0.0148% and 0.0102%.
- **All 910 come from one rule:** 112 broadcast storm, verdict class rate-limit (over). No other rule dropped a
  benign frame.

Per-class rows (rules, events, drops) are in `data/m94/score.md`.

### 10.2 What the 22 HITs are (descriptive, after the run; it does not change §10.1)

§5's rule counts any alert outside B. Read by what each rule means, the HITs split in two.

**16 are detections shaped like the attack.**

| Attack | Rules that fired | Attack frames dropped |
|---|---|---|
| DDoS SYN flood | 301, 130, 114, 115 | 83% |
| DDoS SynonymousIP flood | 301 | 98% |
| DoS SYN flood | 301, 130 | 69% |
| DoS HTTP flood | 130, 301 (half-open SYNs) | 18% |
| DDoS and DoS UDP floods, Mirai udpplain | 132 | 0% (observe-only, R-M6) |
| DDoS and DoS TCP floods | 201 "TCP NULL scan" (the packets carry no TCP flags: the right packets, under a scan's name) | 0% |
| PortScan, OSScan, HostDiscovery, VulnerabilityScan | 113, plus 201/203/204 on OSScan | 2–42% |
| ARP spoofing, DNS spoofing | 127, 102 | — |
| Dictionary brute force | 124 | — |

**6 are incidental, not detections of the attack:**
- **DDoS PSHACK flood and DDoS ACK fragmentation:** rules 1, 2 and 3 fire (ports 4444, 23 and 31337) because the
  flood's random destination ports land on them. Rule 112 also fires on the fragmentation.
- **DDoS SlowLoris and the Web classes XSS, CommandInjection and Backdoor_Malware:**
  - The alerts come from 111 MAC flood and 121 rogue IPv6 router advertisement.
  - Neither rule is in B only because the benign corpora happened not to raise it. 121 is doc 60's known false-alert
    family (R-M3).
  - All four corpora are `attacker_rule=none`, so the lab's background traffic is labelled as the attack.

**Read this way:**
- **Detected:** 16 of 33 attacks.
  - Every SYN-, UDP- and TCP-flag flood with a single shape;
  - every scan;
  - ARP-based spoofing;
  - brute force.
- **Not detected:**
  - **Web attacks:** none of the 6 (no HTTP lens in heqk, as predicted).
  - **Floods with no meter:** ICMP flood, ICMP fragmentation, UDP fragmentation, RST-FIN, PSH-ACK, ACK
    fragmentation, both GRE floods, and the multi-source DDoS HTTP flood.
  - **Slow attacks:** SlowLoris; PingSweep (22 k frames over 2.5 h).

### 10.3 Predictions (§6), scored

**Per class (P2).**
- All 13 H predictions were right.
- Of the 20 M predictions:
  - 6 were MISS;
  - 5 were NOISY: UDP fragmentation, Mirai greip, PingSweep, SqlInjection, Uploading_Attack;
  - 9 were HIT: DDoS TCP, DDoS PSHACK, DDoS ACK fragmentation, SlowLoris, DoS TCP, DoS HTTP, XSS, CommandInjection,
    Backdoor_Malware.
- §6 defines M as MISS, so **19 of 33 right**. Counting NOISY as "not HIT" would give 24. Either way, under 26.

| # | Prediction | Outcome | Score |
|---|---|---|---|
| P1 | HIT count 10–16 | 22 (16 attack-shaped, §10.2) | **wrong** |
| P2 | ≥ 26 of 33 per-class right | 19 (24 lenient) | **wrong** |
| P3 | Web 0 of 6 HIT | 3, all incidental (§10.2) | **wrong** |
| P4 | Separation PASS | FAIL, 0.0105% (rule 112) | **wrong** |
| P5 | B not empty | {112, 116, 119} | right |
| P6 | `pi>=10%` on all 19 DDoS/DoS/Mirai; `none` only in Web/BruteForce/Spoofing | 18 of 19 (SlowLoris `none`); `none` also on PingSweep and VulnerabilityScan | **wrong** |
| P7 | > 50% dropped on a SYN flood and on PortScan; < 1% on every UDP flood | SYN floods 83%, 98%, 69%; PortScan **39%**; UDP floods 0% | **wrong** (PortScan) |

Score: 1 of 7 summary predictions right. The two errors that matter:
- **The TCP floods.** CIC's TCP floods are flagless packets, which rule 201 sees.
- **Noise.** §5's "outside B" test counts lab noise as a HIT when B's three benign captures miss a noisy rule.
  That is a flaw in the scoring rule, recorded here and not re-scored. A later pre-registration should exclude
  known false-alert rules (121, 111, and 1/2/3 on random-port floods) from what counts as a HIT, and fix that list
  before its look.

### 10.4 Limits that showed up

- **Skipped frames.** 5.8–7.5% of benign frames, and 14.4% on ARP spoofing, were longer than 1,518 bytes, so they
  were skipped (likely offload-merged segments). Those frames are not replayed. Floods are unaffected (≤ 0.1%).
- **`attacker_rule=none`** on 10 corpora: 5 Web, SlowLoris, PingSweep, VulnerabilityScan and both Spoofing. In
  these, no Pi sends 10% of the IP frames, so their whole capture is labelled as the attack, background included.
  Their HIT/MISS mixes attack and lab traffic.
- **Timestamp jumps.** The DDoS HTTP flood capture spans 1,302 h by its timestamps. A few frames carry far-off times.
  The clock is clamped forward only, so rates after such a frame are not real.
- **15 classes are now spent with no capture left:** the 5 Recon, 6 Web, brute force, DNS spoofing, SlowLoris and the
  DDoS HTTP flood. They had one file each, and the cap read most of them whole.
  - DoS HTTP flood and ARP spoofing keep 1 unseen file each.
  - The other flood classes keep 7–28 unseen files each.

### 10.5 Requests to HomePods (through the Conductor; none is a Neuro change)

- **R-M7 (separation).** Rule 112 (broadcast storm) rate-limited 910 benign frames in a 105-device IoT lab: 0.0105%,
  over the 0.01% bar. Is its threshold right for a dense IoT LAN? Should a LAN's own broadcast be observed rather
  than capped, as R-M5 did for ports?
- **R-M8 (flood gaps), all LAN-internal and passed with no alert:**
  - ICMP flood and ICMP fragmentation;
  - UDP fragmentation (non-first fragments);
  - RST-FIN, PSH-ACK and ACK-fragment floods;
  - GRE floods (Mirai greeth / greip);
  - the multi-source HTTP flood.

  A per-victim packet-rate meter that is protocol-agnostic and observe-only, like 132, would cover most of them.
  Measure it on other data first; it is tested on still-sealed CICIoT2023 files only under its own
  pre-registration.
- **R-M9 (naming).** Rule 201 alerts on flagless TCP floods as "TCP NULL scan". The detection is right; the name
  misleads an operator. A flood-rate condition could rename it.

**Not a kernel request:**
- Web attacks need the HTTP lens (doc 64's offline rule-pack, adopted as a design in doc 66).
- SlowLoris and PingSweep are slow, low-volume attacks: L1's job, not L0's.

### 10.6 What this means

- **On a lab the rules were never tuned on, heqk's L0 sees** every SYN and UDP flood, every scan, ARP-based
  spoofing and brute force. It drops most SYN-flood and scan traffic.
- **It does not see:** web exploitation; ICMP, GRE, fragment and odd-flag TCP floods; slow application-layer
  attacks.
- **On benign lab traffic** it raised 19.6 events per hour, mostly 116 and 119. One rule, 112, dropped slightly too
  much benign traffic.
- **Coverage map (doc 63 §1).** For the 16 attack-shaped HITs, this is criterion 1 evidence (a held-out capture).
  Criterion 2 (the home false-alert bar) is not measured here.
