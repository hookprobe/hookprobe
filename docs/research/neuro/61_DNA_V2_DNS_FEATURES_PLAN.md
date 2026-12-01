# 61: DNA v2, DNS features (plan, and the pre-registered dev step D0)

**Status: PLAN; D0 run 2026-11-30: NO-GO (§6); D1 pre-registered 2026-12-01 (§8); D1 run 2026-12-01: NO-GO (§9); D1-fix diagnosed and built on dev, confirmation pre-registered (§10); confirmation 2026-12-01: precision confirmed, C3 FAIL (§11).** 2026-11-30. Operator: "Yes, plan DNA v2". Builds on doc 27 (DNA v1, which lists the v2
candidates), doc 28 (benchmark protocol), doc 30 (Research row), doc 58 (L1-0, the harness this reuses).
Nothing here touches the kernel, ships, or opens a sealed set.

## 1. Question

Doc 27 §3 planned four DNS features for v2: NXDOMAIN rate, distinct new registered domains, label entropy (DGA)
and DNS-to-flow consistency. Do DNS features let a device-hour classifier catch more malicious windows **without**
raising false alarms in real homes (DET-01's problem)?

## 2. What data exists (checked 2026-11-30, before any design choice)

| Source | Status | DNS content |
|---|---|---|
| IoT-23 dev windows (`windows-00af0005d9b1`, intel-data) | open, dev | Zeek `conn.log` flows only. No query names, answers or rcodes. Only **6%** of malicious and **5%** of benign dev windows with ≥ 3 flows have any DNS flow. |
| CTU-13 dev windows (`windows-8ada671b2e1e`) | open, dev | NetFlow only. DNS flows in **84%** of benign and **96%** of malicious windows; **no reply is ever recorded** for them (a reply-less export, not behaviour). |
| UNSW-IoTraffic pcaps (CC0, benign lab homes) | **not on disk any more** | Full packets, so real queries. Re-downloading needs approval. |
| UMUDGA (MIT, training allowed) | in intel-data | Domain-name lists for 50 DGA families plus a legit list. No traffic, no devices. |
| IoT-23 dev pcaps / Zeek `dns.log` | **not exported** | Real queries. Same intel-data export M1b waits for. The raw archives also hold the sealed test captures, so Neuro never picks through them. |
| 12 homes IPFIX (`unsw-iot-homes-ipfix`) | **spent** (M4), evaluation only | Flow records with ports and both byte directions. No names. |
| Kitsune | **spent**, evaluation only | Packets truncated to 200 B: most DNS queries fit. |
| CICIoT2023 | not acquired (after the SSD) | Full pcaps. The only unopened test candidate with DNS. |
| Deakin IoT v2, MCFP | sealed, never opened | — |

Two consequences:
1. **The name features (doc 27's four) cannot be built or tested today.** There is no malicious-side DNS event data
   that Neuro may read.
2. **Flow-level DNS features can be computed today, but the two dev sources disagree structurally.** That makes a
   source shortcut (doc 28 v1.2) the first risk, not an afterthought.

## 3. The plan, in stages; each stage gates the next

| Stage | What | Needs | Spends a holdout? |
|---|---|---|---|
| **D0** | Flow-level DNS features ("v2a", §4) on dev. Leave-one-capture-out, a confound check, home false alarms on the spent 12 homes. Go / no-go. | Nothing new | **No** (dev only, plus one spent set re-used for evaluation) |
| **D1** | Name features ("v2b"): NXDOMAIN rate, new registered domains, label entropy, DNS-to-flow consistency. Dev only. | (a) the intel-data export of IoT-23 dev `dns.log` or pcaps (shared with M1b); (b) approval to re-download UNSW-IoTraffic (benign home DNS); (c) UMUDGA for the entropy scorer's calibration | No |
| **D2** | One pre-registered confirmation of whatever survived D0/D1. | A fresh test set with DNS: CICIoT2023 after the SSD, and a fresh home set (M6) | **Yes, once** |

**Until D2 passes, nothing ships, and DNA v1 stays as it is.** The on-device record keeps `dna_version = 1`. Any v2
record would bump the version (doc 27 §2) and add bytes to the 96-byte record, so a D2 pass also needs a CM5 cost
row before a HomePods request.

## 4. D0, pre-registered (fixed before any D0 number is computed)

### 4.1 Features (v2a, 7 new, computed from fields **both** sources carry)

The fields are `dst_port`, `proto`, `bytes_out`, `bytes_in`, `ts` and direction. A DNS flow is an outbound flow
to port 53, 853 or 5353. `resp_pkts` and `service` are **not** used, because CTU-13 lacks the first and the second
is Zeek's guess.

| # | Feature | Cue |
|---|---|---|
| 32 | `log_dns_flows` | log1p DNS flow count |
| 33 | `dns_noresp_frac` | share of DNS flows with `bytes_in == 0` (failed lookups, DGA, dead C2) |
| 34 | `log_resolvers` | log1p distinct DNS peers |
| 35 | `ext_resolver_frac` | share of DNS flows to a non-LAN peer (resolver bypass) |
| 36 | `dns_tcp_frac` | share of DNS flows over TCP (zone transfers, large answers, tunnels) |
| 37 | `log_dns_bytes` | log1p mean `bytes_out + bytes_in` per DNS flow (tunnel volume) |
| 38 | `log_nondns_per_dns` | log1p(outbound non-DNS flows / (DNS flows + 1)): contacting addresses without looking anything up (scanners) |

v1's 32 features are unchanged and keep their order. v1 #20 `dns_frac` stays. S1 still excludes the four context
features (#26–29). The v2a vector therefore has 28 + 7 = **35** inputs for S1.

Code: a new `bench/dna_v2a.py` subclasses `dna_features.Agg` and **appends** the 7 features. A test checks that the
first 32 entries equal `dna_features` exactly on the pinned builds.

### 4.2 Data (hash-pinned in the runner)

- **Dev:** `windows-00af0005d9b1` (IoT-23) and `windows-8ada671b2e1e` (CTU-13), `split == "dev"` only, windows with
  ≥ 3 flows, labels as in doc 28. These are the same builds as doc 28 / doc 58.
- **Homes (evaluation only, spent):** the 12 homes IPFIX through `bench/ipfix_to_dna.py`, with the same v2a
  extension and the same flags as M4 (doc 37). It is never used for fitting or threshold choice.

### 4.3 Measurements

- **A (dev, leave-one-capture-out, the doc 28/58 protocol).**
  - S1 (class-balanced logistic regression, threshold at training-benign FPR 1%, `m3_run.thr_at`) on v1-28 versus
    v2a-35.
  - Report pooled recall, FPR, false alerts per device-day, AUC, and caught test families. Paired McNemar on the
    malicious windows.
- **B (confound, `bench/confound.py` protocol).**
  - Leave-one-capture-out AUC for telling IoT-23 benign from CTU-13 benign windows, using **only** the 7 new
    features.
  - Also v1-28 against v2a-35, to see what the new features add to source identity.
- **C (homes, spent, evaluation only).**
  - False alerts per device-day of the S1 model fitted on all dev windows, v1-28 versus v2a-35.
  - Harness check: the v1 number must reproduce doc 58 part B's S1 home figure (0.101). If not, stop and report
    before reading anything else.

### 4.4 Go / no-go for D1 (all must hold)

| # | Condition |
|---|---|
| G1 | A: v2a-35 pooled recall ≥ v1-28 recall + 0.03, **or** ≥ 2 more test captures with any malicious window caught. In both cases the McNemar test on malicious windows must favour v2a (more discordant wins than losses). |
| G2 | A: v2a-35 pooled false alerts per device-day ≤ v1-28 + 0.05. |
| G3 | B: the 7-feature source-confound AUC ≤ 0.80. |
| G4 | C: v2a-35 home false alerts per device-day ≤ v1-28 + 0.03, and ≤ 0.14 (doc 30's M2 bar). |

- **Go:** D1 is planned. Its data requests (§3) go to intel-data and to the operator. v2a stays a candidate for D2.
- **No-go:** v2a is dropped and written up. D1 is still worth planning on its own (names carry what flows cannot).
  The decision on D1 goes to the operator, with this result attached.

### 4.5 Predictions (stated before running)

- **P1.** G3 is the most likely failure: CTU-13's reply-less DNS makes `dns_noresp_frac` near 1 for every CTU-13
  window. My estimate is that the 7-feature confound AUC exceeds 0.80 (about 60%).
- **P2.** G1 fails: DNS is rare in IoT-23 windows (6%), and v1 already has `dns_frac`. Recall gain under 0.03
  (about 65%).
- **P3.** G4 holds: home IoT devices resolve through the gateway, so the new features stay near their benign
  values (about 70%).
- **P4.** Overall D0 is **no-go** (about 65%). If so, the D1 data requests are the real next step.

### 4.6 Rules

- One D0 run on the pinned inputs. Any fix after the run is disclosed, as in docs 58 and 60.
- No fitting, threshold choice or feature change may use the homes set.
- No sealed set is opened. The IoT-23 / CTU-13 test splits and Kitsune are not used.
- Aggregates only in the repo. No per-host lines, no addresses.

### 4.7 Code, pinned before the run

| File | sha256 |
|---|---|
| `bench/dna_v2a.py` (v2a aggregator; `--ipfix` runs the frozen converter with it) | `91d866226a0d6b3589d6a02283eaa5467be531d2e76d7c6201fe889fc1922182` |
| `bench/d0_run.py` (harness, parts A–C, gates) | `49b85467e45fb3f0a3bd766d4fd79502e9b06722e408e6957ee963117215bc40` |
| `bench/d0_prep.sh` (builds the vectors, runs `d0_run.py` once) | `5e5b6ef027e592f9d052016d5136a3c78d2faf796d6591320d3116a38585de3c` |
| `bench/test_dna_v2a.py` (4 synthetic tests, pass) | `bcf3b204bc5cc7064987ed938514096eeebe49e8814536cc6102a51920928df3` |
| `bench/dna_features.py` (DNA v1, unchanged) | `c01486bd574f0813df8e8116466e454c8d493efe3d30f2e9b114e36847b330c0` |
| `bench/ipfix_to_dna.py`, `bench/homes_ml_to_yaf.py` (doc 37 pins, unchanged) | `941a32b2…`, `012c8c1c…` |

**Harness checks; any mismatch voids the run before a result is printed:**
- **H1.** The first 32 features of every dev window equal doc 58's `iot23_dev.jsonl` / `ctu13_dev.jsonl`, with the
  same 544-window set.
- **H2.** The same holds for the homes against M4's `homes.jsonl`.
- **H3.** The frozen S1 model gives M4's 735 / 175,145 on those homes.

**One disclosed change from the doc 28 confound protocol.** `bench/confound.py` uses LightGBM, which is not
installed on this Mac, and installing it would be a download. Part B therefore uses the repo's integer boosted trees
(`gbt_fixed.fit`, 64 trees of depth 3) with the same leave-one-capture-out scheme. The 0.80 bar is unchanged.

**Run.**
`DNA_FEATURES_SHA=… DNA_V2A_SHA=… D0_RUN_SHA=… bench/d0_prep.sh ~/.cache/hookprobe-neuro/dna-v2/d0`, with the
values from the table.

## 5. Out of scope

DNS-over-HTTPS detection, payload inspection of any kind (DNA stays metadata-only, doc 27 §3), and any kernel
change. If a DNS feature ever earns a place, the kernel side is a HomePods request after D2.

## 6. D0 result (2026-11-30, one run): NO-GO

**Run.**
- `d0_prep.sh` with the §4.7 pins, 07:49–08:02, output in `~/.cache/hookprobe-neuro/dna-v2/d0/`.
- Output hashes: IoT-23 v2a `6ebec0d7…`, CTU-13 v2a `b71e1c26…`, homes v2a `7abee355…`.
- No fix was needed before or after the run.

**Harness: all pass, so the run is valid.**
- H1: the first 32 features are identical to doc 58's files (373 + 171 windows).
- H2: the homes are identical to M4's file (175,145 device-hours).
- H3: the frozen S1 gives 735 / 175,145, as in M4.

**A. Dev, leave-one-capture-out (544 windows, 242 malicious, 13 captures).**

| Features | Recall | Held-out benign FPR | False alerts / device-day | AUC | Captures with a malicious window caught |
|---|---|---|---|---|---|
| v1-28 | 236/242 = 0.975 | 0.0530 | 1.272 | 0.990 | 9/10 |
| v2a-35 | 239/242 = 0.988 | 0.0728 | 1.748 | 0.995 | 10/10 |

- The three extra catches come from CTU-13 scenarios 42 (+1) and 46 (+2).
- McNemar on malicious windows: v2a alone caught 3, v1 alone caught 0, p = 0.25.

**B. Source confound (benign: IoT-23 158, CTU-13 144).**
- The 7 new features: AUC 0.787.
- v1-28: AUC 0.951. v2a-35: AUC 0.951.
- The new features add no source identity beyond what v1 already carries. v1's own 0.951 is the known doc 28 v1.2
  finding.

**C. Homes (spent, evaluation only).** S1 refitted on all dev:
- v1-28: 735 / 175,145 = **0.101** false alerts per device-day.
- v2a-35: 10,203 / 175,145 = **1.398** false alerts per device-day.
- That is 474 devices; 14 times as many false alarms.

**Gates.**

| Gate | Result | Value |
|---|---|---|
| G1 recall | FAIL | +0.013 recall (bar +0.03); +1 capture (bar +2); McNemar 3 > 0 |
| G2 dev false alerts | FAIL | 1.748 vs 1.272 (bar ≤ +0.05) |
| G3 confound | PASS | 0.787 (bar ≤ 0.80) |
| G4 homes | FAIL | 1.398 vs 0.101 (bar ≤ +0.03 and ≤ 0.14) |

**Verdict: NO-GO.** v2a is dropped, and DNA v1 is unchanged.

**Predictions.**
- P1 (G3 fails): **wrong**. 0.787, just under the bar.
- P2 (G1 fails): **right**.
- P3 (G4 holds): **wrong**, and by the widest margin of the run.
- P4 (overall no-go): **right**.

### 6.1 Why the homes fail (diagnostic after the verdict; spent homes, aggregates only; changes nothing above)

Mean of each new feature, and home false alerts when that single feature is added to v1-28 (S1 refitted on all
dev):

| Feature | Dev benign | Dev malicious | Homes | Homes false alerts / day, v1 + this feature |
|---|---|---|---|---|
| `log_dns_flows` | 1.900 | 0.344 | 2.051 | 0.098 |
| `dns_noresp_frac` | 0.019 | 0.070 | 0.011 | 0.105 |
| `log_resolvers` | 0.275 | 0.221 | 0.599 | **0.534** |
| `ext_resolver_frac` | 0.017 | 0.078 | 0.212 | **0.868** |
| `dns_tcp_frac` | 0.000 | 0.000 | 0.014 | 0.101 |
| `log_dns_bytes` | 2.190 | 0.893 | 4.569 | 0.115 |
| `log_nondns_per_dns` | 1.777 | 9.265 | 1.360 | 0.103 |

**The cause is resolver behaviour.**
- Real home devices send about 21% of their DNS to resolvers outside the LAN (hard-coded public resolvers), and use
  more resolvers. The lab benign devices almost never do (1.7%).
- The dev malware does slightly more external DNS than the dev benign devices. So "external resolver" learned as a
  malware cue, and it is ordinary in homes.
- This is the generalisation gap of doc 28 finding 1, and again the reason dev-only benign data cannot set a home
  false-alarm rate.

**What this does *not* license.**
- `log_nondns_per_dns` (contacting addresses without looking them up) separates dev malicious from benign strongly
  (9.3 vs 1.8). Alone it leaves home false alarms unchanged (0.103).
- But that observation comes from the spent homes. Choosing it now would be feature selection on an evaluation set.
- It may be proposed only as a new pre-registered candidate whose home test is a **fresh** home set (M6), not the
  12 homes.

### 6.2 What follows

- **D1 is unchanged by this result.** The name features carry information that flows cannot. It still needs:
  - the intel-data IoT-23 dev export (shared with M1b);
  - approval to re-download UNSW-IoTraffic;
  - UMUDGA.
- Whether to start D1 is the operator's decision.
- **Any DNS feature that reaches D2 needs real home DNS behaviour in training or calibration.** D0 shows that lab
  benign DNS is not representative: public resolvers are common in homes. UNSW-IoTraffic's home DNS (D1's (b)) is
  therefore not optional.

## 7. D1 data (2026-11-30)

The operator approved the D1 downloads. They are stored in `~/.cache/hookprobe-neuro/dna-v2/data/` with a
`SHA256SUMS` file. They are never committed. Dev captures and scenarios only; no test-split capture and no sealed
MCFP capture was fetched.

| Source | What | Size | Status |
|---|---|---|---|
| IoT-23 (CC BY 4.0) | pcaps of the 9 dev captures (1-1, 3-1, 7-1, 42-1, 44-1, 48-1, 49-1, 52-1, 60-1). IoT-23 publishes no `dns.log`. | 31 GB | downloaded, hashed |
| CTU-13 dev scenarios 1, 5, 8 (captures 42, 46, 49) | Zeek `dns.log` (names, response codes, answers) | 410 MB | downloaded, hashed |
| UNSW-IoTraffic `pcaps.zip` (CC0) | real home DNS | 13.9 GB | **blocked**. Dryad's API returns 401 and its download page is behind a bot check, so the operator downloads it by hand. Dryad SHA-256 `feb647d4…0e68`. |
| UMUDGA (MIT) | DGA and legit name lists | small | already in intel-data |

**Finding before any D1 design: the IoT-23 dev malware has almost no DNS.** Counts of IPv4/UDP port-53 packets
(all 9 captures are plain Ethernet; the parser was checked):

| Captures | DNS queries | Distinct names |
|---|---|---|
| 42-1 | 1,841 | 9 |
| 7-1 | 10 | 4 |
| 49-1 | 20 | 1 |
| 1-1 | 1 | 1 |
| 3-1, 44-1, 48-1, 52-1, 60-1 | 0 | 0 |

These samples contact hard-coded addresses. This matches D0's strong `log_nondns_per_dns` contrast and its 6% of
IoT-23 windows with any DNS. **Name features cannot be learned or measured on the IoT-23 malware side.** The pcaps
are still useful: they are exactly the dev captures that M1b (doc 60, the real kernel on IoT-23 dev) was waiting for.

**The CTU-13 dev `dns.log` files carry the malware-side DNS:**

| Scenario | Lookups | NOERROR | NXDOMAIN | Distinct names | Clients |
|---|---|---|---|---|---|
| 1 (capture 42, Neris) | 1,000,913 | 394,220 | 589,363 | 35,533 | 361 |
| 5 (capture 46, fast-flux) | 54,404 | 27,051 | 26,680 | 5,231 | 154 |
| 8 (capture 49, Qvod) | 1,388,106 | 668,202 | 705,809 | 25,929 | 309 |

- Most clients are university hosts, not home devices. The benign side of any D1 home claim therefore still needs
  UNSW-IoTraffic, which is D0's lesson.
- The windows pseudonymise host addresses per capture, in first-appearance order. Joining `dns.log` to the D0
  windows means replaying intel-data's `Pseudonyms` allocation on the same conn stream. D1's pre-registration
  will fix that join and check it: DNS lookups per window against D0's DNS flow count.

**Next:** D1 is pre-registered once `pcaps.zip` is here. Nothing is computed on D1 features before then. (Done: §8.)

## 8. D1 pre-registration (2026-12-01, before any D1 feature is computed)

### 8.1 Question and scope

**Question.** Do DNS **name** features flag the CTU-13 dev bots' hours without raising false alarms in real homes?
This is the question D0 failed on for flow features.

**Scope.**
- D1 is DNS-only: one unit is a (host, UTC hour) with at least one lookup.
- Joining these features to the D0/DNA v1 windows (doc 61 §7's pseudonym replay) is **D1b**. It is planned only if
  D1 is a go.
- Dev data only. Nothing ships, and the kernel is not touched.

### 8.2 Data (all local, never committed; event files hold query names)

| Source | Role | What is used | Lookups | Hosts |
|---|---|---|---|---|
| UNSW-IoTraffic `pcaps.zip` (CC0; SHA-256 `feb647d4…`, all 27 files CRC-checked) | benign homes | **Dev half only**: each device's days before its cut (below) | 352,598 | 27 devices |
| CTU-13 dev scenario 1 (capture 42, Neris), Zeek `dns.log` | bot / normal | Clients labelled From-Botnet / From-Normal in the scenario's binetflow. Unlabelled campus hosts are dropped. | 29,221 bot / 20,787 normal | 1 / 5 |
| CTU-13 dev scenario 5 (capture 46, Virut) | bot / normal | same | 52 / 2,963 | 1 / 4 |
| CTU-13 dev scenario 8 (capture 49, Murlo) | bot / normal | same | 101 / 43,935 | 1 / 5 |
| UMUDGA (MIT, intel-data `normalized/umudga`) | name scorer only | 50 DGA families (49,898 names), 1,000 legit names | — | — |

**UNSW split.**
- The UNSW second half was used by M3 (doc 31), so it is **spent**: evaluation only, and not used here at all.
- The cut is the frozen converter's own: `bench/d1_unsw_cut.py` runs `unsw_to_dna.py`'s per-device pass with
  `--half second` and records each device's first kept day.
- Output: `~/.cache/hookprobe-neuro/dna-v2/d1/unsw_cut.tsv`. The lookup build was `lookup-1c5144faa881`; it changes
  features, never which hours exist.

**What I saw before writing this (disclosure).** These per-scenario counts of bot and normal lookups, by response
code:

| Scenario | Bot lookups | Bot NOERROR | Bot NXDOMAIN | Bot SERVFAIL | Bot no reply | Normal hosts' failure share |
|---|---|---|---|---|---|---|
| 1 Neris | 29,237 | 21,226 | 330 | 4,456 | 3,092 | ~7% |
| 5 Virut | 52 | 48 | 1 | 0 | 3 | — |
| 8 Murlo | 101 | 68 | 2 | 0 | 31 | — |

Because of this, **no threshold is chosen by hand and no bot hour sets one**: every threshold comes from benign
hours (§8.3).

**Size, said plainly.**
- The malicious side is three infected hosts.
- Only Neris does much DNS: about 6 bot-hours with ≥ 10 lookups. Virut and Murlo look up a few dozen names in all.
- So D1 can show that name features *can* flag a DNS-heavy bot without home false alarms. It cannot estimate
  recall in general. That is D2's job, on fresh data with DNS (CICIoT2023, M6).

### 8.3 Method (`bench/d1_run.py`)

**Extraction.**
- UNSW:
  - a lookup is a DNS query (UDP or TCP port 53) from the device's MAC;
  - its rcode is the response to that MAC with the same (transaction id, name) within 5 s, else "-";
  - a repeat of a pending query is not counted.
- CTU-13: Zeek `dns.log` rows. `rcode_name` "-" means no reply.

**Features per host-hour:**
- `n`: lookups;
- `fail_frac`: share not NOERROR (NXDOMAIN, SERVFAIL, REFUSED, no reply, …);
- `n_reg`: distinct registered domains (the pinned rule of `unsw_to_d1.registered_domain`);
- `n_dga`: distinct registered domains whose first label scores ≥ 0.9 on the name scorer. `.arpa` names and labels
  under 3 characters are not scored.
- Doc 27's "**new** registered domains" is **not** used: it needs 24 h of history per host, and the CTU-13 bot
  captures last 0.5–19.5 h. "DNS-to-flow consistency" needs the flow join (D1b).

**Name scorer.**
- Class-balanced logistic regression on 7 statistics of the first label:
  - length;
  - character entropy;
  - digit, vowel and hyphen shares;
  - longest consonant run;
  - distinct-character share.
- Fitted on UMUDGA.
- Validity: AUC on 10 held-out DGA families (every 5th by name) plus 20% held-out legit names (seed 0). The scorer
  used for features is then refitted on all of UMUDGA.

**Rules (alert if any fires):**
- **R1:** `n ≥ 10` and `fail_frac > T1`;
- **R2:** `n_reg > T2`;
- **R3:** `n_dga > T3`.

**Thresholds.**
- Each T is the larger of two 99.9th percentiles over benign hours: one for UNSW homes, one for CTU normal hosts.
  R1's percentile uses only hours with `n ≥ 10`.
- A threshold is never computed with the hours it scores:
  - each UNSW device is scored with thresholds from all other benign hours (leave-one-device-out);
  - each CTU-13 scenario is scored with thresholds from the other scenarios' normal hours plus all UNSW hours
    (leave-one-scenario-out).
- Bot hours never set a threshold.

### 8.4 Gates: go to D1b/D2 only if all hold

| # | Condition |
|---|---|
| G1 | UNSW dev homes: false alerts per device-day ≤ 0.14 (doc 30's M2 bar; D0 failed here at 1.398) |
| G2 | CTU-13 normal hosts: ≤ 2% of host-hours alerted |
| G3 | Bot host-hours with ≥ 10 lookups: ≥ 50% alerted pooled, **and** ≥ 50% in scenario 1 |
| G4 | Name scorer validity: held-out AUC ≥ 0.90 |

- **Go:** the rules and features go forward as a D2 candidate. D1b (the join with DNA v1 windows) is planned and
  goes to the operator.
- **No-go:** name features are written up as not ready. D2 does not include them.

### 8.5 Predictions (before running)

| # | Prediction | Confidence |
|---|---|---|
| P1 | G1 passes (home false alerts ≤ 0.14 per device-day) | ~70% |
| P2 | Scenario 1 (Neris) has ≥ 50% of its ≥ 10-lookup hours alerted, mostly by R2 (spam MX breadth) | ~70% |
| P3 | Scenarios 5 and 8 have no bot hour with ≥ 10 lookups or none alerted; recall there is not measurable | ~80% |
| P4 | R3 (DGA names) fires on no bot hour: these 2011 bots look up real names | ~60% |
| P5 | G4 passes (held-out AUC ≥ 0.90) | ~85% |
| P6 | Overall D1 is a **go** | ~45% |

### 8.6 Pinned inputs and rules

| File | SHA-256 (first 16) |
|---|---|
| `bench/d1_run.py` | `2e298baf0c7fd8b6…` |
| `bench/test_d1_run.py` (3 tests pass) | `b48a1920c07017ee…` |
| `bench/d1_unsw_cut.py` | `1a49bec92f0360b2…` |
| `unsw_cut.tsv` (27 devices, 0 without a second half) | `479ed5da59f7d0d7…` |
| events `unsw_dev.tsv` (352,598 lookups, 27 devices) | `547d01d3186818c6…` |
| events `ctu1.tsv` | `ffe06e66849d4b78…` |
| events `ctu5.tsv` | `46678410d29e0153…` |
| events `ctu8.tsv` | `51665a01644085f5…` |
| UMUDGA: the 51 `records.jsonl`, concatenated in path order | `b317cf05d81d44f8…` |

Command: `python -I d1_run.py run unsw_dev.tsv ctu1.tsv ctu5.tsv ctu8.tsv --umudga <intel-data normalized/umudga> --out ~/.cache/hookprobe-neuro/dna-v2/d1/run1` (numpy venv).

- One look. `d1_run.py run` is executed once on the four event files. The result is written as §9 before anything
  else is computed on these features.
- The UNSW second half and every sealed set stay untouched.
- Any fix after the run is a new pre-registration.

## 9. D1 result (2026-12-01, one run)

**Run.**
- All 9 pinned hashes matched before the run.
- Command exactly as §8.6. One run, no fix.
- Output: `~/.cache/hookprobe-neuro/dna-v2/d1/run1/d1_result.json` (local; aggregates below).

**Name scorer (G4).**
- Held-out AUC **0.923** on 10 unseen DGA families against 200 unseen legit names.

**Homes (G1), UNSW dev half, 27 devices.**
- 14,919 device-hours with DNS over 962 device-days.
- 9 hours alerted, all by R1 (failure share), on 4 device-days: **0.0042 false alerts per device-day**.
- D0's flow features gave 1.398 on the 12 homes.

**CTU-13 (leave-one-scenario-out thresholds):**

| Scenario | Normal host-hours (alerted) | Bot hours with ≥ 10 lookups (alerted) | Rules on bot hours | Thresholds used (R1 fail / R2 n_reg / R3 n_dga) |
|---|---|---|---|---|
| 1 Neris | 29 (0) | 5 (**3**) | R2 ×3, R3 ×2 | 0.991 / 370 / 13 |
| 5 Virut | 8 (0) | 2 (0) | — | 0.991 / 370 / 13 |
| 8 Murlo | 58 (**4**: R2 ×3, R3 ×3) | 1 (0) | — | 0.991 / 215 / 5 |
| **All** | 95 (4 = **4.2%**) | 8 (3 = **37.5%**) | | |

In scenario 8, thresholds come from scenarios 1 and 5 and the homes. Without scenario 8's busy campus desktops in
the benign pool, R2 and R3 sit lower (215 / 5). The scenario's own normal hosts exceed them in 4 hours.

| Gate | Result |
|---|---|
| G1 home false alerts ≤ 0.14 per device-day | **Pass** (0.0042) |
| G2 CTU-13 normal host-hours ≤ 2% | **Fail** (4.2%, all in scenario 8) |
| G3 bot hours ≥ 50% pooled and ≥ 50% in scenario 1 | **Fail** (pooled 37.5%; scenario 1 alone 60%) |
| G4 scorer AUC ≥ 0.90 | **Pass** (0.923) |

**Verdict: NO-GO.** Name features are not a D2 candidate as pre-registered. D1b (the join with DNA v1 windows) is
not planned.

| # | Prediction | Outcome |
|---|---|---|
| P1 | G1 passes | **Right** (0.0042) |
| P2 | Neris ≥ 50% of its hours, mostly by R2 | **Right** (3 of 5, all by R2) |
| P3 | Scenarios 5 and 8: none alerted | **Right** (0 of 2, 0 of 1) |
| P4 | R3 fires on no bot hour | **Wrong**: 2 Neris hours have more DGA-looking names than any benign hour |
| P5 | G4 passes | **Right** |
| P6 | Overall go (~45%) | **Wrong**: no-go |

### 9.1 What it means

- **The home side is solved by design, not by luck:**
  - IoT devices look up a few fixed names, so R2/R3 never fire on them;
  - R1's 99.9th-percentile threshold is a 99.1% failure share, so it fires only on a device whose lookups
    essentially all fail.
  - This is the opposite of D0, whose flow features punished homes for using outside resolvers.
- **The failure is on the other side: general-purpose computers.**
  - Busy campus desktops in scenario 8 exceed the breadth (R2) and DGA-name (R3) thresholds learned from IoT homes
    and the other scenarios' desktops.
  - UNSW holds IoT devices only, so G1 says nothing about the laptops and phones in a real home.
  - A deployed R2/R3 would need per-device baselines (a device's own normal breadth), not one threshold for all.
  - That is a new design, not a re-tune of this one.
- **Recall cannot be judged on this data.**
  - Neris is caught in 3 of its 5 hours by its breadth: spam MX lookups to hundreds of domains.
  - Virut and Murlo do too little DNS (52 and 101 lookups in all) for any name rule.
  - G3's pooled 37.5% rests on 8 hours.
- **Not done:** no threshold, rule or feature is changed after this look. A per-device baseline design, if wanted,
  is a new pre-registration and needs data with home computers (M6) and fresh malware DNS (CICIoT2023).

## 10. D1-fix: diagnosis, fix, and the confirmation plan (2026-12-01)

Operator, after §9: a failure must be investigated and fixed. Dev data is for exactly that. Any "it works" claim is
made only on data the fix never saw (§10.4).

### 10.1 Diagnosis (dev data, local view; aggregates here)

- **The 4 false desktop hours (G2)** were two busy campus desktops in scenario 8.
  - They looked up 309–370 distinct registered domains an hour. Thresholds learned without them were 215.
  - Their "DGA-looking" names were mostly **single-label random probes**: one 32-letter label looked up 596 times,
    the kind Chrome sends to detect DNS hijacking. The rest were long real compound names.
  - Breadth and name shape describe a *busy browser*, not malware.
- **Neris was caught by breadth** (816–4,380 domains an hour) because it is a spam bot. It looked up up to
  **3,585 distinct mail-server (MX) names in one hour**. The normal desktops looked up none; other campus hosts at
  most 31.
- **Virut and Murlo do ≤ 39 lookups an hour to ≤ 15 domains.** No DNS rule can see them. They must be caught by
  traffic behaviour (Murlo's port-135 scan peaks at 50 targets a minute; doc 62 §8.2). This is an L0/L1 matter, not
  a DNS one.

### 10.2 The fix (`bench/d1fix_run.py`)

- **R2 → R2-MX:** distinct names looked up with query type MX in the host-hour. Spam bots resolve mail servers by the
  thousand; desktops, phones and IoT devices almost never do.
- **R3:** a DGA-looking registered domain counts only if it has a public suffix (≥ 2 labels, so Chrome's probes are
  out) **and** at least one lookup of it failed.
- **R1 unchanged.**
- **Thresholds:** as before (benign 99.9th percentile, leave-one-out), with floors: R2-MX > 20, R3 > 3. All-zero
  benign data would otherwise set "1".
- **Extraction** now keeps the query type. Everything else is reused from `d1_run.py`.

### 10.3 Dev result (post hoc: built after seeing §9, so optimistic by construction)

| | D1 | D1-fix |
|---|---|---|
| CTU-13 normal host-hours alerted | 4 / 95 (4.2%) | **0 / 95** |
| UNSW dev homes, false alerts per device-day | 0.0042 | 0.0042 (R1 only) |
| Neris hours with ≥ 10 lookups | 3 / 5 | 3 / 5 (R2-MX ×3, R3 ×2) |
| Virut, Murlo hours | 0 / 3 | 0 / 3 (not DNS-visible) |

Thresholds on all dev benign hours: R1 failure share > 0.991, R2-MX > 20, R3 > 3.

### 10.4 Confirmation, pre-registered (one look, on data the fix never saw)

**Data (both spent, evaluation-only, never trained on):**
- **Homes:** the UNSW second half. 27 devices, 538,079 lookups, already extracted with the frozen cut and never scored.
- **Bots and desktops:** the CTU-13 **test** scenarios 2, 3, 4, 6, 7, 9, 11, 12, 13 (captures 43–54 without 46, 49
  and 51).
  - Zeek `dns.log` from `mcfp.felk.cvut.cz`: 9 files, 966,505,960 bytes, not yet downloaded.
  - Roles from each scenario's binetflow in the operator's CTU-13 archive. Only the `.binetflow` files would be
    extracted (no pcap, no executable).
  - Both steps and the unseal record (`sealed.json`, purpose evaluation) **wait for the operator's approval**.

**Scoring.**
- Thresholds are fixed now from all dev benign hours: R1 > 0.991 (with n ≥ 10), R2-MX > 20, R3 > 3. They are
  never recomputed on confirmation data.
- Command: `d1fix_run.py run unsw_dev.tsv ctu1.tsv ctu5.tsv ctu8.tsv unsw2_spent.tsv ctu<2..13>.tsv
  --eval-only unsw2,ctu2,ctu3,ctu4,ctu6,ctu7,ctu9,ctu11,ctu12,ctu13`.

| # | Gate |
|---|---|
| C1 | UNSW second half: false alerts per device-day ≤ 0.14 |
| C2 | CTU-13 test normal host-hours alerted ≤ 2% (pooled) |
| C3 | Bot host-hours with ≥ 10 lookups: ≥ 50% alerted in at least 2 test scenarios, and ≥ 25% pooled |

**Pass:** the DNS lens (R1, R2-MX, R3) is proposed to HomePods as an observe-only rule set for the kernel's DNS path
(`dga.rs` / `dnslog.rs`), with these thresholds and a CM5 cost row.

**Fail:** written up, and no DNS rule is proposed.

| # | Prediction | Confidence |
|---|---|---|
| Q1 | C1 passes | ~85% |
| Q2 | C2 passes | ~70% |
| Q3 | Neris scenarios 2 and 9 are caught by R2-MX in most DNS-active hours | ~70% |
| Q4 | Rbot (3, 4, 11), Menti (6), Sogou (7), NSIS (12) are mostly not caught: little DNS, or no spam/DGA | ~70% |
| Q5 | C3 passes | ~55% |

### 10.5 Pinned now

| File | SHA-256 (first 16) |
|---|---|
| `bench/d1fix_run.py` | `efd3b791adf53afc…` |
| `bench/test_d1fix_run.py` (2 tests pass) | `9b9866a107f5f7c6…` |
| events `unsw_dev.tsv` (dev half, with qtype; 352,598 lookups) | `df1ff8343de8662c…` |
| events `unsw2_spent.tsv` (spent second half, 538,079 lookups; extracted, **never scored**) | `990e0bb3e6cfc511…` |
| events `ctu1/5/8.tsv` (with qtype) | `90b38e922be771df…` / `29b87ada1897eb5d…` / `4bce9f17ee2e8b2a…` |

## 11. D1-fix confirmation result (2026-12-01, one look)

**Operator approvals (2026-12-01):**
- download the 9 CTU-13 test `dns.log` files (966,505,960 bytes; every file matched the advertised length);
- extract only the 9 test `.binetflow` files from the operator's archive (no pcap, no executable);
- record an evaluation unseal in `tools/intel-data/registry/sealed.json`.

**Run.**
- The pinned `d1fix_run.py` (`efd3b791…`) and dev events matched §10.5. The command was exactly §10.4's.
- Hashes (first 16):
  - test `dns.log`, captures 43, 44, 45, 47, 48, 50, 52, 53, 54:
    `19093d5a117b1a54`, `8781d23036f2d3db`, `7b18e63107d992dd`, `ee58fb29cc5ca755`, `46c57e299d31bb42`,
    `e491f5c3083f0d02`, `b4f1ccaea48f894a`, `2e567faf651328eb`, `c92ab7b281fccb59`;
  - test binetflow, scenarios 2, 3, 4, 6, 7, 9, 11, 12, 13:
    `d761b4513ee42be5`, `615e28233cb3c494`, `a4dbb317f53eaaef`, `366b87099b5cbbf4`, `a5e7311e25ff280e`,
    `a2feb2d6253c2560`, `b1b49932c7ce0c4e`, `f224baab443b56b2`, `7974f3cb3f4b707d`.

| Gate | Result |
|---|---|
| C1 UNSW second half, false alerts per device-day ≤ 0.14 | **Pass: 0.0**. 14,013 device-hours over 918 device-days, not one alert. |
| C2 CTU-13 test normal host-hours ≤ 2% | **Pass: 0 / 291** |
| C3 bot hours (≥ 10 lookups): ≥ 50% in ≥ 2 scenarios, and ≥ 25% pooled | **Fail**: pooled 36 / 66 (54.5%) passes, but only one scenario clears 50% |

| Scenario (bot) | Bot hours ≥ 10 lookups | Alerted | Rules |
|---|---|---|---|
| 2 (Neris) | 4 | 0 | — |
| 3 (Rbot) | 0 | — | — |
| 4 (Rbot) | 3 | 0 | — |
| 6 (Menti) | 2 | 0 | — |
| 7 (Sogou) | 1 | 0 | — |
| 9 (Neris ×10) | 36 | **33** | R2-MX 33, R3 17 |
| 11 (Rbot ×3) | 0 | — | — |
| 12 (NSIS ×3) | 3 | 0 | — |
| 13 (Virut) | 17 | **3** | R2-MX 3 |

**Verdict:** C3 fails, so by §10.4 no DNS rule is proposed.

| # | Prediction | Outcome |
|---|---|---|
| Q1 | C1 passes | **Right** (0.0) |
| Q2 | C2 passes | **Right** (0 / 291) |
| Q3 | Neris 2 and 9 caught in most DNS-active hours | **Half**: 9 yes (33 / 36), 2 no (0 / 4) |
| Q4 | Rbot, Menti, Sogou, NSIS mostly not caught | **Right** (0 of 8 hours) |
| Q5 | C3 passes | **Wrong** |

### 11.1 Why (diagnosis after the look; aggregates only)

- **Every hour in which a bot sends spam is caught.**
  - Scenario 9's bots look up hundreds of mail servers an hour.
  - Virut (13) does too in its first 3 hours: 227–326 MX names an hour, all 3 alerted.
- **Hours without spam are invisible to name rules.**
  - Scenario 2's Neris does 156–242 plain `A` lookups an hour, with 0 MX and few failures (click-fraud / C&C).
  - So do Virut's later hours.
- **Rbot, Menti, Sogou and NSIS** look up a few names an hour.

**What is confirmed on unseen data:**
- the DNS lens raises **no false alerts**: 0 on 918 home device-days and 291 desktop hours;
- it **catches spam bots while they spam**.

**What is not:** it is not a general botnet detector, and the pre-registered gate asked for breadth.

**Operator decision (not taken here).** Whether to send HomePods R2-MX alone as a narrow, observe-only
"spam-bot (MX burst)" rule. Its precision is now confirmed on unseen data; its recall is limited to spamming.
That would be a new claim, not the one pre-registered. The non-spam botnet hours belong to the C&C work
(doc 63 §3 P4).
