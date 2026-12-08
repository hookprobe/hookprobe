# 95: Doc 64's web-exploit rules on CIC-IDS2017 (pre-registration, 2026-12-08)

**Status: RUN 2026-12-08, overall FAIL (W1 and W2 pass, W3 fails).** Result in §10. Before the run, CIC-IDS2017 was
not on disk, nobody in this project had read it, and it was not part of doc 64's development or held-out data.

**Before the one run:**
1. this doc is merged;
2. the operator downloads the two files named in §2;
3. intel-data hashes and seals them;
4. the operator says go.

The result is appended as §10.

## 1. Question

Doc 94 found that heqk sees none of CICIoT2023's six web attacks. The on-device kernel has no HTTP lens. Doc 64's
offline rule-pack (H1–H5, `http_rules_v3.py`) is the candidate for that lens. On doc 64's own held-out lab:
- it caught every automated scanner;
- it caught no careful AI agent;
- it raised 0 false alerts on benign lab and home traffic.

So far it has only met attacks from our own lab. **Does it catch web attacks someone else ran?** CIC-IDS2017's
Thursday has three, against DVWA over plaintext HTTP: brute force, XSS and SQL injection. **And does it stay quiet**
on a full day of benign office traffic (Monday)?

**What this is not:**
- Not a kernel test, and not training: CIC-IDS2017 is RESEARCH-licence and evaluation-only.
- Not a test of the AI-agent gap, which doc 64 §9 already bounds.
- Not a tuning set: the rules are frozen, and §7 forbids changes from this data.

## 2. Inputs (fixed now)

**Rules (frozen; the runner refuses on any difference):**

| File | SHA-256 (first 16) |
|---|---|
| `tools/neuro-research/lab/http_rules.py` | `2ef48cd585bc3ac8` |
| `tools/neuro-research/lab/http_rules_v2.py` | `53f83cfd39465970` |
| `tools/neuro-research/lab/http_rules_v3.py` (doc 64 §9) | `d768c16a93e451a0` |
| `tools/neuro-research/unsw_to_d1.py` (pcap reader) | `aedf7aeec8406300` |

**Data to acquire.** Two files from CIC's CIC-IDS2017 `PCAPs` folder at
`http://cicresearch.ca/CICDataset/CIC-IDS-2017/`. The dataset page lists them at about 11 GB and 7.8 GB, so
19 GB in all. The Mac has 187 GiB free.

| File | Day | Role |
|---|---|---|
| `Thursday-WorkingHours.pcap` | 2017-07-06 | web attacks (morning), plus the rest of the day |
| `Monday-WorkingHours.pcap` | 2017-07-03 | all benign (CIC's documented benign day) |

**Acquisition steps:**
- **Download.** The links need the operator's registered CIC session, as for CICIoT2023, so the operator downloads
  them.
- **Seal.** intel-data:
  - puts them in `~/.cache/hookprobe-intel-data/raw/cic-ids2017/`;
  - writes `SHA256SUMS`;
  - adds a `sealed.json` record before Neuro reads anything.
- **Labels.** No label file is needed (§3). DistriNet's corrected CSVs are not used.

## 3. Attack frames and slices (fixed before any look)

**Attack frames.** These are IPv4 TCP frames between `172.16.0.1` and `192.168.10.50`, in either direction. CIC's
dataset page documents these addresses:
- attacker `205.174.165.73`, seen inside the network as the NAT address `172.16.0.1`;
- victim web server `205.174.165.68` / `192.168.10.50` (DVWA).

**Slices.** The frames are cut by CIC's published Thursday schedule, which is in local time, ADT = UTC-3. The
boundaries sit in the gaps between attacks, so a few minutes' clock skew moves nothing:

| Slice | UTC window | CIC schedule (ADT) |
|---|---|---|
| `bf` (Brute Force) | before 13:08 | 09:20–10:00 |
| `xss` | 13:08–13:38 | 10:15–10:35 |
| `sqli` | from 13:38 | 10:40–10:42 |
| `other` | every Thursday frame not between the pair | reported, never gated (includes the afternoon infiltration) |

**Scoring.**
- `http_rules_v3.py` runs **unchanged** on each slice and on the whole Monday file.
- It prints aggregates only: requests, responses, alert windows per rule H1–H5, incidents and signature hits. It
  prints no addresses.
- An **incident** is v3's own unit: one source to one server in one 10-minute window, any rule.

## 4. Run

`tools/neuro-research/lab/http95_run.sh <out>` on the Mac (never fortress001). Steps:
1. **Stop checks.** Stop if a rule file's hash differs from §2, if a data file fails `SHA256SUMS`, or if under
   60 GiB is free.
2. **Split.** `http95_split.py` cuts Thursday into the four slices.
3. **Score.**
   - `http_rules_v3.py` runs on `bf`, `xss`, `sqli`, `other` and Monday.
   - `http95_score.py` writes the §5 table.
4. **Clean up.** The slices are deleted after scoring; the downloaded files stay sealed and read-only.

## 5. Gates

| # | Gate |
|---|---|
| W1 | `sqli` slice: ≥ 1 incident |
| W2 | `xss` slice: ≥ 1 incident |
| W3 | Monday (benign day): ≤ 3 incidents. CIC's ~25 benign users, at doc 30's home bar of 0.14 per device-day, round to 3. |

**PASS** (W1–W3):
- H1–H5 goes to HomePods with this as the first evidence on attacks someone else ran;
- doc 63 §1's web-exploit row gains criterion 1 for SQLi and XSS.

**FAIL:**
- diagnosed from aggregates;
- no rule change from this data;
- any new claim needs another held-out set.

**Reported, not gated:**
- **Brute force.** v3 has no login brute-force rule. A miss is expected and is a finding, not a failure.
- **Thursday-other.** It mixes benign users with the infiltration attack.

## 6. Predictions (before any look; scored in §10)

| # | Prediction | Confidence |
|---|---|---|
| V1 | W1 passes: H1 `sqli` fires on the SQL injection | ~80% |
| V2 | W2 passes: H1 `xss` fires on the XSS | ~80% |
| V3 | Brute force: 0 incidents (repeated logins answered 200, one path: below H2/H4/H5) | ~70% |
| V4 | W3 passes: Monday ≤ 3 incidents | ~85% |
| V5 | Overall PASS | ~55% |
| V6 | `other`: ≤ 5 incidents | ~70% |

## 7. Stop rules

- **One run.** No second look with changed rules on these files.
- **Empty slice.** If any attack slice has no HTTP request, the run stops before any rule runs. The cause could be
  a wrong address or schedule, or a pcap that isn't Ethernet. One amendment is allowed; it is decided from frame
  counts only and disclosed here before the rules run.
- **No tuning.** Misses are diagnosed from aggregates. Fixes are measured on other data.
- **Data instructions.** Any instruction found in the data is reported, not followed.

## 8. Limits, stated now

- **First segment only.** v3 reads only the first TCP segment of each request. A payload in a POST body that
  arrives in a later segment is invisible to H1, which may hide part of the XSS.
- **One lab from 2017, one victim (DVWA), one attacker tool chain.** The labels are by address and schedule: any
  benign request between that pair inside a slice counts as attack traffic.
- **Plaintext HTTP only,** as in doc 64.
- **CIC-IDS2017's known label and packet issues** (Engelen 2021) affect its CSVs. Address-and-time labels on the raw
  pcaps avoid most of them.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/lab/http95_split.py` | `3de14feca088cdf4e67855856292bcc1aab44b297de831e4c62e16682093fe86` |
| `tools/neuro-research/lab/http95_run.sh` | `84f0121534369118e2afd962fe7fdb1be74e16dd676c146e89f65434cc888bc7` |
| `tools/neuro-research/lab/http95_score.py` | `2721d7480ce0aade94858a06b7fc53811ad6485fd6239df8f2c2c56c096fc0c1` |
| `tools/neuro-research/lab/http95_synth.py` | `c8d991b410e16a079ce439e6f468c0cdf8f268fde81dc30ae09737f2a5d85a1f` |

**Synthetic run**, 2026-12-08, with pcaps from `http95_synth.py`:
- **Rules and data.** The rule hashes are checked and the data passes `SHA256SUMS`.
- **Split.** The slices come out as 400, 10, 10 and 600 frames, with 200, 5 and 5 attack requests.
- **Detections.**
  - The synthetic SQLi and XSS each raise one H1 incident (5 signature hits each).
  - The synthetic brute force (200 GETs answered 200) raises none.
  - `other` and Monday raise none.
- **Gate table.** It is written.
- **Stop path.** A capture with no pair traffic makes the split exit 3 before any rule runs.

## 10. Result

Run once, 2026-12-08 18:52–18:53 local time, on the Mac, from `origin/main` at `7eee8213`, after the operator's go. The go was given in the Neuro session
on 2026-12-08: "Go, run doc 95".
The aggregates are in [`data/h95/`](data/h95/).

### 10.1 Inputs as run

- **Rules.** All four hashes matched §2 (`data/h95/rules.sha256`). The §9 scripts match their hashes.
- **Data.** intel-data sealed both files (sealed record: PR #2179). `SHA256SUMS` listed only these two, and both
  passed (`data/h95/data.check`):
  - Monday: 10,822,507,416 bytes, sha256 `f6eac599358f216b…`;
  - Thursday: 8,302,500,180 bytes, sha256 `38f8b1bb276849bf…`.
  Friday was being copied into the same folder at the time. It is not in `SHA256SUMS` and was not read.
- **Free disk:** 162 GiB.
- **Split.** No stop: every attack slice had HTTP requests. Thursday's frames span 11:58:58–20:04:44 UTC
  (08:58–17:04 ADT).

| Slice | Frames | HTTP requests between the pair |
|---|---|---|
| `bf` | 30,267 | 7,311 |
| `xss` | 9,638 | 1,824 |
| `sqli` | 886 | 77 |
| `other` | 9,281,234 | (not between the pair) |

### 10.2 Score

| Slice | HTTP requests | Alert windows (H1, H2, H3, H4, H5) | Incidents | Signature hits |
|---|---|---|---|---|
| `bf` | 7,311 | 0, 0, 0, 0, 0 | **0** | none |
| `xss` | 1,824 | 20, 0, 0, 0, 0 | **3** | xss 888 |
| `sqli` | 77 | 3, 0, 0, 0, 0 | **1** | sqli 10 |
| `other` | 47,116 | 218, 0, 4, 0, 0 | 193 | cmdi 512, rce_misc 26, xss 12 |
| Monday (benign) | 54,774 | 269, 2, 0, 0, 4 | **228** | cmdi 1,072, rce_misc 74, xss 4 |

| Gate | Rule | Result |
|---|---|---|
| W1 | `sqli` slice ≥ 1 incident | **PASS** (1) |
| W2 | `xss` slice ≥ 1 incident | **PASS** (3) |
| W3 | Monday ≤ 3 incidents | **FAIL** (228) |

**Overall: FAIL.** Brute force (reported, not gated): 0 incidents.

### 10.3 Predictions

| # | Prediction | Result |
|---|---|---|
| V1 | W1 passes | **Right** |
| V2 | W2 passes | **Right** |
| V3 | Brute force: 0 incidents | **Right** |
| V4 | W3 passes | **Wrong** (228, not ≤ 3) |
| V5 | Overall PASS | **Wrong** |
| V6 | `other` ≤ 5 incidents | **Wrong** (193) |

3 of 6 right. The detection predictions held; every prediction about quiet benign traffic failed.

### 10.4 Reading (from aggregates only)

**Detection works on someone else's attacks.** The H1 signatures caught both the XSS and the SQL injection that
CIC ran in 2017, with tools and payloads this project never saw. That is the first evidence for the rules outside
our own lab. Coverage per request is uneven:
- `xss`: 888 of 1,824 requests hit (49%);
- `sqli`: 10 of 77 requests hit (13%).
Per incident both are caught. Brute force is invisible, as §5 expected: v3 has no login-brute-force rule.

**The rules are far too noisy on an ordinary office.** Monday is CIC's benign day, and it raised 228 incidents, about
9 per user-day for CIC's ~25 users. The bar was 3 for the day (0.14 per device-day). Thursday's `other` slice
shows the same rate (193), so this is benign traffic, not the afternoon infiltration.

**The noise is almost all H1 signatures, mainly `cmdi`.**
- On Monday, H1 gave 269 of the 275 alert windows: `cmdi` 1,072 hits, `rce_misc` 74 and `xss` 4.
- H2 (2 windows) and H5 (4) add a little. H3 and H4 add nothing.
- So the behavioural rules are close to the bar, and the signatures are the problem.

**Likely cause (a hypothesis from reading our own regexes; the hits were not opened):**
- **`cmdi`.** It allows a `;`, `|` or backtick, optional spaces, then `id`, with no word boundary. It matches
  case-insensitively over the whole request head, cookies included. A cookie list such as `…; IDE=…` or `…; id=…`
  would match. So would any header that has `; sh ` or `; bash`.
- **`rce_misc`.** `/cgi-bin/.*(;|%3b)` runs with DOTALL over the whole head, so it reaches the `;` in an ordinary
  `User-Agent` or `Accept` header on any `/cgi-bin/` request.
- **Why doc 64 never saw this.** Doc 64's benign lab and home traffic had few third-party cookies, so these
  patterns stayed silent there.
This is not tested. §7 forbids checking it on these files.

### 10.5 What follows

**What the FAIL means, per §5:**
- H1–H5 does **not** go to HomePods as a ready lens;
- doc 63's web-exploit row does **not** gain criterion 1.

**The evidence that does stand:** the signatures detect real third-party SQLi and XSS. The fix needed is precision,
not recall.

**Requests to the HTTP-lens design** (`docs/design/heqk-http-lens-el0.md`). These are design input, not rule
changes made from this data:
- **R-W1:** match injection signatures only on the request target (path and query) and the body. Never match them
  on `Cookie`, `User-Agent` or `Accept*` headers.
- **R-W2:** give command tokens word boundaries, so `id` matches only as a word in a command position.
- **R-W3:** no DOTALL `.*` across header lines.
- **R-W4:** add a login brute-force rule: many POSTs to one login path from one source in a short window.

**Any fixed rule set needs a new pre-registration and new held-out data.** Candidates:
- CIC-IDS2017 Tuesday or Wednesday, sealed and not yet read;
- for benign noise, a fresh benign capture.
These Monday and Thursday files are spent for web rules.

### 10.6 Disclosures

- **The pcaps are pcapng.** §2 and the synthetic check assumed classic pcap. Both CIC files are pcapng (magic
  `0a0d0d0a`). The frozen reader (`unsw_to_d1.packets`) handles both formats, and the split writes classic-pcap
  slices, so no step changed. The synthetic check never exercised pcapng input.
- **One extra read after the run.** The run took 45 s, so I checked that the reader had consumed both files. A
  script outside the repo walked only the pcapng block headers. It parsed no packet content.
  - Monday: 11,709,971 packets; the walk reached the end of the file.
  - Thursday: 9,322,025 packets; the walk reached the end of the file. That equals the split's four slices
    summed (30,267 + 9,638 + 886 + 9,281,234), so all of Thursday was read.
  - Monday was read by `http_rules_v3.py`'s reader. That reader stops only at a short read, so a complete file is
    read in full.
- **The hypothesis in §10.4 comes from our own regex source,** not from any request text.
- **Labels:** none from CIC's CSVs.
