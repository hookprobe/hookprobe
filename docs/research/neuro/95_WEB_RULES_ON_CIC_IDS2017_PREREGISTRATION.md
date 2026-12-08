# 95: Doc 64's web-exploit rules on CIC-IDS2017 (pre-registration, 2026-12-08)

**Status: PRE-REGISTERED.** CIC-IDS2017 is not on disk. Nobody in this project has read it, and it is not part of
doc 64's development or held-out data.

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

Not run.
