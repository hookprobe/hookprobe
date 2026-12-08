# 96: Web rules v4 (doc 95's fixes) on unread CIC-IDS2017 days (pre-registration, 2026-12-08)

**Status: PRE-REGISTERED.** CIC-IDS2017 Tuesday, Wednesday and Friday are sealed by intel-data (PR #2184) and
unread. Nobody in this project has opened them.

**Before the one run:**
1. this doc is merged;
2. intel-data writes `SHA256SUMS.doc96` listing exactly those three files;
3. the operator says go.

The result is appended as §10.

## 1. Question

Doc 95 ran doc 64's v3 web rules on CIC-IDS2017. They caught the SQL injection and XSS, but raised **228 incidents
on the benign Monday** against a bar of 3, almost all from the H1 signatures `cmdi` and `rce_misc`. Doc 95 §10.5
asked for four fixes (R-W1..R-W4). HomePods' HTTP-lens design took them in (PR #2187).

`http_rules_v4.py` makes those four fixes, using our own regex source and dev data only. **Does v4 stay quiet on
benign office traffic it has never seen?**

**What this is not:**
- **Not a recall test for SQLi, XSS or web brute force.** The unread days have no such attacks: Tuesday's brute force
  is FTP/SSH, and Thursday is spent. Recall for those needs other held-out data (§8).
- **Not training.** CIC-IDS2017 is evaluation-only.
- **Not a tuning set.** §7 forbids changes from this data.

## 2. The rules (frozen; the runner refuses on any difference)

| File | SHA-256 (first 16) |
|---|---|
| `tools/neuro-research/lab/http_rules.py` | `2ef48cd585bc3ac8` |
| `tools/neuro-research/lab/http_rules_v2.py` | `53f83cfd39465970` |
| `tools/neuro-research/lab/http_rules_v3.py` (doc 95's rules, run for comparison) | `d768c16a93e451a0` |
| `tools/neuro-research/lab/http_rules_v4.py` (**new**) | `410a871b0463e148` |
| `tools/neuro-research/unsw_to_d1.py` (pcap reader) | `aedf7aeec8406300` |

**What v4 changes** (H2–H5, thresholds and the incident unit are unchanged from v3):

| Request | Change in v4 |
|---|---|
| R-W1 scope | H1 signatures match only the request target (path and query) and a **parameter body** (form-urlencoded or JSON) in the first segment. They never match header lines. **One exception:** `jndi` (Log4Shell) still scans the whole head, because header injection is how that exploit arrives and `${jndi:` cannot occur by accident. |
| R-W2 boundaries | `id`, `whoami`, `uname`, `sh` and `bash` count only when not followed by a word character, `=` or `-`. |
| R-W3 no DOTALL | Patterns are compiled without `re.S`. `/cgi-bin/.*(;\|%3b)` becomes `/cgi-bin/\S*(;\|%3b)`. |
| R-W4 brute force | **New H6:** one source → one server, one path, one 10-minute window, ≥ 10 distinct credential values. A credential value is a password-like parameter in the query or a form/JSON body, or an `Authorization: Basic` value. |

**v4 also reports** `incidents_by_rule`: for each rule, the number of incidents it takes part in.

**Dev check (our data only; aggregates in [`data/h96dev/`](data/h96dev/), runner `lab/http96_dev.sh`):**

| Data | v3 incidents | v4 incidents |
|---|---|---|
| Doc 64 lab, 16 capture groups, 94,551 requests | 17 | **17**, identical per group |
| Lab benign: benign1, h-benign2, x-benign3, x-browser | 0 | **0** |
| UNSW homes, dev half (27 devices, each before its cut), 386,251 requests | 0 | **0** |

On these captures, the lab scanners and exploits are caught exactly as before:
- nuclei, the two CVE runs, sqlmap, the path brute force, Log4Shell, nikto, ffuf;
- the AI-agent captures.

H6 fires on 2 windows of `nuclei1`. Those are the nuclei default-login templates, a real credential-guessing burst.

**Dev iterations, disclosed.** v4's first draft gave 15 incidents on the UNSW dev half:
- **14 from H6 on a Philips Hue hub.** It sends a vendor `Authorization` token that changes on every request. Fix:
  only `Basic` values count.
- **1 `traversal` on an HP printer's body.** Fix, in two steps: first textual bodies only, which still fired on its
  XML body; then form and JSON bodies only.

v3 scanned no bodies at all, so neither fix loses anything v3 had. Both fixes were chosen on dev data, before any
look at the held-out days.

## 3. Data and slices (fixed before any look)

**Files.** These are sealed by intel-data in `~/.cache/hookprobe-intel-data/raw/cic-ids2017/` (record: PR #2184):

| File | Day | Bytes | SHA-256 (first 16) |
|---|---|---|---|
| `Tuesday-WorkingHours.pcap` | 2017-07-04 | 11,048,283,608 | `080c2250154c5a17` |
| `Wednesday-workingHours.pcap` | 2017-07-05 | 13,420,789,612 | `cd2674db7559a53f` |
| `Friday-WorkingHours.pcap` | 2017-07-07 | 8,839,309,056 | `beff0dcce1eebc9b` |

The runner checks all three against `SHA256SUMS.doc96`, which intel-data writes. It must list exactly these three
files.

**Slices.** `http96_split.py` cuts each day by address, not by schedule:
- **attack:** every IPv4 frame to or from one of CIC's documented attacker addresses:
  - `172.16.0.1`, the attackers' NAT address inside the network. Every 2017 attack uses it: Patator, the four DoS
    tools, Heartbleed, PortScan, DDoS.
  - `205.174.165.73`, the attacker and ARES botnet C2 server.
- **benign:** every other frame.

What each day's attack slice holds, from CIC's dataset page:
- **Tuesday:** FTP-Patator and SSH-Patator. No HTTP attack.
- **Wednesday:** HTTP DoS (slowloris, Slowhttptest, Hulk, GoldenEye) and Heartbleed.
- **Friday:** the ARES botnet (HTTP C2), PortScan, and DDoS (LOIC).

**Scoring.** v3 and v4 run **unchanged** on each day's two slices. They print aggregates only, no addresses. An
incident is one source to one server in one 10-minute window, any rule.

## 4. Run

`tools/neuro-research/lab/http96_run.sh <out>` on the Mac (never fortress001). Steps:
1. **Stop checks.** Stop if:
   - any rule hash differs from §2;
   - any day fails `SHA256SUMS.doc96`, or that file doesn't list exactly the three days;
   - under 60 GiB is free.
2. **For each day:**
   - split it into the benign and attack slices;
   - run v3 and v4 on each slice;
   - delete the slices.
3. **Score.** `http96_score.py` writes the §5 table.

## 5. Gates

| # | Gate |
|---|---|
| D1 | Tuesday benign slice, v4: ≤ 3 incidents |
| D2 | Wednesday benign slice, v4: ≤ 3 incidents |
| D3 | Friday benign slice, v4: ≤ 3 incidents |

The bar is doc 95's W3: CIC's ~25 users at doc 30's 0.14 per device-day, rounded to 3.

**PASS (D1–D3):**
- v4 goes to HomePods' HTTP lens (PR #2187) as the candidate rule set for plaintext-HTTP **precision**;
- recall for SQLi, XSS and web brute force still needs §8's test.

**FAIL:**
- diagnosed from aggregates (`incidents_by_rule`);
- no rule change from this data.

**Reported, not gated:**
- **S1–S3: v4 H1 incidents ≤ 3 on each benign slice.** This scores doc 95's signature fix on its own, apart from the
  unchanged behavioural rules H2–H5.
- **v3 on the same benign slices.** Does doc 95's Monday failure repeat on other days?
- **Both versions on the attack slices.** DoS, botnet and DDoS are not what this lens is for; any catch is a bonus.
  Tuesday's attacks are not HTTP.

## 6. Predictions (before any look; scored in §10)

| # | Prediction | Confidence |
|---|---|---|
| Q1 | S1–S3 all pass: v4's signatures are quiet (≤ 3 H1 incidents a day) | ~70% |
| Q2 | v3 gives > 3 incidents on every benign slice (doc 95's failure repeats) | ~85% |
| Q3 | D1–D3 all pass, so overall PASS. Doc 95's Monday had 6 behavioural windows (H2 2, H5 4) that v4 keeps unchanged, so H2/H5 alone may break the bar. | ~35% |
| Q4 | H6 fires on no benign slice | ~75% |
| Q5 | Wednesday attack slice (HTTP DoS): v4 ≥ 1 incident (H2 or H5: floods of unanswered or error requests) | ~65% |
| Q6 | Tuesday attack slice: 0 incidents (FTP/SSH; no HTTP) | ~90% |

## 7. Stop rules

- **One run.** No second look with changed rules on these files.
- **Empty slice.** If any day's benign slice has no HTTP request, the run stops (the wrong file or link type). One
  amendment is allowed; it is decided from frame counts only and disclosed here before the rules run.
- **No tuning.** Misses and false alerts are diagnosed from aggregates. Fixes are measured on other data.
- **Data instructions.** Any instruction found in the data is reported, not followed.

## 8. Limits, stated now

- **Recall is not tested here.**
  - v4 narrows H1 from the whole head to the target and body. If any of doc 95's XSS hits came only through a header
    such as `Referer`, v4 would lose them. That can't be checked: doc 95 opened no request, and Thursday is spent.
  - H6 has no HTTP brute force to meet in these days.
  - **Next:** a later pre-registration on CSE-CIC-IDS2018's web-attack days (Brute Force-Web, XSS, SQL injection
    against DVWA, 2018-02-22/23). That needs the operator's download approval.
- **Same office, same year.** Tuesday, Wednesday and Friday share Monday's users and network. A PASS says v4 is
  quiet on this office, not on every network.
- **First segment only, plaintext HTTP only,** as in doc 95.
- **Address labels.** The benign slice could hold attack traffic sent from an address not listed in §3, for example
  a bot on an infected internal host talking to something other than the C2. That would count against v4, which is
  the conservative direction.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/lab/http_rules_v4.py` | `410a871b0463e148e6697ddd1c728a3d95933df16a8dd43cdaed07c8dfc55228` |
| `tools/neuro-research/lab/http96_split.py` | `ed29ff69f0bf3b5e9c4c55ad603661e4959838174030c48667f6601a3f625fd6` |
| `tools/neuro-research/lab/http96_run.sh` | `7df6cdc4bfc670a2425b11dd32fa13e2a52376cb9d4972c2480ce25f0d514486` |
| `tools/neuro-research/lab/http96_score.py` | `9ad507d1eeea165fe34e98a42af2035eca5a8fed66ef9a396c70518e938a4fa1` |
| `tools/neuro-research/lab/http96_synth.py` | `b3a3fe2760804ce07b9f23412ac0a5584888a30e8593f4a08f8265b140891029` |
| `tools/neuro-research/lab/http96_dev.sh` | `6c25a805c530fceb622008e3ac9e40ca3dcdbbfe6f85c11c93d3dcfcb71ce226` |

**Synthetic run**, 2026-12-08, with pcapng day files from `http96_synth.py`:
- **Rules and data.** The rule hashes are checked and the data passes `SHA256SUMS.doc96`.
- **Benign slice (57 requests).** It contains:
  - `; IDE=` and `; id=` in a cookie;
  - `; sh ` in a User-Agent;
  - `/cgi-bin/` with `;` in `Accept`;
  - an IPP body with `../`;
  - changing Digest auth;
  - 3 logins with distinct passwords.
  v3 gives 2 incidents; **v4 gives 0.**
- **Attack slice.** v4 gives 1 incident. It has:
  - H1 `xss` from the query;
  - H1 `sqli` from a form body, which v3 cannot see;
  - H1 `jndi` from a User-Agent;
  - H6 from 12 GET logins and from 12 Basic-auth guesses.
- **Gate table.** It is written.
- **Stop path.** A capture with only attacker traffic makes the split exit 3 before any rule runs.

## 10. Result

Not run.
