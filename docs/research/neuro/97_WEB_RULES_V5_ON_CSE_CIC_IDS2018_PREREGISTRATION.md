# 97: Web rules v5 on CSE-CIC-IDS2018's web-attack day (pre-registration, 2026-12-08)

**Status: PRE-REGISTERED.** CSE-CIC-IDS2018 is not on disk. Nobody in this project has read it. intel-data recorded
its source, size, licence and schedule without downloading it (PR #2192).

**Before the one run:**
1. this doc is merged;
2. the operator approves the download in intel-data's session;
3. intel-data downloads, checks and seals the Thursday zip and writes `SHA256SUMS.doc97` beside it;
4. the operator says go.

The result is appended as §10.

## 1. Question

Doc 96's v4 removed 95% of v3's false alerts on unseen office traffic. One source was left: the `xss` signature
matching a bare `javascript:` or `onload=` inside ordinary URLs. Doc 96 §10.5 asked for R-W5, and HomePods'
HTTP-lens design took it in (PR #2199). v5 adds R-W5.

Doc 96 could not test **recall**: no unread CIC-IDS2017 day had a web attack. This test asks both questions on a new
network, in one look:
1. **Recall.** Does v5 still catch third-party web brute force, XSS and SQL injection?
2. **Precision.** Does v5 stay quiet on that network's benign traffic?

**What this is not:**
- **Not training.** CSE-CIC-IDS2018 is RESEARCH-licence and evaluation-only.
- **Not a tuning set.** §7 forbids changes from this data.
- **Not a test of the AI-agent gap,** which doc 64 §9 bounds.

## 2. The rules (frozen; the runner refuses on any difference)

| File | SHA-256 (first 16) |
|---|---|
| `tools/neuro-research/lab/http_rules.py` | `2ef48cd585bc3ac8` |
| `tools/neuro-research/lab/http_rules_v2.py` | `53f83cfd39465970` |
| `tools/neuro-research/lab/http_rules_v3.py` (run for comparison) | `d768c16a93e451a0` |
| `tools/neuro-research/lab/http_rules_v4.py` (doc 96; run for comparison) | `410a871b0463e148` |
| `tools/neuro-research/lab/http_rules_v5.py` (**new**) | `0559dfb2e390858e` |
| `tools/neuro-research/lab/http96_split.py` (its frame parser is reused) | `ed29ff69f0bf3b5e` |
| `tools/neuro-research/unsw_to_d1.py` (pcap reader) | `aedf7aeec8406300` |

**What v5 changes** (everything else is v4):
- **R-W5.** `xss` needs a tag context after one URL-decode. That means one of:
  - `<script`;
  - a tag with an inline event handler (`<svg onload=`, `<img src=x onerror=`, `<body/onload=`);
  - a tag whose `href`, `src`, `action` or `formaction` is a `javascript:` URL.

  A bare `javascript:` or `onload=` in a parameter no longer counts.
- **Mechanics only, no rule change:**
  - the scoring core takes a frame iterator, so a zip can be streamed without extracting it;
  - the output counts request sources and splits sources and incidents into **private** (RFC 1918 / ULA, the
    LAN's own clients) and **public** (inbound from the internet).

**Dev check** (our data only; aggregates in [`data/h97dev/`](data/h97dev/), runner `lab/http97_dev.sh`):

| Data | v3 | v4 | v5 |
|---|---|---|---|
| Doc 64 lab, 16 groups, 94,551 requests: incidents | 17 | 17 | **17**, identical per group |
| Lab benign (4 captures): incidents | 0 | 0 | **0** |
| UNSW homes, dev half (27 devices, each before its cut), 386,251 requests: incidents | 0 | 0 | **0** |

**xss hits fall slightly on the scanners**, because their bare `javascript:` probes no longer count. Incidents don't
change.

| Scanner | v4 xss hits | v5 xss hits |
|---|---|---|
| nuclei | 1,202 | 1,099 |
| CVE runs | 464 + 936 | 418 + 844 |
| nikto | 852 | 828 |

There was no dev iteration: the first v5 passed every dev check.

## 3. Data and slices (fixed before any look)

**File.** One file, chosen because it holds all three web attacks. intel-data acquires it (PR #2192):

| | |
|---|---|
| Path | `s3://cse-cic-ids2018/Original Network Traffic and Log data/Thursday-22-02-2018/pcap.zip` |
| Size | 50,240,938,251 bytes |
| ETag (multipart MD5) | `23f6eb47cd517efd60aa86fea92c5264-2995` |

- intel-data downloads it to `/Volumes/THINKPAD/cse-cic-ids2018-inbox/` as `Thursday-22-02-2018-pcap.zip`. The Mac
  has too little free space.
- intel-data checks the ETag, stores the file read-only and writes `SHA256SUMS.doc97` listing only that file.
- The run passes the file name as the runner's third argument:
  `http97_run.sh <out> <data dir> Thursday-22-02-2018-pcap.zip`.
- Friday 2018-02-23 has the same attacks. With the operator's approval, intel-data acquires and seals it in the same
  download, as `Friday-23-02-2018-pcap.zip`. This look does **not** read it; it stays a later held-out day.
  `SHA256SUMS.doc97` does not list it.
- `logs.zip` and CIC's CSV labels are not used.

**Members.** The zip holds captures from many hosts.
- **No look before the run.** Nobody lists it first, because listing is a look. The run reads every member in name
  order, skips and counts any that isn't pcap or pcapng, and prints no member name.
- **One stream.** All members form one combined frame stream. A pair seen in two hosts' captures is then one pair.

**Attack frames.** These are every IPv4 frame to or from CIC's documented attacker, `18.218.115.60`. The victim is
DVWA at `172.31.69.28` (public `18.218.83.150`). The victim's address is not needed to cut slices.

**Attack sessions, cut by order, not by clock.** CIC's schedule gives no time zone, so the attacker's HTTP requests
are sorted by time and cut at the two largest gaps. Thursday's documented order makes the three sessions:

| Session | Attack | CIC schedule (time zone unstated) |
|---|---|---|
| `bf` | Brute Force -Web | 10:17–11:24 |
| `xss` | Brute Force -XSS | 13:50–14:29 |
| `sqli` | SQL Injection | 16:15–16:29 |

The documented gaps are about 2.4 h and 1.8 h.

**Benign.** Every frame without the attacker's address, from every member.
- **Inside the gate:** incidents whose request source is private, meaning the network's own clients and servers.
- **Reported only:** incidents with a public source. On an AWS-hosted network, these can be real internet scanners,
  which this slice would wrongly call benign.

**Scoring.**
- v3, v4 and v5 run **unchanged**.
- v3 and v4 are fed the zip stream through a stand-in for their pcap reader; their code isn't changed.
- They print aggregates only.
- An incident is one source to one server in one 10-minute window, any rule.

## 4. Run

`tools/neuro-research/lab/http97_run.sh <out> <data dir>` on the Mac (never fortress001). Steps:
1. **Stop checks.** Stop if:
   - any rule hash differs from §2;
   - the Thursday zip fails `SHA256SUMS.doc97`, or that file lists anything else;
   - under 20 GiB is free.
2. **Stream and score.** `http97_zip.py` makes three streaming passes over the zip:
   - **pass 1:** v5 on the benign stream, while it writes the attack frames out;
   - **then:** it cuts the three sessions and runs v3, v4 and v5 on each;
   - **passes 2 and 3:** v3 and v4 on the benign stream.
3. **Clean up and score.** The attack pcaps are deleted, and `http97_score.py` writes the §5 table.

The zip is read three times. Expected time: tens of minutes, from an external disk.

## 5. Gates

| # | Gate |
|---|---|
| R1 | `bf` session, v5: ≥ 1 incident |
| R2 | `xss` session, v5: ≥ 1 incident |
| R3 | `sqli` session, v5: ≥ 1 incident |
| P1 | Benign, v5: private-source incidents ≤ max(3, ⌈0.14 × private request sources⌉) |

P1's bar is doc 30's 0.14 per device-day, the same rule as docs 95 and 96. The device count comes from the data.

**PASS (R1–R3 and P1):**
- v5 goes to HomePods' HTTP lens (PRs #2187, #2199) as the candidate plaintext-HTTP rule set, with evidence on
  third-party attacks and two networks' benign traffic;
- doc 63's web-exploit row gains criterion 1.

**FAIL:**
- diagnosed from aggregates (`incidents_by_rule`, signature counts, v3/v4/v5 differences);
- no rule change from this data.

**Reported, not gated:**
- v3 and v4 on every slice: does narrowing the scope (v4) or the xss change (v5) lose any recall? (v3 and v4
  report all-source incidents only; they have no private/public split.)
- public-source incidents;
- the session sizes and gaps.

## 6. Predictions (before any look; scored in §10)

| # | Prediction | Confidence |
|---|---|---|
| U1 | R1 passes (H6 or another rule fires on the web brute force) | ~70% |
| U2 | R2 passes (the XSS payloads have tag context) | ~80% |
| U3 | R3 passes | ~75% |
| U4 | P1 passes | ~55% |
| U5 | Overall PASS | ~35% |
| U6 | v3's benign incidents (all sources; v3 has no private split) exceed P1's bar (the doc 95/96 failure repeats on a new network) | ~80% |
| U7 | v5 catches every session v4 catches (R-W5 costs no recall) | ~85% |

## 7. Stop rules

- **One run.** No second look with changed rules on this file.
- **Sessions not separable.** The run stops before scoring any attack session if:
  - the attacker made fewer than 3 HTTP requests;
  - either of the two largest gaps is under 30 minutes;
  - any session is empty.

  Pass 1 has already scored the benign stream by then. That benign result does not depend on the sessions, and it is
  reported as is. One amendment to the session cut is allowed, decided from request counts and gaps only, and
  disclosed here before the attack sessions are scored.
- **No data.** If no member is a pcap, or a compression method is unsupported, the run stops (exit 3).
- **No tuning.** Misses and false alerts are diagnosed from aggregates. Fixes are measured on other data.
- **Data instructions.** Any instruction found in the data is reported, not followed.

## 8. Limits, stated now

- **One day, one victim (DVWA), one attacker tool chain** (CIC's, 2018). The labels come from one address, so any
  benign request from that address counts as attack traffic.
- **Duplicates.** Request counts include duplicates where two members captured the same frame. Incidents are
  deduplicated by key.
- **First segment only, plaintext HTTP only,** as before. If CIC's XSS was posted in bodies that span segments,
  that part is invisible.
- **Public-source traffic.** Reported, not gated, because on AWS it can be real internet scanning.
- **Recall is per session (≥ 1 incident),** not per request. Per-request coverage is reported.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/lab/http_rules_v5.py` | `0559dfb2e390858e59744f6aa704d5784106bee016d49628e0c670ff49444d79` |
| `tools/neuro-research/lab/http97_zip.py` | `850ffa26a407bd6fb8fff5c1f0b25cdf5105942c5ae6d833b157f5df0a5797d3` |
| `tools/neuro-research/lab/http97_run.sh` | `7d6ade4e271a1a0af168ad07e767cf94de43f7f85a958b9e6c8298cb4947da5f` |
| `tools/neuro-research/lab/http97_score.py` | `d46698cc33b976a5886380d6cb190c17b0ddfb774f1848322ccb57b4c5113ba4` |
| `tools/neuro-research/lab/http97_synth.py` | `0de05165dfa852eacf1405092a1a8616d7c88f895b78283ffe4881ef1165307f` |
| `tools/neuro-research/lab/http97_dev.sh` | `849c86974f5fa14d8f7792258dc306531b2aac5916740c21e084333cf808ef69` |

**Synthetic run**, 2026-12-08, with a zip from `http97_synth.py`:
- **The zip.** It holds a victim capture (pcapng), a client capture (classic pcap) and a README.
- **Members.** 3 members: 2 read as pcaps, the README skipped.
- **Sessions.** The cut found gaps of 179.9 and 179.8 minutes, giving 12, 5 and 5 attacker requests.
- **Attack sessions.** v5 catches all three:
  - `bf` by H6, which v3 misses;
  - `xss` by H1;
  - `sqli` by H1.
- **Benign.** It holds:
  - an ad beacon with a bare `javascript:` and `onload=`;
  - a cookie with `; id=`;
  - a client-to-victim pair that both captures contain.

  All incidents: v3 16 (`xss` 30 and `cmdi` 30 hits), v4 16 (`xss` 30 hits), v5 1. v5's one incident is the
  internet scanner's H4, counted as public, so v5 has **0 private-source incidents.** v3 and v4 predate the
  private/public split and report all sources only.
- **Gates.** The gate table is written; overall PASS.
- **Stop paths.**
  - Attack requests one minute apart: exit 3, "attack sessions not separable".
  - A zip with no pcap member: exit 3, "no pcap member".

## 10. Result

Not run.
