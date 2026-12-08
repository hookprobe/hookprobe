# 97: Web rules v5 on CSE-CIC-IDS2018's web-attack day (pre-registration, 2026-12-08)

**Result (2026-12-09): run once, PASS (§10).** The pre-registration text above §10 is unchanged.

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

Run once, from 2026-12-08 22:55:18 to 2026-12-09 00:15:35 EET, on the Mac. The run used a checkout of this doc's
merge, `9a49ae52`; `origin/main` had moved to `5e86b83d` by then, with no change to any doc 97 script or rule file.
It ran after the operator's go, given in the Neuro session on 2026-12-08: "merged #2201, run it when sealed". Before
the run, intel-data reported the file sealed: it checked the size and ETag, made the file read-only, and wrote
`SHA256SUMS.doc97`. The aggregates are in [`data/h97/`](data/h97/).

### 10.1 Inputs as run

- **Rules.** All seven hashes matched §2 (`data/h97/rules.sha256`).
- **Data.** `Thursday-22-02-2018-pcap.zip` passed `SHA256SUMS.doc97` (`data/h97/data.check`). That was the only file
  listed and the only file read. Its SHA-256 is `e4f9d5ae023d5219fa8b9497b47e7d77bb72d0246de6fc55006db526bed82a21`.
- **Friday was never acquired.** §3 allowed intel-data to seal Friday 2018-02-23 in the same download. The
  operator's word, relayed by intel-data, was "Skip Friday", so there is no Friday file. This look did not read
  one, and no later held-out web day exists on disk.
- **Free disk:** 137 GiB.
- **Zip.** 447 members, every one a pcap or pcapng; 0 skipped. Every member is deflate-compressed, 59,922,885,603
  bytes uncompressed.
- **Frames.** 109,074,825 benign and 30,528 attack frames (to or from `18.218.115.60`).
- **Sessions.** No stop. The attacker made 10,788 HTTP requests. The two largest gaps were 147.7 and 104.8 minutes,
  close to the schedule's ~2.4 h and ~1.8 h. The sessions are in the documented order:

| Session | Attacker HTTP requests |
|---|---|
| `bf` | 6,900 |
| `xss` | 3,861 |
| `sqli` | 27 |

No amendment to the session cut was needed.

### 10.2 Score

| Slice | HTTP requests | v3 incidents | v4 incidents | v5 incidents | v5 private-source incidents | v5 incidents per rule | v5 signature hits | v3 signature hits |
|---|---|---|---|---|---|---|---|---|
| `bf` | 6,900 | **0** | 8 | **8** | 0 (one public source: the attacker) | H6 8 | none | none |
| `xss` | 3,861 | 4 | 4 | **4** | 0 (attacker) | H1 4 | xss 1,912 | xss 1,913 |
| `sqli` | 27 | 2 | 2 | **2** | 0 (attacker) | H1 2 | sqli 10 | sqli 10, xss 2 |
| benign | 620,914 | 485 | 154 | 154 | **0** | H3 153, H4 1 | none | cmdi 2,537, ssti 7, rce_misc 1 |

The benign slice has 469 request sources: **443 private** and 26 public.

| Gate | Rule | Result |
|---|---|---|
| R1 | `bf` session, v5 ≥ 1 incident | **PASS** (8) |
| R2 | `xss` session, v5 ≥ 1 incident | **PASS** (4) |
| R3 | `sqli` session, v5 ≥ 1 incident | **PASS** (2) |
| P1 | benign, v5 private-source incidents ≤ max(3, ⌈0.14 × 443⌉) = 63 | **PASS** (0) |

**Overall: PASS.**

### 10.3 Predictions

| # | Prediction | Confidence | Result |
|---|---|---|---|
| U1 | R1 passes | ~70% | **Right** (8, all H6) |
| U2 | R2 passes | ~80% | **Right** (4) |
| U3 | R3 passes | ~75% | **Right** (2) |
| U4 | P1 passes | ~55% | **Right** (0) |
| U5 | Overall PASS | ~35% | **Right** |
| U6 | v3's benign incidents exceed P1's bar | ~80% | **Right** (485 > 63) |
| U7 | v5 catches every session v4 catches | ~85% | **Right** (8/4/2 in both) |

7 of 7 right. U5 was given ~35%, so the predictions were too cautious about precision on this network.

### 10.4 Reading (from aggregates only)

**Recall: v5 caught all three third-party web attacks.**
- **Web brute force was caught only because of R-W4.** v3 raised **0** incidents on the 6,900-request `bf` session;
  v4 and v5 raised 8, all from H6. 3,435 of those requests carried a credential value. Without H6, this lens would
  have missed CIC's web brute force entirely.
- **XSS and SQL injection were caught by H1**, in every 10-minute window of each session (4 of 4 and 2 of 2
  source-server windows). The incident count equals the window count in all three sessions.
- **R-W5 cost no recall here.** v5's `xss` hits (1,912) are one fewer than v3's (1,913). CIC's XSS payloads have tag
  context, as U2 expected.
- **Per request** (reported, not gated): the 1,912 `xss` signature hits come from 3,861 requests in the `xss`
  session, and the 10 `sqli` hits from 27 requests in the `sqli` session. Recall is gated per session, and each
  session had at least one incident in every window.

**Precision: no private-source incident on 620,914 benign requests from 443 private sources.**
- **v3 failed here as it did on CIC-IDS2017.** It raised 485 incidents, with 2,537 `cmdi` hits from header-wide
  matching (doc 95's diagnosis), on a third network.
- **v4 removed all signature noise.** It cut incidents from 485 to 154 and signature hits to 0, so R-W1..R-W3 hold on
  a new network.
- **R-W5 was not exercised on precision.** v4 and v5 give the same 154 incidents with the same per-rule counts, and
  v3 had no `xss` hits on this benign traffic. So the P1 pass shows that v4's fixes generalise. It does not test R-W5,
  whose precision evidence remains doc 96's office traffic, measured before R-W5 was written. (v3 and v4 have no
  private/public split; since v4 and v5 agree rule for rule, v4's private-source count is very likely also 0, but
  that was not measured.)
- **All 154 remaining incidents come from the 26 public sources.** Of those, 153 are H3 (a tool user agent) and 1 is
  H4 (a sensitive path). §3 put these outside the gate, because on an AWS-hosted network they can be real internet
  scanners. They were not opened, so this is not checked; but tool user agents from internet addresses are what a
  scanner looks like.

### 10.5 What follows

**What the PASS means, per §5:**
- **v5 goes to HomePods' HTTP lens** (PRs #2187, #2199) as the candidate plaintext-HTTP rule set. Its evidence is
  third-party web brute force, XSS and SQL injection, caught on a held-out network, plus benign traffic on two
  networks: CIC-IDS2017's office (v4's fixes, doc 96) and CSE-CIC-IDS2018's AWS network (this run).
- **Doc 63's web-exploit row gains criterion 1** (alerts on a held-out capture). The same PR updates doc 63.

**What it does not show:**
- **One attacker, one tool chain, one victim** (§8): CIC's 2018 DVWA attacks.
- **Plaintext HTTP only.** HTTPS attacks need the TLS/flow-shape lens.
- **Floods.** As doc 96 found, this lens does not see HTTP floods; they belong to the kernel's rate rules.
- **R-W5's precision** is supported only by doc 96's dev reasoning and our own data (§2), not by a held-out run.
- **The home false-alert bar** (doc 63 criterion 2) is not met by this run: the benign traffic is a lab network's,
  not homes'.
- **AI-agent probing** remains bounded by doc 64 §9.

**This look spends CSE-CIC-IDS2018 Thursday for web rules.** Friday was not acquired, so there is no unread
held-out web day on disk. A later web claim needs a new held-out set, acquired with the operator's approval and
pre-registered first.

### 10.6 Disclosures

- **One extra read after the run.** A header-only walk, from 00:16:34 to 00:36:39 EET, confirmed every member was read
  to its end. It parsed record headers only, no packet content (script kept in the session's scratch directory; its
  aggregate output is `data/h97/walk.json`).
  - **All bytes were read.** 59,922,885,603 bytes were decompressed, equal to the zip's stated total. `zipfile`
    checks each member's CRC-32 at its end, and none failed.
  - **The record count matches the run.** There were 109,105,353 records, exactly the run's 109,074,825 benign
    plus 30,528 attack frames.
  - **All 447 members are classic pcap.**
  - **19 members end in a partial final record**, typical of a capture stopped mid-write. The reader stops there,
    as the walk did.
  - **17 record headers claim a length above 262,144 bytes.** The likely reading is that they are those truncated
    final records, but this was not checked per member. If any sits mid-capture, the frames it covers were skipped
    by both the run and the walk.
- **Public-source reading** (§10.4) is from aggregate counts and rule names only. No request text, case text or
  address beyond the documented attacker was opened or printed.
- **Labels:** none from CIC's CSVs or `logs.zip`.
- **No rule changed.** No tuning followed the look.
- **No instruction was found in the data.**
