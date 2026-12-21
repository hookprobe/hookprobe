# 100: The bench HTTP lens's false alerts on live traffic, doc 63 criterion 2 (pre-registration, 2026-12-09)

**Status: PRE-REGISTERED, not run.**

**Before any day counts:**
1. this doc is merged;
2. HomePods' bench lens passes the device-path check in §3.2;
3. the operator says go.

The result is appended as §10.

**Asked by:** the plan relayed to HomePods on 2026-12-09 (`os/conductor/WORKER_CORE_SYNC.md`, "yes to a bench HTTP lens").
Criterion 2 needs a pre-registration before anyone reads the lens's alert counts on live traffic. **Operator go to
write it:** 2026-12-09, in the Neuro session: "Yes, write prereg".

## 1. Question

Web rules v5 now have:
- **criterion 1:** they caught a held-out third party's web brute force, XSS and SQLi (doc 97, PASS, #2206);
- **parity:** HomePods' Rust transcription matches the Python rules exactly on the dev data (§3.1).

What is still missing is doc 63 §2's **criterion 2**: the home false-alert bar, **≤ 0.14 per device-day** (doc 30 M2).

**Question.** Running live and observe-only on HomePods' CM5 bench, does the lens raise at most 0.14
private-source incidents per device-day?

**What a PASS can claim, stated now.**
- The bench has about **one client device** (a Pi 4 on the CM5's access point), about one device-day per calendar
  day.
- That is a bench, not a household with people, phones and laptops.
- So a PASS shows only that **the lens ran live on a heqk device without false alerts on that bench's traffic.**
- Doc 63's web row would read "criterion 2: bench only (one device)", not "met".
- A home claim needs more devices: the operator's own clients joining the CM5's AP, or a second site.
- Clients that join the AP count automatically (§4.1). This doc does not require them.

## 2. What is fixed

| Item | Pin |
|---|---|
| Rules | v5 as transcribed in `hal::httplens` at commit **`fc31f0db`** (`os/kernel/hal/src/httplens/`: `mod.rs`, `re.rs`, `agg.rs`). §3.1's parity ran on `931507f5` and was re-run at `fc31f0db` with identical results (§9b). |
| Reference rules | `tools/neuro-research/lab/http_rules_v5.py`, sha `0559dfb2…4d79` (doc 97 §2) |
| Incident | One (source, server, 10-minute window), as doc 64 and `http_rules_v5.py` define it |
| What counts | **Private-source incidents only:** source in RFC 1918 or IPv6 ULA (`http_rules_v5.private`), so the LAN's own clients. Public-source incidents are reported, not gated, as in doc 97: they can be real internet scanners. |
| Device-day | One (LAN client MAC, UTC day) with at least one frame through the CM5's AP. HTTP device-days (at least one plaintext request) are reported too. |
| Bar | private-source incidents ≤ ⌊0.14 × device-days⌋ |
| Minimums | **≥ 28 device-days and ≥ 1,000 private-source HTTP requests** |
| Window | From the first UTC day after the go, for at most **56** days |
| Scorer | `tools/neuro-research/lab/m100_score.py`, sha in §9 |

**Why 28 device-days.**
- With 0 incidents, the 95% upper bound on the rate is 3 / 28 = 0.107, under the bar. With fewer days a clean run
  cannot rule out the bar.
- At 28 device-days the bar allows 3 incidents (0.107 per day). That is stricter than docs 95–97's ⌈ ⌉ rounding.

**Why 1,000 requests.** Without traffic, 0 incidents says nothing. 1,000 requests is a floor, not a target. Doc 97's
benign day had 620,914.

**The window, from volume only.**
- The look happens once, on the first day both minimums hold. Only the volume fields (§4.1) decide that day.
- If day 56 ends first, the look happens then. Below the minimums the verdict is **INCONCLUSIVE**, whatever the
  counts.

## 3. Preconditions

### 3.1 Parity of the transcription (done, 2026-12-09)

`tools/build/httplens-parity` (#2243; binary sha `e5eb778f…`) and `http_rules_v5.py` ran on the same dev data:
- the doc 64 lab, 16 groups;
- the UNSW dev half, 27 devices before their cut days.

**Every field of every JSON line was identical.**
- Lab: 17 incidents, per group as doc 97 §2 recorded; 0 on the 4 benign groups; 94,551 requests.
- UNSW: 0 incidents over 386,251 requests.
- Neither tool wrote anything to stderr.

**Bounded mode (the device's fixed-memory windows, `hal::httplens::agg`, `--bounded`), same binary and data,
2026-12-09 23:46 EET.** It is not field-for-field exact, and the tool says so on stderr:
- **Incidents are equal everywhere:** lab 17, with 0 on the benign groups; UNSW 0.
- **Lab:** the tables overflowed on two scanner groups only, `nuclei1` (213 entries) and `cves2` (22). On
  `nuclei1` one incident lost its H6 attribution: H6 windows went from 2 to 1, and H6 incidents from 2 to 1. The
  incident total is unchanged because the same incident also carries other rules. No benign group overflowed.
- **UNSW:** 5 of 27 devices overflowed, with 2 to 1,539 entries each. Only `pairs10` moved, by −17 to +6, against counts of up to
  13,499. No alert field changed.
- **What this means for this doc.**
  - Overflow can only lose window state (distinct sets stop at the threshold), so it can hide an alert. It is not
    expected to raise a false one. That matters for recall more than for criterion 2.
  - The bench lens runs the bounded tables, so `table_evictions` (§4.1) is reported every day. A day with
    evictions is still counted, and disclosed.
- Run on the Mac from main `4e31ac65`, 2026-12-09 23:34–23:35 EET. The outputs are local
  (`~/.cache/hookprobe-neuro/parity1`) because the UNSW labels carry device MACs.

### 3.2 The device path (HomePods, before day 1)

§3.1 checks the analysis, not the bench's copy-out:
- the classify-path selection;
- the first segment only;
- the rate cap. The design note says R = 512/s; the bench lens runs **64/s** (metal evidence `docs/design/metal-evidence/20261210-httplens-metal.md`, #2260: 800 requests at ~85/s gave 526 analysed, 274 skipped; corrected 2026-12-11, see §9d);
- the ring;
- the EL0 server's fixed tables.

**Before day 1, HomePods replays the doc 64 lab captures through the bench lens's real path** (QEMU detbench with
`httplens`, or metal) and reports the 16 per-group lines.

| Result | What follows |
|---|---|
| Equal to §3.1 | The window can start. |
| Different, explained by the cap, the first-segment cut or a counted table overflow (as in §3.1's bounded run) | Disclosed and accepted only if the lab total is still ≥ 15 of 17 and the benign groups still 0. |
| Any other difference | A transcription bug. Fix it, and repeat this check. |

**Lens changes.**
- **Before the go:** if `hal::httplens` must change (bench integration), the pin in §2 and the scorer's `LENS` are
  updated in this doc, disclosed, and §3.1 is re-run first.
- **After the go:** any change to `hal::httplens` stops the window. Days already recorded keep their commitment
  (§4.3). The window restarts only under a new pre-registration. A change to a comment line that leaves every line
  of code byte-identical is not a change in this sense (§9h).

## 4. What the bench reports

### 4.1 One line per UTC day (JSON)

**Volume fields.** These may be shared at any time:
- `day`: the UTC date;
- `lens`: the `hal::httplens` commit;
- `device_days`, `http_device_days`;
- `requests`, `responses`, `request_sources`, `private_request_sources`, `private_requests`;
- `cap_dropped`: requests the rate cap dropped;
- `table_evictions`: flow-table LRU evictions;
- `lens_restarts`: EL0 server restarts.

**Alert fields.** These are withheld until the look:
- `incidents`, `incidents_private_src`;
- `incidents_by_rule`: H1 to H6;
- `alert_windows`.

No addresses, MACs, hosts, paths or request bytes appear in either part. Incidents are attributed to a rule only.

**Excluded days (§9f).** A day line may carry an optional `excluded` field, a reason string (e.g. `reboot_or_flash`).
A line with it set is an audit record: its commitment is still posted and checked, but the scorer never counts it
(device-days, requests and incidents all ignored) and does not apply the §3 lens check to it. A day lost before any
line was collected (counts were RAM-only) has no line here; it is recorded in the window store's `excluded.tsv` with
its operational cause.

### 4.2 Before the look

- **HomePods sends volume fields only.** Through the Conductor or #1815, at least weekly.
- **Nobody reads the alert fields.** That includes HomePods, the Conductor and Neuro.
  - The lens may print them to its own console, but they are not read, summarised or relayed.
- **Alerts during this window.**
  - If the bench's normal alert view must show H1–H6 alerts, it needs a separate decision.
  - Until that decision, the lens counts them into the day line and does not display them.
  - Running the lens with its alerts hidden is HomePods' choice. A lens that shows alerts to anyone breaks this
    doc's blinding, so it must be disclosed.

### 4.3 Commitments

- **The commitment.** At the end of each UTC day, HomePods posts the sha256 of that day's **full** line, both parts,
  exactly as it will be sent. Each commitment is a `day<TAB>sha256` line, appended to the issue or the sync file.
- **At the look,** HomePods sends the full lines. `m100_score.py` stops if any line differs from its posted hash.
- This shows that the alert counts were fixed day by day, before anyone saw them.
- **An excluded day (§9f)** keeps its committed line as an audit record: `m100_score.py` verifies its hash but does
  not score it, and its cause comes from operational evidence, never the alert fields.
- **A day with no posted commitment (§9g)** is not scored. The hash must be on #1815 or in the sync file before the
  end of the next UTC day; a hash that exists only on the collecting box is not a commitment.

## 5. Gates

| # | Gate |
|---|---|
| C1 | Private-source incidents ≤ ⌊0.14 × device-days⌋ over the scored days, with both minimums met |

**Verdicts.**
- **PASS:** C1 holds.
- **FAIL:** C1 fails with the minimums met.
- **INCONCLUSIVE:** the minimums are not met by day 56.

**Reported, not gated:**
- the 95% upper bound on the rate (exact Poisson);
- incidents by rule;
- public-source incidents;
- HTTP device-days;
- `cap_dropped` as a share of requests;
- table evictions;
- lens restarts.

**PASS means:**
- doc 63's web row reads "criterion 2: bench only (one device)";
- the lens may stay on the bench with its alerts visible.

**PASS does not mean:**
- shipping (that needs the G46-style review in `docs/design/heqk-http-lens-el0.md`);
- a household claim.

**FAIL means:**
- the alert lines are diagnosed, by rule and by aggregate only;
- a v6 is proposed on dev data, with its own held-out test;
- no change to the rules follows from these days except through that new pre-registration.

**INCONCLUSIVE means:** the counts are reported. A longer or wider window (more devices) needs a new
pre-registration.

## 6. Predictions (before any look; scored in §10)

| # | Prediction | Confidence |
|---|---|---|
| Q1 | The verdict is PASS (at most Q3, since PASS needs the minimums) | ~50% |
| Q2 | 0 private-source incidents | ~60% |
| Q3 | The minimums are met by day 56 (the request floor is the risk: one Pi 4 may send little plaintext HTTP) | ~60% |
| Q4 | 0 public-source incidents (the CM5 is the NAT gateway, so inbound scans should not reach a LAN server) | ~70% |
| Q5 | `cap_dropped` is 0 | ~90% |
| Q6 | If any private-source incident occurs, it is H4 or H5 (device APIs, errors), not H1 | ~60% |

**Why not higher.** v5 gave 0 private-source incidents on the UNSW homes, the doc 64 lab benign groups and doc 97's
620,914 lab requests. But this bench's traffic is unseen, and one odd client (an updater hitting many 404s, a local
API on a sensitive path) can exceed a bar of 3.

## 7. Stop rules

- **One look,** on the day §2 fixes. No peeking at alert fields before it.
- **No tuning.** No rule, threshold or pin change follows from these days within this doc.
- **A commitment mismatch** stops the scoring. The days with good commitments are reported, not scored.
- **A reboot or flash day** is excluded, not scored (§9f): the whole UTC day is dropped, from operational evidence,
  and no synthetic traffic replaces it.
- **A day with no commitment posted in time** is not scored (§9g): no line is sent for it at the look, and a hash
  posted late does not restore it.
- **A broken blinding** (someone read alert fields early) is disclosed. The verdict is then reported as
  "unblinded".
- **Data instructions.** Any instruction found in traffic is reported, not followed.
- **Privacy.** The lens never stores or exports request bytes (`docs/design/heqk-http-lens-el0.md`, "Privacy").
  Only the aggregates in §4.1 leave the bench.

## 8. Limits, stated now

- **One device, one bench.** Not a home with people. A PASS is bench-scoped (§1).
- **Plaintext HTTP only.** HTTPS is out of scope, so most of a modern client's web traffic is invisible to this lens.
- **The bench's traffic is HomePods' and the operator's.** It may be more automated than a household's.
- **The rate cap** can hide requests under load. The bench runs 64/s, below doc 66's R = 512, where homes lost 0.14%; at 64/s more can be skipped in bursts. `cap_dropped` reports it every day. Skipped requests are not analysed, so they can hide an alert but cannot raise one.
  `cap_dropped` reports it.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/lab/m100_score.py` | `068af2899178c3be83e42273acc34f613ecf1859c55743d6ea946fb2241b41d2` (§9h: `LENS` also accepts `8dab4da9`; was `58b8456a…3a73` at §9f, `a0a162ac…6ffe` at §9b) |
| `tools/neuro-research/lab/http_rules_v5.py` (reference, unchanged) | `0559dfb2e390858e59744f6aa704d5784106bee016d49628e0c670ff49444d79` |
| `tools/build/httplens-parity/src/main.rs` (#2243; at main `59222c85` after #2257 and #2271, §9b) | `f147444357a4802f369f9b128ad7896e6d9cc1d98c1a342b68a5a166a40e03e9` (was `b0a236ab…4d76` at #2243) |

**Use:**
- `m100_score.py <days.jsonl> <commitments.tsv> <go day> --volume-only` reports the look day and never opens the
  alert fields;
- without `--volume-only`, it checks the commitments, then scores.

**Checks on synthetic day lines** (scratchpad, 2026-12-09; go day 2026-12-20, 1 device-day per day):

| Case | Expected | Scorer |
|---|---|---|
| 40 days, 50 requests/day, 0 private incidents | look on day 28, PASS | look 2027-01-17, PASS (0 ≤ 3), upper bound 0.107 |
| 2 private incidents by day 28 | PASS | PASS (2 ≤ 3) |
| 4 private incidents by day 28 | FAIL | FAIL (4 > 3) |
| 56 days, 10 requests/day | INCONCLUSIVE | look at cutoff 2027-02-14, INCONCLUSIVE |
| 10 days only | no look | STOP: window open, alert fields stay closed |
| A day with another lens commit | stop | STOP: re-run parity |
| One day line edited after its hash | stop | STOP: line differs from its posted hash |
| Days at `fc31f0db` then days at `8dab4da9` (§9h) | scored as one window | look 2027-01-17, PASS (1 ≤ 3) |
| A day at `931507f5` among them (§9h) | stop | STOP: lens is not one of `fc31f0db`, `8dab4da9` |
| An excluded (`reboot_or_flash`) day line | kept, hash-checked, not scored | excluded day reported; its device-days and incidents not counted; a tampered excluded line STOPs |

## 9a. Amendment before the go (2026-12-10)

- **The bench's rate cap is 64/s, not the design note's 512/s** (#2260). §3.2 and §8 now say so. This changes no
  gate, pin, minimum or prediction. It is recorded before the go and before any day counts.
- **#2255 was merged by `homepods` on 2026-12-09 at 22:05Z.** A merge is not the operator's go (§ "Before any day
  counts", step 3). No day counts until the operator says go in the Neuro session.
- **Operator go:** 2026-12-10 07:45 EET (05:45 UTC), in the Neuro session: "Go, start doc 100".
- **Day 1.** The go came before the §3.2 device-path check, so day 1 is the **first full UTC day after both the go and
  a passing §3.2 check**. The scorer's `<go day>` argument is the UTC date of the later of the two. Days before it are
  shakedown, and never counted.

## 9b. Lens pin update (2026-12-11, before day 1)

HomePods asked for this through §3.2's "Lens changes" (relayed in #2274).

**What changed in the lens.**
- **#2257** changed `hal::httplens` after the §2 pin `931507f5`. It merged on 2026-12-09 at 22:08Z, before the go
  (2026-12-10 05:45Z). It landed as `fc31f0db`.
- The change only adds code: `agg.rs` gains 54 lines (`parse_frame`/`Seg`, moved from the parity tool, and
  `reset()`), and `mod.rs` gains 10 (`hash64_lower`). 0 lines were removed (`git diff --stat 931507f5 origin/main`).
- No commit after `fc31f0db` touches `hal::httplens` (main `59222c85`, 2026-12-11).
- The bench's day lines report `lens` = `fc31f0db`.

**§3.1 re-run, as "Lens changes" requires.**
- `httplens-parity` was built at main `59222c85` (lens `fc31f0db`; binary sha `2420bd84…`, private target dir).
- It ran on the same data and with the same commands as §3.1, both exact and `--bounded`, on 2026-12-11 at
  10:49–10:50 EET.
- **Every output line is identical to the 2026-12-09 run** (compared as sorted line sets, since the UNSW lines finish in parallel):
  - lab and UNSW, exact: identical, and every field still equals `http_rules_v5.py`: lab 16 of 16 groups,
    UNSW 27 of 27;
  - lab and UNSW, `--bounded`: identical, including the stderr overflow notes.
- Outputs are local in `~/.cache/hookprobe-neuro/parity2`, because the UNSW labels carry device MACs.

**What changes in this doc.**
- §2 now pins `fc31f0db`.
- `m100_score.py`'s `LENS` becomes `fc31f0db`. Nothing else in the scorer changes. Its new sha is in §9, and so is
  the parity tool's (its `main.rs` changed in #2257 and #2271).
- Scorer check on synthetic day lines: `fc31f0db` lines pass the lens check, and `931507f5` lines STOP.
- No gate, minimum, window, prediction or rule changes.
- **Day 1 is unchanged:** it is the first full UTC day after a passing §3.2 check (§9a).

## 9c. §3.2 device-path check: PASS (2026-12-11)

**Run.** `tools/build/httplens-replay.sh` (from #2271) ran on the Mac:
- main `59222c85`, lens `fc31f0db`;
- a throwaway worktree, private target dir, the pinned `nightly-2026-07-20`;
- the 16 doc 64 lab groups (3 pcaps each);
- the QEMU debug kernel with `httplens-replay`, finished 2026-12-11 10:56 EET (08:56 UTC).

The kernel reported `DONE groups=16` with no read errors, EL0 faults, restarts or queue-full drops. The tool's
verdict was `DIFFERENT` from `httplens-parity --bounded`.

**Per group (incidents: Python / bounded / device path).**
- **Benign groups:** benign1, h-benign2, x-benign3 and x-browser: **0 / 0 / 0**.
- **Lab total: 17 / 17 / 15.** Two incidents are lost:
  - `nuclei1`, 2 → 1: 18,091 of 31,556 requests over the cap;
  - `dirbust1`, 2 → 1: 5,105 of 5,859 requests over the cap.
- **The 7 groups the cap never touched are exactly equal**, field for field: benign1, sqlmap1, log4shell1, log4shell2,
  h-agent, x-agentS, x-agentB. **The 9 it touched all differ.**

**Why: the cap, nothing else.**
- `tools/neuro-research/lab/m100_capsim.py` (sha `7363e3c6…1e6c`) copies the tap's token bucket: 64 requests/s,
  refilled by elapsed capture milliseconds (`httplens.rs` `tap_at_mac`). It drops the request frames the bucket
  would skip.
- `httplens-parity --bounded` was run on what remains.
- **That reproduces all 16 device-path lines exactly:** every field except `files` (1 merged pcap instead of 3).
  The capped counts also equal the kernel's `cap_dropped` in all 16 groups.
- So the only difference between the device path and §3.1 is the 64/s cap (§9a). The 1,984-byte request cut changed
  nothing on these captures.
- The 14 `table_dropped` entries on `nuclei1` appear in the simulation too. They are the bounded tables, counted as
  in §3.1.

**Verdict.**
- It falls in §3.2's second row: different, explained by the cap.
- The lab total is 15 of 17 (needed ≥ 15) and the benign groups are 0.
- **PASS.** This is disclosed here, as that row requires.
- **The window can start.** By §9a, day 1 is the first full UTC day after both the go (2026-12-10) and this PASS
  (2026-12-11), so **day 1 = 2026-12-12 (UTC)**. The scorer's `<go day>` is `2026-12-11`.

**What this means for the result, stated now.**
- On the lab, the bench lens finds 15 of 17 incidents at a 64/s cap.
- On a home network, the cap matters only for clients sending more than 64 HTTP requests per second. Days with
  `cap_dropped` > 0 are reported (§4.1).
- Criterion 2 counts false alerts, and the cap can only remove alerts (§8). So a PASS here is not weakened by the
  cap. A FAIL would be stronger evidence than it is on the lab.

Outputs are local (`~/.cache/hookprobe-neuro/replay3`: parity, device, diff, QEMU log, cap simulation).

## 9d. Correction to a quoted figure (2026-12-11)

- **§3.2 quoted #2260's evidence note as "626 analysed, 274 skipped".** The 626 was the counter since boot. It
  included 100 sequential requests from the row before.
- **The burst itself: 526 of 800 analysed, 274 skipped.** The evidence note is corrected in #2288, and §3.2 now says
  526.
- **The transmit stall fixed by #2278** was measured by HomePods on the fixed image `lensmain-59222c85c`. Three
  bursts of 800 GETs at 86.5–87.2/s analysed 511–523 each, against 85.4/s and 526 before the fix. The lens counts
  a request where it enters the AP, before the WAN transmit, so the stall does not change what the cap does.
- **Nothing in this doc depended on the figure.** The 64/s cap is the bench's setting (§9a), and §9c's PASS rests on
  the lab replay and the offline copy of the bucket, not on #2260.

## 9e. Bench traffic (operator, 2026-12-11, before day 1)

**Volume.** On 2026-12-11 the bench had 3 device-days but 1 private-source HTTP request. At that rate the 1,000-request
minimum would not be met in 56 days.

**The operator's decision, in the Neuro session:** "Real devices only".
- **Counted:** real LAN devices on the bench AP, used as they normally are. For example, plaintext-HTTP IoT devices
  and people browsing. §2 already counts any LAN client, so this changes nothing in the doc.
- **Not counted, and not to be added:** scripted or generated HTTP, such as request loops, load generators or
  replayed captures. It would raise the request count without testing the rules on real benign traffic.
- **Unchanged:** the minimums, the window, the gates and the predictions. If volume still falls short by day 56, the
  verdict is INCONCLUSIVE (§2).
- **Disclosure:** the day each device joins is noted on #1815. It goes in the §8 limits only and does not affect
  scoring.

## 9f. Excluded days: reboot or flash (operator, 2026-12-16)

**Context.** 2026-12-15 was the first day the bench was rebooted during the window: the operator released the CM5 for
metal work (one OTA, two rpiboot flashes). Day lines live in RAM, so the day's counts before the last boot were lost,
and part of the day ran a non-pinned main. Neuro ruled the day excluded, not partial — §4.3's "full line per day"
cannot be met, and committing a partial tail would be both outside the commitment model and a blinded selection hazard
(a short post-flash tail has a non-representative incident/device-day ratio that no one may look at). The operator
accepted a standing rule on 2026-12-16 (via HomePods on #1815). This section records it before the next scoring look,
as condition 6 requires.

**The rule.** A UTC day containing any CM5 reboot or flash is excluded from doc 100 scoring, planned or not.

**Conditions.**
1. The whole UTC day is excluded.
2. The cause is recorded from operational evidence (boot ID, reset journal, flash or OTA record), never from the
   alert fields.
3. A day line already collected stays as an audit record with its SHA-256 commitment, labelled `excluded:
   reboot_or_flash` (the `excluded` field of §4.1), and is not scored. `m100_score.py` verifies its hash and skips it
   (and skips the §3 lens check for it, since the day may have run a trial image). A day lost before any line was
   collected has no line; it is recorded in the window store's `excluded.tsv`.
4. No synthetic or replayed traffic replaces a lost day (as §8 and §9e already require).
5. The pre-registered thresholds (§2 minimums, the §5 bar) and the calendar deadline (go + 56 days) stay. Excluded
   days do not extend the window. If too few eligible days remain to meet the minimums by the deadline, the verdict is
   INCONCLUSIVE, decided at the look and not revisited.
6. This pre-registration is amended before the next scoring look — this section is that amendment.

**Scorer.** `m100_score.py` gains excluded-day handling (new SHA-256 in §9): it reads the `excluded` field, keeps
excluded lines out of the scored sums and the look-day search, still checks their commitments, and reports them
separately. No threshold, bar, pin or prediction changes.

**Excluded so far**, both in `excluded.tsv` with their operational cause, decided while the alert fields are blind:
- **2026-12-15** — RAM-lost, no line (operator metal work: 1 OTA ~12:13Z to `cleanlens-d506293ad`, 2 rpiboot flashes
  14:31Z and 14:34Z back to `lensmain-59222c85c`; non-pinned main 12:13–14:31Z).
- **2026-12-16** — the Conductor's `[P-model-prof]` three-core bench run plus a wired-port row, inside the one-day
  budget Neuro set; bench back on `lensmain-59222c85c` before 00:00Z.

## 9g. Days with no posted commitment (operator, 2026-12-20)

**Context.** On 2026-12-20 Neuro found that the last doc 100 commitment on #1815 was the 2026-12-15 01:20Z post (for
2026-12-14). No hash for a later day was on the issue or in the sync file (`os/conductor/WORKER_CORE_SYNC.md`; the
Conductor checked the same day). §4.3 asks for the hash "at the end of each UTC day" and names no deadline and no
consequence. Neuro ruled the same day, from operational facts only and with the alert fields blind; the Conductor's
relay of the ruling on #1815 is stamped 14:43Z (the note itself is labelled 14:45Z). The operator accepted the rule the same day. No day line was opened.

**The rule.** A UTC day whose commitment is not posted outside the collecting box in time is not scored.

**Conditions.**
1. "Posted" means the `day<TAB>sha256` line is on #1815 or in the sync file. A hash held only in the collector's own
   `commitments.tsv` is not a commitment: nothing outside the box can hold the line to it.
2. "In time" means before the end of the UTC day after the day the line covers. The daily post at about 01:20Z meets
   this with 22 hours to spare.
3. **Days up to 2026-12-19:** every day from 2026-12-15 to 2026-12-19 without a posted hash when the ruling was relayed (2026-12-20 14:43Z) is
   not scored, whatever the box holds. Posting those hashes later is allowed for the record and changes nothing.
4. A day that fails this rule has no line at the look. HomePods does not send one, and the day goes in the window
   store's `excluded.tsv` with cause `no_commitment`, as a RAM-lost day does (§9f condition 3). `m100_score.py`
   already stops on a line without a matching posted hash, so a line sent by mistake cannot be scored.
5. The cause is an operational fact (was a hash posted, and when). It never depends on anything in the line.
6. §9f's conditions 4 and 5 apply unchanged: no synthetic traffic replaces the day, and the thresholds, the bar and
   the 56-day deadline stay. Too few eligible days by the deadline is INCONCLUSIVE.

**What makes a day count, stated in one place.** From 2026-12-21, a UTC day is scored only if all three hold:
- the bench ran an image whose lens is `fc31f0db` for the whole day, with no reboot or flash (§3, §9f). `hal::httplens`
  has no commit after `fc31f0db` (checked on main, 2026-12-20), so an image built from main with the lens is the
  pinned lens; the day line's `lens` field is what the scorer checks. **Corrected in §9h (2026-12-21):** that check
  was wrong. On main the last commit touching the lens is `8dab4da9`, and an image from main reports that id;
- the collector stored the day's full line unread (§4.2);
- its hash was posted in time (conditions 1 and 2).

**Scorer.** No change; the SHA-256 in §9 stands. No threshold, bar, pin or prediction changes.

**Reboot or flash days since §9f (§9f rule), from HomePods' own PRs and notes, not yet confirmed by HomePods:**
- **2026-12-17** — metal work on the bench CM5: image `mbox-4c4c5ec8f+tags` written by rpiboot (#2607) and the
  `tpre` / `twq` throughput images (#2589).
- **2026-12-18** — the bench CM5 flashed to main with the new HBoot by rpiboot (HomePods on #1815, 17:42Z).
- **2026-12-20** — CM5 bench runs for `svcdeps` and `quictap` (#2661, #2670).

**Not scored under this section:** 2026-12-19, and any of 2026-12-15 to 2026-12-18 not already excluded by §9f, since
none has a posted hash. HomePods' answer (which image the bench runs, whether the collector and the daily post are
running, the `excluded.tsv` lines) was still owed when this was written; a correction to the list above is added
here when it comes, with its date.

**HomePods' answer (2026-12-20 18:11Z on #1815, facts only, no alert field read).** It confirms the list above and
adds to it. This is the dated correction the paragraph above promised.
- **Reboot or flash days:** every day from 2026-12-15 to 2026-12-20 except 2026-12-19. 2026-12-17 was a whole-eMMC
  factory flash with provisioning plus the walk-row images; 2026-12-20 had a power loss at about 13:00Z and then
  rpiboot flashes.
- **2026-12-19:** no flash log was kept, so a reboot can be neither shown nor ruled out. It is not scored under this
  section (`no_commitment`): no line, no hash.
- **The lens.** The bench image on 2026-12-20 (`knir1220c-715751ff5`) does not build the lens, and HomePods reports
  that no bench image since 2026-12-15 has. So no day after 2026-12-14 could have been scored on any rule.
- **The collector** has stored nothing since 2026-12-14: no route to the bench on 2026-12-17, then HTTP 401 from
  2026-12-18, because the bench was factory-claimed with a new owner on 2026-12-16/17 and the collector still used the
  old owner key. Its store holds the lines for 2026-12-11 to 2026-12-14, all at lens `fc31f0db`. HomePods fixes the
  key before the first lens day.
- **`excluded.tsv`** holds one line for each day from 2026-12-15 to 2026-12-20. The lines for 2026-12-18 to
  2026-12-20 were written on 2026-12-20.
- **Outlook, in HomePods' words:** the bench "can't stay on a lens image for whole days at the moment". It is the
  only CM5 and is flashed most days. Reserving whole UTC days for a lens image, or accepting the INCONCLUSIVE risk, is
  the operator's decision; it is not made in this section.

**Where the window stands on 2026-12-20 (day 9 of 56), volume view only:** three days are eligible for scoring
(2026-12-12 to 2026-12-14). The §2 minimums are 28 device-days and 1,000 private-source requests by day 56.

## 9h. The lens pin after the history rewrite: `8dab4da9` equals `fc31f0db` (2026-12-21)

**Context.** HomePods reported on #1815 (2026-12-20 23:14Z) that a lens image built from main reports its lens as
`8dab4da9`, not `fc31f0db`. The device reports the last commit that touched `hal::httplens`. The repository's history
was rewritten on 2026-12-14 for the licence change (ADR 0086), and the rewritten commit carries a new SPDX line in
each lens file. HomePods asked Neuro to rule: accept `8dab4da9`, or treat it as a change that stops the window (§3).
No day line at `8dab4da9` existed when this was ruled, and no alert field was read.

**Neuro's check (2026-12-21, on main `3c81a4155`).**
- `git diff fc31f0db origin/main -- os/kernel/hal/src/httplens/` changes three lines, one per file: line 1,
  `// SPDX-License-Identifier: AGPL-3.0-only` became `// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0`.
- From line 2 on, each file has the same SHA-256 at both commits:

| File | SHA-256 of lines 2 to end, at `fc31f0db` and at `8dab4da9` |
|---|---|
| `mod.rs` | `f029dc6c669221120d9d3813d8f4e8e04ec92b73c8b497dfc77f964dda73cccf` |
| `re.rs` | `55140a3abfd894779a69a4732317c1b52ebae997a278266e45fec5ba3393b43e` |
| `agg.rs` | `bb929fbb789c6c5b0e5a2c4be12a8d1405288adda8af7711151a347b6dd40e35` |

- The last commit on main that touches the directory is `8dab4da9d22a32889f0f55c7f883c724d5453dd4`.

**The ruling.** `8dab4da9` is the pinned lens. A comment line is not compiled, so the rules, the regexes and the
aggregation are the ones that passed §3.1 and §3.2. The window is not stopped and §3.1 is not re-run. This is decided
on the files, before any day at the new id was collected, and does not depend on any count.

**What it does not cover.** Any other commit id, and any difference from line 2 on, still stops the window as §3
says. The rest of a bench image (the tap, the EL0 host, other features built beside the lens) was never pinned by this
doc; the device-path check of §9c ran on `59222c85` and is not repeated here. That limit is unchanged from §8.

**Scorer.** `LENS` becomes the pair `fc31f0db`, `8dab4da9`; a line with either passes the §3 check and any other id
stops. New SHA-256 and two synthetic checks are in §9. No threshold, bar or prediction changes.

**Correction to §9g.** §9g said `hal::httplens` "has no commit after `fc31f0db` (checked on main, 2026-12-20)". The
check was a `git log --since` on the path, which missed the rewritten commit because its date is 2026-12-10. The
statement was wrong as written; the content it meant to assert (the lens code is unchanged) holds, by the table above.

## 9i. The bench is not reserved for this window (operator, 2026-12-21)

**Context.** HomePods reported on 2026-12-20 that the bench CM5, the only one, cannot stay on a lens image for whole
days while other metal work needs it, and put two ways to the operator: reserve whole UTC days for the lens, or accept
the INCONCLUSIVE risk (§9g). Neuro asked the operator the same question.

**The decision.** The operator told Neuro on 2026-12-21: accept INCONCLUSIVE, and free the bench. No UTC day is
reserved for the lens. HomePods' note of 2026-12-20 23:14Z reported the opposite decision; the operator's answer to
Neuro is the later one and was given with that note in view.

**What it changes.** Nothing in the rules of this doc.
- The window stays open to day 56 (2027-02-05) and the look happens as §2 says. Nobody looks earlier.
- A day still counts if it happens to meet §9g's three conditions (the lens at `fc31f0db` or `8dab4da9` all day with
  no reboot or flash, the line stored unread, the hash posted in time). HomePods owes no such day and need not
  declare metal days for this doc. A day that fails a condition is excluded or not scored as §9f and §9g say.
- No synthetic traffic, no change to a threshold, the bar, the pin or a prediction.

**Why the operator was advised this way (volume fields only, no alert field read).** The three scored days hold:

| Day | `device_days` | `http_device_days` | `requests` |
|---|---|---|---|
| 2026-12-12 | 2 | 0 | 0 |
| 2026-12-13 | 2 | 0 | 0 |
| 2026-12-14 | 3 | 1 | 3 |

The figures are HomePods' volume reports on #1815 (2026-12-14 05:12Z for the first two days, 2026-12-21 17:35Z for
the closed 2026-12-14 line); `private_requests` was not reported and cannot exceed `requests`. That is 7 of 28
device-days and at most 3 of 1,000 private-source requests in three days. The bench's clients are two bench
stations and one phone, which make almost no plain-HTTP requests. Reserving the bench for the 46 days left would not
reach the request floor without real devices that speak plain HTTP (§9e), and it would stop the kernel's and the
storage work's metal rows for seven weeks.

**Expected outcome, stated before the look:** INCONCLUSIVE on the minimums. That verdict says nothing about the lens
in either direction. Doc 63's criterion 2 on live traffic stays unmeasured, and a new measurement needs its own
pre-registration (§5) and a device that can stay on the lens with real plain-HTTP clients behind it.

## 10. Result

Not run.
