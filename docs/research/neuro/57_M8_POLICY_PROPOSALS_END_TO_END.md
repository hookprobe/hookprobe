# 57: M8, policy proposals end to end (design and pre-registered test, 2026-11-29)

Doc 30's M8: an incident becomes a **proposal**, the owner approves it in Mission Control, the device applies a
**time-limited** action, and the action **expires** by itself. The test runs on QEMU. This step needs **no kernel
change**: `os/kernel/**` (HomePods) was read, never modified.

## 1. What already exists on the device (read, not changed)

| Piece | Where | Used for |
|---|---|---|
| Detections with category, verdict class, source | `GET /api/detections` (`mcstate.rs det_row`) | the evidence |
| Inventory (DHCP leases with MAC, else observed hosts, MAC `null`) | `GET /api/devices` | the target |
| ADR 0053 actions: `hold_ip` (IP, TTL) and `isolate` (MAC, TTL, owner key again) | `POST /api/actions` (`actionapi.rs`) | the applied action |
| TTL 60 s–24 h enforced by the kernel; refused, never clamped; management path never held | `actions.rs`, `actionapi.rs` | expiry and safety |
| Audit ring: who, kind, target, TTL, a 64-byte reason, refusals too | `GET /api/actions` | traceability |

A confirmed scan is the kernel's own bar: SYN-only to at least 100 distinct ports in 10 s, with under one in eight
established (`ratelimit::scan_confirmed`). Its detection's verdict class is then `quarantine`.

## 2. Design

```
GET /api/detections + /api/devices ──► compiler (pure, in Mission Control) ──► proposal (HQPROP1 text, not signed)
                                         rule table v2, shipped in the signed image        │
                                                                                            ▼
                         owner reads it in Investigate, may shorten the TTL, approves (ApproveSheet)
                                                                                            │
                         POST /api/actions  kind, target, ttl, reason = "hqprop1 <id12> r2 <reason_code>"
                                                                                            ▼
                         kernel validates as today, applies, audits, expires it on its own clock
```

- **The compiler is the doc 29 reference, ported.** `tools/neuro_policy/hqprop.py` stays the reference;
  `os/mission-control/src/store/proposal.ts` is a line-for-line port. Shared golden vectors
  (`tools/neuro_policy/vectors_v2.json`) make the two agree byte for byte on the canonical HQPROP1 text.
- **It reads only device-made fields:** category, verdict class, source address, detection id, and the inventory's
  MAC. No free text: the class is matched against the kernel's fixed class names, and anything else means
  "not confirmed" (fail closed). Rule messages, hostnames and DNS names never reach a proposal.
- **No compiler key (deviation from doc 29 §3, for review).** Doc 29 signs each proposal with K_cmp in a companion
  tier. Under ADR 0047 there is no companion tier on the device. Here the proposal is computed in the owner's own
  browser from the device's own data and never crosses a trust boundary before the owner acts. The rule table is
  part of Mission Control, which is embedded in the signed heqk image, so the image signature covers it. Authority
  is unchanged: only the owner's approval through the existing guarded action path does anything.
- **Provenance:** the action's audit reason carries `hqprop1`, the first 12 hex of the proposal id, the rule-table
  version and the reason code (≤ 64 bytes, the audit ring's limit). That gives doc 29 R-P2's traceability for
  session actions without a kernel change.
- **The owner may shorten the TTL, never lengthen it.** The choices are the rule's TTL, 15 minutes and 1 minute.
- **A proposal expires** 30 minutes after it was issued (`expires_at`). Mission Control refuses to approve an
  expired proposal. A proposal whose target already has an active action of the same kind shows that action
  instead of an Approve button.
- **Neuro's explainer is not on this path.** The panel shows the reason code and the evidence references. A model
  can describe a proposal later; it can never create, change or rank one (doc 29 §2).

## 3. Rule table v2 (`rules_v2.toml`)

v1 isolates a device after a confirmed scan, but only a device with a known MAC can be isolated (`isolate` takes a
MAC). Most scanners are outside the network or have no lease, so v1 would propose nothing for them. v2 adds one
rule. **The evidence bar is unchanged:** it is the kernel's confirmed scan, the same evidence v1's first rule
uses. No threshold moved, so no new benchmark run is needed (doc 29 §5).

| # | Evidence | Target | Action | TTL |
|---|---|---|---|---|
| 1 | confirmed port scan | an inventory device with a MAC | `isolate_device` (session) | 1 h |
| 2 (**new**) | confirmed port scan | any other source address | `hold_ip` (session) | 1 h |
| 3 | exfiltration + classifier high + DNA novel destination | IP with its MAC | `hold_ip` (session) | 4 h |
| 4 | beaconing + classifier high | IP with its MAC | `hold_ip` (session) | 1 h |

- Rules 3 and 4 need a classifier, which is not on the device (S1 closed after M4). They never fire here.
- **Spoofing (rule 2):** a SYN-only scan can carry a forged source address. A forged scan could get an innocent
  address held for at most 1 hour, and only after the owner approves. The kernel refuses to hold the management
  path. The panel says "source address, not a known device".
- Loosening actions remain unrepresentable. Classifier-only or DNA-only evidence never yields a proposal.

## 4. Pre-registered end-to-end test (`tools/neuro_policy/m8_e2e.sh`, QEMU)

The QEMU image has one NIC. A QEMU hub joins user networking (the browser and API at 10.0.2.2, the management
path) and a UDP socket on which a host script sends raw frames from a second host, 10.0.2.77, that never
establishes a connection. No kernel source changes; the kernel is built as `mc-e2e.sh` builds it.

| # | Check | Pass when |
|---|---|---|
| E1 | The scan from 10.0.2.77 (run 1: 150 ports in 2 s; run 2: 1,500 ports over 85 s; **run 3: two bursts, see §4a**) | a `port_scan` detection from 10.0.2.77 with class `quarantine` |
| E2 | The compiler on live data | exactly one proposal: `hold_ip` 10.0.2.77, 3600 s, `scan.confirmed.ip`, rules 2; none for 10.0.2.2 |
| E3 | Observe-only evidence (C2 port 4444 from 10.0.2.2, a signature) | no proposal |
| E4 | The owner approves with TTL 60 s | `/api/actions` lists an active `hold_ip` for 10.0.2.77, ≤ 60 s, reason starting `hqprop1 <id12> r2` |
| E5 | The hold is in force | while held, `/api/actions` reports it active with time left, counting down (two reads) |
| E6 | It expires | after 70 s no active action for 10.0.2.77, and the audit row is still there |
| E7 | Guards | an approval after `expires_at` is refused by Mission Control; a TTL longer than the rule's is refused; a proposal can never target the management path (the kernel refuses `hold_ip` on it) |

- **API leg** (E1–E7 through the same compiler in Python, signing in as the browser does): runs on any host with
  QEMU and a Rust nightly.
- **Browser leg:** the same journey in Mission Control with Playwright (`specs/m8/`), using the TS compiler. It
  needs npm and Playwright's Chromium.
- The verdict is reported as run. A failure is reported, not worked around.

### 4a. Amendment after run 1 (2026-11-29, before run 2)

Run 1 failed E1 (E2 then had nothing to propose; E4–E7 did not run). The scan was confirmed, but no detection said so:
the scanner's events were `observe`, then `ratelimit_enforced` at about 50 ports. The kernel's alert dedup allows one
event per (rule, source) per minute and lets an escalation through only if the wire verdict or the severity rises
(`rules.rs fire`, `alert_ok_rank`). `ratelimit_enforced` and `quarantine` are both DROP at the same severity, so the
confirmed event at 100 ports was folded into the earlier one. **A scan shorter than a minute never shows
`quarantine` in `/api/detections`.** Run 2 changes only the traffic: a sustained scan, still confirmed when the
window re-arms. The compiler, the rule table and the checks are unchanged. This becomes request R-P7 (§5).

**Run 2 also failed E1, for the same reason.** Its events were `observe`, `ratelimit_enforced`, and a minute later
`ratelimit_enforced` again. The scan window is 10 s and tumbles, so a steady scan is phase-locked to the 60 s dedup:
every re-armed event lands where a new window crosses 50 ports, never at 100. With today's kernel, a confirmed
rule-113 event is recorded only when the dedup expires inside a window that is already past 100 ports.

**Run 3** sends two bursts a minute apart: 60 ports (which arms the dedup with a `ratelimit_enforced` event), then
from +54 s, 250 ports over 10 s. That window is confirmed at +58 s, so the first event after the dedup expires
(about +60 s) carries `quarantine`. A scanner that sweeps twice, a minute apart, produces this. Again only the
traffic changed.

**Run 3 failed E1 too, and a diagnostic run (4) showed why.** The kernel's own scan meter (`GET /api/enforcement`,
read once a second during the scan) froze at **exactly 50 distinct ports, 0 established**, in both bursts, for
the whole window. Once the 50-port wall rate-limits the scanner, its later probes no longer count, so the meter
never reaches the 100-port confirmed bar and the class never becomes `quarantine`. My reading of the code (not
verified further, HomePods' area): ADR 0049 D3 counts a port only when the target answers (or at once when the
target is the device), and the rate-limited probes are dropped before anything answers. The dedup (runs 1–2) only
hid this. **With today's kernel, the evidence rule 2 needs (a confirmed scan) does not occur for this traffic, so
the pre-registered test cannot pass.** No metal record of a rule-113 `quarantine` was found either. Request R-P8
(§5).

### 4b. Supplementary leg (not the pre-registered test)

To still check the device half, the harness adds **one synthetic** confirmed-scan row to the live detections
(`det:synthetic:1`, the scanner's address). Everything after it is real: the compiler on the merged rows, the
approval POST, the kernel's Origin/CSRF/sequence/TTL/floor checks, the hold, its countdown, its expiry and the
audit row (checks S2, then E4–E7). The browser leg does the same through Playwright, appending the row to the
device's `/api/detections` answer only. It is reported apart from the pre-registered verdict.

## 5. Limits

- Session actions live in RAM: a reboot clears them (ADR 0053 D4). Durable proposals (`restrict_*`,
  `block_domain`) need doc 29 R-P1 (expiry on journal rules) and are not built.
- `isolate` needs the owner key again (ADR 0053 S5) and a MAC. QEMU has no DHCP leases, so rule 1 is covered by
  unit tests and golden vectors only, not by the QEMU run.
- **The drop itself is not shown in QEMU.** A hold drops frames in the AP forwarding path (`apcore.rs`, the WAN
  inbound check and the forwarding verdict). The single-NIC QEMU image does not forward, so E5 checks that the hold
  is in force, not that frames drop. The wire drop belongs to a metal run (`os/kernel/tools/actions-metal.sh`
  covers the request side today).
- No automatic path: every action waits for the owner (doc 29 R-P4, K_adm, is not designed).
- **Requests to HomePods (none blocking):**
  - **R-P5:** a structured `class` field on each detection, so the compiler need not read the class out of
    `rule_msg`.
  - **R-P7:** count the verdict class in the alert dedup rank, so an escalation from `ratelimit_enforced` to
    `quarantine` records an event. Today a confirmed scan almost never shows as confirmed in `/api/detections`
    (§4a: runs 1 and 2). This matters beyond M8: the detection list under-reports confirmed scans.
  - **R-P8:** check that a confirmed scan (rule 113, `quarantine`) is reachable at all. On QEMU the scan meter
    froze at 50 answered ports once the scanner was rate-limited (§4a, run 4 trace), so `quarantine` never came.
    If it is unreachable on metal too, the separation matrix's A5 row and doc 57's rule 2 both depend on it.
  - **R-P6:** `POST /api/actions` behind an HQMGMT1 envelope, as the other owner endpoints already are (the known
    deviation in `mgmt-envelope-api.md`).

## 6. Result (2026-11-29, QEMU on the build Mac, heqk at `origin/main` 62e71044 + this branch's UI)

**Pre-registered test: FAIL** at E1/E2 in all five runs. Today's kernel records no confirmed-scan detection for a scan
of the device (§4a), so the compiler correctly proposes nothing. E3 passed every time (observe-only evidence, no
proposal).

**Supplementary leg (§4b, one synthetic confirmed row, the device half real), run 5: PASS.**

| Check | Run 5 |
|---|---|
| S2 the compiler proposes `hold_ip` 10.0.2.77, `scan.confirmed.ip`, rules 2 | PASS |
| E7 approval after `expires_at` refused; TTL over the rule's refused; kernel refuses a hold on the management path | PASS (3/3) |
| E4 device accepts; active `hold_ip` ≤ 60 s; audit reason `hqprop1 ab003cdca1a2 r2 scan.confirmed.ip` | PASS (3/3) |
| E5 in force and counting down | PASS |
| E6 gone after 70 s; audit row remains | PASS (2/2) |
| Browser: Mission Control computes the proposal, Approve (1 min), device reports it active, owner told it ends by itself, audit provenance, ended after 70 s | PASS (5/5) |

Also: Python reference 18 tests, the TS port 16 tests (byte-for-byte on 10 golden vectors), the mocked UI spec 9/9,
and the existing Investigate / approve-sheet specs unchanged (45/45 with them). `astro check`: 0 errors.

**What this means.** The path from a proposal to an owner-approved, kernel-enforced, self-expiring action works on
the device with no kernel change. The evidence the rule table needs to fire on its own (a recorded confirmed scan) is
not produced by today's kernel for this traffic. M8 is **not done** by doc 30's bar until R-P8 is answered: either a
confirmed scan becomes visible (then this test is re-run unchanged), or the operator chooses a different evidence
bar (a new rules version, with a benchmark run).

Run directories (outside the repo): `~/.cache/hookprobe-neuro/m8-e2e/run1`–`run5`; run 4 holds the scan-meter trace
(`enforcement-during-scan.json`).
