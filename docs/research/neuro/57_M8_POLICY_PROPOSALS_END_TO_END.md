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
| E1 | The scan from 10.0.2.77 (150 ports in under 10 s) | a `port_scan` detection from 10.0.2.77 with class `quarantine` |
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
  - **R-P6:** `POST /api/actions` behind an HQMGMT1 envelope, as the other owner endpoints already are (the known
    deviation in `mgmt-envelope-api.md`).
