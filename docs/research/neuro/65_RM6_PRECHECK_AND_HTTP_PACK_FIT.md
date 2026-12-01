# 65: R-M6 benign pre-check, and what the HTTP pack needs from the rule plane

**Status:** §1 pre-registered 2026-12-01, before any look at the evaluation data. Results go in §3.

**Why.** HomePods answered two Neuro items on 2026-12-01 (`docs/design/heqk-conductor-kernel-requests-response.md`,
#1851):

- **R-M6 accepted, observe-only.** Rule 132's ALERT tier will also meter LAN → LAN unicast UDP per source.
  Multicast and broadcast stay excluded, and the ENFORCE tier stays LAN → internet only. Before it ships, they want
  "detbench benign replay plus a check of in-home casting, media and backup patterns".
- **#1850 (the doc 64 HTTP pack).** It needs no kernel change *if* every rule fits the existing rule plane (the
  verifier, the L7 window and the JIT). Rules that do not fit come back as a concrete request.

Neuro can do both offline now, with no kernel build and nothing new downloaded.

## 1. Pre-registration

### 1.1 R-M6 benign pre-check

**Meter.** `bench/rm6_sim.py` mirrors `ratelimit::udp_flood_step` and `rules::udp_flood_verdict` (ALERT tier) line for
line:

- per LAN source, per second: more than 2,000 frames sent and fewer than 1 reply per 20 frames is a flood second;
- 3 consecutive flood seconds alert, then a re-alert every 300 s while the flood holds;
- a UDP frame *to* a metered source in the same second counts as its reply;
- `dst ≥ 224.0.0.0` (multicast, reserved, limited broadcast) is excluded.

`test_rm6_sim.py` checks 7 cases against the kernel's semantics: LAN → LAN flood, the same with replies,
subnet-directed broadcast, multicast, LAN → internet flood, exactly 2,000 frames/s, and a broken streak.

**Modes:**

| Mode | What it meters |
|---|---|
| `current` | the shipping rule: LAN → internet |
| `rm6` | R-M6 as accepted: LAN → LAN unicast meters the sender and credits the receiver |
| `rm6_l2` | `rm6`, but skips LAN → LAN frames sent to an Ethernet group address |

`rm6_l2` exists because a subnet-directed broadcast (`x.x.x.255`) passes the kernel's `dst >> 28 >= 0xE`
multicast check, so it would be metered as unicast.

**Not modelled.** The 64-slot table's collisions and the router's own address (`is_local_ip`). An ideal meter
alerts at least as often as the kernel's, so the benign counts are upper bounds.

**Data (all already on disk; evaluation only; nothing is trained or tuned on it):**

| Set | What it holds | Status |
|---|---|---|
| Kitsune, all 9 captures (18 GB) | an IP-camera surveillance LAN, so camera → recorder video is the "media" case; per-frame labels separate attack sources from benign-only sources | M4 holdout, spent: evaluation only |
| UNSW-IoTraffic, all 27 device captures, both halves (27 GB) | real home IoT devices: speakers, cameras, hubs | spent: evaluation only |

This is a further look at both sets, disclosed here. It is a false-alarm check of HomePods' rule, not a Neuro
rule fit. If it suggests a change, that change is marked as derived from these sets and needs a fresh benign set
(M6 home computers) to confirm.

**Gates (in `rm6` mode):**

| # | Gate |
|---|---|
| Q1 | the Kitsune SSDP flood's attack source trips (≥ 1 trip on an attack source) |
| Q2 | 0 alerts on Kitsune's benign-only sources, all 9 captures |
| Q3 | 0 alerts on the 27 UNSW device captures |

**Also reported:**
- the margin: the highest no-reply frames per second from one source on benign data, against the 2,000 trip level;
- every benign trip's dominant destination port, and whether it was mostly LAN → LAN or mostly to a group address;
- the difference between `rm6` and `rm6_l2`.

**Outcome:**
- Q1–Q3 hold → tell HomePods that R-M6 as accepted is consistent with the benign data Neuro holds.
- Any benign alert → report its traffic pattern (port, L2 group, LAN → LAN), and propose the smallest fix (for
  example `rm6_l2`), marked as derived.

**Predictions:**

| # | Prediction | Confidence |
|---|---|---|
| P1 | Q1 holds: about 25,000 frames/s to one host, no replies | ~90% |
| P2 | Q2 holds: camera video runs at hundreds of frames per second per camera, under 2,000 | ~75% |
| P3 | Q3 holds | ~85% |
| P4 | `rm6` and `rm6_l2` differ on at least one benign set | ~30% |

### 1.2 HTTP pack vs the rule plane (descriptive, no gate)

**The rule plane today** (read from `os/kernel`, read-only):
- per-packet RFC 9669 programs;
- forward jumps only, so no loops;
- no state across packets;
- three helpers: SYN rate, IP blocklist and `payload_match`. `payload_match` is an *exact* compare of a
  compiled-in pattern at a pointer the rule supplies, and the pattern table holds one entry (`MQTT`).

**Expected fit:**

| Rule | Fits as-is? | Why not |
|---|---|---|
| H1 exploit signatures | no | needs a search, case folding and URL-decoding |
| H3 tool User-Agent | no | needs a search |
| H2, H4, H5 | no | need per-source windowed state (60 s / 10 min) and request/response pairing |

**What the sizing measures.** `lab/http_fit.py` sizes what a kernel helper or an EL0 lens would need, on the lab
captures (self-generated: the dev scanners, the held-out tools and the agent runs). For each signature hit:
- the byte offset where the match ends;
- whether it needs URL-decoding;
- whether it needs case folding;
- whether it sits in the request line.

For each request:
- the header length;
- whether the header block is cut by the segment end.

**Frozen (SHA-256, first 16):**

| File | Hash |
|---|---|
| `bench/rm6_sim.py` | `cd181d4500cb5770` |
| `bench/test_rm6_sim.py` | `f3dc20787fdf7fb0` |
| `lab/http_fit.py` | `8394777b19c67375` |
| `unsw_to_d1.py` (reader) | `aedf7aeec8406300` |
| `lab/http_rules_v3.py` (signatures) | `d768c16a93e451a0` |

## 2. Run

One run of each script on the sets above. Only aggregates are published.

## 3. Result

(After the run.)
