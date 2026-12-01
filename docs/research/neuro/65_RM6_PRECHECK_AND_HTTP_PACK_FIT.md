# 65: R-M6 benign pre-check, and what the HTTP pack needs from the rule plane

**Status:** §1 pre-registered 2026-12-01 (commit `ae0993d2`, pushed before any look). §3 holds the result, run once
on 2026-12-01.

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

## 3. Result (2026-12-01, one run)

All 36 inputs completed with no errors: 9 Kitsune captures (21.0 M frames) and 27 UNSW device captures (95.5 M
frames). Kitsune's labels line up one-to-one with its frames (0 rows left over in every capture). The frozen hashes
match §1.

### 3.1 R-M6

| Set | `current` (shipping) | `rm6` (as accepted) | `rm6_l2` |
|---|---|---|---|
| Kitsune SSDP flood: attack source | 0 | **1 trip** (port 1900, peak 25,789 frames/s) | 1 trip |
| Kitsune, 9 captures: benign-only sources | 0 | **0** | 0 |
| UNSW, 27 home devices | 0 | **5 trips, 1 source** | 5 trips, 1 source |

| # | Gate | Verdict |
|---|---|---|
| Q1 | SSDP flood trips | **PASS** |
| Q2 | 0 alerts on Kitsune benign-only sources | **PASS** |
| Q3 | 0 alerts on UNSW | **FAIL** (5 alerts, one stream) |

Predictions: P1 right, P2 right, **P3 wrong**, **P4 wrong** (`rm6_l2` made no difference: no trip anywhere was
mostly to an Ethernet group address).

**The UNSW alerts, diagnosed** (from the capture; no addresses are published):

- **Sender.** One host with no capture of its own in the dataset (Ethernet vendor prefix `24:fd:52`), so not one of
  the 27 IoT devices.
- **Traffic.**
  - 341,934 UDP frames of about 1,000 bytes each, to the Nest Protect smoke alarm on UDP port 3179.
  - The source port changes every 7 frames.
  - All of it falls on one day (2017-03-02), in 6 bursts of 25, 16, 15, 13, 4 and 2 seconds, peaking at
    6,548 frames/s.
- **Replies.** None at the UDP level. The Nest answers with ICMP **port unreachable** quoting port 3179
  (209 messages, rate-limited). **Nothing on the receiver was listening.**
- **Reading (Neuro's judgement, not a dataset label).** This is not casting, media or backup: no application took
  in the stream. A one-way stream of 1,000-byte frames at several thousand per second, aimed at a closed port, is
  flood-shaped. The dataset's documentation does not say whether it was a lab experiment. The gate is recorded as
  failed. In substance, an observe-only alert on this traffic is the alert R-M6 exists to give.

**The margin on benign traffic** (the highest no-reply frames in one second from any source):

| Set | Peak |
|---|---|
| Kitsune, 9 captures | 231–814 in seven captures. 1,430 and 1,464 in the two man-in-the-middle captures (Active Wiretap, ARP MitM), where the attacker relays the camera video, so those sources are not cleanly benign. |
| UNSW, all other traffic | at most 88 |

Camera video therefore stays below the 2,000 trip level, but within about 2.5× of it.

**What neither set covers.** Neither dataset holds the in-home patterns most likely to look like a LAN → LAN flood:
- game streaming and VR streaming: one-way UDP video at 5,000+ frames/s with sparse feedback;
- screen mirroring to a TV;
- UDP-based backup.

NAS and Time Machine backups are TCP, which rule 132 does not meter.

**Advice to HomePods:**
- Ship R-M6 as accepted. Neither variant changes the result.
- Before or after shipping, bench one game-streaming or VR-streaming client on the CM5 AP. It is the realistic
  benign worst case, and the reply ratio (1:20) is what has to hold there.
- The alert is observe-only, so the cost of a miss in that test is a false alert, not a drop.

### 3.2 HTTP pack vs the rule plane

`lab/http_fit.py` on the lab captures (aggregates only):

| | Dev scanners | Held-out tools (nikto, ffuf) | LLM agents | Benign |
|---|---|---|---|---|
| Requests | 53,899 | 33,347 | 500 | 1,639 |
| Signature hits (H1) | 10,595 | 2,595 | 0 | 0 |
| Hits visible only after URL-decoding | 2,483 (23%) | 201 (8%) | – | – |
| Raw hits that need case folding | 449 of 8,112 (5.5%) | 38 of 2,394 (1.6%) | – | – |
| Raw hits in the request line | 84% | 94% | – | – |
| Raw hits ending ≤ 128 B into the TCP payload | 88.8% | 97.5% | – | – |
| ≤ 256 B | 96.4% | 99.9% | – | – |
| ≤ 512 B | 99.4% | 100% | – | – |
| Request header blocks cut by the segment end | 24 (0.04%) | 0 | – | – |

**What the rule plane would need.** None of H1–H5 fits the plane as it is.

**H1 (signatures) and H3 (tool User-Agent)** need a bounded *search* helper:
- over the first 512 bytes of one TCP segment, which covers ≥ 99.4% of raw hits; one segment is enough;
- with ASCII case folding;
- with `%XX` decoding, which adds the 8–23% of hits that are only visible decoded;
- with the pattern table shipped inside the signed pack. Today the table is compiled in, so every new signature
  would be a kernel release.

Several signatures are small regular expressions rather than literals: the SQL-injection, command-injection,
template-injection and JNDI-obfuscation families. They would ship as sets of literal variants, at some loss.

**H2, H4 and H5** need per-(source, server) counters over 60 s and 10 min, plus pairing of each response's status
with its request. That is cross-packet state. It is the same shape as rule 132's per-source table, but the rule
plane has no state today.

**Neuro's suggestion (HomePods' design call):**
- All five rules are observe-only, so they can live in an **EL0 HTTP lens** instead.
- The kernel would hand the lens, per TCP connection, the first ≤ 512 bytes of each HTTP-looking request and the
  response status line.
- That keeps search, decoding and state out of EL1. The kernel request becomes one bounded copy-out, not a search
  engine.

The alternative is the search helper plus a stateful table described above.

**Limits of these numbers:**
- They come from self-generated lab captures of the scanners we ran; other tools place their payloads differently.
- Plaintext HTTP only.
- The LLM agents produced no signature hits at all, which matches doc 64 §8.
