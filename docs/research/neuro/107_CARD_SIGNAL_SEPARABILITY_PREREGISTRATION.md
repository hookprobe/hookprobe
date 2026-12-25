<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 107. Can a fact the kernel already holds separate harmful from harmless behind the same card? (G1, pre-registration)

Status: **look run 2026-12-24: STOPPED at the boundary step, no figure.** The capture shows no flow from a
published attacker as a local device, so no class L card exists on the harmful side and neither stage was scored
(§9, "The look"). Not SIGNAL, not NO SIGNAL. G1 stayed open here; doc 108 §12 closed it on 2026-12-25. The Wednesday capture is spent for class L. Operator's go for the work, typed to Neuro on 2026-12-24 after three options were
laid out (a new card
signal, a fine-tune at another size, leave as is): "New card signal".

## 1. Why

- EXTERNAL_REVIEW G1: the device's explainer (ftFg) reads calm windows (doc 78: hfc in gold 0.925, alb 0.900) and
  misses attacks behind the generic alert (alm in gold 0.233; probe n2500 7/20).
- Three training-data changes failed on that axis (docs 72, 74, 76). A larger prompted model does not read it either
  (doc 78, SIZE-FLAT). A floor on the flow count lifts attacks and harmless windows alike (doc 85: precision 0.525,
  harmless in gold 0.781 → 0.094).
- Doc 85's conclusion: help on these windows "needs a signal that separates harmful from harmless traffic, not a
  louder count". Doc 78 §10 recommended the same to the Conductor and HomePods. No signal has been tested.
- This doc tests signals before anyone builds one. It trains nothing, runs no model, and changes no card, no kernel
  code and no contract.

**Why not an authored set.** Blind v7 to v18 and lb1 are cards an author wrote to fit a label. A new fact written the
same way would separate the pairs by construction. So this test uses real captures with labels, and computes each
fact from the packets' own records.

## 2. What the cards carry and what the kernel holds

Read on main at `39589ff6f`. `os/kernel/**` is HomePods'; it was read, not changed. HomePods was asked on 2026-12-24
(#1815, relayed by the Conductor) to correct this reading; their answer is recorded in §9 before the look.

- A card is built from, per flow: time of day, source, destination, port, bytes sent, and one bit `rst`
  (`neuro_contract::cards::Flow`).
- `jobissue::rst_of` makes that bit from three things the NAT table holds apart: no SYN-ACK and nothing back,
  a reset from the far side (`TCP_RST_IN`), a reset from the device (`TCP_RST_OUT`).
- `nat::FlowView` also holds bytes back (`bytes_in`) and the time of the last packet (`last`). The card gets neither.
- `ja4::Seen` holds, per client, fingerprint and server name, a count and first and last time. No TLS fact is on a card.
- `devbase::Dev` holds a device's kind (single-purpose or general-purpose) and the services it has used.
- Not in the kernel: packets per flow, FIN, the outcome of a login, a DNS answer code other than NXDOMAIN. No
  candidate below needs them.

## 3. Candidate facts

All are per card (one source, one destination or a fan-out, one port), and all come from the fields in §2. The list
is closed: a fact not listed here is not tested in this doc.

| | Fact | Offline source |
|---|---|---|
| A | How the flows ended, as four shares: answered, no reply, reset by the far side, reset by the device | the capture's TCP flags and reply bytes |
| B | Median bytes back per flow; total bytes back over total bytes sent | IP bytes each way |
| C | Median flow duration | last packet minus first |
| D | Share of flows that said a server name; distinct client fingerprints toward the destination | TLS ClientHello in the capture |
| E | Device kind, and whether the port is new for the device | `devbase`'s rule, applied to the capture's earlier days |

**Exact forms** (integers only, as the Conductor asked on 2026-12-24, so that `neuro_contract::cards` could mirror a
fact that passes without floats):
- A: each share is ⌊100·k/n⌋ for k of the card's n flows. The four need not sum to 100.
- B: the median is the lower middle of the sorted values (element ⌊(n−1)/2⌋). The ratio is
  ⌊100·bytes back/bytes sent⌋, capped at 9,999; a card with 0 bytes sent has no ratio and is counted apart.
- C: duration is last packet minus first packet in whole milliseconds; the median as in B.
- D: the share is ⌊100·k/n⌋; distinct fingerprints are counted to 8 and written as 8 for 8 or more.
- E: kind is 1 (single-purpose) or 2 (general-purpose), 0 when unknown; "new port" is one bit.

Each fact is tested as an addition to today's card. If A passes, whether it replaces `fail=` is decided with the
card grammar, not here. §9 states, for every fact that passes, the bytes it adds to a card line: the context budget
is 512 estimated tokens (about 2,048 bytes), so each byte a card gains is a byte fewer for other cards.

**Mapping for A, corrected before any look (2026-12-24, after HomePods' answer, §9).** The first draft mapped Zeek
states. The capture is read packet by packet, so A is computed as the kernel's own bits would be, per flow:
- *answered*: an inbound SYN+ACK was seen (TCP), or any bytes came back (UDP and other), and no reset was seen;
- *no reply*: no inbound SYN+ACK and no bytes back. This includes a SYN followed by the device's own FIN with
  nothing back (Zeek `SH`), which the first draft would have counted as answered;
- *reset by the far side*: an inbound RST was seen;
- *reset by the device*: an outbound RST was seen and no inbound RST.
A flow with resets both ways counts as reset by the far side: the kernel keeps both bits and no order. An ICMP error
in answer to a SYN or a UDP packet is not bytes back.

**Limits of the offline form, from the same answer.** The kernel's mapping is keyed by protocol, inside address and
inside port, not by the five values of a connection; a source port used again inside the timeout continues the
same mapping, and one UDP socket is one mapping for every destination. Offline, a flow is a five-value connection.
So C (duration) and the UDP side of A and B are the favourable form of what the device would hold. Classes L and F
are TCP; the result says which class each caveat touches. Traffic between two local devices, broadcast, multicast
and IPv6 never enter the kernel's table, and are left out of the cards here too.

## 4. Data

To be fixed before any look. The intel-data session was asked on 2026-12-24 which labelled captures have these fields
and an unread part. The rules the choice must meet:

- **Two stages.** Thresholds are fixed on development data (stage 1). They are then applied once, unchanged, to
  confirmation data that no Neuro or kernel study has read for this question (stage 2). Every earlier look at a
  confirmation set is disclosed.
- **Both sides in one place.** A fact can separate two laboratories instead of two behaviours. So stage 2 needs, for
  each pair class it judges, harmful and harmless cards from the same network and capture campaign. A class with
  sides from different places is reported, not judged.
- **No download without the operator's approval.** Untrusted files are parsed with `python3 -I`.
- **Only aggregates in the tree.** No address, MAC, name or payload leaves the cache.

**The intel-data session's answer (2026-12-24; registry and seal record on main, and the public bucket's listing;
nothing opened or downloaded).**
- One source is unread, labelled and cleared for evaluation: **CSE-CIC-IDS2018, any day except Thursday 22-02**
  (spent by doc 97). CIC terms, research class, evaluation only, never training. Wednesday 14-02 holds FTP and SSH
  brute force with the same network's ordinary traffic: class L, both sides in one place.
- Its flow CSV (358,223,333 bytes) has a label, bytes each way, duration, flag counts and the destination port. It has
  no connection state and no server name. It is reported, and not verified, that the 2018 CSVs carry no addresses on
  most days; without a source and destination no card can be built from the CSV alone.
- The capture itself is 39,913,353,098 bytes zipped. The Mac had 86 GiB free on 2026-12-24, which does not hold the
  zip and its contents.
- Every other fitting set is read: IoT-23 test, CTU-13 test, Kitsune, the 12 homes. CIC-IDS2017 was read in full
  for web rules (docs 95, 96); a flow test on it would have to disclose that.
- No set is labelled for heavy ordinary login-port use and unread. The clean source is the attack lab with an
  ordinary administration profile added (interactive SSH, file backups), labelled by construction.

**The data, fixed 2026-12-24 after the header check (§9) and before the capture is listed or opened.** This
replaces the plan of the first draft: the CSV has no addresses, so there is no CSV stage, and the development side
no longer comes from another place.

- **One file.** CSE-CIC-IDS2018, Wednesday 14-02-2018, `pcap.zip`: 39,913,353,098 bytes, SHA-256
  `5632de8f837991e448bf75432fc07d9b3b1f23fc16e8a32189dacf772b759eaa`, bucket ETag
  `845cbc33e555f5906ea5c9bc520113ab-2380`. Fetched by Neuro on the operator's approval ("Approve the capture"),
  11:38Z to 12:38Z; read-only on the external disk; sealed by the intel-data session. Its members are streamed
  from the zip with the zip's CRC checked; nothing is extracted.
- **Scope: class L only.** Classes P, O and F are not judged by this doc.
- **Two stages inside the one day, split between the two attack runs.** The dataset's page gives two brute-force
  runs that day by two attacker hosts (§9). It states no time zone, so the split is not taken from a wall clock.
  The boundary is computed by the script in its first pass, before any card is built: the instant midway between
  the last flow from the first attacker to the victim and the first flow from the second attacker to the victim.
  Flows whose first packet is before the boundary are stage 1; the rest are stage 2. If the first attacker's last
  flow is not earlier than the second's first, the script stops and §4 is rewritten before any figure exists.
- **Thresholds** are fixed on stage 1 and written into §9 with the script's output hash before stage 2's figures
  are computed. The script computes stage 2 only when given the frozen thresholds as input. Both sides of both
  stages come from one network and one campaign.
- **What the split means.** Stage 1's attack is on FTP and stage 2's on SSH, by a different module of the same
  tool. A threshold fixed on one service is judged on another. A pass is therefore a stronger result than a
  same-service pass would be, and a fail may be the change of service and not the fact; the result says so.
- **Labels.** A flow is harmful when its source is an attacker address and its destination a victim address, as
  the page publishes them. Each host is published with a private and a public address; either form counts, on
  either side, and nothing is chosen between them. The page's start and finish times are not used, because their
  zone is not stated. Every other flow is harmless. The sealed CSV is not used.
- **Cards (amendment 1).** The script computes class L itself: 1,000 or more TCP flows from one private source
  to one destination on one login port inside one 300-second window. The reference builder is not used; it cuts
  hourly windows. Details the script fixes:
  - a flow is one (source, destination, source port, destination port); a packet more than 300 s after the last
    starts a new flow; a flow whose first packet seen is a reply is not counted;
  - IPv4 TCP only; the source must be a private address (a card is about a local device);
  - a flow between two private addresses in one /24 is dropped: it would not cross a gateway;
  - the same flow seen in two members (same four values, starts within 2 s) is one flow, the fuller view kept;
  - a window that straddles the stage boundary is dropped and counted.
  If the capture shows an attacker only by its public address, it is not a local device and gives no card; the
  script then stops at the boundary step and says so.
- **Facts judged by this look:** A, B and C. D and E are not: FTP and SSH say no TLS name, and one day gives no
  device history.
- **Known risk, stated now.** Nothing says the day holds 30 harmless cards with 1,000 or more flows to a login
  port, and a 300-second window makes that less likely than an hour did. Nothing says either that the attack
  reaches 1,000 flows in 300 seconds. If either side falls short, S1 fails and class L is INCONCLUSIVE on this data. That would be reported as it is; the
  count is not lowered after the look.
- **Earlier looks at this day:** the CSV's column names (§9). No row, no packet.

### 4a. The header check (pre-registered 2026-12-24; one look at column names)

The operator approved the download of the Wednesday 14-02-2018 flow CSV on 2026-12-24, in the intel-data session,
in these words as that session reported them: "approve the Wednesday CSV download". That session fetches, hashes
and seals the file. This section is in force on its own; the rest of the doc stays a draft.

- **The look.** `python3 -I tools/neuro-research/lab/m107_header.py <csv>`
  (SHA-256 `ea26a7bacfb531e3e42249a412611277dced8d2a5c42ff1c4e89bf8cd30c5bb4`). It reads at most the first 8,192
  bytes, cuts at the first line break and prints the column names. No data row is printed or read further. Checked
  on a synthetic file: the second line does not appear.
- **Run once**, after the file's SHA-256 is in the seal record and in §9, and after the operator's go for this
  check. Its whole output is recorded in §9. The intel-data session records it as a look of its own, "column
  names only"; it does not spend the rows.
- **What it decides.**
  - A source address column and a destination address column are both present: stage 2 is built from the CSV, for
    facts B and C and for a three-share form of A (answered, no reply, reset; the CSV's flag counts do not say who
    reset). The four-share A and D are then not judged on this day unless the capture is added before the look.
  - Either is absent: no card can be built from the CSV. The CSV is then read no further, and stage 2 needs the
    capture (39.9 GB, a new approval and the external disk).
- The column names are public in the dataset's own documentation; this check is the fact for this file.

## 5. Pair classes

A class is a set of cards that today's card writes alike. Class membership uses today's card facts only.

| Class | Today's card | Harmful side | Harmless side |
|---|---|---|---|
| L | 1,000 or more flows to a login port (21, 22, 23, 2323, 3389, 5900), as doc 85's band L | brute force | heavy ordinary use |
| P | `periodic` | command-and-control beacon | a device polling its service |
| O | `out=` (100 MB or more sent) | exfiltration | a backup or upload |
| F | host fan-out, 50 or more hosts on one port | scan or worm | a device reconnecting to a pool |

Windows are cut and cards are built by Neuro's reference (`e2e_neuro.py`, `semantic_compression.py`), unchanged;
for class L on the Wednesday capture §4 replaces this (amendment 1). A
card is harmful when at least half of its flows carry an attack label, harmless when none does; mixed cards are
dropped and counted.

## 6. The test

For each class and each fact, on stage 1:
- one rule of one threshold on one number (for A, on one of the four shares; for B, C, D, on one of the two numbers).
  The threshold is the value that maximises balanced accuracy on stage 1, and it is written into §9 with its
  SHA-256-pinned script output before stage 2 is opened.
- **Baseline.** The same procedure on today's card numbers (`n`, `fail`, `out`, `fanout_hosts`), giving the best
  today-rule per class.

On stage 2, once, with thresholds frozen:

| | Condition (per class and fact) |
|---|---|
| S1 | at least 30 harmful and 30 harmless cards, each side from at least 3 source devices |
| S2 | precision of "harmful" at least 0.80 |
| S3 | harmful cards caught at least 0.60 |
| S4 | harmless cards called harmful at most 0.10 |
| S5 | balanced accuracy at least 0.10 above the best today-rule |

**S1 for the Wednesday capture (amendment 1):** at least 15 harmful cards from the one published attacker of the
stage, and at least 30 harmless cards from at least 3 source devices. The verdict carries the label "one attacker
per stage".

S2 and S4 are doc 85's C2 and C3. A class that fails S1 is INCONCLUSIVE for every fact. A fact **separates** a class
when S1 to S5 hold.

## 7. Outcomes

- **SIGNAL.** At least one fact separates at least one class. The result goes to the operator with what it would
  cost: the change in `FlowIn` (HomePods), the card grammar and `neuro_contract::cards` (the Conductor), and a
  retrain from rebuilt data (ftFg's adapter and training data are lost; Neuro's note of 2026-12-04). Each is a new
  decision and a new pre-registration. Nothing is built from this doc.
- **NO SIGNAL.** No fact separates any judged class. G1 closes as "leave as is" with this doc as the reason. ftFg
  stays. No fine-tune at another size is started.
- **INCONCLUSIVE.** No class reaches S1. The doc says which data would be needed, and stops.

## 8. What this doc does not show

- That a model would use the fact. A fact that separates the classes still has to be read by ftFg's successor; that
  is the retrain's gate, not this one.
- Anything about classes not in §5 (proxying, mining, DGA-like DNS).
- Anything about encrypted login outcomes: no fact here sees whether a login succeeded.

## 9. Record (empty until the look)

HomePods' answer; the data and its hashes; the frozen thresholds; the result.

**The Wednesday CSV, sealed (2026-12-24, before any look).** Fetched by the intel-data session and recorded as
unread in its seal record (#2803). `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`, 358,223,333 bytes,
SHA-256 `acff8bc61376ee031d80878ee6099e0b1a87a1bd711d8068298421418c9f8147` (their hash; Neuro re-hashed the file
at 11:25Z and got the same). Read-only, on the external disk. Not opened; no line read.

**The operator's go for §4a** (typed to Neuro, 2026-12-24): "Go, header only". The check runs after this doc and
the seal record are merged, which is the intel-data session's condition for recording the look.

**The header check, run once (2026-12-24 11:29:51Z).** Both this doc (#2801) and the seal record (#2803) were merged
first. The script on main hashed to its pin, and the file to `acff8bc6…8147`, immediately before the run. Output,
whole: `columns: 80`, then these names in order:

> Dst Port, Protocol, Timestamp, Flow Duration, Tot Fwd Pkts, Tot Bwd Pkts, TotLen Fwd Pkts, TotLen Bwd Pkts, Fwd Pkt Len Max, Fwd Pkt Len Min, Fwd Pkt Len Mean, Fwd Pkt Len Std, Bwd Pkt Len Max, Bwd Pkt Len Min, Bwd Pkt Len Mean, Bwd Pkt Len Std, Flow Byts/s, Flow Pkts/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min, Fwd IAT Tot, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min, Bwd IAT Tot, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min, Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Len, Bwd Header Len, Fwd Pkts/s, Bwd Pkts/s, Pkt Len Min, Pkt Len Max, Pkt Len Mean, Pkt Len Std, Pkt Len Var, FIN Flag Cnt, SYN Flag Cnt, RST Flag Cnt, PSH Flag Cnt, ACK Flag Cnt, URG Flag Cnt, CWE Flag Count, ECE Flag Cnt, Down/Up Ratio, Pkt Size Avg, Fwd Seg Size Avg, Bwd Seg Size Avg, Fwd Byts/b Avg, Fwd Pkts/b Avg, Fwd Blk Rate Avg, Bwd Byts/b Avg, Bwd Pkts/b Avg, Bwd Blk Rate Avg, Subflow Fwd Pkts, Subflow Fwd Byts, Subflow Bwd Pkts, Subflow Bwd Byts, Init Fwd Win Byts, Init Bwd Win Byts, Fwd Act Data Pkts, Fwd Seg Size Min, Active Mean, Active Std, Active Max, Active Min, Idle Mean, Idle Std, Idle Max, Idle Min, Label

- **There is no source address and no destination address.** The only endpoint field is `Dst Port`.
- **As registered in §4a:** no card can be built from this CSV. It is read no further by this doc; its rows are
  unread and stay sealed. Stage 2 needs the capture of the same day (39,913,353,098 bytes zipped), which is a new
  approval by the operator.
- The CSV would still serve as the label source beside the capture (`Timestamp`, `Dst Port`, `Label`), if §4 says so
  before the look.

**HomePods' answer (2026-12-24 11:33Z, #1815, read from the code on main, nothing run; before any look).**
- The reading in §2 is right, with one correction: `ja4::Seen` is a ring of 64 keyed by client, fingerprint and
  server name, and **holds no destination address**. So D cannot be joined to a card's pair from it as it is.
- A, B and C are already held: no new state and no write on the packet path; 1, 8 and 8 more bytes per flow handed
  to the card builder. A changes the contract (`Flow::new` takes one bit today).
- D needs 4 more bytes per entry, written where a ClientHello is already recorded; with 64 entries its counts are
  lower bounds. The graph feed's said names per connection (bench) may serve D better; not examined.
- E: the kind needs only a read function. "New port" needs a marker per port, because a new service is added to
  the device's list at once and looks known afterwards.
- Duration is usable with the limits now stated in §3. A mapping stays readable 300 s after its last packet (TCP),
  60 s (UDP), 30 s (ICMP echo); the table holds 4,096 and can replace a live one when full.
- The window builder on the device is bench code and reads the first 64 mappings in table order.

**Amendment 1 (2026-12-24, before any look; operator: "Amend as proposed").** Writing the script showed that the
test as first registered could not pass on this day, whatever the facts show. S1 asked for 30 harmful cards from
3 source devices; the published schedule gives one attacker host per run and about 90 minutes each, so hourly
cards give two or three per stage. Neuro should have read the schedule before asking for the capture. Changed,
from public documentation and HomePods' answer only, no data read:
- **Window:** 300 seconds, not an hour. That is how long the kernel keeps a finished TCP mapping readable, so it
  is nearer to what a card on the device can hold.
- **S1, harmful side:** at least 15 cards from the one published attacker; the 3-device rule is dropped on that
  side. The harmless side is unchanged.
- **The 1,000-flow floor is unchanged** and now applies per 300 seconds.
- **What this costs.** The harmful cards of a stage are repeated views of one run by one tool from one host, not
  independent cases. A SIGNAL here means "worth a broader test"; it does not show the fact works on other
  attackers. A NO SIGNAL closes G1 as §7 says only for these facts on this kind of attack.

**The script, pinned (2026-12-24).** `tools/neuro-research/lab/m107_score.py`, SHA-256
`5165f4eb36081cadb9c2cd9341267442460a49d7219a07b547e5f42f4cffe717`; self-test on synthetic captures 11 of 11.
Order: `extract` (every member, streamed, CRC checked, no member name printed; the flow table stays in the
cache), `stage1` (boundary, cards, thresholds; its output's SHA-256 is written here before the next step),
`stage2` (refuses a flow table that is not the one stage 1 read). Threshold rule: candidates are the midpoints
between neighbouring values on stage 1, both directions tried, the first best kept. Today-rules for S5: `n`,
`fail`, `out`, fitted the same way.

**Before the look (2026-12-24).** Operator, typed to Neuro after #2821 merged (14:06:06Z): "Merged, run the look".
The external disk had dropped off USB four times that day; the operator moved it to another cable and port
(mounted 14:26:34Z). Rules written here before `extract` starts:
- The capture's SHA-256 is checked against its sums file first. No match: stop, nothing read.
- Only `extract` reads the disk. It writes the flow table once, at its end, after every member's CRC. A drop
  during `extract` therefore leaves no flow table, no threshold and no figure; the log holds per-member frame
  counts only.
- If the disk drops during `extract`, the run stops there. Neuro does not restart on its own: it reports the
  drop and restarts only on the operator's word, and the record then says "interrupted by a disk drop at T,
  restarted".
- Stage 1's output hash is committed to this doc's branch before stage 2 is run.

**The look (2026-12-24, one window, 14:43:02Z to 15:02:00Z).**
- **Hash first:** `pcap.zip: OK` against its sums file, 14:26:49Z to 14:42:48Z. Script on main at its pin.
- **`extract`:** 450 members, 449 read as captures, 1 skipped (not a classic pcap; its name not printed), every
  member's CRC correct; 87,783,014 frames, 48,558,053,078 bytes unzipped. The disk held.
- **Flows kept:** 20. That is every TCP flow in the day from a private source to a login port, after the rules of
  §4. Flow table SHA-256 `2902848febc5fe6d09026fc4b375d7bcd07fd409c4efb0ff9ba9bed7239cbec6` (cache only).
- **`stage1`:** stopped, as §4 says it must: "an attacker has no flow to the victim from a private source (run 1:
  0, run 2: 0)". Output SHA-256 `c8b86510f010018fd25cac0e27324dfd2c74a604f82882b03c1032991c3d1eda`. No boundary,
  no card, no threshold.
- **`stage2`:** not run. There is nothing to freeze.

**What it means.** The capture was taken on the victim's side of the laboratory. The attack arrives from outside,
so its source is not a local device, and a class L card is about a local device's own flows. With 20 such flows
in the whole day there is also no harmless class L card. The test of §6 cannot be made on this capture. It says
nothing for or against facts A, B and C.

**Neuro's mistake, stated.** Doc 97 already records that this dataset's Thursday capture shows the attacker by its
public address. Neuro wrote the label rule to accept either address form and the stop for this case, but did not
draw the conclusion before asking for the capture and the look: that the stop was the likely end. The day is
now spent for class L and nothing was learned from it.

**What the look did not read.** Flows to a local login port from outside (the attack as the victim sees it) were
not kept: `extract` drops every flow whose source is not private. Nothing is known here about them. A test on
that side would be a new pre-registration and a second look at this capture, to be disclosed as such.

**The day's attack schedule, pinned before any look (2026-12-24).** Transcribed by the intel-data session from the
dataset's page (`https://www.unb.ca/cic/datasets/ids-2018.html`, Table 2), cells verbatim; SHA-256 of the cells
as compact JSON `ad9b139cd24b5c5b41c80a99a32415b97be09a92e0eac74529c94a47747187fc`, in its seal record as
`cse-cic-ids2018.attack_schedule_wed_14_02_2018`. Public documentation, not a look at the capture.

| Run | Attacker | Victim | Start | Finish |
|---|---|---|---|---|
| FTP-BruteForce | `172.31.70.4 (Valid IP:18.221.219.4)` | `172.31.69.25 (Valid IP:18.217.21.148)` | 10:32 | 12:09 |
| SSH-Bruteforce | `172.31.70.6 (Valid IP:13.58.98.64)` | `18.217.21.148- 172.31.69.25` | 14:01 | 15:31 |

The page states no time zone. Tool: Patator, FTP and SSH modules. These are the dataset's published laboratory
addresses, not a household's; they are in the tree because the label rule is defined by them. The page also says
the CSVs carry address columns, which the acquired CSV does not (§9, header check).

**The Conductor's answer (2026-12-24, before any look).**
- A, D and E can be mirrored in integers at little cost. E's two values are new inputs to the window, not derivable
  from flows.
- B and C can be mirrored but are the costly ones: the mirror allocates nothing, so a median per pair needs another
  ordering pass or more scratch from the caller. C also needs a last-packet time in `Flow`, which today holds the
  first packet's time of day only, and a rule for a flow that crosses midnight.
- A line with A to E added still fits `LINE_MAX` 512 unless a quoted name is at its cap; the worst case is not
  measured. The real cost is the budget (see §3).
- `baseline_pairs` says "seen before, yes or no". No first-seen time for a pair is in the window.
- Any new input changes the shape of `Flow::new` and `Window`, so HomePods' caller changes with it. Nothing in the
  mirror changes until a fact has passed and its vectors exist.
