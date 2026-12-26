# 113: A bot talking to its control server, by the protocol it speaks (2026-12-26)

**Status: held-out run done (§7). Mirai-like PASS, 11 of 13. IRC 2 of 2 and text commands 3 of 3, both too few to
judge. 0 home alerts.** §1 to §6 are as frozen by the merge of #2952, before any held-out payload was read.

**Operator's words** (2026-12-26, Neuro session): "merged, continue with the next step on the roadmap". The row is doc
63 §9, "Quiet botnet control traffic, open". Nothing is trained.

## 1. Question

A bot that is not attacking still talks to its control server. Rule 116 looks for that by its regular timing, and doc 28
showed why it cannot tell: home devices are just as regular (22.4% of device-hours), and a gate that quiets the homes
loses the bots (doc 34). **Can the first bytes of a message name the conversation instead, as a file header does in doc 110?**

## 2. The signs

`tools/neuro-research/bench/ctlscan/ctlscan.rs` (SHA-256 `9fb0f3813cdafea7a7ab7cd85f0054150ee7086a94c79173a374b2d7c04dfe9d`)
looks at the start of **any** TCP segment, one frame at a time, without putting a stream together. `mirai_ping` alone
needs memory: one bit per connection, "the client sent `00 00`". The scanner keeps that set without a limit, and takes a
`00 00` from the server at any later time, not only as the next answer. A kernel rule would need a bounded table.
Only a local client and a public server count, on any port.

| Sign | What must match |
|---|---|
| `irc` | the client sends `NICK name`, or IRC's `USER` line with four parameters, the last after ` :` |
| `mirai_hello` | the client's whole TCP payload is the 4 bytes `00 00 00 01` |
| `mirai_ping` | the client's whole payload is `00 00` and the server then answers with exactly `00 00` |
| `gafgyt` | the server's payload starts with `!* ` |
| `text_ping` | the server's whole payload is `PING`, with or without a line end; a real IRC server sends `PING :name` |

- **FTP and POP3** logins also start with `USER `, with one parameter. They do not match. intel-data found that the first
  version took them; it was corrected on dev.
- `test_ctlscan.py`: made-up cases for each sign, both directions, LAN and multicast addresses, FTP and POP3 logins, the
  day cuts, and 100,000 damaged frames, PASS.

**How the signs were chosen (disclosed).** After looking at the opening bytes in 3-1, 7-1 and 49-1. They were then
committed, on a local branch, before the other captures in §3 were scanned; that version had the wider `USER` form.
`text_ping` was added last, after looking at the opening bytes of the nine cc25 dev captures. It had not been tried on any
other capture before that.

## 3. Attack side (dev)

### 3.1 First lab

**Data:** the nine IoT-23 dev captures of doc 62, one infected device each, and CTU-13 dev 1, 5 and 8. All used many
times before. Labels: each capture's Zeek `conn.log.labeled`.

| Capture | Sign seen | Labelled control connections with a sign |
|---|---|---|
| 3-1 (looked at first) | `irc` | 6 of the 7 that were established; the other carried no payload |
| 7-1 (looked at first) | `mirai_hello`, `mirai_ping` | 18 of 18 that carried traffic |
| 49-1 (looked at first) | `gafgyt` | 1,233 of 1,233 that were established |
| 44-1 | `gafgyt` | 1 of 1 established; port 80 calls were never answered |
| 48-1 | `gafgyt` | 1 of 1 established |
| 52-1 | `mirai_hello`, `mirai_ping` | 2 of 2 on port 4441; 2 over HTTP missed |
| 60-1 | `gafgyt` | 52 of 52 established |
| 42-1 | `irc`, 1,019 connections | **none labelled as control traffic: the publisher calls them Benign** |
| 1-1 | none | its control traffic is UDP, unanswered |
| CTU-13 1, 5, 8 | none | PC botnets of 2011 |

- `text_ping`, chosen on the second lab's data, also fires in 44-1, 48-1, 49-1 and 60-1, always next to `gafgyt`. It adds no
  device here.
- **Seven of nine infected devices** show a sign in labelled control traffic. 42-1 is not counted. Either its label is
  wrong or the sign fires on harmless IRC; this data cannot say which.
- A device and its control server are the unit. Many connections from one device are one case.
- In 49-1, 135 more alerts have no label. They go to the same server, after the label file ends.
- Program downloads over HTTP that the publisher also labels as control traffic (42-1, 44-1, 48-1, 52-1) are left out of
  the table. They are doc 110's `elf_http`; no sign here sees them.
- Failed calls carry no payload, so a bot whose server is dead stays invisible here.

### 3.2 Second lab

**Data:** the dev part of cesnet-cc25, nine captures in eight control-server groups, split and sealed by intel-data.
The publisher kept only the control channel in these files, so they say nothing about false alerts, and a hit rate on
them is easier than on a full capture.

| Group | Sign seen | What the connection looks like |
|---|---|---|
| 1-u4 | `text_ping` | text commands, port 12345 |
| 6-u8_2 | **none** | a protocol of its own, port 888 |
| 10-u5_4 and 13-u8_4 (one server) | `mirai_ping` | `00 00` pings after another hello, not `00 00 00 01` |
| 11-u6_4 | `text_ping` | text commands, port 23 |
| 22-u11_5 | `text_ping` | text commands, port 12345 |
| 27-u12_7 | `mirai_ping` | as 10-u5_4 |
| 28-u9_8 | `gafgyt`, `text_ping` | text commands, port 23 |
| 30-u11_8 | `text_ping` | text commands, port 839 |

- **Seven of eight groups show a sign.** The four signs chosen on the first lab name only three of eight; the other four
  come from `text_ping`, which was chosen on these same captures. **Three of eight is the honest figure for how the first
  signs carried over to a new lab.**
- **`mirai_ping` does not need a hello first.** Requiring one was the expected choice; it would lose both groups here.

## 4. Home side (dev)

UNSW-IoTraffic, 27 smart-home devices, the first half of each only (doc 61's cut), scanned with the final signs.

| Measure | Value |
|---|---|
| Device-days with traffic | 1,049 |
| Frames | 52,205,874 |
| Segments with payload to / from public servers | 12,535,392 / 4,805,264 |
| `irc`, `mirai_hello`, `mirai_ping`, `gafgyt`, `text_ping` | **0 each** |
| FTP or POP3 logins, which `irc` must skip | 0, so this data does not test that |

The 95% upper bound is about 0.003 alerts per device-day; the bar is 0.14 (doc 63 §2). An earlier
scan with the first version of the signs read the same frames and also gave 0.

## 5. Limits

- One home set, smart devices only. No computers and no phones.
- **A person using plain IRC** would raise `irc`, and any service whose server sends a bare `PING` would raise
  `text_ping`. The field study (M6) is where that is measured.
- **Not seen:** control traffic over HTTP, TLS, UDP or a protocol of its own (6-u8_2), and PC botnets. These signs cover a
  few old, public IoT protocols, not "botnet control" in general.
- An attacker who changes a few bytes avoids them. 10-u5_4 already changed the hello.

## 6. Held-out plan (frozen when merged)

### 6.1 Data

- **cesnet-cc25, held-out groups** (a second lab). Sealed before any file was opened. intel-data had read the publisher's
  table (family, address, port, duration, packets) and still knows it when it assigns protocols. To check the split, its
  script also read the addresses in the held-out packet headers, no payload, and printed one count: 0 public addresses
  outside DNS occur in both parts.
- **IoT-23, nine captures, a fixed set:** 8-1, 9-1, 17-1, 20-1, 21-1, 33-1, 34-1, 36-1, 39-1, about 19.7 GB. Two have a
  second version; the full one is taken: 17-1 `2018-09-06-11-43-12-192.168.100.111.pcap` (8,316,708,998 bytes) and 9-1
  `2018-07-25-10-53-16-192.168.100.111.pcap` (494,553,863 bytes). The other seven have one main capture.
- **Earlier looks at the IoT-23 nine.** Their packets are unread. Their flows, or the split they belong to, were used in
  P2 (doc 15), D1 (docs 17 to 19) and M3 (doc 31). They come from the dev lab. From the publisher's
  page this session was told, by intel-data, which of 8-1, 9-1, 20-1, 21-1, 34-1 and 36-1 have scan flows (9-1:
  6,355,745; 34-1: 122; the others none). It did not open the page and was told no family. The set is public and its
  families are widely published, so prior knowledge cannot be excluded; the signs were chosen from dev bytes only.
- **Home:** the second half of the 27 UNSW devices. Unread for this rule, but used in docs 31, 61, 98 to 105, 110 and 111.

### 6.2 Units and protocols

A **unit** is one infected machine and its control server in IoT-23, and one control-server group in cc25. A unit that
speaks two protocols counts under each. It needs payload in both directions, else it is unassigned. **Detected** means at
least one event, in the unit, of a sign that counts for its protocol.

intel-data assigns the protocol with its own reader. The definitions do not lean on the signs, and are wider than them,
so they can only make the gate harder:

| Protocol | Definition | Signs that count |
|---|---|---|
| IRC | client lines parse as IRC commands, and the server answers with numeric replies or `PING :` | `irc` |
| Mirai-like | binary payload, and the publisher's family is Mirai, Miori or Hailbot, or for IoT-23 one documented as Mirai-derived; that list of names is fixed before any payload is read | `mirai_hello`, `mirai_ping` |
| Text commands | the first client payload and most server payload bytes are printable text or terminal colour codes, and it is not IRC, HTTP or another standard protocol | `gafgyt`, `text_ping` |
| Other | everything else, Kaiji and Xorbot included unless their payload fits a class above | coverage only |

The assignment is made after this plan is merged. intel-data gives the hash of the list before the run and shows the list
only after the score.

### 6.3 Gates

- **Attack, one gate per protocol,** over both sets together. **Pass:** at least 5 units and at least 80% detected.
  **1 to 4 units:** "too few to judge". **None:** "not tested". A protocol whose units all come from IoT-23 is worded
  "held-out, same lab".
- A pass on few units says little: 5 of 5 has a one-sided 95% lower bound of only 55%. **The lower bound is printed beside
  every result.** Each set is also reported alone, and cc25 groups with several samples also per sample.
- **Home, per sign:** at most 0.14 alerts per device-day (doc 63 §2), counted as events. A sign that fails is dropped.
- **Home, together:** the signs that are kept may raise at most 0.14 per device-day in total. If they raise more, the sign
  with the most events is dropped, and so on until they fit. The attack gates are scored with the kept signs only. The
  worst single device is reported too.
- **Coverage, no gate, and the headline for doc 63:** of all cc25 held-out groups, whatever they speak or unassigned, how
  many does any kept sign name?

### 6.4 Run

- **One run, scored once,** with the scanner of §2 by hash. No sign changes after the merge.
- The scanner stops without a word on a cut file. Its frame count is therefore compared with intel-data's before scoring,
  for every capture. A mismatch stops the scoring.
- **CTU-13 test** (2, 3, 6, 9, 13) may be reported per family, outside the gates, with its earlier looks disclosed.
- **Needed first:** the operator's approval to download the nine IoT-23 captures, this plan merged, intel-data's entry,
  and the operator's go.

## 7. Held-out result (2026-12-26)

**Go:** the operator, in the Neuro session, "Yes, run it", to "Run the final doc 113 bot-control test now, once?". The
download was approved in the intel-data session. One run, ended 18:40:13Z without a crash; scored once at 18:40:47Z.

| Fixed before | SHA-256 |
|---|---|
| `score113.py`, `run113.sh` (written and tried on dev only) | `7bd92644…`, `2c11d663…` |
| the outputs (hash list), sent to intel-data before it showed its protocol list | `59f0590e…` |
| the protocol list, `sha256(nonce + units.tsv)`, given before the run | `e3dded38…` |
| the family list, fixed before any payload was read | `5a7da544…` |

All 32 frame counts equal intel-data's (258,741,524 frames). intel-data counted the result again with its own script, from
the outputs and its list: every figure is the same (its record: #2964).

### 7.1 Gates

| Gate | cc25 | IoT-23 | Together | 95% lower bound | Verdict |
|---|---|---|---|---|---|
| Mirai-like | 11 of 13 | 0 of 0 | **11 of 13** (85%) | 59% | **PASS** |
| Text commands | 3 of 3 | 0 of 0 | 3 of 3 | 37% | too few to judge |
| IRC | 0 of 0 | 2 of 2 | 2 of 2 | 22% | too few to judge; same lab |
| Home, each sign and all together | | | 0 alerts in 1,053 device-days | | **PASS** |

- Home: 27 devices, 43,337,531 frames, 10,743,113 segments with payload to public servers and 3,039,743 from them. The
  95% upper bound is 0.003 alerts per device-day; the bar is 0.14.
- **Coverage, cc25: 15 of 17 groups** are named by a kept sign, 95% lower bound 67%. One of the 15 (16-u11) has payload in
  one direction only, so it has no protocol, but `gafgyt` and `text_ping` both fire on it.

### 7.2 What it does not show

- **IoT-23: only 2 of the 9 devices show a sign,** 34-1 and 39-1, both IRC. Four (8-1, 17-1, 33-1, 36-1) never had a
  two-way talk with their labelled server. Three (9-1, 20-1, 21-1) speak something else. For 9-1 the publisher labels no
  control server, so its addresses come from intel-data's fallback rule. It counts in no gate.
- **The cc25 files hold only the control channel,** so 15 of 17 is easier than on a real network. The IoT-23 row is closer
  to what a home would see: many bots call a server that is dead.
- **Which sign did the work:** `mirai_hello` alone names 8 of the 13 Mirai-like groups; `mirai_ping` names all 11. In the
  text class `gafgyt` and `text_ping` always fire together, so `text_ping`, added late, was not needed here.
- **Missed, both Mirai,** from intel-data's reader: 15-u10 looks encrypted; its short messages keep changing. In the group
  of 7-u6_3 and 8-u8_3 client and server talk in messages that start `33 66 99`; the client also sends `00 00`, but never
  gets it back, so `mirai_ping` cannot complete. No sign is added: this data is spent and could not test it.
- One text group mixes protocols: two Gafgyt samples speak text and are both named; the third, Xorbot, is "other" and is
  not. The scorer's per-sample line "2 of 3" for that group is this mix, not a miss.
- **One lab per result.** All 13 Mirai-like groups come from cc25, both IRC units from the lab the signs were built on.
- **Families of the 13 Mirai-like groups,** named by the publisher, split by intel-data after the score:

| Family | Groups | Named | Seen on dev before? |
|---|---|---|---|
| Mirai | 10 | 8 | in the first lab, not in the second |
| Miori | 1 | 1 | no |
| Hailbot | 1 | 1 | yes, in the second lab |
| Hailbot and Mirai in one group | 1 | 1 | yes |

Without the two groups that hold Hailbot it is 9 of 11 (82%). The pass is mostly plain Mirai, whose protocol the signs
were built on; it says little about new families.

- Server matching for IoT-23 is by address, not by port.
- **The home figure has no blind spot of this kind** (counted afterwards, at intel-data's question): the scanners cannot see
  a client with a public IPv6 address, a frame with IP length 0, or odd VLAN tags. All 27 home files, both halves,
  95,543,405 frames, hold none of them, and 7 frames cut short. The same holds for the home figures of docs 110 and 111.

### 7.3 After the plan was merged (disclosed)

- intel-data's rule for binary units of a family that no source calls Mirai-derived (own line, outside the gate) was in
  its registry entry, not in §6.2. It caught no unit.
- A machine with several labelled servers is one unit, and unassigned rows are dropped where the unit has a protocol.
  Agreed before the run.
- The publisher's 39-1 file is cut inside its last packet, on the server too. Both readers leave that packet out.
- §7.2 was worked out from the outputs after the score. This session opened no held-out payload.

### 7.4 What follows

- These captures and the second half of the homes are spent for these signs. No sign is changed on them.
- **Ready to ask for, observe-only:** `mirai_ping` with `mirai_hello`. `gafgyt`, `text_ping` and `irc` have no failure
  against them, but not enough cases for a claim.
- **First:** one look at computers and phones, pre-registered. The home data has smart devices only, and `irc` and
  `text_ping` are the signs a person's own software is most likely to raise.
